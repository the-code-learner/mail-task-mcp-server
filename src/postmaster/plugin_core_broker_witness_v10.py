"""Opt-in cross-Core, whole-Permission-Broker SQLite anti-rollback fence.

The trusted witness must live outside this host/failure domain, implement
strongly consistent, authenticated, durable linearizable CAS and NEVER reset.
An in-memory/disk-local witness DOES NOT provide production protection.

Every protected broker operation must use a WitnessedPermissionBroker and
`with broker._connect()`. The domain multi-DB fence also validates the
exact same external state while holding the attached broker write lock.

CAS happens BEFORE SQLite COMMIT: remote-ahead after a crash/uncertain commit
is intentionally denied pending explicitly authorized recovery. No fallback
to unsigned SQLite, automatic bootstrap, or opportunistic witness reset.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection

from .plugin_permissions_v10 import PermissionBroker, PluginPermissionDenied

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ZERO = "0" * 64
_GUARD = "v10_permission_snapshot_guard"
_MAX_SEQ = (1 << 63) - 2
_DOMAIN = b"postmaster.v10.whole-permission-broker.snapshot.v1\0"


class BrokerWitnessDenied(PluginPermissionDenied):
    """External witness, entire broker snapshot or transaction is untrusted."""


@dataclass(frozen=True)
class BrokerSnapshotState:
    sequence: int
    digest: str

    def __post_init__(self) -> None:
        if (
            type(self.sequence) is not int
            or not 0 <= self.sequence <= _MAX_SEQ
            or type(self.digest) is not str
            or _DIGEST.fullmatch(self.digest) is None
            or (self.sequence == 0 and self.digest != _ZERO)
            or (self.sequence > 0 and self.digest == _ZERO)
        ):
            raise BrokerWitnessDenied("invalid independent permission witness state")


class CoreExternalBrokerWitness(ABC):
    """Host-provided, independently durable, authenticated CAS service.

    A real implementation MUST serialize all Core workers, pin the remote
    identity/TLS, reject replay/reset, enforce next.sequence=old.sequence+1,
    durably commit CAS before returning True, and fail closed on uncertainty.
    Only the Core process can receive this object; never expose over WIT.
    """

    @abstractmethod
    def read_by_host(self) -> BrokerSnapshotState:
        raise NotImplementedError

    @abstractmethod
    def compare_and_set_by_host(
        self, *, expected: BrokerSnapshotState, next_state: BrokerSnapshotState,
    ) -> bool:
        raise NotImplementedError


def _read_witness(witness: CoreExternalBrokerWitness) -> BrokerSnapshotState:
    try:
        state = witness.read_by_host()
    except Exception as exc:
        raise BrokerWitnessDenied("external permission witness unavailable") from exc
    if not isinstance(state, BrokerSnapshotState):
        raise BrokerWitnessDenied("untrusted external permission witness state")
    return state


def _identifier(name: str) -> str:
    if type(name) is not str or len(name) > 512 or "\x00" in name:
        raise BrokerWitnessDenied("invalid SQLite snapshot object name")
    return '"' + name.replace('"', '""') + '"'


def _wire(value: object) -> object:
    if value is None:
        return ["null"]
    if type(value) is int:
        return ["int", str(value)]
    if type(value) is float:
        return ["float", value.hex()]
    if type(value) is str:
        return ["text", value]
    if type(value) is bytes:
        return ["blob", value.hex()]
    raise BrokerWitnessDenied("unserializable SQLite permission snapshot cell")


def _digest_database(db: sqlite3.Connection, *, schema: str = "main") -> str:
    """Canonical *logical* snapshot: all app tables, indexes, views, triggers.

    Never hash the SQLite file's bytes (page layout/backup/VACUUM differ).
    Use fixed, quoted schema aliases, bounded field names, deterministic
    column ordering and type-tagged values. Only the guard row is excluded,
    not its schema. A data/schema edit via raw SQLite is detected.
    """
    if schema not in {"main", "pm_permission"}:
        raise BrokerWitnessDenied("untrusted broker database schema")
    h = hashlib.sha256(_DOMAIN)
    def feed(item: object) -> None:
        data = json.dumps(
            item, sort_keys=True, ensure_ascii=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("ascii")
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)

    objects = db.execute(
        f"SELECT type,name,tbl_name,sql FROM {schema}.sqlite_master "
        "WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name,tbl_name",
    ).fetchall()
    for obj in objects:
        kind, name, table_name, definition = tuple(obj)
        feed(["schema", kind, name, table_name, definition])
        if kind != "table" or name == _GUARD:
            continue
        table = _identifier(name)
        columns = db.execute(
            f"PRAGMA {schema}.table_info({table})"
        ).fetchall()
        if not columns:
            raise BrokerWitnessDenied("unexpected SQLite permission table schema")
        # Sorting by ALL selected columns gives canonical data order for
        # rowid and WITHOUT ROWID tables, independent of file page layout.
        positions = ",".join(str(i) for i in range(1, len(columns) + 1))
        cursor = db.execute(
            f"SELECT * FROM {schema}.{table} ORDER BY {positions}"
        )
        for row in cursor:
            feed(["row", name, [_wire(cell) for cell in tuple(row)]])
    return h.hexdigest()


def _guard_state(db: sqlite3.Connection, *, schema: str = "main") -> BrokerSnapshotState:
    try:
        row = db.execute(
            f"SELECT sequence,digest FROM {schema}.{_GUARD} WHERE id=1"
        ).fetchone()
        if row is None:
            raise BrokerWitnessDenied("permission snapshot guard missing")
        return BrokerSnapshotState(row[0], row[1])
    except sqlite3.Error as exc:
        raise BrokerWitnessDenied("permission snapshot guard unavailable") from exc


def _verify(db: sqlite3.Connection, witness: CoreExternalBrokerWitness,
            *, schema: str = "main") -> BrokerSnapshotState:
    local = _guard_state(db, schema=schema)
    if local != _read_witness(witness):
        raise BrokerWitnessDenied("permission database rollback or witness ahead")
    if _digest_database(db, schema=schema) != local.digest:
        raise BrokerWitnessDenied("permission database snapshot tampered")
    return local


class _WitnessedConnection(sqlite3.Connection):
    """One broker transaction; external CAS before the original SQLite commit."""

    def bind_by_host(self, witness: CoreExternalBrokerWitness) -> None:
        self._witness = witness
        self._entered = False
        self._internal_transaction = False
        self._old = None
        # Even a trusted accidental use outside the witnessed context must
        # not become an unaudited read/write API.
        def authorize(action, arg1, arg2, database, source):
            if action in {sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH}:
                return sqlite3.SQLITE_DENY
            # A bare cursor.execute("COMMIT"/"ROLLBACK"/"END")
            # otherwise bypasses the Python commit/rollback overrides.
            # Only the trusted __enter__/__exit__ plumbing can issue SQL
            # transaction control, including through a raw sqlite cursor.
            if action == sqlite3.SQLITE_TRANSACTION:
                return (
                    sqlite3.SQLITE_OK if self._internal_transaction
                    else sqlite3.SQLITE_DENY
                )
            # All SQL, even PRAGMA database_list and constant SELECT,
            # is denied before the original witness transaction starts.
            # A bare Python sqlite cursor must never leak broker metadata.
            if not self._entered:
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_PRAGMA and (
                str(arg1).lower() in {"writable_schema", "journal_mode",
                                      "synchronous", "locking_mode"}
                and arg2 is not None
            ):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        self.set_authorizer(authorize)

    def __enter__(self) -> "_WitnessedConnection":
        if self._entered:
            raise BrokerWitnessDenied("nested witnessed broker transaction")
        self._entered = True
        try:
            self._internal_transaction = True
            try:
                sqlite3.Connection.execute(self, "BEGIN IMMEDIATE")
            finally:
                self._internal_transaction = False
            self._old = _verify(self, self._witness)
            return self
        except BaseException:
            self._internal_transaction = True
            try:
                sqlite3.Connection.rollback(self)
            finally:
                self._internal_transaction = False
            self._entered = False
            self._old = None
            sqlite3.Connection.close(self)
            raise

    def execute(self, sql, parameters=(), /):
        if not self._entered:
            raise BrokerWitnessDenied("permission connection requires a witnessed context")
        if type(sql) is not str:
            raise BrokerWitnessDenied("invalid witnessed broker SQL")
        # Existing Core v10 call sites explicitly say BEGIN IMMEDIATE. The
        # witnessed context ALREADY holds that precise database write fence.
        if sql.strip().upper().rstrip(";") == "BEGIN IMMEDIATE":
            return sqlite3.Connection.execute(self, "SELECT 1")
        # Ordinary transactions cannot COMMIT, END, ROLLBACK or begin an
        # alternate, weaker transaction from within the privileged context.
        # The SQLite authorizer below also blocks raw cursor bypasses.
        if sql.lstrip().split(None, 1)[0].upper() in {
            "BEGIN", "COMMIT", "END", "ROLLBACK",
        }:
            raise BrokerWitnessDenied("broker transaction control is host-owned")
        return sqlite3.Connection.execute(self, sql, parameters)

    def executemany(self, sql, parameters, /):
        if not self._entered:
            raise BrokerWitnessDenied("unwitnessed broker bulk SQL denied")
        return sqlite3.Connection.executemany(self, sql, parameters)

    def executescript(self, script, /):
        if not self._entered or type(script) is not str:
            raise BrokerWitnessDenied("unwitnessed broker SQL script denied")
        # sqlite3.Connection.executescript commits any open transaction
        # BEFORE executing SQL. Never call it on a protected connection.
        pending = ""
        for line in script.splitlines(keepends=True):
            pending += line
            if sqlite3.complete_statement(pending):
                if pending.strip():
                    self.execute(pending)
                pending = ""
        if pending.strip():
            raise BrokerWitnessDenied("unterminated witnessed broker SQL script")
        return self.execute("SELECT 1")

    def commit(self):
        # A caller must not slip a commit past __exit__ and its remote CAS.
        raise BrokerWitnessDenied("explicit witnessed broker commit denied")

    def rollback(self):
        raise BrokerWitnessDenied("explicit witnessed broker rollback denied")

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type is not None:
                self._internal_transaction = True
                try:
                    sqlite3.Connection.rollback(self)
                finally:
                    self._internal_transaction = False
                return False
            old = self._old
            if not isinstance(old, BrokerSnapshotState):
                raise BrokerWitnessDenied("unattested permission transaction")
            current_digest = _digest_database(self)
            if current_digest != old.digest:
                if old.sequence >= _MAX_SEQ:
                    raise BrokerWitnessDenied("permission witness sequence exhausted")
                next_state = BrokerSnapshotState(old.sequence + 1, current_digest)
                updated = sqlite3.Connection.execute(
                    self,
                    f"UPDATE {_GUARD} SET sequence=?,digest=? "
                    "WHERE id=1 AND sequence=? AND digest=?",
                    (next_state.sequence, next_state.digest,
                     old.sequence, old.digest),
                )
                if updated.rowcount != 1:
                    raise BrokerWitnessDenied("stale local permission guard")
                try:
                    applied = self._witness.compare_and_set_by_host(
                        expected=old, next_state=next_state,
                    )
                except Exception as exc:
                    raise BrokerWitnessDenied(
                        "external permission witness CAS unavailable"
                    ) from exc
                if applied is not True or _read_witness(self._witness) != next_state:
                    raise BrokerWitnessDenied(
                        "external permission witness did not durably advance"
                    )
            self._internal_transaction = True
            try:
                sqlite3.Connection.commit(self)
            finally:
                self._internal_transaction = False
            return False
        except BaseException:
            # A successful CAS followed by SQLite failure is intentionally
            # remote-ahead, never silently rolled back in the witness.
            self._internal_transaction = True
            try:
                sqlite3.Connection.rollback(self)
            finally:
                self._internal_transaction = False
            raise
        finally:
            self._entered = False
            self._old = None
            # A SQLite cursor can otherwise reuse prepared, previously
            # authorizer-approved SELECT statements after this context.
            # Make the original connection single-use; all Core callers
            # already acquire a fresh broker connection per operation.
            sqlite3.Connection.close(self)


class WitnessedPermissionBroker(PermissionBroker):
    """Opt-in original broker API; original Core callers remain unchanged.

    Bootstrap ONLY a brand-new empty permission file with explicit host opt-in,
    and only when the remote witness still has its initial zero state. An
    existing unsealed broker DB is not silently migrated or auto-approved.
    """

    def __init__(self, path: Path, *,
                 witness: CoreExternalBrokerWitness,
                 bootstrap_new: bool = False) -> None:
        if not isinstance(witness, CoreExternalBrokerWitness):
            raise TypeError("independently trusted Core broker witness required")
        self._external_witness = witness
        self._witness_active = False
        target = Path(path)
        remote = _read_witness(witness)
        new_file = not target.exists()
        if remote.sequence == 0:
            if bootstrap_new is not True or not new_file:
                raise BrokerWitnessDenied(
                    "new permission witness requires explicit fresh empty bootstrap"
                )
        else:
            if bootstrap_new or new_file:
                raise BrokerWitnessDenied("untrusted permission broker reset")
            # Verify FIRST, before the parent schema initializer can mutate
            # an older snapshot or create dropped tables.
            try:
                # Obtain a broker WRITE reservation while reading BOTH
                # SQLite and the independently committed remote witness.
                # A deferred/read-only startup snapshot could be old while
                # another Core process advances the witness before our TLS
                # read, spuriously refusing a legitimate concurrent worker.
                # mode=rw refuses missing files without creating a new one.
                uri = target.resolve(strict=True).as_uri() + "?mode=rw"
                with sqlite3.connect(uri, uri=True, timeout=10.0, factory=OwnedSQLiteConnection) as db:
                    db.execute("BEGIN IMMEDIATE")
                    _verify(db, witness)
            except (OSError, sqlite3.Error) as exc:
                raise BrokerWitnessDenied(
                    "previously sealed permission database unavailable"
                ) from exc

        super().__init__(target)
        if remote.sequence == 0:
            # Parent's original table schema is complete. First seal must
            # persist locally only IF remote CAS confirms first initialization.
            with sqlite3.connect(str(target), factory=OwnedSQLiteConnection) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    f"CREATE TABLE {_GUARD} ("
                    "id INTEGER PRIMARY KEY CHECK(id=1), "
                    "sequence INTEGER NOT NULL, digest TEXT NOT NULL)"
                )
                digest = _digest_database(db)
                first = BrokerSnapshotState(1, digest)
                db.execute(
                    f"INSERT INTO {_GUARD}(id,sequence,digest) VALUES(1,?,?)",
                    (first.sequence, first.digest),
                )
                try:
                    success = witness.compare_and_set_by_host(
                        expected=remote, next_state=first,
                    )
                except Exception as exc:
                    raise BrokerWitnessDenied(
                        "permission witness initial CAS unavailable"
                    ) from exc
                if success is not True or _read_witness(witness) != first:
                    raise BrokerWitnessDenied("permission witness bootstrap rejected")
        else:
            with sqlite3.connect(str(target), timeout=10.0, factory=OwnedSQLiteConnection) as db:
                # The post-schema handshake must also be coherent across
                # simultaneous authenticated Core worker startups/updates.
                db.execute("BEGIN IMMEDIATE")
                _verify(db, witness)
        self._witness_active = True

    def _connect(self) -> sqlite3.Connection:
        if not getattr(self, "_witness_active", False):
            return super()._connect()
        con = sqlite3.connect(
            str(self._path), timeout=5.0, factory=_WitnessedConnection,
        )
        con.row_factory = sqlite3.Row
        con.bind_by_host(self._external_witness)
        return con

    def assert_snapshot_under_domain_fence_by_host(
        self, attached_domain_db: sqlite3.Connection,
    ) -> None:
        """For the original SqliteAtomicGrantFence, no guest-supplied data.

        The caller holds BEGIN IMMEDIATE over attached pm_permission and
        its Core domain DB. No broker revoker can overtake this check/commit.
        """
        if (
            not isinstance(attached_domain_db, sqlite3.Connection)
            or not attached_domain_db.in_transaction
        ):
            raise BrokerWitnessDenied("locked domain and broker transaction required")
        _verify(attached_domain_db, self._external_witness,
                schema="pm_permission")


__all__ = [
    "BrokerWitnessDenied", "BrokerSnapshotState",
    "CoreExternalBrokerWitness", "WitnessedPermissionBroker",
]

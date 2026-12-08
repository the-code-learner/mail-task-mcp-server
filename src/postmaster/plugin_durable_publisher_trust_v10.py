"""Crash-safe Core-only publisher trust roots backed by SQLite (v10 draft).

The Ed25519 public key, its approved plugin allowlist and every trust/revoke
event persist across Core process restarts. Every verification consults the DB:
revocation in another process invalidates even a cached original _PublisherTrust
snapshot, including after an attacker re-trusts the exact same public key.
Private signing keys are NEVER stored. Old public key bytes are retained as
PROVENANCE-ONLY history across revoke/retrust; historical roots can never be
used by the live package verifier or become implicit authorization.
No automatic trust on bundle upload.

This open-source draft is an opt-in Core host service, not a live WebGUI/MCP
endpoint. OS owner-only file permissions complement, not replace, SQLite.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .plugin_signed_wasm_package_v10 import (
    CorePublisherTrustStore, SignedWasmPackageDenied, _PublisherTrust, _ID,
)
from .plugin_tool_catalog_v10 import PLUGIN_RE


class DurablePublisherTrustStore(CorePublisherTrustStore):
    """SQLite single-file trust/revocation/audit with BEGIN IMMEDIATE fencing."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self._dbpath = Path(path)
        if not self._dbpath.is_absolute():
            raise ValueError("absolute Core trust DB path required")
        meta = self._dbpath.parent.lstat()
        if (
            not stat.S_ISDIR(meta.st_mode)
            or meta.st_uid != os.getuid()
            or stat.S_IMODE(meta.st_mode) != 0o700
        ):
            raise SignedWasmPackageDenied("private owned 0700 publisher trust directory required")
        if self._dbpath.exists():
            entry = self._dbpath.lstat()
            if (
                not stat.S_ISREG(entry.st_mode)
                or entry.st_uid != os.getuid()
                or stat.S_IMODE(entry.st_mode) & 0o077
            ):
                raise SignedWasmPackageDenied("unsafe existing publisher trust DB file")
        with self._lock, self._db() as db:
            # One-time upgrade only: backfill from an original approved
            # active root WHEN the historical schema is introduced. If
            # an already-existing archive row is later deleted/tampered,
            # reopening this trust store must NEVER silently repair it.
            had_historical_table=db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='v10_publisher_historical_keys'"
            ).fetchone() is not None
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_publisher_trust (
                    publisher_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key BLOB NOT NULL CHECK(length(public_key)=32),
                    allowed_plugins TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    PRIMARY KEY (publisher_id, key_id)
                );
                CREATE TABLE IF NOT EXISTS v10_publisher_trust_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    publisher_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    event TEXT NOT NULL CHECK(event IN ('trust','revoke')),
                    actor TEXT NOT NULL,
                    allowed_plugins TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                -- ARCHIVAL PUBLIC KEY, never a publisher authority. A
                -- revoked root is deleted from v10_publisher_trust, but
                -- its old Ed25519 signatures still need offline proof.
                CREATE TABLE IF NOT EXISTS v10_publisher_historical_keys (
                    publisher_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK(revision>0),
                    public_key BLOB NOT NULL CHECK(length(public_key)=32),
                    allowed_plugins TEXT NOT NULL,
                    PRIMARY KEY (publisher_id,key_id,revision)
                );
            """)
            if not had_historical_table:
                # Only first schema upgrade backfills audited, active old
                # public keys. Future missing historical rows fail closed.
                db.execute(
                    """INSERT OR IGNORE INTO v10_publisher_historical_keys
                       (publisher_id,key_id,revision,public_key,allowed_plugins)
                       SELECT t.publisher_id,t.key_id,t.revision,
                              t.public_key,t.allowed_plugins
                         FROM v10_publisher_trust t
                        WHERE EXISTS (
                           SELECT 1 FROM v10_publisher_trust_audit a
                            WHERE a.id=t.revision
                              AND a.publisher_id=t.publisher_id
                              AND a.key_id=t.key_id
                              AND a.event='trust'
                              AND a.allowed_plugins=t.allowed_plugins
                        )"""
                )
        os.chmod(self._dbpath, 0o600)

    def _db(self) -> sqlite3.Connection:
        # External connection caching is forbidden: every authorization
        # must observe SQLite-committed changes from other Core processes.
        db = sqlite3.connect(str(self._dbpath), timeout=5.0)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _actor(authorized_actor: str, user_confirmed: bool) -> None:
        if (
            user_confirmed is not True
            or type(authorized_actor) is not str
            or not authorized_actor
            or authorized_actor.startswith("plugin:")
        ):
            raise SignedWasmPackageDenied("explicit authenticated Core host approval required")

    def trust_by_host(
        self, *, publisher_id: str, public_key: bytes,
        allowed_plugins: tuple[str, ...],
        authorized_actor: str, user_confirmed: bool,
    ) -> str:
        self._actor(authorized_actor, user_confirmed)
        if (
            type(publisher_id) is not str or not _ID.fullmatch(publisher_id)
            or type(public_key) is not bytes or len(public_key) != 32
            or type(allowed_plugins) is not tuple
            or not 1 <= len(allowed_plugins) <= 32
            or any(type(p) is not str or not PLUGIN_RE.fullmatch(p)
                   for p in allowed_plugins)
            or allowed_plugins != tuple(sorted(set(allowed_plugins)))
        ):
            raise SignedWasmPackageDenied("invalid public publisher root or explicit plugin allowlist")
        try:
            Ed25519PublicKey.from_public_bytes(public_key)
        except (ValueError, TypeError) as exc:
            raise SignedWasmPackageDenied("invalid Ed25519 publisher public key") from exc
        key_id = hashlib.sha256(public_key).hexdigest()
        allowed_json = json.dumps(allowed_plugins, separators=(",", ":"), ensure_ascii=True)
        with self._lock, self._db() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                current = db.execute(
                    "SELECT 1 FROM v10_publisher_trust WHERE publisher_id=? AND key_id=?",
                    (publisher_id,key_id),
                ).fetchone()
                if current is not None:
                    raise SignedWasmPackageDenied("publisher key already trusted")
                cur = db.execute(
                    """INSERT INTO v10_publisher_trust_audit
                       (publisher_id,key_id,event,actor,allowed_plugins,created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (publisher_id,key_id,"trust",authorized_actor,
                     allowed_json,int(time.time())),
                )
                db.execute(
                    """INSERT INTO v10_publisher_trust
                       (publisher_id,key_id,public_key,allowed_plugins,revision)
                       VALUES (?,?,?,?,?)""",
                    (publisher_id,key_id,public_key,allowed_json,cur.lastrowid),
                )
                # Public provenance material is separately immutable by
                # normal host APIs, even if this signer is later revoked.
                # Reading historical roots NEVER returns a trusted _root.
                db.execute(
                    """INSERT INTO v10_publisher_historical_keys
                       (publisher_id,key_id,revision,public_key,allowed_plugins)
                       VALUES (?,?,?,?,?)""",
                    (publisher_id,key_id,cur.lastrowid,public_key,allowed_json),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            self._trusted.pop((publisher_id,key_id),None)
        return key_id

    def revoke_by_host(
        self, *, publisher_id: str, key_id: str,
        authorized_actor: str, user_confirmed: bool,
    ) -> bool:
        self._actor(authorized_actor,user_confirmed)
        with self._lock, self._db() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                old = db.execute(
                    """SELECT allowed_plugins FROM v10_publisher_trust
                       WHERE publisher_id=? AND key_id=?""",
                    (publisher_id,key_id),
                ).fetchone()
                if old is None:
                    db.rollback()
                    return False
                db.execute(
                    "DELETE FROM v10_publisher_trust WHERE publisher_id=? AND key_id=?",
                    (publisher_id,key_id),
                )
                db.execute(
                    """INSERT INTO v10_publisher_trust_audit
                       (publisher_id,key_id,event,actor,allowed_plugins,created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (publisher_id,key_id,"revoke",authorized_actor,
                     old["allowed_plugins"],int(time.time())),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            self._trusted.pop((publisher_id,key_id),None)
        return True

    def _root(self, publisher: str, key_id: str, plugin: str) -> _PublisherTrust:
        with self._lock, self._db() as db:
            row = db.execute(
                """SELECT public_key,allowed_plugins,revision
                   FROM v10_publisher_trust WHERE publisher_id=? AND key_id=?""",
                (publisher,key_id),
            ).fetchone()
            if row is None:
                self._trusted.pop((publisher,key_id),None)
                raise SignedWasmPackageDenied("publisher root revoked or untrusted")
            # Current trust is allowed ONLY when all ORIGINAL host approval
            # evidence agrees with the exact current public key and revision.
            # A matching forged/rewritten package SHA is no replacement
            # for Ed25519 key pinning or the first host consent event.
            historical=db.execute(
                """SELECT public_key,allowed_plugins FROM
                   v10_publisher_historical_keys
                   WHERE publisher_id=? AND key_id=? AND revision=?""",
                (publisher,key_id,row["revision"]),
            ).fetchone()
            proof=db.execute(
                """SELECT publisher_id,key_id,event,allowed_plugins
                   FROM v10_publisher_trust_audit WHERE id=?""",
                (row["revision"],),
            ).fetchone()
            try:
                decoded=json.loads(row["allowed_plugins"])
                allowed=tuple(decoded)
                if (
                    type(decoded) is not list
                    or not 1<=len(decoded)<=32
                    or any(type(x) is not str or not PLUGIN_RE.fullmatch(x) for x in decoded)
                    or decoded!=sorted(set(decoded))
                    or json.dumps(
                        decoded,separators=(",",":"),ensure_ascii=True,
                    )!=row["allowed_plugins"]
                    or type(row["public_key"]) is not bytes
                    or len(row["public_key"])!=32
                    or hashlib.sha256(row["public_key"]).hexdigest()!=key_id
                    or type(row["revision"]) is not int or row["revision"]<1
                    or historical is None
                    or historical["public_key"]!=row["public_key"]
                    or historical["allowed_plugins"]!=row["allowed_plugins"]
                    or proof is None
                    or tuple(proof)!=(publisher,key_id,"trust",row["allowed_plugins"])
                ):
                    raise SignedWasmPackageDenied(
                        "original Core publisher approval history does not match live trust"
                    )
            except (ValueError,TypeError) as exc:
                raise SignedWasmPackageDenied(
                    "corrupted durable publisher allowlist or public key"
                ) from exc
            if plugin not in allowed:
                raise SignedWasmPackageDenied("publisher not approved for requested plugin")
            cached = self._trusted.get((publisher,key_id))
            if (
                cached is None or cached.revision != row["revision"]
                or cached.public_key != row["public_key"]
                or cached.allowed_plugins != allowed
            ):
                cached = _PublisherTrust(
                    publisher,key_id,bytes(row["public_key"]),allowed,
                    int(row["revision"]),
                )
                self._trusted[(publisher,key_id)]=cached
            return cached

    def assert_original_revision(
        self, *, publisher_id: str, key_id: str, plugin_id: str,
        trust_revision: int,
    ) -> None:
        if type(trust_revision) is not int or trust_revision < 1:
            raise SignedWasmPackageDenied("original trusted publisher revision required")
        root = self._root(publisher_id,key_id,plugin_id)
        if root.revision != trust_revision:
            raise SignedWasmPackageDenied("publisher signing trust revision was replaced")

    def audit_by_host(self, *, limit: int = 100) -> tuple[dict, ...]:
        """Read-only publisher trust history; no private key material."""
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("bounded Core publisher audit limit required")
        with self._lock, self._db() as db:
            rows = db.execute(
                """SELECT id,publisher_id,key_id,event,actor,allowed_plugins,created_at
                   FROM v10_publisher_trust_audit ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return tuple(dict(row) for row in rows)


__all__ = ["DurablePublisherTrustStore"]

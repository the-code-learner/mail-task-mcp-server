"""Core-owned, generic v10 AFTER-COMMIT extension event outbox.

This is an opt-in *development* persistence primitive, NOT a dispatcher.
It is intentionally provider-neutral. No plugin Python is imported or run,
no guest can pick trusted Core event source, and nothing reads mail/data.
The host passes the SAME SQLite connection already holding a Core domain
write transaction: domain mutation + append-only event are one commit.
Rollback undoes both. A callback/worker cannot send or see this journal.

A separate authenticated post-commit dispatcher must verify authority,
active installation/generation, scoped resource ACL, WIT contract and exact
event schema before any plugin sees data. Delivery/ack/retry is not exposed
here, because automatic replay after a crash would be unsafe by default.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime,timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import stat
from urllib.parse import quote

from .plugin_extension_surfaces_v10 import SurfaceRegistry,SurfaceDenied
from .plugin_tool_catalog_v10 import TrustedCaller,TENANT_RE

_SCHEMA="postmaster.v10.core-generic-after-commit-outbox.v1"
_DB="v10-core-extensions.sqlite"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_OP=re.compile(r"op_[a-zA-Z0-9_-]{10,100}\Z")
_RESOURCE=re.compile(r"res_[a-zA-Z0-9_-]{8,100}\Z")
_EVENT=re.compile(r"evt_[a-f0-9]{32}\Z")
_LIMIT=150000
_MAX_BYTES=512*1024*1024


class CoreV10EventOutboxDenied(RuntimeError):
    """Fixed redacted rejection; never include private event metadata."""


def _deny()->None:
    raise CoreV10EventOutboxDenied(
        "v10 Core transactional extension event refused; no guest dispatch"
    )


def _host_path(root:Path)->Path:
    if not isinstance(root,Path) or not root.is_absolute() or root.is_symlink():
        _deny()
    try:
        info=root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o700
            or info.st_nlink<2
        ):
            _deny()
    except OSError:
        _deny()
    return root/_DB


def _regular(path:Path)->None:
    try:
        info=path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o600
            or info.st_nlink!=1
            or not 1<=info.st_size<=_MAX_BYTES
        ):
            _deny()
    except OSError:
        _deny()


@dataclass(frozen=True)
class CoreQueuedEventReceiptV10:
    event_id:str
    event_name:str
    schema_digest:str
    same_sqlite_domain_transaction_required:bool=True
    plugin_executed:bool=False
    auto_delivery_or_retry_allowed:bool=False


class CoreGenericTransactionalEventOutboxV10:
    """Append-only source-HMAC event receipt in the *same* Core domain DB."""

    def __init__(
        self,*,root:Path,host_hmac_key:bytes,
        surfaces:SurfaceRegistry,
        explicit_development_opt_in:bool=False,
        initialize_new_database:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or explicit_development_opt_in is not True
            or type(host_hmac_key) is not bytes
            or not 32<=len(host_hmac_key)<=64
            or not isinstance(surfaces,SurfaceRegistry)
            or type(initialize_new_database) is not bool
        ):
            _deny()
        self.path=_host_path(root)
        self._key=host_hmac_key
        self._surfaces=surfaces
        try:
            if initialize_new_database:
                fd=os.open(
                    str(self.path),
                    os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,
                )
                os.close(fd)
                # O_EXCL creates an EMPTY inode. Validate its identity and
                # mode before SQLite initializes the header; the stronger
                # nonempty _regular check applies once bootstrap completes.
                created=self.path.lstat()
                if (
                    not stat.S_ISREG(created.st_mode)
                    or created.st_uid!=os.geteuid()
                    or stat.S_IMODE(created.st_mode)!=0o600
                    or created.st_nlink!=1
                    or created.st_size!=0
                ):
                    _deny()
                with self._connect() as db:
                    db.execute("PRAGMA journal_mode=WAL")
                    db.execute("PRAGMA synchronous=FULL")
                    db.executescript(
                        "CREATE TABLE v10_extension_meta("
                        "id INTEGER PRIMARY KEY CHECK(id=1), "
                        "origin TEXT NOT NULL, count INTEGER NOT NULL,"
                        " tail_mac TEXT NOT NULL, mode_mac TEXT NOT NULL);"
                        "CREATE TABLE v10_extension_events("
                        "seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                        "event_id TEXT NOT NULL UNIQUE,"
                        "tenant TEXT NOT NULL, op_hash TEXT NOT NULL,"
                        "event_name TEXT NOT NULL,"
                        "schema_digest TEXT NOT NULL,"
                        "principal_hash TEXT NOT NULL,"
                        "resource_hash TEXT NOT NULL,"
                        "payload_sha256 TEXT NOT NULL,"
                        "occurred_utc TEXT NOT NULL,"
                        "row_mac TEXT NOT NULL,"
                        "UNIQUE(tenant,op_hash));"
                    )
                    origin=secrets.token_hex(32)
                    tail="0"*64
                    db.execute(
                        "INSERT INTO v10_extension_meta "
                        "(id,origin,count,tail_mac,mode_mac) VALUES(1,?,?,?,?)",
                        (origin,0,tail,self._seal("mode",origin,0,tail)),
                    )
            _regular(self.path)
            self.audit_all()
        except (OSError,sqlite3.Error):
            _deny()

    def _seal(self,*parts:object)->str:
        raw=json.dumps(
            [_SCHEMA,*parts],
            ensure_ascii=True,separators=(",",":"),allow_nan=False,
        ).encode("ascii")
        return hmac.new(self._key,raw,hashlib.sha256).hexdigest()

    def _connect(self,*,readonly:bool=False)->sqlite3.Connection:
        # Host-only SQLite file, no guest-supplied path. Existing WAL must
        # be honored for cross-process audit after abrupt Core crashes.
        if readonly:
            uri="file:"+quote(str(self.path),safe="/")+"?mode=ro"
            db=sqlite3.connect(uri,uri=True,timeout=10,factory=OwnedSQLiteConnection)
        else:
            db=sqlite3.connect(str(self.path),timeout=10,factory=OwnedSQLiteConnection)
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        if readonly:
            db.execute("PRAGMA query_only=ON")
        return db

    def _meta(self,db:sqlite3.Connection)->dict[str,object]:
        raw=db.execute(
            "SELECT origin,count,tail_mac,mode_mac "
            "FROM v10_extension_meta WHERE id=1"
        ).fetchone()
        # A domain service is allowed to use SQLite's default TUPLE row
        # factory. This Core-owned helper must not replace its row_factory.
        row=(dict(zip(("origin","count","tail_mac","mode_mac"),raw))
             if raw is not None else None)
        if (
            row is None
            or not isinstance(row["origin"],str)
            or _SHA.fullmatch(row["origin"]) is None
            or type(row["count"]) is not int
            or not 0<=row["count"]<=_LIMIT
            or not isinstance(row["tail_mac"],str)
            or _SHA.fullmatch(row["tail_mac"]) is None
            or not hmac.compare_digest(
                row["mode_mac"],
                self._seal(
                    "mode",row["origin"],row["count"],row["tail_mac"],
                ),
            )
        ):
            _deny()
        return row

    def _check_domain_connection(self,db:sqlite3.Connection)->None:
        if not isinstance(db,sqlite3.Connection) or not db.in_transaction:
            _deny()
        entries=db.execute("PRAGMA database_list").fetchall()
        main=[x for x in entries if x[1]=="main"]
        if (
            len(main)!=1
            or not main[0][2]
            or Path(main[0][2]).resolve(strict=True)!=self.path
        ):
            _deny()
        # WAL mode is persisted for the database, but synchronous is a
        # PER-CONNECTION SQLite setting. A Core service that set OFF/NORMAL
        # can lose supposedly committed outbox records on OS power failure.
        # Fail before insertion; require the host domain writer to enable
        # FULL durability before BEGIN IMMEDIATE (not inside this callback).
        if (
            db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
            or db.execute("PRAGMA synchronous").fetchone()[0]!=2
        ):
            _deny()
        _regular(self.path)

    def append_under_domain_transaction(
        self,*,db:sqlite3.Connection,
        core_caller:TrustedCaller,
        operation_id:str,
        event_name:str,
        resource_handle:str,
        payload_sha256:str,
    )->CoreQueuedEventReceiptV10:
        """One insert in caller's EXISTING domain transaction. Never commits."""
        if (
            not isinstance(core_caller,TrustedCaller)
            or type(core_caller.tenant_id) is not str
            or TENANT_RE.fullmatch(core_caller.tenant_id) is None
            or type(core_caller.principal_id) is not str
            or not core_caller.principal_id
            or len(core_caller.principal_id)>128
            or core_caller.principal_id.startswith("plugin:")
            or type(operation_id) is not str
            or _OP.fullmatch(operation_id) is None
            or type(event_name) is not str
            or type(resource_handle) is not str
            or _RESOURCE.fullmatch(resource_handle) is None
            or type(payload_sha256) is not str
            or _SHA.fullmatch(payload_sha256) is None
        ):
            _deny()
        self._check_domain_connection(db)
        try:
            surface=self._surfaces.surface(core_caller,event_name)
            # on_failure events cannot be persisted in the transaction
            # that is ABOUT to roll back. They require a separate, explicit
            # post-rollback audit protocol; accepting them here would
            # silently lose the event exactly when it matters.
            if surface.kind!="event" or surface.phase!="after_commit":
                _deny()
            current=self._meta(db)
            if current["count"]>=_LIMIT:
                _deny()
            seq=current["count"]+1
            event_id="evt_"+secrets.token_hex(16)
            op_hash=self._seal("operation",core_caller.tenant_id,operation_id)
            principal=self._seal(
                "principal",core_caller.tenant_id,core_caller.principal_id,
            )
            resource=self._seal(
                "resource",core_caller.tenant_id,resource_handle,
            )
            stamp=datetime.now(timezone.utc).isoformat()
            row_mac=self._seal(
                "row",current["origin"],seq,event_id,
                core_caller.tenant_id,op_hash,event_name,
                surface.schema_digest,principal,resource,
                payload_sha256,stamp,current["tail_mac"],
            )
            db.execute(
                "INSERT INTO v10_extension_events("
                "seq,event_id,tenant,op_hash,event_name,schema_digest,"
                "principal_hash,resource_hash,payload_sha256,occurred_utc,"
                "row_mac) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    seq,event_id,core_caller.tenant_id,op_hash,event_name,
                    surface.schema_digest,principal,resource,payload_sha256,
                    stamp,row_mac,
                ),
            )
            changed=db.execute(
                "UPDATE v10_extension_meta SET count=?,tail_mac=?,"
                "mode_mac=? WHERE id=1 AND count=? AND tail_mac=?",
                (
                    seq,row_mac,
                    self._seal("mode",current["origin"],seq,row_mac),
                    current["count"],current["tail_mac"],
                ),
            ).rowcount
            if changed!=1:
                _deny()
            return CoreQueuedEventReceiptV10(
                event_id=event_id,event_name=event_name,
                schema_digest=surface.schema_digest,
            )
        except (sqlite3.Error,SurfaceDenied,ValueError,TypeError,OSError,RuntimeError):
            _deny()

    def audit_all(self)->dict[str,object]:
        """No guest dispatch, no event payload, no mutating acknowledgements."""
        _regular(self.path)
        try:
            with self._connect(readonly=True) as db:
                if (
                    db.execute("PRAGMA integrity_check").fetchone()[0]!="ok"
                    or db.execute("PRAGMA foreign_key_check").fetchone() is not None
                ):
                    _deny()
                meta=self._meta(db)
                prev="0"*64
                count=0
                rows=db.execute(
                    "SELECT * FROM v10_extension_events ORDER BY seq"
                )
                for row in rows:
                    count+=1
                    if count>_LIMIT or row["seq"]!=count:
                        _deny()
                    expected=self._seal(
                        "row",meta["origin"],count,row["event_id"],
                        row["tenant"],row["op_hash"],row["event_name"],
                        row["schema_digest"],row["principal_hash"],
                        row["resource_hash"],row["payload_sha256"],
                        row["occurred_utc"],prev,
                    )
                    if (
                        _EVENT.fullmatch(row["event_id"]) is None
                        or _SHA.fullmatch(row["schema_digest"]) is None
                        or not hmac.compare_digest(row["row_mac"],expected)
                    ):
                        _deny()
                    prev=expected
                if count!=meta["count"] or not hmac.compare_digest(
                    prev,meta["tail_mac"],
                ):
                    _deny()
                return {
                    "kind":_SCHEMA,
                    "event_count":count,
                    "same_sqlite_transaction_commit_verified":True,
                    "host_hmac_chain_verified":True,
                    "guest_data_or_plaintext_stored":False,
                    "plugin_executed":False,
                    "automatic_dispatch_or_retry_allowed":False,
                    "production_ready":False,
                    "live_cutover_authorized":False,
                }
        except (sqlite3.Error,OSError,UnicodeError,TypeError):
            _deny()


__all__=(
    "CoreV10EventOutboxDenied",
    "CoreQueuedEventReceiptV10",
    "CoreGenericTransactionalEventOutboxV10",
)

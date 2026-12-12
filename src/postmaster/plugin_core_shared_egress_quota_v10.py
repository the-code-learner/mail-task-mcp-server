"""Crash-conservative SQLite shared Core egress quota gate, v10 draft only.

This is an optional alternative to the prior in-process CoreEgressQuotaGate.
Every Core process sharing the same private SQLite path has ONE transactionally
enforced quota definition, attempt history and set of in-flight permit tokens.

Fail-closed crash model: active permits are NEVER expired automatically. A
crashed process leaves its slots occupied; only a trusted supervisor may
retire the exact generation AFTER the Core authority ledger disables it.
This prioritizes no duplicate external effects over automatic availability.
"""
from __future__ import annotations

import os
from pathlib import Path
import secrets
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import stat
import threading
import time

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_egress_policy_v10 import _Pending
from .plugin_core_egress_quota_v10 import (
    CoreEgressQuotaPolicy, CoreQuotaStatus, EgressQuotaDenied,
    CoreEgressQuotaGate,
)
from .plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact, TENANT_RE

_MAX_ROWS=50_000


class CoreSqliteSharedEgressQuotaGate:
    """Host-only shared conservative SQLite rate and active permit registry."""

    def __init__(
        self, *, db_path:Path,authority:CoreAuthorityLedger,
        policy:CoreEgressQuotaPolicy=CoreEgressQuotaPolicy(),
    ):
        if not isinstance(authority,CoreAuthorityLedger):
            raise TypeError("paired Core signed-installation authority required")
        if not isinstance(policy,CoreEgressQuotaPolicy):
            raise TypeError("fixed reviewed shared egress quota required")
        if os.name!="posix" or not hasattr(os,"getuid") or os.getuid()==0:
            raise EgressQuotaDenied("nonroot POSIX Core required for shared quotas")
        path=Path(db_path)
        parent=path.parent
        if not path.is_absolute() or path.name in ("",".",".."):
            raise EgressQuotaDenied("absolute private shared Core quota DB required")
        try:
            meta=os.lstat(parent)
            if (not stat.S_ISDIR(meta.st_mode)
                or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o700
                or parent.resolve(strict=True)!=parent):
                raise EgressQuotaDenied("owned nonsymlink 0700 quota directory required")
            flags=os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW
            flags|=getattr(os,"O_CLOEXEC",0)
            try:
                fd=os.open(str(path),flags,0o600)
            except FileExistsError:
                fd=os.open(str(path),
                           os.O_RDWR|os.O_NOFOLLOW|getattr(os,"O_CLOEXEC",0))
            try:
                info=os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode)
                    or info.st_uid!=os.geteuid()
                    or stat.S_IMODE(info.st_mode)!=0o600
                    or info.st_nlink!=1):
                    raise EgressQuotaDenied("unsafe shared Core quota DB file")
            finally:
                os.close(fd)
        except (OSError,ValueError) as exc:
            raise EgressQuotaDenied("unsafe Core shared quota path") from exc
        self._path=path
        self.policy=policy
        self._authority=authority
        self._lock=threading.RLock()
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_quota_policy(
                    id INTEGER PRIMARY KEY CHECK (id=1),
                    max_attempts INTEGER NOT NULL,
                    window_seconds INTEGER NOT NULL,
                    max_inflight INTEGER NOT NULL,
                    last_wall_us INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS v10_core_quota_attempts (
                    permit TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    destination_id TEXT NOT NULL,
                    started_at_us INTEGER NOT NULL,
                    released_at_us INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_v10_core_quota_scope
                ON v10_core_quota_attempts (
                    tenant_id,plugin_id,installation_id,artifact_sha256,
                    generation,destination_id,started_at_us
                );
                CREATE TABLE IF NOT EXISTS v10_core_quota_retirement_audit(
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    retired_permits INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            row=db.execute(
                "SELECT max_attempts,window_seconds,max_inflight "
                "FROM v10_core_quota_policy WHERE id=1"
            ).fetchone()
            expected=(
                policy.max_attempts,policy.window_seconds,policy.max_inflight,
            )
            if row is None:
                db.execute("""
                    INSERT INTO v10_core_quota_policy
                    VALUES (1,?,?,?,0)
                """,expected)
            elif tuple(row)!=expected:
                raise EgressQuotaDenied(
                    "another Core process configured incompatible quota policy"
                )

    def _connect(self):
        try:
            db=sqlite3.connect(
                str(self._path),timeout=2,isolation_level=None,
                factory=OwnedSQLiteConnection,
            )
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA busy_timeout=2000")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("PRAGMA journal_mode=DELETE")
            return db
        except sqlite3.Error as exc:
            raise EgressQuotaDenied("shared Core quota ledger unavailable") from exc

    @staticmethod
    def _now_us()->int:
        now=int(time.time()*1_000_000)
        if now<=0:
            raise EgressQuotaDenied("untrusted shared quota wall clock")
        return now

    @staticmethod
    def _scope(pending:_Pending)->tuple[str,str,str,str,int,str]:
        # Only the Core planner may redeem a real pending context; this
        # resource gate never grants new network authority on its own.
        if not isinstance(pending,_Pending):
            raise EgressQuotaDenied("trusted Core HTTPS scope required")
        identity=pending.artifact
        caller=pending.caller
        if (
            not isinstance(identity,VerifiedArtifact)
            or not isinstance(caller,TrustedCaller)
            or type(pending.generation) is not int or pending.generation<1
            or not TENANT_RE.fullmatch(caller.tenant_id)
        ):
            raise EgressQuotaDenied("exact signed Core egress scope required")
        return (
            caller.tenant_id,identity.plugin_id,identity.installation_id,
            identity.artifact_sha256,pending.generation,
            pending.endpoint.resource_id,
        )

    @staticmethod
    def _clock(db,now:int) -> None:
        row=db.execute(
            "SELECT last_wall_us FROM v10_core_quota_policy WHERE id=1"
        ).fetchone()
        if row is None or now<row["last_wall_us"]:
            # Fail closed on host clock regression instead of resetting a
            # cross-process rate window to gain extra external attempts.
            raise EgressQuotaDenied("Core shared quota wall clock regressed")
        db.execute(
            "UPDATE v10_core_quota_policy SET last_wall_us=? WHERE id=1",(now,),
        )

    def acquire_by_host(self,pending:_Pending)->str:
        scope=self._scope(pending)
        now=self._now_us()
        cutoff=now-self.policy.window_seconds*1_000_000
        with self._lock:
            try:
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    self._clock(db,now)
                    # Only expired, ALREADY RELEASED records can be pruned.
                    # Never automatically clear permits abandoned by a Core
                    # crash: a remote effect might still be in flight.
                    db.execute("""
                        DELETE FROM v10_core_quota_attempts
                        WHERE released_at_us IS NOT NULL
                          AND started_at_us<=?
                    """,(cutoff,))
                    active=db.execute("""
                        SELECT COUNT(*) AS n FROM v10_core_quota_attempts
                        WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                          AND artifact_sha256=? AND generation=?
                          AND destination_id=? AND released_at_us IS NULL
                    """,scope).fetchone()["n"]
                    if active>=self.policy.max_inflight:
                        raise EgressQuotaDenied("shared Core in-flight quota exceeded")
                    attempts=db.execute("""
                        SELECT COUNT(*) AS n FROM v10_core_quota_attempts
                        WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                          AND artifact_sha256=? AND generation=?
                          AND destination_id=? AND started_at_us>?
                    """,scope+(cutoff,)).fetchone()["n"]
                    if attempts>=self.policy.max_attempts:
                        raise EgressQuotaDenied("shared Core rate quota exceeded")
                    total=db.execute(
                        "SELECT COUNT(*) AS n FROM v10_core_quota_attempts"
                    ).fetchone()["n"]
                    if total>=_MAX_ROWS:
                        raise EgressQuotaDenied("shared Core quota ledger capacity reached")
                    permit=secrets.token_hex(16)
                    db.execute("""
                        INSERT INTO v10_core_quota_attempts VALUES
                        (?,?,?,?,?,?,?,?,NULL)
                    """,(permit,)+scope+(now,))
                    return permit
            except sqlite3.Error as exc:
                raise EgressQuotaDenied("shared Core quota ledger failed closed") from exc

    def release_by_host(self,permit:str)->bool:
        if type(permit) is not str or len(permit)!=32 or any(
            x not in "0123456789abcdef" for x in permit
        ):
            raise EgressQuotaDenied("invalid shared Core egress permit")
        now=self._now_us()
        with self._lock:
            try:
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    self._clock(db,now)
                    result=db.execute("""
                        UPDATE v10_core_quota_attempts
                        SET released_at_us=?
                        WHERE permit=? AND released_at_us IS NULL
                    """,(now,permit))
                    return result.rowcount==1
            except sqlite3.Error as exc:
                raise EgressQuotaDenied("shared Core quota release failed closed") from exc

    def retire_generation_by_host(
        self, *,tenant_id:str,artifact:VerifiedArtifact,generation:int,
        authorized_actor:str,user_confirmed:bool,
    )->int:
        """Reconcile a crashed generation only AFTER it was disabled in Core."""
        if (
            type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
            or not isinstance(artifact,VerifiedArtifact)
            or type(generation) is not int or generation<1
            or type(authorized_actor) is not str
            or not authorized_actor or authorized_actor.startswith("plugin:")
            or user_confirmed is not True
        ):
            raise EgressQuotaDenied("host-approved exact generation retirement required")
        if self._authority.is_active_installation(
            artifact,tenant_id=tenant_id,generation=generation,
        ):
            raise EgressQuotaDenied(
                "cannot reconcile shared permits while installation active"
            )
        scope=(
            tenant_id,artifact.plugin_id,artifact.installation_id,
            artifact.artifact_sha256,generation,
        )
        with self._lock:
            try:
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    now=self._now_us()
                    self._clock(db,now)
                    count=db.execute("""
                        SELECT COUNT(*) AS n FROM v10_core_quota_attempts
                        WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                          AND artifact_sha256=? AND generation=?
                          AND released_at_us IS NULL
                    """,scope).fetchone()["n"]
                    db.execute("""
                        DELETE FROM v10_core_quota_attempts
                        WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                          AND artifact_sha256=? AND generation=?
                    """,scope)
                    db.execute("""
                        INSERT INTO v10_core_quota_retirement_audit
                        (tenant_id,installation_id,generation,retired_permits,
                         actor,created_at)
                        VALUES (?,?,?,?,?,?)
                    """,(
                        tenant_id,artifact.installation_id,generation,count,
                        authorized_actor,int(time.time()),
                    ))
                    return count
            except sqlite3.Error as exc:
                raise EgressQuotaDenied("shared Core quota reconciliation failed closed") from exc

    def status_by_host(self)->CoreQuotaStatus:
        with self._lock:
            try:
                with self._connect() as db:
                    scopes=db.execute("""
                        SELECT COUNT(*) AS n FROM (
                            SELECT 1 FROM v10_core_quota_attempts
                            GROUP BY tenant_id,plugin_id,installation_id,
                                     artifact_sha256,generation,destination_id
                        )
                    """).fetchone()["n"]
                    active=db.execute("""
                        SELECT COUNT(*) AS n FROM v10_core_quota_attempts
                        WHERE released_at_us IS NULL
                    """).fetchone()["n"]
                    return CoreQuotaStatus(scopes,active)
            except sqlite3.Error as exc:
                raise EgressQuotaDenied("shared Core quota status unavailable") from exc


__all__=["CoreSqliteSharedEgressQuotaGate"]

"""ACTUAL first-party original KnowledgeStore+scope over staged v9 DATA.

Read-only, source-pinned, never a test-fixture replacement on a running
machine. The exact v9 V3 complete DATA+CODE upgrade and nine-service/SMTP
held WAL source was already verified before the host opened the eight
original SQLite stores. Those physical pinned Core-owned handles are
used to construct the FIRST real source-backed KnowledgeStore and
KnowledgeScopeStore without invoking their mutating constructors.

All historical memory/skills, item revisions, scopes, embedding BLOBs
and FTS5 shadow tables are verified by the existing independent first-
party snapshot_actual_knowledge_v10 audit. No application write, index
rebuild or owner remapping occurs; the existing signed Core readiness
rechecks the actual staged knowledge in each authentic HTTP/MCP call.
The Content/FileStore source binding is only preproduction; no live v9.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any
from urllib.parse import quote

from postmaster.knowledge_store import KnowledgeStore,KnowledgeError
from postmaster.knowledge_scopes import KnowledgeScopeStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection
from postmaster.core_v10_live_knowledge_readiness import (
    CoreV10LiveKnowledgeReadiness,KnowledgeSnapshotV10,
    snapshot_actual_knowledge_v10,
)
from v10_original_stage_sqlite_core_mount import (
    OriginalV10MountedEightSQLiteSource,_identity,
)


class V10OriginalStagedKnowledgeDenied(KnowledgeError):
    """Fixed redacted invalid source; never print historical memory."""


def _deny()->None:
    raise V10OriginalStagedKnowledgeDenied(
        "original migrated Core KnowledgeStore read-only binding denied"
    )


class _OriginalKnowledgeSource:
    """One same-kernel host-owned immutable source identity for both stores."""

    def __init__(
        self,source:OriginalV10MountedEightSQLiteSource,
        *,explicit_development_opt_in:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or not isinstance(source,OriginalV10MountedEightSQLiteSource)
            or not source.open or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.getpid()!=source._owner_pid
        ):
            _deny()
        if source.audit_by_core()["actual_migrated_sqlite_connections_open"]!=8:
            _deny()
        self._mount=source
        self._item=source._stores["knowledge"]
        self._pid=os.getpid()
        self.db_path=str(self._item.path)
        self.check()

    def check(self)->None:
        item=self._item
        try:
            if (
                os.getpid()!=self._pid or not self._mount.open
                or self._mount._stores.get("knowledge") is not item
                or not item.path.is_relative_to(self._mount._stage/"data")
                or _identity(item.path)!=item.identity
                or (os.fstat(item.fd).st_dev,os.fstat(item.fd).st_ino)!=(
                    item.identity[0],item.identity[1]
                )
                or any(
                    item.path.with_name(item.path.name+s).exists()
                    or item.path.with_name(item.path.name+s).is_symlink()
                    for s in ("-wal","-shm","-journal")
                )
            ):
                _deny()
            digest=hashlib.sha256()
            fd=os.open(item.path,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                while data:=os.read(fd,1024*1024):
                    digest.update(data)
                if digest.hexdigest()!=item.physical_sha256:
                    _deny()
            finally:
                os.close(fd)
        except Exception:
            _deny()

    def read_only(self)->sqlite3.Connection:
        self.check()
        try:
            uri="file:"+quote(self.db_path,safe="/")+"?mode=ro&immutable=1"
            db=sqlite3.connect(
                uri,uri=True,timeout=5,factory=OwnedSQLiteConnection,
            )
            try:
                db.row_factory=sqlite3.Row
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                return db
            except BaseException:
                db.close()
                raise
        except sqlite3.Error:
            _deny()


class OriginalV10MigratedReadOnlyKnowledgeStore(KnowledgeStore):
    """Reuse the actual v9 KnowledgeStore methods without _init_db()."""

    def __init__(self,source:_OriginalKnowledgeSource)->None:
        if not isinstance(source,_OriginalKnowledgeSource):
            _deny()
        self._source=source
        self.db_path=source.db_path
        self.chunk_chars=1200
        self.chunk_overlap=160
        self._lock=threading.RLock()

    def _conn(self,*,read_only:bool=False)->sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.read_only()

    # Explicitly deny API writes rather than relying only on SQLite
    # query_only. Neither source DB, revisions, embeddings nor FTS5 may
    # be written by a plugin or by the read-only readiness service.
    def create_item(self,*args,**kwargs):_deny()
    def update_item(self,*args,**kwargs):_deny()
    def delete_item(self,*args,**kwargs):_deny()
    def save_embedding(self,*args,**kwargs):_deny()


class OriginalV10MigratedReadOnlyKnowledgeScopes(KnowledgeScopeStore):
    """Original scope checks over the SAME physically mounted knowledge DB."""

    def __init__(self,source:_OriginalKnowledgeSource)->None:
        if not isinstance(source,_OriginalKnowledgeSource):
            _deny()
        self._source=source
        self.db_path=source.db_path
        self._lock=threading.RLock()

    def _connect(self,*,read_only:bool=False)->sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.read_only()

    def sync_primary(self,*args,**kwargs):_deny()
    def set_scopes(self,*args,**kwargs):_deny()


class OriginalV10MigratedKnowledgeReadiness(CoreV10LiveKnowledgeReadiness):
    """Existing first-party actual knowledge witness PLUS pinned source inode."""

    def __init__(self,*,source:_OriginalKnowledgeSource,**kwargs):
        self._source=source
        super().__init__(**kwargs)

    def verify_by_host(self)->KnowledgeSnapshotV10:
        self._source.check()
        report=super().verify_by_host()
        self._source.check()
        return report


@dataclass(frozen=True)
class OriginalV10RealMigratedKnowledgeBinding:
    store:OriginalV10MigratedReadOnlyKnowledgeStore
    scopes:OriginalV10MigratedReadOnlyKnowledgeScopes
    readiness:CoreV10LiveKnowledgeReadiness
    baseline:KnowledgeSnapshotV10
    real_original_migrated_knowledge_database:bool=True
    all_mutation_and_embedding_writers_denied:bool=True
    external_guest_knowledge_tools_authorized:bool=False
    production_ready:bool=False


def bind_real_original_migrated_knowledge_to_core(
    *,mount:OriginalV10MountedEightSQLiteSource,
    explicit_development_opt_in:bool=False,
)->OriginalV10RealMigratedKnowledgeBinding:
    """One host-only FIRST PARTY Knowledge and scope service binding."""
    try:
        source=_OriginalKnowledgeSource(
            mount,explicit_development_opt_in=explicit_development_opt_in,
        )
        store=OriginalV10MigratedReadOnlyKnowledgeStore(source)
        scopes=OriginalV10MigratedReadOnlyKnowledgeScopes(source)
        original=snapshot_actual_knowledge_v10(
            database=Path(source.db_path),frozen=True,
        )
        if (
            original.original_items<1
            or original.original_scoped_links<1
            or original.original_revision_rows<1
        ):
            _deny()
        policy=OriginalV10MigratedKnowledgeReadiness(
            source=source,knowledge_store=store,
            original_scope_store=scopes,
            expected_logical_sha256=original.original_logical_sha256,
            expected_items=original.original_items,
            expected_embedded_chunks=original.original_embedded_chunks,
            expected_scoped_links=original.original_scoped_links,
            explicit_development_opt_in=True,
        )
        if policy.verify_by_host()!=original:
            _deny()
        source.check()
        return OriginalV10RealMigratedKnowledgeBinding(
            store=store,scopes=scopes,readiness=policy,baseline=original,
        )
    except Exception:
        _deny()

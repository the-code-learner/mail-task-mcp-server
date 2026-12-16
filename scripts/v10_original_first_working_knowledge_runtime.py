"""ACTUAL first-party writable KnowledgeStore+KnowledgeScopeStore on v10 private DATA.

Second real v9→v10 writable Core service after FileStore, sharing its exact
nonroot OS-exclusive v10 candidate lease. First-party constructors, revision,
FTS5/chunk and scope/audit SQL run on a verified private eight-DB clone;
all original v9 DATA+CODE, historical knowledge, original SMTP WAL and
rollback stay immutable. This is host-only, nondeployable preproduction;
no JWT/MCP knowledge writer route, plugin or scheduler is enabled here.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path
import sqlite3

from postmaster.knowledge_store import KnowledgeStore
from postmaster.knowledge_scopes import KnowledgeScopeStore
from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from v10_original_knowledge_atomic_event_journal import (
    OriginalV10KnowledgeAtomicEventJournal,
)

from v10_original_eight_db_private_derivative import (
    _file_sha256,_regular_private,_runtime_source_rows,
)
from v10_original_first_working_file_runtime import (
    OriginalV10FirstWorkingFileRuntime,
)


class OriginalV10WorkingKnowledgeDenied(RuntimeError):
    """Fixed refusal; never output original secrets, title, source or owner."""


def _deny()->None:
    raise OriginalV10WorkingKnowledgeDenied(
        "source-migrated writable first-party Knowledge Core denied"
    )


class _WorkingKnowledgeStore(KnowledgeStore):
    def __init__(self,db_path:str,*,lease):
        self._v10_lease=lease
        self._v10_event_journal=None
        self._v10_signed_ctx=ContextVar(
            "original_v10_knowledge_signed_event_context",default=None,
        )
        super().__init__(db_path=db_path,chunk_chars=1200,chunk_overlap=160)

    def _conn(self,*,read_only:bool=False)->sqlite3.Connection:
        self._v10_lease.assert_active()
        db=super()._conn(read_only=read_only)
        # Original v9 SQLite journal uses true WAL. New v10 signed
        # first-party write/event must share FULL durable COMMIT.
        if not read_only:
            try:
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA synchronous").fetchone()[0]!=2:
                    _deny()
            except BaseException:
                db.close()
                _deny()
        return db

    @contextmanager
    def _v10_signed_event_guard(
        self,identity:CoreRequestIdentity,scope:tuple[str,str],
    ):
        self._v10_lease.assert_active()
        if self._v10_event_journal is None:
            yield
            return
        if (
            not isinstance(identity,CoreRequestIdentity)
            or not isinstance(scope,tuple)
            or len(scope)!=2 or not all(type(v) is str and v for v in scope)
            or self._v10_signed_ctx.get() is not None
        ):
            _deny()
        token=self._v10_signed_ctx.set((identity,scope))
        try:
            yield
        finally:
            self._v10_signed_ctx.reset(token)

    def _audit(self,conn:sqlite3.Connection,*,item_id:str|None,
               owner_id:str|None,project_id:str|None,action:str,
               actor:str,details:dict|None=None)->None:
        super()._audit(
            conn,item_id=item_id,owner_id=owner_id,
            project_id=project_id,action=action,actor=actor,
            details=details,
        )
        if self._v10_event_journal is not None:
            current=self._v10_signed_ctx.get()
            if (
                current is None or actor!="signed-core-mcp"
                or type(item_id) is not str
                or type(owner_id) is not str
                or type(project_id) is not str
            ):
                # A non-Core/direct write must roll back together with
                # its uncommitted canonical KnowledgeStore changes.
                _deny()
            identity,scope=current
            self._v10_event_journal.append_under_original_knowledge_audit_transaction(
                db=conn,identity=identity,scope=scope,
                item_id=item_id,owner_id=owner_id,
                project_id=project_id,action=action,
            )


class _WorkingKnowledgeScopes(KnowledgeScopeStore):
    def __init__(self,db_path:str,*,lease):
        self._v10_lease=lease
        super().__init__(db_path=db_path)

    def _connect(self,*,read_only:bool=False)->sqlite3.Connection:
        self._v10_lease.assert_active()
        return super()._connect(read_only=read_only)


@dataclass
class OriginalV10FirstWorkingKnowledgeRuntime:
    """One trusted host generation of real FTS5+scope mutating services."""

    knowledge:_WorkingKnowledgeStore
    scopes:_WorkingKnowledgeScopes
    file_runtime:OriginalV10FirstWorkingFileRuntime
    source_rows:int
    owner_pid:int
    event_journal:OriginalV10KnowledgeAtomicEventJournal|None=None

    def host_status(self)->dict:
        self.file_runtime._active()
        if self.owner_pid!=os.getpid():
            _deny()
        with self.knowledge._conn(read_only=True) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                _deny()
            current=db.execute(
                "SELECT COUNT(*) FROM knowledge_items"
            ).fetchone()[0]
            if type(current) is not int or current<0:
                _deny()
            if "knowledge_fts" not in {
                x[0] for x in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }:
                _deny()
        event_status=(
            self.event_journal.audit_all()
            if self.event_journal is not None else None
        )
        return {
            "kind":"postmaster.v10.preproduction.first-working-private-knowledge.v1",
            "source_original_knowledge_atomic_HMAC_event_journal_enabled":
                event_status is not None,
            "source_original_knowledge_signed_event_count":
                (event_status["original_first_party_atomic_signed_event_count"]
                 if event_status else 0),
            "actual_first_party_knowledge_writable_on_v10_private_clone":True,
            "actual_first_party_knowledge_scope_writable_on_same_sqlite":True,
            "historical_knowledge_items_before_writes":self.source_rows,
            "v10_private_knowledge_items_now":current,
            "first_party_fts5_revisions_and_scopes_available":True,
            "same_kernel_lifetime_as_first_party_writable_files":True,
            "original_v9_data_and_code_rollback_unchanged":True,
            "owner_project_acl_auto_remapping_allowed":False,
            "signed_mcp_knowledge_mutation_routes_active":False,
            "mail_or_plugin_execution_enabled":False,
            "restartable_writable_generation_committed":False,
            "original_clean_generation_restored_from_pinned_receipt":
                self.file_runtime.recovered_clean_generation is not None,
            "production_ready":False,
            "live_cutover_authorized":False,
        }


def attach_original_v10_private_working_knowledge(
    *,file_runtime:OriginalV10FirstWorkingFileRuntime,
    approved_original_knowledge_event_host_key:bytes|None=None,
    explicit_development_opt_in:bool=False,
)->OriginalV10FirstWorkingKnowledgeRuntime:
    """Link canonical original Knowledge+scope classes to same private SQLite."""
    try:
        if (
            explicit_development_opt_in is not True
            or not isinstance(file_runtime,OriginalV10FirstWorkingFileRuntime)
            or os.geteuid()==0 or os.name!="posix"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            _deny()
        file_runtime._active()
        original=file_runtime.source._mount
        _runtime_source_rows(original)
        if (
            not original.open or original._owner_pid!=os.getpid()
            or "knowledge" not in original._stores
            or "files" not in original._stores
        ):
            _deny()
        # The existing file service proved BOTH private DATA copies and
        # retained two exclusive kernel flock leases before any first-party
        # constructors were invoked. Reuse its exact file-root identity,
        # not a new caller-supplied SQL path or independent writer lock.
        rel=Path(original._stores["files"].relative)
        root=Path(file_runtime.store.db_path)
        for part in rel.parts:
            root=root.parent
        if (
            root.name!="data"
            or root.parent.name!=file_runtime.store.root.name
            or root.parent.parent.name!="candidate-derived-v10-sqlite"
            or root.parent.parent.parent!=file_runtime.store.root.parent.parent
            or not root.is_absolute()
        ):
            _deny()
        target=root/original._stores["knowledge"].relative
        pinned=original._stores["knowledge"]
        if (
            not target.is_relative_to(root)
            or target==pinned.path
            or target.is_symlink()
            or target.resolve(strict=True)!=target
            or target.lstat().st_ino==pinned.identity[1]
            and target.lstat().st_dev==pinned.identity[0]
        ):
            _deny()
        _regular_private(target,directory=False)
        recovered=file_runtime.recovered_clean_generation
        expected_sha=(
            pinned.physical_sha256 if recovered is None else
            recovered.payload["db"]["knowledge"]["sha256"]
        )
        expected_size=(
            pinned.identity[5] if recovered is None else
            recovered.payload["db"]["knowledge"]["bytes"]
        )
        if (
            target.stat().st_size!=expected_size
            or (
                recovered is None
                and _file_sha256(target)!=expected_sha
            )
            or (recovered is not None and not recovered.spent)
        ):
            _deny()
        # The clean receipt was pinned and verified BEFORE first-party
        # constructors ran; a revived FileStore may legitimately change
        # SQLite metadata after consuming it. Same host owns the lease.
        # Never context-manage the original long-lived read transaction:
        # sqlite3.__exit__ commits/rolls it back and would unpin the host.
        source_rows=pinned.connection.execute(
            "SELECT COUNT(*) FROM knowledge_items"
        ).fetchone()[0]
        if type(source_rows) is not int or source_rows<0:
            _deny()
        knowledge=_WorkingKnowledgeStore(
            str(target),lease=file_runtime.lease,
        )
        scopes=_WorkingKnowledgeScopes(
            str(target),lease=file_runtime.lease,
        )
        event_journal=None
        if approved_original_knowledge_event_host_key is not None:
            event_journal=OriginalV10KnowledgeAtomicEventJournal(
                store=knowledge,
                source_knowledge_sha256=pinned.physical_sha256,
                host_event_key=approved_original_knowledge_event_host_key,
                initialize_new_journal=recovered is None,
                explicit_development_opt_in=True,
            )
            knowledge._v10_event_journal=event_journal
        else:
            # A source-migrated signed event marker must NEVER be
            # silently disregarded by reopening without its host key.
            with knowledge._conn(read_only=True) as db:
                if db.execute(
                    "SELECT 1 FROM knowledge_audit "
                    "WHERE action='v10_host_knowledge_event_anchor' LIMIT 1"
                ).fetchone() is not None:
                    _deny()
        runtime=OriginalV10FirstWorkingKnowledgeRuntime(
            knowledge=knowledge,scopes=scopes,
            file_runtime=file_runtime,source_rows=source_rows,
            owner_pid=os.getpid(),event_journal=event_journal,
        )
        count=runtime.host_status()["v10_private_knowledge_items_now"]
        expected=(source_rows if recovered is None else
                  recovered.payload["rows"]["knowledge"])
        if count!=expected:
            _deny()
        # All original v9 source handles remain read-only and hash-pinned.
        _runtime_source_rows(original)
        return runtime
    except BaseException:
        _deny()

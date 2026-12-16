"""Third genuine first-party original v9→v10 writable Core domain: Scheduler.

First-party SchedulerEngine is constructed only on its original signed
eight-DB-derived PRIVATE scheduler.db, while FileStore and KnowledgeStore
already share the exact same exclusive Linux kernel writable-generation
lease. Existing owner/project/profile/job IDs, historic queued email
status and SMTP WAL remain immutable at source.

Only registry owner/project creation and NEW manual reminder/action_required
job creation are admitted. Historical jobs, email job approval, updates,
worker execution, automatic mail and post-crash dispatch are NOT authorized.
Host-only private service, no direct MCP/HTTP guest endpoint or Portainer.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
import os
from pathlib import Path
import sqlite3

from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from v10_original_scheduler_manual_job_atomic_events import (
    OriginalV10SchedulerManualJobEventJournal,
)
from v10_original_eight_db_private_derivative import (
    _file_sha256,_regular_private,_runtime_source_rows,
)
from v10_original_first_working_knowledge_runtime import (
    OriginalV10FirstWorkingKnowledgeRuntime,
)


class OriginalV10WorkingSchedulerDenied(PermissionError):
    """Fixed refusal; never leak owner/job text, credentials, data or paths."""


def _deny()->None:
    raise OriginalV10WorkingSchedulerDenied(
        "migrated private v10 Scheduler/owner/project registry denied"
    )


class _PrivateOriginalScheduler(SchedulerEngine):
    """Canonical Scheduler SQL, but never start imported SMTP/worker."""

    def __init__(self,settings:SchedulerSettings,*,lease,old_job_ids:frozenset[str]):
        self._v10_lease=lease
        self._v10_old_job_ids=old_job_ids
        self._v10_event_journal=None
        self._v10_signed_ctx=ContextVar(
            "original_v10_scheduler_signed_job_event_context",default=None,
        )
        super().__init__(settings,mail_client=None)

    def _connect(self,*,read_only:bool=False)->sqlite3.Connection:
        self._v10_lease.assert_active()
        db=super()._connect(read_only=read_only)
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
            or len(scope)!=2
            or not all(type(v) is str and v for v in scope)
            or self._v10_signed_ctx.get() is not None
        ):
            _deny()
        token=self._v10_signed_ctx.set((identity,scope))
        try:
            yield
        finally:
            self._v10_signed_ctx.reset(token)

    def _record(
        self,conn:sqlite3.Connection,job_id:str,event_type:str,result,
    )->None:
        super()._record(conn,job_id,event_type,result)
        if self._v10_event_journal is not None:
            current=self._v10_signed_ctx.get()
            if current is None or event_type!="created":
                # Non-JWT direct jobs and any unknown autonomous operation
                # must roll back both native jobs and job_history entries.
                _deny()
            identity,scope=current
            self._v10_event_journal.append_under_original_job_history_transaction(
                db=conn,identity=identity,scope=scope,
                job_id=job_id,event_type=event_type,
            )

    def _seed_defaults(self)->None:
        # Historical owner/project IDs and permissions must never be
        # implicitly reseeded from host environment defaults at adoption.
        self._v10_lease.assert_active()
        return None

    def start(self)->None:_deny()
    def _worker(self)->None:_deny()
    def _process_due_jobs(self)->None:_deny()
    def _execute_action(self,*args,**kwargs):_deny()
    def approve_job(self,*args,**kwargs):_deny()
    def complete_job(self,*args,**kwargs):_deny()

    def create_job(self,*,action_type:str,approval_mode:str,**kwargs):
        self._v10_lease.assert_active()
        if (
            type(action_type) is not str
            or action_type not in ("reminder","action_required")
            or type(approval_mode) is not str
            or approval_mode!="manual_only"
            or kwargs.get("execution_profile_id") is not None
        ):
            _deny()
        return super().create_job(
            action_type=action_type,
            approval_mode=approval_mode,
            **kwargs,
        )

    def update_job(self,job_id:str,**kwargs):_deny()
    def delete_job(self,job_id:str):_deny()
    def pause_job(self,job_id:str):_deny()
    def resume_job(self,job_id:str):_deny()


@dataclass
class OriginalV10WorkingSchedulerRegistry:
    scheduler:_PrivateOriginalScheduler
    knowledge_runtime:OriginalV10FirstWorkingKnowledgeRuntime
    source_owner_count:int
    source_project_count:int
    source_job_count:int
    owner_pid:int
    event_journal:OriginalV10SchedulerManualJobEventJournal|None=None

    def host_status(self)->dict:
        self.knowledge_runtime.file_runtime._active()
        if self.owner_pid!=os.getpid():
            _deny()
        with self.scheduler._connect(read_only=True) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                _deny()
            current=db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            historical_ids={row[0] for row in db.execute(
                "SELECT id FROM jobs"
            )}
            if (
                type(current) is not int or current<self.source_job_count
                or not self.scheduler._v10_old_job_ids.issubset(historical_ids)
            ):
                _deny()
        event_status=(
            self.event_journal.audit_all()
            if self.event_journal is not None else None
        )
        return {
            "kind":"postmaster.v10.preproduction.first-working-original-scheduler-registry.v1",
            "original_scheduler_same_WAL_signed_manual_job_events_enabled":
                event_status is not None,
            "original_scheduler_signed_manual_job_event_count":
                (event_status["actual_signed_manual_only_job_events"]
                 if event_status else 0),
            "actual_original_scheduler_sqlite_writable_on_private_clone":True,
            "original_owner_ids_preserved":self.source_owner_count,
            "original_project_ids_preserved":self.source_project_count,
            "original_job_ids_retained":self.source_job_count,
            "current_private_scheduler_jobs":current,
            "actual_first_party_owner_project_registry_mutable":True,
            "new_manual_reminder_jobs_mutable":True,
            "original_historical_email_jobs_readonly_and_held":True,
            "autonomous_scheduler_or_mail_worker_started":False,
            "live_owner_approval_or_smtp_transport_allowed":False,
            "same_kernel_lifetime_as_file_and_knowledge_services":True,
            "original_v9_data_code_and_rollback_unchanged":True,
            "original_tenant_principal_auto_rebinding_allowed":False,
            "original_clean_generation_restored_from_pinned_receipt":
                self.knowledge_runtime.file_runtime.recovered_clean_generation is not None,
            "production_ready":False,
            "live_cutover_authorized":False,
        }


def attach_original_v10_private_scheduler_registry(
    *,knowledge_runtime:OriginalV10FirstWorkingKnowledgeRuntime,
    approved_original_scheduler_event_host_key:bytes|None=None,
    explicit_development_opt_in:bool=False,
)->OriginalV10WorkingSchedulerRegistry:
    """Source-verified original first-party Scheduler, no mail execution."""
    try:
        if (
            explicit_development_opt_in is not True
            or not isinstance(knowledge_runtime,OriginalV10FirstWorkingKnowledgeRuntime)
            or os.geteuid()==0 or os.name!="posix"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            _deny()
        file=knowledge_runtime.file_runtime
        file._active()
        original=file.source._mount
        _runtime_source_rows(original)
        if (
            not original.open or original._owner_pid!=os.getpid()
            or "scheduler" not in original._stores
            or "files" not in original._stores
            or file.owner_pid!=os.getpid()
        ):
            _deny()
        root=Path(file.store.db_path)
        rel=Path(original._stores["files"].relative)
        for part in rel.parts:
            root=root.parent
        if (
            root.name!="data"
            or root.parent.name!=file.store.root.name
            or root.parent.parent.name!="candidate-derived-v10-sqlite"
            or root.parent.parent.parent!=file.store.root.parent.parent
        ):
            _deny()
        pinned=original._stores["scheduler"]
        private=root/pinned.relative
        if (
            private==pinned.path
            or not private.is_relative_to(root)
            or private.is_symlink()
            or private.resolve(strict=True)!=private
        ):
            _deny()
        _regular_private(private,directory=False)
        recovered=file.recovered_clean_generation
        expected_size=(pinned.identity[5] if recovered is None
                       else recovered.payload["db"]["scheduler"]["bytes"])
        if (
            private.stat().st_size!=expected_size
            or (recovered is None
                and _file_sha256(private)!=pinned.physical_sha256)
            or (recovered is not None and not recovered.spent)
            or (private.stat().st_dev,private.stat().st_ino)==
               (pinned.identity[0],pinned.identity[1])
        ):
            _deny()
        # Read original historical IDs from the already pinned immutable
        # staged connection. NEVER context-manage (commit) that source FD.
        db=pinned.connection
        original_owner_count=db.execute("SELECT COUNT(*) FROM owners").fetchone()[0]
        original_project_count=db.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        old_ids=frozenset(row[0] for row in db.execute("SELECT id FROM jobs"))
        settings=SchedulerSettings(
            db_path=str(private),
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
            allow_automatic_email_jobs=False,
        )
        scheduler=_PrivateOriginalScheduler(
            settings,lease=file.lease,old_job_ids=old_ids,
        )
        event_journal=None
        if approved_original_scheduler_event_host_key is not None:
            event_journal=OriginalV10SchedulerManualJobEventJournal(
                scheduler=scheduler,
                original_scheduler_sha256=pinned.physical_sha256,
                host_event_key=approved_original_scheduler_event_host_key,
                initialize_new_journal=recovered is None,
                explicit_development_opt_in=True,
            )
            scheduler._v10_event_journal=event_journal
        else:
            # NEVER shadow the long-lived immutable v9 source `db` FD
            # with a disposable private candidate query-only handle.
            # OwnedSQLiteConnection closes the handle at with exit;
            # source `db` is reused below to pin old owners/projects.
            with scheduler._connect(read_only=True) as candidate_db:
                if candidate_db.execute(
                    "SELECT 1 FROM job_history WHERE "
                    "event_type='v10_manual_job_event_anchor' LIMIT 1"
                ).fetchone() is not None:
                    _deny()
        result=OriginalV10WorkingSchedulerRegistry(
            scheduler=scheduler,
            knowledge_runtime=knowledge_runtime,
            source_owner_count=original_owner_count,
            source_project_count=original_project_count,
            source_job_count=len(old_ids),
            owner_pid=os.getpid(),event_journal=event_journal,
        )
        with scheduler._connect(read_only=True) as private_db:
            owners={row[0] for row in private_db.execute("SELECT id FROM owners")}
            projects={(row[0],row[1]) for row in private_db.execute(
                "SELECT id,owner_id FROM projects")}
            jobs={row[0] for row in private_db.execute("SELECT id FROM jobs")}
            old_owners={row[0] for row in db.execute("SELECT id FROM owners")}
            old_projects={(row[0],row[1]) for row in db.execute(
                "SELECT id,owner_id FROM projects")}
            if (
                (recovered is None and (
                    len(owners)!=original_owner_count
                    or len(projects)!=original_project_count or jobs!=old_ids
                ))
                or (recovered is not None and (
                    not old_owners.issubset(owners)
                    or not old_projects.issubset(projects)
                    or not old_ids.issubset(jobs)
                    or len(jobs)!=recovered.payload["rows"]["scheduler"]
                ))
            ):
                _deny()
        if not result.host_status()["original_historical_email_jobs_readonly_and_held"]:
            _deny()
        _runtime_source_rows(original)
        return result
    except BaseException:
        _deny()

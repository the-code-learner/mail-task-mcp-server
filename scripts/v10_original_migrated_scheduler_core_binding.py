"""Host-only original v9 SchedulerEngine over migrated immutable signed v10 DATA.

No constructor, schema creation, seeding, schedule claim, outbound sender,
worker, provider or owner remapping. First-party list/get/history/due queries
use actual source-pinned original scheduler SQLite. This is a preproduction
read model, not an authorized scheduler or live cutover.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import sqlite3
import threading
from typing import Any

from postmaster.scheduler_engine import SchedulerEngine, SchedulerSettings
from v10_original_stage_sqlite_core_mount import OriginalV10MountedEightSQLiteSource
from v10_original_migrated_mailbox_analytics_core_binding import (
    _OriginalPhysicalReadModel,V10OriginalMigratedReadModelDenied,
)


def _deny() -> None:
    raise V10OriginalMigratedReadModelDenied(
        "original migrated Core scheduler read-only service denied"
    )


class OriginalV10MigratedReadOnlySchedulerEngine(SchedulerEngine):
    """Reuse real SchedulerEngine readers; never call its mutating constructor."""

    def __init__(self, source: _OriginalPhysicalReadModel) -> None:
        if (
            not isinstance(source, _OriginalPhysicalReadModel)
            or source._item.name != "scheduler"
        ):
            _deny()
        self._source = source
        self.settings = SchedulerSettings(
            db_path=source.db_path,
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
            allow_automatic_email_jobs=False,
        )
        self.mail_client = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._source.check()

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.connect_readonly()

    def status(self) -> dict[str, Any]:
        self._source.check()
        if (
            self.mail_client is not None
            or self._thread is not None
            or getattr(self,"autonomous_scheduled_email_service_v98919",None) is not None
        ):
            _deny()
        original=super().status()
        original.pop("db_path",None)
        original["read_only"]=True
        original["production_ready"]=False
        original["worker_alive"]=False
        original["autonomous_execution"]=False
        original["autonomous_action_types"]=[]
        self._source.check()
        return original

    def _init_db(self,*args,**kwargs):_deny()
    def _migrate_job_dates(self,*args,**kwargs):_deny()
    def _seed_defaults(self,*args,**kwargs):_deny()
    def start(self,*args,**kwargs):_deny()
    def _worker(self,*args,**kwargs):_deny()
    def _record(self,*args,**kwargs):_deny()
    def create_owner(self,*args,**kwargs):_deny()
    def create_project(self,*args,**kwargs):_deny()
    def create_execution_profile(self,*args,**kwargs):_deny()
    def create_job(self,*args,**kwargs):_deny()
    def update_job(self,*args,**kwargs):_deny()
    def pause_job(self,*args,**kwargs):_deny()
    def resume_job(self,*args,**kwargs):_deny()
    def _execute_action(self,*args,**kwargs):_deny()
    def _advance_after_success(self,*args,**kwargs):_deny()
    def _process_due_jobs(self,*args,**kwargs):_deny()
    def approve_job(self,*args,**kwargs):_deny()
    def complete_job(self,*args,**kwargs):_deny()
    def delete_job(self,*args,**kwargs):_deny()


@dataclass(frozen=True)
class OriginalV10MigratedSchedulerReadOnlyBinding:
    scheduler:OriginalV10MigratedReadOnlySchedulerEngine
    _mount:OriginalV10MountedEightSQLiteSource
    owner_or_project_mapping_authorized:bool=False
    background_worker_started:bool=False
    scheduled_email_execution_allowed:bool=False
    production_ready:bool=False

    def verify_by_host(self)->dict[str,Any]:
        try:
            if (
                self.scheduler._source._mount is not self._mount
                or self.scheduler._source._item is not self._mount._stores["scheduler"]
                or self._mount._owner_pid != os.getpid()
            ):
                _deny()
            self.scheduler._source.check()
            current=self.scheduler.status()
            with self.scheduler._connect(read_only=True) as db:
                original=db.execute(
                    "SELECT COUNT(*) FROM jobs WHERE action_type='scheduled_email_send'"
                ).fetchone()[0]
                history=db.execute("SELECT COUNT(*) FROM job_history").fetchone()[0]
            self.scheduler._source.check()
            if (
                type(original) is not int or original<0
                or type(history) is not int or history<0
                or current.get("autonomous_execution") is not False
                or current.get("worker_alive") is not False
            ):
                _deny()
            return {
                "kind":"postmaster.v10.preproduction.original-migrated-scheduler-readonly.v1",
                "actual_first_party_original_scheduler_engine":True,
                "original_scheduled_email_rows_observed":original,
                "original_scheduler_history_rows_observed":history,
                "original_scheduler_owner_count":current["owners"],
                "original_scheduler_active_projects":current["active_projects"],
                "original_scheduler_active_profiles":current["active_execution_profiles"],
                "scheduler_worker_started":False,
                "smtp_delivery_or_schedule_claim_allowed":False,
                "scheduler_mcp_http_routes_enabled":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()


def bind_original_migrated_scheduler_to_core(
    *,mount:OriginalV10MountedEightSQLiteSource,
    explicit_development_opt_in:bool=False,
)->OriginalV10MigratedSchedulerReadOnlyBinding:
    try:
        source=_OriginalPhysicalReadModel(
            mount,"scheduler",
            explicit_development_opt_in=explicit_development_opt_in,
        )
        result=OriginalV10MigratedSchedulerReadOnlyBinding(
            scheduler=OriginalV10MigratedReadOnlySchedulerEngine(source),
            _mount=mount,
        )
        result.verify_by_host()
        return result
    except BaseException:
        _deny()

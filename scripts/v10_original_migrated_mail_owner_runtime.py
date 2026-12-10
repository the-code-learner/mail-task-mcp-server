"""Trusted nondeployable original v10 Core migrated scheduled mail runtime.

The first truly reusable original owner-authorized scheduler assembly after a
FULL v9 DATA+CODE one-use transaction, HMAC no-send migration, Core FULL-WAL
adoption and exact independent private config/secret/9-service admission.
All Core components are FIRST PARTY. No SMTP worker is started; only an
explicit signed Core owner's exact source job consent can arm the one-use
FULL-WAL handoff when the caller later runs the scheduler explicitly.

A PRIVATE **COPY** of the original frozen scheduler is created for v10.
Neither the original v9 backup, staged canonical scheduler nor v9 rollback
is ever writable. CI only; never use with operator data or real SMTP.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime,timezone
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any,Callable,Mapping

from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    grant_from_source_pinned_original_job,
    OriginalScheduledV10GuardedMailClientFactory,
)
from postmaster.core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
)
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from v10_original_complete_offline_install_workflow import (
    verify_original_v10_complete_offline_install,
)
from v10_original_scheduled_mail_no_send_adapter import _host,_input
from v10_original_smtp_replay_fence import (
    _readonly_original,audit_original_smtp_replay_fence_v10,
)

_VERSION="postmaster.v10.preproduction.original-migrated-mail-owner-runtime.v1"
_ROOT="v10-migrated-mail-owner-runtime"
_DB="original-working-scheduler.sqlite3"
_WITNESS="source.v1.json"


class V10MigratedMailRuntimeDenied(RuntimeError):
    """Fixed redacted deny: do not expose original mail, keys or source IDs."""


def _deny()->None:
    raise V10MigratedMailRuntimeDenied(
        "original migrated Core signed owner mail runtime denied"
    )


def _seal(key:bytes,payload:dict[str,Any])->str:
    return hmac.new(
        key,(_VERSION+"\0"+json.dumps(
            payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        )).encode("ascii"),hashlib.sha256,
    ).hexdigest()


def _sync(path:Path)->None:
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private(path:Path)->None:
    if path.is_symlink() or not path.is_dir():
        _deny()
    s=path.lstat()
    if (
        s.st_uid!=os.geteuid()
        or not stat.S_ISDIR(s.st_mode)
        or stat.S_IMODE(s.st_mode)!=0o700
    ):
        _deny()


def _readonly_original_job_ids(path:Path)->tuple[str,...]:
    with closing(_readonly_original(path,512*1024*1024)) as db:
        rows=db.execute(
            "SELECT id FROM jobs "
            "WHERE action_type='scheduled_email_send' AND status='scheduled' "
            "ORDER BY id LIMIT 150001"
        ).fetchall()
    if len(rows)>150000:
        _deny()
    return tuple(r[0] for r in rows)


def _write_once(path:Path,body:dict,secret:bytes)->None:
    raw=(json.dumps(
        {**body,"hmac_sha256":_seal(secret,body)},
        sort_keys=True,separators=(",",":"),
    )+"\n").encode("ascii")
    if len(raw)>4096:
        _deny()
    fd=os.open(
        path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,
    )
    try:
        with os.fdopen(fd,"wb") as stream:
            fd=None
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _sync(path.parent)
    finally:
        if fd is not None:
            os.close(fd)



class OriginalMigratedOwnerConsentGatedScheduledEmailV10(ScheduledEmailService):
    """Reuse the original v9 send path, NOT its unconditional due-job claim.

    A migrated job must remain *scheduled* while signed owner consent is
    absent or revoked. In particular, do not consume its one-shot slot by
    calling the original `_claim` first and only rejecting at send_email.
    This is trusted Core policy, not a sandbox boundary or live SMTP service.
    """

    def __init__(
        self,scheduler:SchedulerEngine,mail_client:Callable[[str],Any],*,
        original_grants:Mapping[str,Any],
        consent:AuthenticatedOriginalMailOwnerConsentV10,
    )->None:
        if not isinstance(consent,AuthenticatedOriginalMailOwnerConsentV10):
            _deny()
        super().__init__(scheduler,mail_client)
        self._original_grants=dict(original_grants)
        self._owner_consent=consent

    def start(self)->None:
        # Calling the inherited method would silently start an autonomous
        # background SMTP thread. The candidate must only accept an explicit
        # supervised, single-attempt Core dispatch, never a polling worker.
        _deny()

    def schedule(self,**kwargs:Any)->dict[str,Any]:
        # Only source-attested migrated jobs may enter this runtime.
        _deny()

    def cancel(self,job_id:str)->dict[str,Any]:
        # Original v9 cancel cannot silently replace signed owner revocation.
        _deny()

    @staticmethod
    def _checked_original_row(row:sqlite3.Row,grant:Any)->None:
        if (
            row["id"]!=grant.original_job_id
            or row["owner_id"]!=grant.original_owner_id
            or row["action_type"]!="scheduled_email_send"
            or row["status"]!="scheduled"
            or row["approval_mode"]!="automatic"
            or row["schedule_type"]!="once"
        ):
            _deny()
        try:
            payload=json.loads(row["payload_json"])
            if type(payload) is not dict:
                _deny()
            digest=hashlib.sha256(
                json.dumps(payload,sort_keys=True).encode("utf-8")
            ).hexdigest()
            # A signed owner approved the ORIGINAL scheduled instant, not an
            # arbitrary earlier/later working-copy time. The unchanged
            # payload send_at is source-hashed; both independent scheduler
            # times must resolve to precisely that same aware UTC instant.
            originals=(
                payload.get("send_at"),
                row["scheduled_for_utc"],
                row["next_run_utc"],
            )
            if any(type(x) is not str for x in originals):
                _deny()
            instants=tuple(datetime.fromisoformat(x) for x in originals)
            if any(x.tzinfo is None or x.utcoffset() is None for x in instants):
                _deny()
            instants=tuple(x.astimezone(timezone.utc) for x in instants)
            if instants[0]!=instants[1] or instants[0]!=instants[2]:
                _deny()
        except (TypeError,ValueError,UnicodeError,OverflowError):
            _deny()
        if (
            not hmac.compare_digest(digest,grant.original_approved_payload_sha256)
            or payload.get("account_id")!=grant.original_account_id
            or payload.get("sender_address")!=grant.original_sender_address
            or payload.get("idempotency_key")!=grant.original_composer_idempotency_key
        ):
            _deny()

    def _claim(self)->dict[str,Any]|None:
        """Observe owner consent BEFORE modifying ANY private scheduler row.

        Signed approval is verified outside the scheduler transaction to
        avoid locking two SQLite files in reverse order. A last-moment
        revocation is *still* serialized against the actual in_doubt SMTP
        WAL commit by AuthenticatedOriginalMailOwnerConsentV10.arm_... .
        """
        now=datetime.now(timezone.utc).isoformat()
        with self.scheduler._connect() as db:
            rows=db.execute(
                "SELECT * FROM jobs WHERE action_type='scheduled_email_send' "
                "AND approval_mode='automatic' AND schedule_type='once' "
                "AND status='scheduled' AND next_run_utc<=? "
                "ORDER BY next_run_utc,id LIMIT 10001",
                (now,),
            ).fetchall()
        if len(rows)>10000:
            _deny()
        for row in rows:
            grant=self._original_grants.get(row["id"])
            if grant is None:
                # A non-source job cannot be promoted merely by writing into
                # the private working scheduler; do not claim or execute it.
                continue
            self._checked_original_row(row,grant)
            if self._owner_consent.status_for_grant(grant=grant)!="approved":
                # Zero mutations for unapproved/revoked/replayed originals.
                continue
            with self.scheduler._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                current=db.execute(
                    "SELECT * FROM jobs WHERE id=? AND action_type="
                    "'scheduled_email_send' AND approval_mode='automatic' "
                    "AND schedule_type='once' AND status='scheduled' "
                    "AND next_run_utc<=?",
                    (grant.original_job_id,datetime.now(timezone.utc).isoformat()),
                ).fetchone()
                if current is None:
                    # Another worker already claimed it or the due time moved.
                    continue
                self._checked_original_row(current,grant)
                # Compare the entire original queried row, not just its ID,
                # before changing its state; no intervening edited payload.
                if dict(current)!=dict(row):
                    _deny()
                stamp=datetime.now(timezone.utc).isoformat()
                changed=db.execute(
                    "UPDATE jobs SET status='sending',last_run_utc=?,"
                    "updated_at=? WHERE id=? AND status='scheduled'",
                    (stamp,stamp,grant.original_job_id),
                ).rowcount
                if changed!=1:
                    _deny()
                self.scheduler._record(
                    db,grant.original_job_id,"email_send_claimed",{"at_utc":stamp},
                )
                return dict(current)
        return None


@dataclass(frozen=True)
class OriginalMigratedMailCoreOwnerRuntimeV10:
    """Only trusted host references; never serialize/return this to an MCP guest.

    The scheduler and its provider adapter are ready but NOT started.
    The original signed owner WSGI/ASGI must be hosted by existing Core;
    the caller MUST NOT use an automatic background scheduler here.
    """
    journal:DurableSMTPHandoffJournalV10
    consent:AuthenticatedOriginalMailOwnerConsentV10
    inventory:SourcePinnedOriginalScheduledMailInventoryV10
    guarded_factory:OriginalScheduledV10GuardedMailClientFactory
    scheduler:SchedulerEngine
    worker:ScheduledEmailService
    original_scheduler_snapshot:Path
    migrated_working_scheduler:Path
    real_original_mail_jobs_held:int
    automatic_mail_delivery_allowed:bool=False
    actual_worker_started:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def assemble_original_migrated_mail_owner_runtime(
    *,workspace:Path,job_id:str,
    original_backup:Path,pinned_manifest_sha256:str,
    old_environment:Path,candidate_environment:Path,
    runtime_uid:int,admission_host_key:bytes,
    no_send_host_key:bytes,adoption_host_key:bytes,
    runtime_generation_sha256:str,
    owner_host_hmac_key:bytes,
    access_bridge:CoreAccessSessionBridge,
    original_owner_for_verified_identity:Callable[
        [CoreRequestIdentity],str|None,
    ],
    trusted_provider_factory:Callable[[str],Any],
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="analytics.db",
)->OriginalMigratedMailCoreOwnerRuntimeV10:
    """Prepare a separate, never auto-started Core scheduler copy and signed owner.

    Creates no data outside a verified original candidate stage, no real
    SMTP, and no authority from MCP/guest/URL/request fields.
    """
    try:
        _host(no_send_host_key)
        _host(adoption_host_key)
        _host(admission_host_key)
        _host(owner_host_hmac_key)
        if (
            len({no_send_host_key,adoption_host_key,
                 admission_host_key,owner_host_hmac_key})!=4
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not callable(original_owner_for_verified_identity)
            or not callable(trusted_provider_factory)
            or runtime_uid!=os.geteuid()
        ):
            _deny()
        verified=verify_original_v10_complete_offline_install(
            workspace,job_id,mode="upgrade",
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
            candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,
            admission_host_key=admission_host_key,
            no_send_host_key=no_send_host_key,
            adoption_host_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        if (
            verified["original_full_v9_data_code_restore_verified"] is not True
            or verified["original_9_service_and_unknown_secrets_verified"] is not True
            or verified["automatic_delivery_allowed"] is not False
        ):
            _deny()
        stage=workspace/job_id/"candidate-v10"
        source,reliability,_,_=_input(
            original_backup,stage,pinned_manifest_sha256,
            scheduler_relative,reliability_relative,
        )
        proof=audit_original_smtp_replay_fence_v10(
            scheduler=source,reliability=reliability,
        )
        source_digest=hashlib.sha256(source.read_bytes()).hexdigest()
        journal=DurableSMTPHandoffJournalV10(
            stage/"v10-mail-core-wal-adoption"/"original-core-smtp"
        )
        original_ids=_readonly_original_job_ids(source)
        grants={}
        for original_id in original_ids:
            grant=grant_from_source_pinned_original_job(
                scheduler_snapshot=source,
                expected_original_scheduler_sha256=source_digest,
                original_job_id=original_id,
                original_manifest_sha256=pinned_manifest_sha256,
                original_replay_sha256=proof.replay_fence_evidence_sha256,
                original_generation_sha256=runtime_generation_sha256,
            )
            held=journal.assert_prepared_original(
                original_job_id=grant.original_job_id,
                composer_idempotency_key=grant.original_composer_idempotency_key,
                source_manifest_sha256=grant.original_manifest_sha256,
                scheduled_replay_evidence_sha256=grant.original_replay_sha256,
                approved_payload_sha256=grant.original_approved_payload_sha256,
                generation_sha256=grant.original_generation_sha256,
            )
            if held.state!="held" or held.attempt_count!=0:
                _deny()
            grants[original_id]=grant
        if (
            len(grants)!=verified["original_pending_mail_in_core_full_wal_held"]
            or len(grants)!=proof.pending_scheduled_mail_jobs
        ):
            _deny()
        # Exclusive one-time directory is a crash/replay quarantine. A real
        # Core must never silently resume from an interrupted v9 copy.
        root=stage/_ROOT
        root.mkdir(mode=0o700)
        _sync(stage)
        _private(root)
        copy=root/_DB
        fd=os.open(copy,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        os.close(fd)
        # Official SQLite backup API preserves SQL row meaning and snapshot
        # consistency without mutating the pinned original source.
        with closing(sqlite3.connect(
            "file:"+source.as_posix()+"?immutable=1&mode=ro",
            uri=True,timeout=10,
        )) as frozen:
            with closing(sqlite3.connect(copy)) as target:
                frozen.backup(target)
                if target.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                    _deny()
                target.commit()
        with os.fdopen(os.open(copy,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
            os.fsync(stream.fileno())
        _sync(root)
        # Existing v9 scheduler logic is reused over a PRIVATE working
        # copy only. Its constructor never starts the worker. The original
        # stage and rollback are never opened for writing.
        scheduler=SchedulerEngine(SchedulerSettings(
            db_path=str(copy),default_owner_id="migrated-v10-original",
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
        ))
        consent=AuthenticatedOriginalMailOwnerConsentV10(
            journal=journal,
            access_bridge=access_bridge,
            original_owner_for_verified_identity=original_owner_for_verified_identity,
            host_hmac_key=owner_host_hmac_key,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        inventory=SourcePinnedOriginalScheduledMailInventoryV10(
            authority=consent,scheduler_snapshot=source,
            expected_original_scheduler_sha256=source_digest,
            original_v3_manifest_sha256=pinned_manifest_sha256,
            original_smtp_replay_evidence_sha256=proof.replay_fence_evidence_sha256,
            current_generation_sha256=runtime_generation_sha256,
            explicit_development_opt_in=True,
        )
        factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=trusted_provider_factory,
            journal=journal,
            original_grants=grants,
            owner_authorization=lambda _:False,
            authenticated_owner_consent=consent,
            original_generation_sha256=runtime_generation_sha256,
            explicit_development_opt_in=True,
        )
        worker=OriginalMigratedOwnerConsentGatedScheduledEmailV10(
            scheduler,factory,original_grants=grants,consent=consent,
        )
        fingerprint={
            "kind":_VERSION,
            "original_manifest_sha256":pinned_manifest_sha256,
            "generation_sha256":runtime_generation_sha256,
            "original_scheduler_sha256":source_digest,
            "original_smtp_replay_sha256":proof.replay_fence_evidence_sha256,
            "original_working_scheduler_sha256":
                hashlib.sha256(copy.read_bytes()).hexdigest(),
            "original_pending_held_jobs":len(grants),
            "owner_consent_created":False,
            "worker_started":False,
            "smtp_started":False,
            "live_cutover_authorized":False,
        }
        _write_once(root/_WITNESS,fingerprint,owner_host_hmac_key)
        if journal.audit_all(
            expected_source_manifest_sha256=pinned_manifest_sha256,
        )["held"]!=len(grants):
            _deny()
        return OriginalMigratedMailCoreOwnerRuntimeV10(
            journal=journal,consent=consent,inventory=inventory,
            guarded_factory=factory,scheduler=scheduler,worker=worker,
            original_scheduler_snapshot=source,migrated_working_scheduler=copy,
            real_original_mail_jobs_held=len(grants),
        )
    except Exception:
        _deny()


__all__=[
    "V10MigratedMailRuntimeDenied",
    "OriginalMigratedMailCoreOwnerRuntimeV10",
    "OriginalMigratedOwnerConsentGatedScheduledEmailV10",
    "assemble_original_migrated_mail_owner_runtime",
]

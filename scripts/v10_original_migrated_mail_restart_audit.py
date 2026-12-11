"""Read-only, fail-closed restart reconciliation of ORIGINAL migrated v9 mail.

This is not a recovery worker or a promotion mechanism. The original source
DATA+CODE, independent v9 rollback, privacy keys, SMTP journal and RS256
owner-consent provenance must still pass their independent verification
before this function can open the private working scheduler. It NEVER
reschedules, sends, marks accepted, creates a new consent, retries SMTP,
resets a crash, or changes any user's legacy data.

Only first-party host code may call this audit. No plugin or MCP guest may
supply source identities, roots, HMAC keys or owner mappings.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any,Callable

from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    grant_from_source_pinned_original_job,
)
from v10_original_complete_offline_install_workflow import (
    verify_original_v10_complete_offline_install_after_mail_claim,
)
from v10_original_migrated_mail_owner_runtime import (
    _DB,_ROOT,_WITNESS,_VERSION,_host,_private,_seal,
    _readonly_original_job_ids,
)
from v10_original_scheduled_mail_no_send_adapter import _input
from v10_original_smtp_replay_fence import (
    _readonly_original,audit_original_smtp_replay_fence_v10,
)

_MAX_SOURCE_JOBS=150000
_MAX_WORKING_SQLITE=512*1024*1024
_WITNESS_FIELDS=frozenset((
    "kind","original_manifest_sha256","generation_sha256",
    "original_scheduler_sha256","original_smtp_replay_sha256",
    "original_working_scheduler_sha256","original_pending_held_jobs",
    "owner_consent_created","worker_started","smtp_started",
    "live_cutover_authorized",
))
_ALLOWED_WORKING_STATES=frozenset((
    "scheduled","sending","failed","completed",
))
_MUTABLE_EXECUTION_COLUMNS=frozenset((
    "status","next_run_utc","last_run_utc","last_error",
    "updated_at","completed_at_utc",
))
_RECONCILIATION_KINDS=(
    "scheduled_no_consent",
    "scheduled_approved_unclaimed",
    "scheduled_owner_revoked",
    "quarantine_claimed_before_smtp_wal",
    "quarantine_pretransport_failure",
    "quarantine_smtp_outcome_unknown",
    "quarantine_server_accepted_before_local_finish",
    "quarantine_operator_review",
    "server_accepted_complete",
)


class V10OriginalMailRestartDenied(RuntimeError):
    """Fixed redacted failure; no original recipient, job, key or file path."""


def _deny()->None:
    raise V10OriginalMailRestartDenied(
        "original migrated SMTP restart audit denied; no replay authorized"
    )


def _safe_regular(path:Path,*,max_bytes:int)->None:
    try:
        # lstat rejects symlinks, FIFOs, directories and unauthorized inodes.
        item=path.lstat()
        if (
            not stat.S_ISREG(item.st_mode)
            or item.st_uid!=os.geteuid()
            or stat.S_IMODE(item.st_mode)!=0o600
            or item.st_nlink!=1
            or item.st_size<0 or item.st_size>max_bytes
        ):
            _deny()
    except OSError:
        _deny()


def _read_original_witness(path:Path,owner_key:bytes)->dict[str,Any]:
    _safe_regular(path,max_bytes=4096)
    fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        meta=os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid!=os.geteuid()
            or stat.S_IMODE(meta.st_mode)!=0o600
            or meta.st_nlink!=1
            or not 1<=meta.st_size<=4096
        ):
            _deny()
        with os.fdopen(fd,"rb") as stream:
            fd=None
            raw=stream.read(4097)
        if len(raw)>4096:
            _deny()

        def unique(pairs:list[tuple[str,Any]])->dict:
            result={}
            for key,value in pairs:
                if key in result:
                    _deny()
                result[key]=value
            return result

        data=json.loads(raw,object_pairs_hook=unique)
        if type(data) is not dict or set(data)!=_WITNESS_FIELDS|{"hmac_sha256"}:
            _deny()
        signature=data.pop("hmac_sha256")
        if (
            type(signature) is not str or len(signature)!=64
            or not hmac.compare_digest(signature,_seal(owner_key,data))
        ):
            _deny()
        return data
    except (OSError,ValueError,TypeError,UnicodeError,OverflowError):
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def _check_working_inodes(root:Path)->Path:
    _private(root)
    names={entry.name for entry in root.iterdir()}
    required={_DB,_WITNESS}
    allowed=required|{_DB+"-wal",_DB+"-shm"}
    if not required.issubset(names) or not names.issubset(allowed):
        _deny()
    working=root/_DB
    _safe_regular(working,max_bytes=_MAX_WORKING_SQLITE)
    for name in names-required:
        _safe_regular(root/name,max_bytes=_MAX_WORKING_SQLITE)
    return working


def _read_email_jobs(db:sqlite3.Connection)->dict[str,dict]:
    rows=db.execute(
        "SELECT * FROM jobs WHERE action_type='scheduled_email_send' "
        "ORDER BY id LIMIT 150001"
    ).fetchall()
    if len(rows)>_MAX_SOURCE_JOBS:
        _deny()
    result={}
    for row in rows:
        item=dict(row)
        name=item.get("id")
        if type(name) is not str or not name or name in result:
            _deny()
        result[name]=item
    return result


def _check_mutable_source(original:dict,working:dict)->str:
    if original.get("status")!="scheduled":
        # Previously completed/failed v9 history is never reopened, requeued
        # or mutated by the migrated original-mail executor.
        if original!=working:
            _deny()
        return "historical"
    if working.get("status") not in _ALLOWED_WORKING_STATES:
        _deny()
    if original.keys()!=working.keys():
        _deny()
    for key in original:
        if key not in _MUTABLE_EXECUTION_COLUMNS and original[key]!=working[key]:
            _deny()
    status=working["status"]
    if status=="scheduled":
        if working!=original:
            _deny()
    elif status=="sending":
        if (
            working.get("next_run_utc")!=original.get("next_run_utc")
            or type(working.get("last_run_utc")) is not str
            or working.get("last_error")!=original.get("last_error")
        ):
            _deny()
    else:
        if (
            working.get("next_run_utc") is not None
            or type(working.get("last_run_utc")) is not str
            or (status=="completed"
                and (type(working.get("completed_at_utc")) is not str
                     or working.get("last_error") is not None))
            or (status=="failed"
                and type(working.get("last_error")) is not str)
        ):
            _deny()
    return status


def _classify_original(status:str,mail_state:str,consent_state:str)->str:
    if status=="scheduled" and mail_state=="held":
        return {
            "not-approved":"scheduled_no_consent",
            "approved":"scheduled_approved_unclaimed",
            "revoked":"scheduled_owner_revoked",
        }.get(consent_state) or _reject_classification()
    if status=="sending" and mail_state=="held":
        return "quarantine_claimed_before_smtp_wal"
    if status=="failed" and mail_state=="held":
        return "quarantine_pretransport_failure"
    if status in ("sending","failed") and mail_state=="in_doubt":
        return "quarantine_smtp_outcome_unknown"
    if status=="completed" and mail_state=="accepted":
        return "server_accepted_complete"
    if status in ("sending","failed") and mail_state=="accepted":
        return "quarantine_server_accepted_before_local_finish"
    if status in ("sending","failed") and mail_state=="operator_review":
        return "quarantine_operator_review"
    _deny()


def _reject_classification()->str:
    _deny()


def audit_original_migrated_mail_restart(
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
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="analytics.db",
)->dict[str,Any]:
    """Independently reopen actual original source and working state AFTER SIGKILL.

    No worker or mail provider is instantiated. The only permissible result
    is a bounded, redacted receipt with zero transport/replay authority.
    """
    try:
        for key in (
            admission_host_key,no_send_host_key,adoption_host_key,
            owner_host_hmac_key,
        ):
            _host(key)
        if (
            len({
                admission_host_key,no_send_host_key,adoption_host_key,
                owner_host_hmac_key,
            })!=4
            or os.name!="posix" or os.geteuid()==0
            or runtime_uid!=os.geteuid()
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not callable(original_owner_for_verified_identity)
        ):
            _deny()
        verified=verify_original_v10_complete_offline_install_after_mail_claim(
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
            or verified["live_cutover_authorized"] is not False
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
        root=stage/_ROOT
        working=_check_working_inodes(root)
        witness=_read_original_witness(root/_WITNESS,owner_host_hmac_key)
        if (
            witness["kind"]!=_VERSION
            or witness["original_manifest_sha256"]!=pinned_manifest_sha256
            or witness["generation_sha256"]!=runtime_generation_sha256
            or witness["original_scheduler_sha256"]!=source_digest
            or witness["original_smtp_replay_sha256"]!=proof.replay_fence_evidence_sha256
            or type(witness["original_pending_held_jobs"]) is not int
            or witness["original_pending_held_jobs"]<0
            or type(witness["original_working_scheduler_sha256"]) is not str
            or len(witness["original_working_scheduler_sha256"])!=64
            or not all(c in "0123456789abcdef"
                       for c in witness["original_working_scheduler_sha256"])
            or any(witness[k] is not False for k in (
                "owner_consent_created","worker_started","smtp_started",
                "live_cutover_authorized",
            ))
        ):
            _deny()
        journal=DurableSMTPHandoffJournalV10(
            stage/"v10-mail-core-wal-adoption"/"original-core-smtp"
        )
        consent=AuthenticatedOriginalMailOwnerConsentV10(
            journal=journal,access_bridge=access_bridge,
            original_owner_for_verified_identity=original_owner_for_verified_identity,
            host_hmac_key=owner_host_hmac_key,
            explicit_development_opt_in=True,initialize_mode=False,
        )
        journal_state=journal.audit_all(
            expected_source_manifest_sha256=pinned_manifest_sha256,
        )
        owner_state=consent.audit_all(
            expected_source_manifest_sha256=pinned_manifest_sha256,
        )
        with closing(_readonly_original(source,_MAX_WORKING_SQLITE)) as frozen:
            frozen.row_factory=sqlite3.Row
            originals=_read_email_jobs(frozen)
        # Mode=ro, unlike immutable=1, MUST honor pre-existing committed
        # SQLite WAL records from a killed scheduler. Missing recovery
        # evidence is a DENIAL, never permission to replay stale main DB.
        with closing(sqlite3.connect(
            "file:"+working.as_posix()+"?mode=ro",
            uri=True,timeout=10,
        )) as private:
            private.row_factory=sqlite3.Row
            private.execute("PRAGMA query_only=ON")
            private.execute("PRAGMA trusted_schema=OFF")
            if (
                private.execute("PRAGMA integrity_check").fetchone()[0]!="ok"
                or private.execute("PRAGMA foreign_key_check").fetchone() is not None
            ):
                _deny()
            current=_read_email_jobs(private)
        if originals.keys()!=current.keys():
            _deny()
        pending=_readonly_original_job_ids(source)
        if (
            len(pending)!=witness["original_pending_held_jobs"]
            or len(pending)!=journal_state["operation_count"]
            or len(pending)!=proof.pending_scheduled_mail_jobs
        ):
            _deny()
        counts={key:0 for key in _RECONCILIATION_KINDS}
        for source_id,baseline in originals.items():
            state=_check_mutable_source(baseline,current[source_id])
            if state=="historical":
                continue
            if source_id not in pending:
                _deny()
            grant=grant_from_source_pinned_original_job(
                scheduler_snapshot=source,
                expected_original_scheduler_sha256=source_digest,
                original_job_id=source_id,
                original_manifest_sha256=pinned_manifest_sha256,
                original_replay_sha256=proof.replay_fence_evidence_sha256,
                original_generation_sha256=runtime_generation_sha256,
            )
            # Existing authenticated ledger verifies exact source composer,
            # manifest, replay, approved payload and generation for ALL
            # journal states, even post-claim in_doubt or accepted.
            owner=consent.status_for_grant(grant=grant)
            mail=journal.read_original(original_job_id=source_id)
            counts[_classify_original(state,mail.state,owner)]+=1
        if sum(counts.values())!=len(pending):
            _deny()
        # Explicitly no actionable IDs, subject, provider credentials or
        # work items leave the host. This is diagnostic, NOT restart consent.
        return {
            "kind":"postmaster.v10.preproduction.original-migrated-smtp-restart-audit.v1",
            "source_pinned_full_v9_data_code_restore_verified":True,
            "original_nine_service_and_private_crypto_verified":True,
            "private_source_witness_host_hmac_verified":True,
            "signed_original_owner_wal_integrity_verified":
                owner_state["host_hmac_owner_authority_checked"] is True,
            "original_scheduled_mail_count":len(pending),
            "historical_mail_count":len(originals)-len(pending),
            **counts,
            "quarantined_original_mail_count":sum(v for k,v in counts.items()
                                                    if k.startswith("quarantine_")),
            "working_scheduler_write_performed":False,
            "original_v9_backup_or_rollback_changed":False,
            "worker_or_smtp_transport_started":False,
            "automatic_restart_or_smtp_replay_allowed":False,
            "fresh_owner_signed_new_operation_required_for_manual_resolution":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except Exception:
        _deny()


__all__=[
    "V10OriginalMailRestartDenied",
    "audit_original_migrated_mail_restart",
]

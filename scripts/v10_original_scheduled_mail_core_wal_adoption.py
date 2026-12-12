"""Original v9 no-send holds -> REAL existing first-party Core SMTP FULL-WAL.

Offline, one-use and crash-quarantined. Reuses both exact first-party modules:
original source-pinned V3 DATA+CODE mail holds and the Core's real durable
SMTP handoff journal. Imports ONLY source-verified originally scheduled
jobs as 'held' (zero SMTP attempts). Historic, paused, cancelled, failed,
completed, ambiguous and unapproved mail stay preserved only in the full
original backup and authenticated non-executable no-send ledger.

NO owner approval, SMTP, scheduler, provider, OAuth, mail secrets, real
v9, Portainer, deploy/upgrade/cutover or user data is accessed. A future
Core signed owner review + current suppressions + provider egress binding
remains mandatory before ANY active send.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any

from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,grant_from_source_pinned_original_job,
)
from v10_original_scheduled_mail_no_send_adapter import (
    _host,_input,verify_original_scheduled_mail_holds,
)
from v10_original_smtp_replay_fence import (
    _readonly_original,audit_original_smtp_replay_fence_v10,
)

_VERSION="postmaster.v10.preproduction.original-mail-core-wal-adoption.v1"
_ROOT="v10-mail-core-wal-adoption"
_JOURNAL="original-core-smtp"
_COMMITTED="complete.v1.json"
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX=150000


class V10OriginalMailWALAdoptionDenied(RuntimeError):
    """Fixed redacted rejection; never include private original mail data."""


def _deny()->None:
    raise V10OriginalMailWALAdoptionDenied(
        "original scheduled-mail Core WAL adoption denied"
    )


def _seal(key:bytes,body:dict[str,Any])->str:
    return hmac.new(
        key,(_VERSION+"\0"+json.dumps(
            body,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        )).encode("ascii"),hashlib.sha256,
    ).hexdigest()


def _sync(directory:Path)->None:
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private(path:Path)->None:
    if path.is_symlink() or not path.is_dir():
        _deny()
    s=path.lstat()
    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode)!=0o700
    ):
        _deny()


def _json_pairs(pairs:list[tuple[str,object]])->dict:
    result={}
    for k,v in pairs:
        if k in result:
            _deny()
        result[k]=v
    return result


def _read_receipt(path:Path,key:bytes)->dict[str,Any]:
    fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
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
        data=json.loads(raw,object_pairs_hook=_json_pairs)
        if type(data) is not dict or set(data)!={
            "kind","source_manifest_sha256","generation_sha256",
            "source_replay_sha256","no_send_receipt_sha256",
            "held_original_jobs","core_event_chain_sha256",
            "core_event_count","core_journal_status","hmac_sha256",
        }:
            _deny()
        signature=data.pop("hmac_sha256")
        if type(signature) is not str or not hmac.compare_digest(
            signature,_seal(key,data),
        ):
            _deny()
        data["hmac_sha256"]=signature
        return data
    except Exception:
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def _write_once(path:Path,key:bytes,data:dict[str,Any])->None:
    payload={**data,"hmac_sha256":_seal(key,data)}
    raw=(json.dumps(payload,separators=(",",":"),sort_keys=True)+"\n").encode("ascii")
    fd=os.open(
        path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
        0o600,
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


def _admitted(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    no_send_host_key:bytes,adoption_host_key:bytes,
    runtime_generation_sha256:str,
    scheduler_relative:str,reliability_relative:str,
)->tuple[tuple[OriginalScheduledSMTPSourceGrantV10,...],dict,str]:
    _host(no_send_host_key)
    _host(adoption_host_key)
    if (
        no_send_host_key==adoption_host_key
        or type(runtime_generation_sha256) is not str
        or not _SHA.fullmatch(runtime_generation_sha256)
        or type(expected_manifest_sha256) is not str
        or not _SHA.fullmatch(expected_manifest_sha256)
    ):
        _deny()
    # Full V3 DATA+CODE original source and every HMAC row rechecked.
    result=verify_original_scheduled_mail_holds(
        backup=backup,stage=stage,
        expected_manifest_sha256=expected_manifest_sha256,
        host_integrity_key=no_send_host_key,
        scheduler_relative=scheduler_relative,
        reliability_relative=reliability_relative,
    )
    sched,reliability,_,_=_input(
        backup,stage,expected_manifest_sha256,
        scheduler_relative,reliability_relative,
    )
    proof=audit_original_smtp_replay_fence_v10(
        scheduler=sched,reliability=reliability,
    )
    # Reuse the actual first-party typed grant from the frozen source.
    # No owner identity, original payload or recipient is accepted from a
    # caller, wire, plugin, environment variable or derived HMAC ledger.
    original_scheduler_digest=hashlib.sha256(sched.read_bytes()).hexdigest()
    with closing(_readonly_original(sched,512*1024*1024)) as db:
        records=db.execute(
            "SELECT id FROM jobs WHERE action_type=? AND status=? "
            "ORDER BY id LIMIT ?",
            ("scheduled_email_send","scheduled",_MAX+1),
        ).fetchall()
    if len(records)>_MAX:
        _deny()
    grants=[]
    for (original_job_id,) in records:
        grants.append(grant_from_source_pinned_original_job(
            scheduler_snapshot=sched,
            expected_original_scheduler_sha256=original_scheduler_digest,
            original_job_id=original_job_id,
            original_manifest_sha256=expected_manifest_sha256,
            original_replay_sha256=proof.replay_fence_evidence_sha256,
            original_generation_sha256=runtime_generation_sha256,
        ))
    if (
        len(grants)!=proof.pending_scheduled_mail_jobs
        or len(grants)!=(
            result["future_scheduled_jobs_held_for_owner_review"]+
            result["past_due_jobs_quarantined"]
        )
        or not result["original_smtp_replay_and_suppressions_checked"]
        or result["automatic_delivery_allowed"] is not False
    ):
        _deny()
    return tuple(grants),result,proof.replay_fence_evidence_sha256


def _expected(
    *,manifest:str,generation:str,replay:str,
    no_send:dict,journal:dict,
)->dict[str,Any]:
    return {
        "kind":_VERSION,
        "source_manifest_sha256":manifest,
        "generation_sha256":generation,
        "source_replay_sha256":replay,
        "no_send_receipt_sha256":hashlib.sha256(json.dumps(
            no_send,sort_keys=True,separators=(",",":"),
        ).encode("ascii")).hexdigest(),
        "held_original_jobs":journal["held"],
        "core_event_chain_sha256":journal["journal_event_chain_sha256"],
        "core_event_count":journal["event_count"],
        "core_journal_status":"all_original_jobs_held_no_send",
    }


def _receipt(journal:dict,held:int)->dict[str,Any]:
    return {
        "kind":_VERSION,
        "original_scheduled_jobs_imported_to_real_core_full_wal":held,
        "all_original_held_wal_records_source_and_payload_bound":True,
        "source_full_v9_data_code_and_secret_snapshot_verified":True,
        "original_smtp_replay_and_current_suppressions_reverified":True,
        "original_historical_and_paused_not_requeued":True,
        "first_party_core_pretransport_journal_used":True,
        "core_held":journal["held"],
        "core_attempted":journal["in_doubt"]+journal["accepted"],
        "core_operator_review":journal["operator_review"],
        "core_wal_event_count":journal["event_count"],
        "no_recovery_after_incomplete_one_use_adoption":True,
        "explicit_owner_consent_granted":False,
        "worker_or_smtp_transport_launched":False,
        "automatic_delivery_allowed":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


@contextmanager
def _exclusive_original_stage_admission(stage:Path):
    """Lock the EXISTING private stage inode; never create a lock file.

    A pair of simultaneous first-party adopt attempts must not both
    cross-read SQLite state and cause competing rollback/sidecar effects.
    The kernel flock spans the whole ORIGINAL source audit, irreversible
    claim directory, Core WAL prepare, fsync and signed readback. A crashed
    winner releases the kernel lock automatically, but its incomplete
    claimed directory still quarantines the job; nobody resumes it.
    """
    fd=-1
    try:
        if not isinstance(stage,Path) or not stage.is_absolute():
            _deny()
        _private(stage)
        fd=os.open(stage,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        opened=os.fstat(fd)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or opened.st_uid!=os.geteuid()
            or stat.S_IMODE(opened.st_mode)!=0o700
            or (opened.st_dev,opened.st_ino)!=(
                stage.lstat().st_dev,stage.lstat().st_ino
            )
        ):
            _deny()
        fcntl.flock(fd,fcntl.LOCK_EX)
        _private(stage)
        after=os.fstat(fd)
        now=stage.lstat()
        if (
            (after.st_dev,after.st_ino)!=(now.st_dev,now.st_ino)
            or (after.st_dev,after.st_ino)!=(opened.st_dev,opened.st_ino)
        ):
            _deny()
        yield
    except Exception:
        _deny()
    finally:
        if fd>=0:
            try:
                fcntl.flock(fd,fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _journal(stage:Path)->tuple[Path,Path,Path]:
    root=stage/_ROOT
    return root,root/_JOURNAL,root/_COMMITTED


def adopt_original_v9_mail_holds_into_core_wal(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    no_send_host_key:bytes,adoption_host_key:bytes,
    runtime_generation_sha256:str,
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="email-analytics.db",
)->dict[str,Any]:
    """Real one-use prepare() for every source-safe scheduled job, NO SEND."""
    try:
        with _exclusive_original_stage_admission(stage):
            grants,holds,replay=_admitted(
                backup=backup,stage=stage,
                expected_manifest_sha256=expected_manifest_sha256,
                no_send_host_key=no_send_host_key,
                adoption_host_key=adoption_host_key,
                runtime_generation_sha256=runtime_generation_sha256,
                scheduler_relative=scheduler_relative,
                reliability_relative=reliability_relative,
            )
            root,store,completed=_journal(stage)
            # One winner, no resume, no implicit deletion, even after SIGKILL.
            root.mkdir(mode=0o700)
            _sync(stage)
            _private(root)
            store.mkdir(mode=0o700)
            _sync(root)
            journal=DurableSMTPHandoffJournalV10(
                store,explicit_create=True,
            )
            for grant in grants:
                result=journal.prepare(
                    original_job_id=grant.original_job_id,
                    composer_idempotency_key=grant.original_composer_idempotency_key,
                    source_manifest_sha256=grant.original_manifest_sha256,
                    scheduled_replay_evidence_sha256=grant.original_replay_sha256,
                    approved_payload_sha256=grant.original_approved_payload_sha256,
                    generation_sha256=grant.original_generation_sha256,
                )
                if result.state!="held" or result.attempt_count!=0:
                    _deny()
            status=journal.audit_all(
                expected_source_manifest_sha256=expected_manifest_sha256,
            )
            if (
                status["operation_count"]!=len(grants)
                or status["held"]!=len(grants)
                or status["event_count"]!=len(grants)
                or status["in_doubt"] or status["accepted"] or status["operator_review"]
            ):
                _deny()
            _write_once(
                completed,adoption_host_key,
                _expected(
                    manifest=expected_manifest_sha256,
                    generation=runtime_generation_sha256,
                    replay=replay,no_send=holds,journal=status,
                ),
            )
            return verify_original_v9_mail_core_wal_adoption(
                backup=backup,stage=stage,
                expected_manifest_sha256=expected_manifest_sha256,
                no_send_host_key=no_send_host_key,
                adoption_host_key=adoption_host_key,
                runtime_generation_sha256=runtime_generation_sha256,
                scheduler_relative=scheduler_relative,
                reliability_relative=reliability_relative,
            )
    except Exception:
        _deny()


def verify_original_v9_mail_core_wal_adoption(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    no_send_host_key:bytes,adoption_host_key:bytes,
    runtime_generation_sha256:str,
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="email-analytics.db",
)->dict[str,Any]:
    """Admit only COMPLETE HMAC witness and exact full original Core WAL."""
    try:
        grants,holds,replay=_admitted(
            backup=backup,stage=stage,
            expected_manifest_sha256=expected_manifest_sha256,
            no_send_host_key=no_send_host_key,
            adoption_host_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        root,store,completed=_journal(stage)
        _private(root)
        _private(store)
        if {p.name for p in root.iterdir()}!={_JOURNAL,_COMMITTED}:
            _deny()
        witness=_read_receipt(completed,adoption_host_key)
        journal=DurableSMTPHandoffJournalV10(store)
        status=journal.audit_all(
            expected_source_manifest_sha256=expected_manifest_sha256,
        )
        if (
            status["operation_count"]!=len(grants)
            or status["held"]!=len(grants)
            or status["event_count"]!=len(grants)
            or status["in_doubt"] or status["accepted"] or status["operator_review"]
        ):
            _deny()
        for grant in grants:
            # Checks source manifest + original runtime job identity +
            # composer identity + exact immutable payload + generation
            # against first-party Core SQLite, NEVER creating a missing row.
            verified=journal.assert_prepared_original(
                original_job_id=grant.original_job_id,
                composer_idempotency_key=grant.original_composer_idempotency_key,
                source_manifest_sha256=grant.original_manifest_sha256,
                scheduled_replay_evidence_sha256=grant.original_replay_sha256,
                approved_payload_sha256=grant.original_approved_payload_sha256,
                generation_sha256=grant.original_generation_sha256,
            )
            if verified.state!="held" or verified.attempt_count!=0:
                _deny()
        expected=_expected(
            manifest=expected_manifest_sha256,
            generation=runtime_generation_sha256,
            replay=replay,no_send=holds,journal=status,
        )
        # An original receipt is NEVER trusted from JSON alone; every
        # source byte and authenticated Core WAL row was rechecked first.
        for key,value in expected.items():
            if witness.get(key)!=value:
                _deny()
        return _receipt(status,len(grants))
    except Exception:
        _deny()


__all__=[
    "V10OriginalMailWALAdoptionDenied",
    "adopt_original_v9_mail_holds_into_core_wal",
    "verify_original_v9_mail_core_wal_adoption",
]

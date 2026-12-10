#!/usr/bin/env python3
"""FIVE truly separate OCI starts: durable original nine-service SMTP state.

seed -> process actually SIGKILLed after FULL WAL pretransport commit ->
new OCI must quarantine original job -> synthetic owner review (never replay)
-> another new OCI must still refuse it. All data synthetic; no SMTP provider,
IMAP, host v9, Portainer, external network, writable rootfs or real secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import stat
import sys
import shutil

from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)
from v10_original_smtp_replay_fence import audit_original_smtp_replay_fence_v10
from postmaster.core_v10_smtp_rollback_mail_fence import (
    audit_v10_legacy_mail_rollback_quarantine,
)

_STATE=Path("/mnt/postmaster-v10-fixture-state")
_PREFIX="--ci-smtp-journal-"
_PHASES=("seed","kill","reopen","review","final")
_SHA=frozenset("0123456789abcdef")
_SOURCE_DIR=_STATE/"original-frozen-nine-service"
_JOURNAL_DIR=_STATE/"durable-smtp-handoff"
_WITNESS=_STATE/"source-original-v9-nine-service-witness.json"


class V10DurableSMTPContainerDenied(RuntimeError):
    """Stop: original SMTP journal cannot be re-queued after an uncertain send."""


def _deny(message:str):
    raise V10DurableSMTPContainerDenied(message)


def _sha(value:str)->bool:
    return type(value) is str and len(value)==64 and set(value)<=_SHA


def _guard(phase:str)->None:
    if (
        phase not in _PHASES
        or sys.argv[1:]!=[_PREFIX+phase]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not _STATE.is_dir() or _STATE.is_symlink()
        or _STATE.resolve(strict=True)!=_STATE
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("source-only nonroot network-isolated original SMTP volume required")
    if any(os.getenv(v) for v in (
        "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    )):
        _deny("real sender/receiver/deployment secrets forbidden")
    s=_STATE.stat()
    if (
        s.st_uid!=65532 or not stat.S_ISDIR(s.st_mode)
        or stat.S_IMODE(s.st_mode)!=0o700
    ):
        if phase=="seed" and not any(_STATE.iterdir()):
            _STATE.chmod(0o700)
        else:
            _deny("durable synthetic Docker volume owner/mode changed")
    mount_info=Path("/proc/self/mountinfo").read_text()
    if not any(
        line.split(" - ",1)[0].split()[4]==str(_STATE)
        for line in mount_info.splitlines() if " - " in line
    ):
        _deny("real distinct Docker named volume not mounted")
    if phase=="seed":
        if any(_STATE.iterdir()):
            _deny("durable SMTP seed must receive an entirely empty named volume")
    elif not _WITNESS.is_file() or _WITNESS.is_symlink():
        _deny("original persisted source authority absent before restart")


def _hash(path:Path)->str:
    if path.is_symlink() or not path.is_file():
        _deny("original source frozen synthetic file missing or redirected")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_private(path:Path,value:dict)->None:
    if path.exists() or path.is_symlink():
        _deny("persistent SMTP source witness cannot be overwritten")
    body=(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()
    if len(body)>4096:
        _deny("unbounded original source witness")
    fd=os.open(str(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        if os.write(fd,body)!=len(body):
            _deny("short source witness write")
        os.fsync(fd)
    finally:
        os.close(fd)


def _seed()->dict:
    # Construct REAL original ScheduledEmailService/SchedulerEngine,
    # original 9th ReliabilityStore, account and encrypted state fixtures.
    # Pin complete original v3 backup BEFORE copying two relevant immutable
    # source databases to this specifically disposable new Docker volume.
    from test_v10_manifest_pinned_nine_service_preflight import (
        FullyPinnedOriginalNineServiceMailPreflightTests,
    )
    fixture=FullyPinnedOriginalNineServiceMailPreflightTests(
        "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
    )
    fixture.setUp()
    try:
        original=fixture.verify()
        if (
            original.get("strict_nine_service_source_pinned") is not True
            or original.get("strict_original_smtp_replay_fence_source_pinned") is not True
            or original.get("live_cutover_authorized") is not False
            or not _sha(original.get("original_smtp_replay_fence_evidence_sha256"))
        ):
            _deny("actual original nine-service source v3 replay proof incomplete")
        _SOURCE_DIR.mkdir(mode=0o700)
        _JOURNAL_DIR.mkdir(mode=0o700)
        source=fixture.backup/"data"
        original_files={}
        for name in ("scheduler.db","analytics.db"):
            copied=_SOURCE_DIR/name
            shutil.copyfile(source/name,copied)
            copied.chmod(0o600)
            original_files[name]=_hash(copied)
        pinned_manifest=fixture.pin
        cross=audit_original_smtp_replay_fence_v10(
            scheduler=_SOURCE_DIR/"scheduler.db",
            reliability=_SOURCE_DIR/"analytics.db",
        )
        if (
            cross.pending_scheduled_mail_jobs!=1
            or cross.replay_fence_evidence_sha256!=original[
                "original_smtp_replay_fence_evidence_sha256"
            ]
        ):
            _deny("independently copied original v9 frozen scheduler/SMTP ledger differs")
        with sqlite3.connect(
            "file:"+(_SOURCE_DIR/"scheduler.db").as_posix()
            +"?mode=ro&immutable=1",uri=True,
        ) as db:
            row=db.execute(
                "SELECT id,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' AND status='scheduled'"
            ).fetchone()
        if row is None:
            _deny("exact original v9 pending SMTP job not present")
        job,payload=row[0],json.loads(row[1])
        generation=hashlib.sha256(
            (pinned_manifest+"\x00original-ci-generation").encode()
        ).hexdigest()
        payload_sha=hashlib.sha256(
            json.dumps(payload,sort_keys=True).encode()
        ).hexdigest()
        witness={
            "source_manifest_sha256":pinned_manifest,
            "original_replay_sha256":cross.replay_fence_evidence_sha256,
            "original_scheduler_sha256":original_files["scheduler.db"],
            "original_analytics_sha256":original_files["analytics.db"],
            "generation_sha256":generation,
            "approved_payload_sha256":payload_sha,
            "original_job_id":job,
            "original_composer_idempotency_key":payload["idempotency_key"],
            "original_smtp_send_calls":0,
        }
        journal=DurableSMTPHandoffJournalV10(
            _JOURNAL_DIR,explicit_create=True,
        )
        receipt=journal.prepare(
            original_job_id=job,
            composer_idempotency_key=payload["idempotency_key"],
            source_manifest_sha256=pinned_manifest,
            scheduled_replay_evidence_sha256=cross.replay_fence_evidence_sha256,
            approved_payload_sha256=payload_sha,
            generation_sha256=generation,
        )
        if receipt.state!="held" or receipt.attempt_count!=0:
            _deny("original pending mail must not be sent while seeding journal")
        _write_private(_WITNESS,witness)
        # Seal copied original source and original witness, never change them.
        return _result("seed",journal,pinned_manifest,expected="held")
    finally:
        fixture.doCleanups()


def _reopen()->tuple[dict,DurableSMTPHandoffJournalV10]:
    try:
        if _WITNESS.stat().st_uid!=65532 or stat.S_IMODE(
            _WITNESS.stat().st_mode
        )!=0o600:
            _deny("frozen original manifest witness ownership changed")
        record=json.loads(_WITNESS.read_text())
        if (
            not all(_sha(record.get(k)) for k in (
                "source_manifest_sha256","original_replay_sha256",
                "original_scheduler_sha256","original_analytics_sha256",
                "generation_sha256","approved_payload_sha256",
            ))
            or record.get("original_smtp_send_calls")!=0
            or type(record.get("original_job_id")) is not str
            or type(record.get("original_composer_idempotency_key")) is not str
        ):
            _deny("original source pin or manifest from prior OCI unavailable")
        host_pin=os.getenv("POSTMASTER_V10_CI_ORIGINAL_MANIFEST_PIN","")
        if not _sha(host_pin) or not hmac.compare_digest(
            host_pin,record["source_manifest_sha256"],
        ):
            _deny("independent host-pinned original source changed across OCI restarts")
        if (
            _hash(_SOURCE_DIR/"scheduler.db")!=record["original_scheduler_sha256"]
            or _hash(_SOURCE_DIR/"analytics.db")!=record["original_analytics_sha256"]
        ):
            _deny("original v9 source data changed during new runtime boot")
        cross=audit_original_smtp_replay_fence_v10(
            scheduler=_SOURCE_DIR/"scheduler.db",
            reliability=_SOURCE_DIR/"analytics.db",
        )
        if not hmac.compare_digest(
            cross.replay_fence_evidence_sha256,record["original_replay_sha256"],
        ):
            _deny("original staged SMTP/recipient replay claim corrupted")
        journal=DurableSMTPHandoffJournalV10(_JOURNAL_DIR)
        return record,journal
    except (OSError,ValueError,TypeError) as exc:
        raise V10DurableSMTPContainerDenied(
            "durable source-pinned SMTP witness unavailable"
        ) from exc


def _result(phase:str,journal:DurableSMTPHandoffJournalV10,
            source:str,*,expected:str)->dict:
    proof=journal.audit_all(expected_source_manifest_sha256=source)
    if (
        proof["operation_count"]!=1
        or proof[expected]!=1
        or proof["auto_retry_allowed"] is not False
        or proof["production_ready"] is not False
        or proof["live_cutover_authorized"] is not False
    ):
        _deny("durable original no-replay state across separate OCI process denied")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-durable-original-smtp-handoff.v1",
        "phase":phase,
        "original_v9_nine_service_source_manifest_sha256":source,
        "source_pinned_original_v9_pending_smtp_cross_ledger":True,
        "durable_journal_real_sqlite_full_sync_wal":True,
        "journal_operation_count":proof["operation_count"],
        "journal_event_count":proof["event_count"],
        "journal_state":expected,
        "journal_event_chain_sha256":proof["journal_event_chain_sha256"],
        "original_v9_source_databases_unchanged":True,
        "real_smtp_imap_calls":0,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def _rollback(original:dict,journal:DurableSMTPHandoffJournalV10)->dict:
    # The ORIGINAL frozen v9 scheduler backup may still say "scheduled"
    # even after this separate v10 journal recorded a server acceptance.
    # This independent audit NEVER enables the legacy worker or v9 web app.
    receipt=audit_v10_legacy_mail_rollback_quarantine(
        original_scheduler=_SOURCE_DIR/"scheduler.db",
        expected_original_scheduler_sha256=original["original_scheduler_sha256"],
        independently_pinned_original_v3_manifest_sha256=original[
            "source_manifest_sha256"
        ],
        independently_verified_original_replay_sha256=original[
            "original_replay_sha256"
        ],
        journal=journal,
    )
    if (
        receipt.pending_original_scheduled_mail_jobs!=1
        or receipt.joined_original_v10_journal_jobs!=1
        or receipt.v9_autonomous_scheduler_restart_authorized
        or receipt.v10_automatic_smtp_retry_authorized
        or receipt.live_cutover_authorized
    ):
        _deny("source-bound original legacy mail rollback quarantine incomplete")
    return {
        "original_v9_rollback_mail_jobs_quarantined":True,
        "v9_autonomous_scheduler_restart_authorized":False,
        "original_pending_mail_job_not_requeued":True,
        "journal_original_in_doubt":receipt.joined_original_in_doubt,
        "journal_original_operator_review":receipt.joined_original_operator_review,
        "journal_original_accepted":receipt.joined_original_accepted,
        "orphan_v10_journal_operations":receipt.orphan_v10_journal_operations,
    }


def run_actual_durable_smtp_handoff(phase:str)->dict:
    _guard(phase)
    if phase=="seed":
        return _seed()
    record,journal=_reopen()
    job=record["original_job_id"]
    generation=record["generation_sha256"]
    source=record["source_manifest_sha256"]
    if phase=="kill":
        before=journal.read_original(original_job_id=job)
        if before.state!="held":
            _deny("original SMTP journal already attempted before crash injection")
        # Commit FULL synchronous WAL before even considering SMTP transport.
        # This process intentionally never opens a socket nor sends a mail.
        journal.arm_before_any_transport(
            original_job_id=job,generation_sha256=generation,
            explicit_owner_send_authorized=True,
        )
        ready=_result("kill",journal,source,expected="in_doubt")
        print(json.dumps({**ready,
            "injected_sigkill_after_durable_commit":True,
            "transport_opened_before_sigkill":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        # Actual SIGKILL ends this container. The independent GH Actions
        # host MUST verify Docker State.ExitCode == 137, NOT 0, and a
        # different NEW container verifies persisted ambiguous data.
        os.kill(os.getpid(),signal.SIGKILL)
        _deny("SIGKILL was unexpectedly intercepted")
    if phase=="reopen":
        if journal.read_original(original_job_id=job).state!="in_doubt":
            _deny("fresh post-crash container lost uncertain SMTP handoff")
        try:
            journal.arm_before_any_transport(
                original_job_id=job,generation_sha256=generation,
                explicit_owner_send_authorized=True,
            )
        except V10SMTPHandoffDenied:
            pass
        else:
            _deny("fresh restarted original SMTP would duplicate prior claim")
        return {
            **_result(phase,journal,source,expected="in_doubt"),
            **_rollback(record,journal),
            "new_container_rejected_auto_replay_after_kill":True,
        }
    if phase=="review":
        if journal.read_original(original_job_id=job).state!="in_doubt":
            _deny("original host may review only previously uncertain SMTP")
        # Synthetic proof that no automatic retry is ever enabled by
        # recording manual review. This DOES NOT authenticate a real owner
        # nor infer a remote SMTP server's accepted outcome.
        manual_sha=hashlib.sha256(
            (source+"\x00synthetic-operator-review-no-replay").encode()
        ).hexdigest()
        receipt=journal.hold_for_operator_review(
            original_job_id=job,manual_evidence_sha256=manual_sha,
            explicit_operator_review=True,
        )
        if receipt.state!="operator_review":
            _deny("SMTP uncertain outcome lost permanent manual quarantine")
        return {
            **_result(phase,journal,source,expected="operator_review"),
            **_rollback(record,journal),
            "operator_review_is_nonretriable":True,
        }
    if phase=="final":
        if journal.read_original(original_job_id=job).state!="operator_review":
            _deny("operator hold did not survive distinct OCI restart")
        for changed in (generation,"f"*64):
            try:
                journal.arm_before_any_transport(
                    original_job_id=job,generation_sha256=changed,
                    explicit_owner_send_authorized=True,
                )
            except V10SMTPHandoffDenied:
                pass
            else:
                _deny("post-rollback original SMTP could replay reviewed handoff")
        try:
            journal.prepare(
                original_job_id=job,
                composer_idempotency_key=record["original_composer_idempotency_key"],
                source_manifest_sha256="f"*64,
                scheduled_replay_evidence_sha256=record["original_replay_sha256"],
                approved_payload_sha256=record["approved_payload_sha256"],
                generation_sha256=generation,
            )
        except V10SMTPHandoffDenied:
            pass
        else:
            _deny("post-rollback SMTP source identity switched to unapproved manifest")
        return {
            **_result(phase,journal,source,expected="operator_review"),
            **_rollback(record,journal),
            "new_container_rejects_even_old_generation_and_source_repin":True,
        }
    _deny("unsupported original SMTP durable phase")


__all__=["run_actual_durable_smtp_handoff","V10DurableSMTPContainerDenied"]

#!/usr/bin/env python3
"""Read-only cross-ledger SMTP replay fence for v9 -> v10 source-pinned upgrade.

The ORIGINAL v9 ScheduledEmailService sends with the actual client-side
idempotency_key "scheduled-" + job_id, which is distinct from the *composer*
idempotency key recorded in the job payload. A correct-looking 'scheduled'
row alone is not proof that SMTP has never been attempted. Reconcile this
original scheduled-job identity against the original ReliabilityStore
delivery_attempts and active recipient_suppressions in the SAME WAL-
consistent, independently source-pinned backup. Never replay, send, retry,
migrate, recover, mark delivered or amend original v9 rows here.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from v10_cutover_audit import _db_readonly, V10DataAuditDenied

_ACTION="scheduled_email_send"
_JOBS=frozenset({
    "id","action_type","status","approval_mode","schedule_type",
    "next_run_utc","payload_json",
})
_HISTORY=frozenset({"job_id","event_type"})
_ATTEMPTS=frozenset({
    "operation_id","idempotency_key","recipient","account_id",
    "attempt_number","state","message_id",
})
_SUPPRESS=frozenset({"recipient","active","reason"})
_ADDRESS=re.compile(r"^[^@\s,<>]+@[^@\s,<>]+\.[^@\s,<>]+$")
_MAX_ROWS=150_000
_MAX_BYTES=512*1024*1024
_MAX_RECIPIENTS=1000


class V10OriginalSMTPReplayDenied(V10DataAuditDenied):
    """No automated SMTP queue carryover unless original dual-ledger is safe."""


@dataclass(frozen=True)
class OriginalSMTPReplayFenceReceiptV10:
    pending_scheduled_mail_jobs:int
    pending_mail_recipient_bindings:int
    original_smtp_delivery_attempt_rows:int
    active_original_recipient_suppressions:int
    original_claimed_mail_jobs:int
    replay_fence_evidence_sha256:str
    original_reliability_cross_ledger_verified:bool=True
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _deny(message:str):
    # Constant diagnostic; NEVER include recipient, address, subject, body,
    # credentials, original operation id or path in the exception.
    raise V10OriginalSMTPReplayDenied(message)


def _readonly_original(path:Path,max_bytes:int):
    if not isinstance(path,Path) or not path.is_absolute():
        _deny("source-pinned absolute original SQLite file required")
    if path.is_symlink() or not path.is_file():
        _deny("original persisted SQLite source is missing or a symlink")
    if path.stat().st_size>max_bytes:
        _deny("original cross-ledger exceeds bounded SQLite source budget")
    if any(path.with_name(path.name+suffix).exists()
           for suffix in ("-wal","-shm","-journal")):
        _deny("original SQLite source must be WAL-consistent frozen snapshot")
    return _db_readonly(path)


def _columns(db:sqlite3.Connection,table:str,required:frozenset[str])->None:
    tables={r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    if table not in tables:
        _deny("original v9 SMTP/reliability table absent; versioned adapter required")
    cols={r[1] for r in db.execute("PRAGMA table_info("+table+")")}
    if not required.issubset(cols):
        _deny("original v9 SMTP/reliability columns absent; versioned adapter required")


def _recipients(message:object)->frozenset[str]:
    if not isinstance(message,dict):
        _deny("original authorized scheduled email message not an object")
    result=set()
    for field in ("to","cc","bcc"):
        values=message.get(field,[])
        if type(values) is not list:
            _deny("invalid original scheduled recipient collection")
        if field=="to" and not values:
            _deny("original scheduled email lost primary recipient")
        if len(values)>_MAX_RECIPIENTS:
            _deny("unbounded original recipient collection")
        for value in values:
            if (
                type(value) is not str
                or len(value)>254
                or not _ADDRESS.fullmatch(value)
                or value!=value.strip()
            ):
                _deny("original SMTP recipient identity invalid")
            result.add(value.casefold())
            if len(result)>_MAX_RECIPIENTS:
                _deny("unbounded original recipient fanout")
    return frozenset(result)


def audit_original_smtp_replay_fence_v10(
    *,scheduler:Path,reliability:Path,
    max_rows:int=_MAX_ROWS,max_db_bytes:int=_MAX_BYTES,
)->OriginalSMTPReplayFenceReceiptV10:
    """Verify pending scheduled SMTP has no attempt/claim or later suppression.

    Call ONLY after independent original manifest+full eight/nine-store
    source and candidate typed-row parity. This one-shot function uses
    immutable=1 read-only DB handles; it does not instantiate any writer
    class, inspect secrets or authorize a real mail worker.
    """
    if (
        type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=_MAX_BYTES
        or scheduler==reliability
    ):
        _deny("independent bounded scheduler and analytics source required")
    try:
        with closing(_readonly_original(scheduler,max_db_bytes)) as tasks:
            with closing(_readonly_original(reliability,max_db_bytes)) as analytics:
                for db in (tasks,analytics):
                    db.execute("PRAGMA trusted_schema=OFF")
                    if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                        _deny("original immutable SMTP/reliability SQLite corrupt")
                    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                        _deny("original immutable SMTP/reliability foreign key invalid")
                _columns(tasks,"jobs",_JOBS)
                _columns(tasks,"job_history",_HISTORY)
                _columns(analytics,"delivery_attempts",_ATTEMPTS)
                _columns(analytics,"recipient_suppressions",_SUPPRESS)
                # The original v9.5+ attempt ledger has no SQLite FK to
                # scheduler. Reconcile by actual SMTP idempotency key, which
                # the original ScheduledEmailService passes to send_email().
                bounds=(
                    (tasks,"jobs"),
                    (tasks,"job_history"),
                    (analytics,"delivery_attempts"),
                    (analytics,"recipient_suppressions"),
                )
                total=0
                for db,name in bounds:
                    count=int(db.execute("SELECT COUNT(*) FROM "+name).fetchone()[0])
                    total+=count
                    if count>max_rows or total>max_rows:
                        _deny("unbounded original SMTP cross-ledger scan")
                claims=set()
                for job,event in tasks.execute(
                    "SELECT job_id,event_type FROM job_history "
                    "WHERE event_type='email_send_claimed'"
                ):
                    if type(job) is not str or not job:
                        _deny("unattributed original SMTP claim event")
                    claims.add(job)
                active=set()
                suppressions=0
                for recipient,enabled,reason in analytics.execute(
                    "SELECT recipient,active,reason FROM recipient_suppressions"
                ):
                    if (
                        type(recipient) is not str
                        or not _ADDRESS.fullmatch(recipient)
                        or type(enabled) is not int or enabled not in (0,1)
                        or type(reason) is not str or not reason
                    ):
                        _deny("original SMTP suppression ledger invalid")
                    if enabled:
                        suppressions+=1
                        active.add(recipient.casefold())
                attempts=set()
                attempted=0
                for operation,key,recipient,account,number,state,message_id in (
                    analytics.execute(
                        "SELECT operation_id,idempotency_key,recipient,account_id,"
                        "attempt_number,state,message_id FROM delivery_attempts"
                    )
                ):
                    if (
                        type(operation) is not str or not operation
                        or type(key) is not str
                        or type(recipient) is not str or not recipient
                        or type(account) is not str or not account
                        or type(number) is not int or number<1
                        or type(state) is not str or not state
                        or type(message_id) is not str
                    ):
                        _deny("original SMTP delivery attempt ledger invalid")
                    attempted+=1
                    # Both names are cross-indexed. An empty idempotency_key
                    # does not conceal a recognizable original operation_id.
                    if key:
                        attempts.add(key)
                    attempts.add(operation)
                pending=0
                recipients_total=0
                used_composer_keys=set()
                for job,status,approval,schedule,due,payload_raw in (
                    tasks.execute(
                        "SELECT id,status,approval_mode,schedule_type,"
                        "next_run_utc,payload_json FROM jobs WHERE action_type=?",
                        (_ACTION,),
                    )
                ):
                    if type(job) is not str or not job or type(status) is not str:
                        _deny("original autonomous mail job missing immutable identity")
                    if status=="sending":
                        _deny("in-doubt original SMTP handoff cannot be replayed")
                    if status!="scheduled":
                        # Historic sent/failed/cancelled mail remains present;
                        # this gate never interprets it as a new send.
                        continue
                    if (
                        approval!="automatic" or schedule!="once"
                        or type(due) is not str or not due
                        or type(payload_raw) is not str
                        or len(payload_raw)>1024*1024
                    ):
                        _deny("original pending mail lacks one-time consent/deadline")
                    timestamp=datetime.fromisoformat(due.replace("Z","+00:00"))
                    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                        _deny("original pending scheduled time missing timezone")
                    payload=json.loads(payload_raw)
                    if (
                        type(payload) is not dict
                        or payload.get("authorization")!="explicit_schedule"
                        or type(payload.get("account_id")) is not str
                        or not payload["account_id"]
                        or type(payload.get("sender_address")) is not str
                        or not _ADDRESS.fullmatch(payload["sender_address"])
                        or type(payload.get("idempotency_key")) is not str
                        or not payload["idempotency_key"]
                    ):
                        _deny("original scheduled SMTP authorization incomplete")
                    key=payload["idempotency_key"]
                    if key in used_composer_keys:
                        _deny("duplicate scheduled SMTP composer idempotency")
                    used_composer_keys.add(key)
                    # Original ScheduledEmailService.process_once invokes
                    # client.send_email(idempotency_key="scheduled-"+job_id).
                    # The composer key is a separate originally authorized
                    # deduplication key; matching either is conservative.
                    runtime_key="scheduled-"+job
                    if (
                        job in claims or runtime_key in attempts or key in attempts
                        or job in attempts
                    ):
                        _deny("original queued SMTP already claimed or attempted")
                    recipients=_recipients(payload.get("message"))
                    if recipients & active:
                        _deny("original queued email now contains suppressed recipient")
                    pending+=1
                    recipients_total+=len(recipients)
                # Only small non-sensitive integer counters are hashed.
                # Complete original row/byte parity is a SEPARATE mandatory
                # source-manifest gate; no recipient hash is exported.
                counts=(pending,recipients_total,attempted,suppressions,len(claims))
                blob=("postmaster.v10.original-smtp-no-replay-cross-ledger.v1\0"
                      +",".join(str(x) for x in counts)).encode("ascii")
                return OriginalSMTPReplayFenceReceiptV10(
                    pending_scheduled_mail_jobs=pending,
                    pending_mail_recipient_bindings=recipients_total,
                    original_smtp_delivery_attempt_rows=attempted,
                    active_original_recipient_suppressions=suppressions,
                    original_claimed_mail_jobs=len(claims),
                    replay_fence_evidence_sha256=hashlib.sha256(blob).hexdigest(),
                )
    except (sqlite3.Error,OSError,UnicodeError,ValueError,TypeError,
            OverflowError) as exc:
        raise V10OriginalSMTPReplayDenied(
            "original SMTP cross-ledger cannot be safely reconciled"
        ) from exc


__all__=[
    "V10OriginalSMTPReplayDenied",
    "OriginalSMTPReplayFenceReceiptV10",
    "audit_original_smtp_replay_fence_v10",
]

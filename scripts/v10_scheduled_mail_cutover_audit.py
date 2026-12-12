#!/usr/bin/env python3
"""Read-only original v9 scheduled email handoff safety.

After SMTP starts, delivery can be uncertain. A sending or previously claimed
scheduled job MUST NOT be retried on upgrade. Never starts mail, scheduler or
any mutable service constructor.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

from v10_configured_storage_audit import _path_on_staged_data
from v10_cutover_audit import _db_readonly, V10DataAuditDenied

ACTION="scheduled_email_send"
STATUSES=frozenset({"scheduled","sending","completed","failed",
                    "cancelled","paused","waiting_approval"})
COLUMNS=frozenset({"id","action_type","status","approval_mode","schedule_type",
                   "next_run_utc","payload_json"})


def audit_legacy_scheduled_mail_handoff(
    old:dict[str,bytes], proposed:dict[str,bytes], staged_data:Path,
)->dict:
    path=_path_on_staged_data(
        old,proposed,"SCHEDULER_DB_PATH",b"/data/scheduler.db",staged_data,
    )
    report={
        "ok":True,"scheduler_database_present":path.exists(),
        "legacy_scheduler_schema_needs_adapter":False,
        "pending_scheduled_mail_count":0,
        "past_due_scheduled_mail_count":0,
        "historical_nonpending_mail_count":0,
        "ambiguous_smtp_handoffs":0,
        "requires_no_send_dry_run":True,
        "live_cutover_authorized":False,
    }
    if not path.exists():
        return report
    try:
        with _db_readonly(path) as db:
            tables={str(row[0]) for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if "jobs" not in tables:
                report["legacy_scheduler_schema_needs_adapter"]=True
                return report
            columns={str(row[1]) for row in db.execute("PRAGMA table_info(jobs)")}
            if not COLUMNS.issubset(columns):
                report["legacy_scheduler_schema_needs_adapter"]=True
                return report
            rows=db.execute(
                "SELECT id,status,approval_mode,schedule_type,next_run_utc,"
                "payload_json FROM jobs WHERE action_type=?",(ACTION,),
            ).fetchall()
            claims=set()
            if "job_history" in tables:
                claims={str(r[0]) for r in db.execute(
                    "SELECT DISTINCT job_id FROM job_history "
                    "WHERE event_type='email_send_claimed'"
                )}
            elif any(r[1]=="scheduled" for r in rows):
                raise V10DataAuditDenied("scheduled mail history is missing")
            used_keys=set()
            now=datetime.now(timezone.utc)
            for job_id,status,approval,schedule,due,payload_json in rows:
                if type(job_id) is not str or not job_id or status not in STATUSES:
                    raise V10DataAuditDenied("invalid legacy mail job identity or status")
                if status=="sending":
                    raise V10DataAuditDenied(
                        "in-doubt SMTP handoff cannot be retried automatically"
                    )
                if type(payload_json) is not str:
                    raise V10DataAuditDenied("legacy scheduled mail payload missing")
                payload=json.loads(payload_json)
                if not isinstance(payload,dict):
                    raise V10DataAuditDenied("invalid scheduled mail payload")
                key=payload.get("idempotency_key")
                if type(key) is not str or not key or key in used_keys:
                    raise V10DataAuditDenied("duplicate/missing SMTP idempotency key")
                used_keys.add(key)
                if status!="scheduled":
                    report["historical_nonpending_mail_count"]+=1
                    continue
                if job_id in claims:
                    raise V10DataAuditDenied("already claimed mail could be resent")
                msg=payload.get("message")
                if (approval!="automatic" or schedule!="once"
                    or payload.get("authorization")!="explicit_schedule"
                    or type(payload.get("account_id")) is not str
                    or not payload["account_id"]
                    or type(payload.get("sender_address")) is not str
                    or not payload["sender_address"]
                    or not isinstance(msg,dict) or not isinstance(msg.get("to"),list)
                    or not msg["to"] or type(due) is not str):
                    raise V10DataAuditDenied("pending email lacks original approval")
                timestamp=datetime.fromisoformat(due.replace("Z","+00:00"))
                if timestamp.tzinfo is None:
                    raise V10DataAuditDenied("pending email timezone missing")
                if timestamp.astimezone(timezone.utc)<=now:
                    report["past_due_scheduled_mail_count"]+=1
                report["pending_scheduled_mail_count"]+=1
        return report
    except (sqlite3.Error,ValueError,TypeError,OverflowError,OSError) as exc:
        raise V10DataAuditDenied(
            "scheduled mail handoff cannot be audited safely"
        ) from exc

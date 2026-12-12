"""Read-only original v9 mail rollback quarantine tied to durable v10 SMTP WAL.

This adapter NEVER starts a legacy worker, requeues an email or claims the
whole v9 restore is safe. It only returns a conservative, source-pinned
NO-AUTONOMOUS-SMTP receipt that a future trusted rollback supervisor MUST
enforce. The v10 journal may contain server-accepted/in-doubt operations
which the old v9 scheduler backup still calls "scheduled".
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
from pathlib import Path
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
from urllib.parse import quote

from .core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)

_MAX_BYTES=512*1024*1024
_MAX_ROWS=150000
_SHA=frozenset("0123456789abcdef")
_STATES=frozenset({
    "scheduled","sending","completed","failed",
    "cancelled","paused","waiting_approval",
})
_ACTION="scheduled_email_send"


class V10LegacyMailRollbackDenied(RuntimeError):
    """Incomplete old mail identity or untrusted new journal: do not activate."""


@dataclass(frozen=True)
class V10LegacyMailRollbackQuarantineReceipt:
    legacy_mail_jobs:int
    pending_original_scheduled_mail_jobs:int
    original_smtp_in_doubt_jobs:int
    joined_original_v10_journal_jobs:int
    orphan_v10_journal_operations:int
    joined_original_in_doubt:int
    joined_original_accepted:int
    joined_original_operator_review:int
    pending_original_mail_unjournaled:int
    original_journal_event_chain_sha256:str
    original_scheduler_snapshot_sha256_verified:bool=True
    full_original_v9_backup_verified_by_this_audit:bool=False
    v9_autonomous_scheduler_restart_authorized:bool=False
    v10_automatic_smtp_retry_authorized:bool=False
    source_based_rollback_only:bool=True
    restore_of_original_v9_code_and_files_authorized:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _deny(message:str):
    raise V10LegacyMailRollbackDenied(message)


def _sha(value:str)->bool:
    return type(value) is str and len(value)==64 and set(value)<=_SHA


def _original_snapshot(path:Path,expected:str,max_bytes:int)->sqlite3.Connection:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or not path.is_file()
        or not _sha(expected) or path.stat().st_size>max_bytes
        or any(path.with_name(path.name+suffix).exists()
               for suffix in ("-wal","-shm","-journal"))
    ):
        _deny("independently pinned original offline scheduler snapshot unavailable")
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    if not hmac.compare_digest(digest,expected):
        _deny("original v9 scheduler was not identical to pinned backup manifest")
    uri="file:"+quote(str(path.resolve(strict=True)),safe="/")+"?mode=ro&immutable=1"
    db=sqlite3.connect(uri,uri=True,timeout=3.0,factory=OwnedSQLiteConnection)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def audit_v10_legacy_mail_rollback_quarantine(
    *,original_scheduler:Path,
    expected_original_scheduler_sha256:str,
    independently_pinned_original_v3_manifest_sha256:str,
    independently_verified_original_replay_sha256:str,
    journal:DurableSMTPHandoffJournalV10,
    max_db_bytes:int=_MAX_BYTES,max_rows:int=_MAX_ROWS,
)->V10LegacyMailRollbackQuarantineReceipt:
    """NO-REPLAY plan, never authorization to boot original scheduled workers.

    The caller must separately finish the entire v3 original data+code
    source/target parity and #341 strict nine-service sender/suppression
    preflight; this only cross-checks the ORIGINAL scheduler and the new
    immutable state transitions retained during a v10->v9 rollback.
    """
    if (
        not all(_sha(x) for x in (
            expected_original_scheduler_sha256,
            independently_pinned_original_v3_manifest_sha256,
            independently_verified_original_replay_sha256,
        ))
        or not isinstance(journal,DurableSMTPHandoffJournalV10)
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=_MAX_BYTES
        or type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS
    ):
        _deny("complete independent source+runtime rollback evidence required")
    try:
        # FULL event-chain, source-pin, event count and WAL integrity checked.
        original_v10=journal.audit_all(
            expected_source_manifest_sha256=
                independently_pinned_original_v3_manifest_sha256,
            max_rows=max_rows,
        )
        with closing(_original_snapshot(
            original_scheduler,expected_original_scheduler_sha256,max_db_bytes
        )) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                _deny("original frozen legacy scheduler SQLite corrupt")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                _deny("original frozen legacy scheduler relationships corrupt")
            tables={r[0] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if "jobs" not in tables:
                _deny("unadapted legacy scheduler version, do not auto-resume mail")
            columns={r[1] for r in db.execute("PRAGMA table_info(jobs)")}
            if not {"id","action_type","status"}.issubset(columns):
                _deny("unadapted original scheduler job identity schema")
            total=int(db.execute(
                "SELECT COUNT(*) FROM jobs WHERE action_type=?",(_ACTION,)
            ).fetchone()[0])
            if total>max_rows:
                _deny("original autonomous mail queue exceeds bounded budget")
            pending=0
            sending=0
            joined=0
            in_doubt=accepted=review=0
            not_journaled=0
            for job_id,status in db.execute(
                "SELECT id,status FROM jobs WHERE action_type=?",(_ACTION,)
            ):
                if type(job_id) is not str or not job_id or status not in _STATES:
                    _deny("invalid original pending SMTP job identity or status")
                if status=="scheduled":
                    pending+=1
                elif status=="sending":
                    sending+=1
                found=journal.lookup_original(original_job_id=job_id)
                if found is None:
                    if status=="scheduled":
                        not_journaled+=1
                    continue
                joined+=1
                if not hmac.compare_digest(
                    found.scheduled_replay_evidence_sha256,
                    independently_verified_original_replay_sha256,
                ):
                    _deny("rollback journal is bound to an unrelated original SMTP ledger")
                if found.state=="in_doubt":
                    in_doubt+=1
                elif found.state=="accepted":
                    accepted+=1
                elif found.state=="operator_review":
                    review+=1
            # This difference is essential: a v10-created email can have a
            # journal entry but NOT exist in the source v9 scheduler backup.
            # Restoring v9 must not silently forget the unrelated new send.
            orphans=original_v10["operation_count"]-joined
            if orphans<0:
                _deny("journal has fewer operations than original joined mail")
            if hashlib.sha256(original_scheduler.read_bytes()).hexdigest()!=(
                expected_original_scheduler_sha256
            ):
                _deny("original scheduler snapshot changed during read-only audit")
            return V10LegacyMailRollbackQuarantineReceipt(
                legacy_mail_jobs=total,
                pending_original_scheduled_mail_jobs=pending,
                original_smtp_in_doubt_jobs=sending,
                joined_original_v10_journal_jobs=joined,
                orphan_v10_journal_operations=orphans,
                joined_original_in_doubt=in_doubt,
                joined_original_accepted=accepted,
                joined_original_operator_review=review,
                pending_original_mail_unjournaled=not_journaled,
                original_journal_event_chain_sha256=original_v10[
                    "journal_event_chain_sha256"
                ],
            )
    except (sqlite3.Error,OSError,UnicodeError,TypeError,ValueError,
            V10SMTPHandoffDenied) as exc:
        raise V10LegacyMailRollbackDenied(
            "original v9 mail rollback/SMTP journal reconciliation denied"
        ) from exc


__all__=[
    "V10LegacyMailRollbackDenied","V10LegacyMailRollbackQuarantineReceipt",
    "audit_v10_legacy_mail_rollback_quarantine",
]

"""Original nine-service v9 scheduled-mail X two private SQLite WAL recovery.

READ-ONLY HOST REVIEW, NOT a mail worker or transition engine. The scheduler
jobs table and durable SMTP handoff journal are separate SQLite databases.
They cannot form an atomic claim. After SIGKILL, especially sending+held or
sending+in_doubt, automatic resend is categorically forbidden.

Every selected original job is recomputed from an immutable, separately
SHA-pinned V3 scheduler backup using the original first-party source grant,
while the *working* SchedulerEngine and the original durable SMTP WAL are
queried. All source and HMAC ledgers are rechecked before/after. Output is
a bounded HMAC aggregate with NO message, recipient, account, job ID or
other user data. No SMTP/IMAP/network/WIT/CLI/MCP route is provided.

Preproduction-only (uid65532, /tmp isolated OCI, no real user volumes).
It does NOT attest an external monotonic generation, prove provider 250,
freeze independent writers, approve a new operation or resolve #381.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sqlite3
import threading
from typing import Mapping
from urllib.parse import quote

from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection

from postmaster.scheduler_engine import SchedulerEngine,VALID_JOB_STATUSES
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from postmaster.core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,grant_from_source_pinned_original_job,
)

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX=150000
_KIND="postmaster.v10.preproduction.original-cross-wal-mail-review.v1"
_ACTIVE=frozenset({"scheduled","sending","waiting_approval","paused"})
_NO_AUTOMATIC=("held","quarantined","acknowledged_read_only")


class OriginalV10CrossWalMailReviewDenied(PermissionError):
    """Fixed refusal, never output user names, addresses or source paths."""


def _deny()->None:
    raise OriginalV10CrossWalMailReviewDenied(
        "original source-bound cross-WAL SMTP recovery review denied"
    )


@dataclass(frozen=True)
class OriginalCrossWalMailReview:
    kind:str
    original_grants_reviewed:int
    held_without_transport:int
    ambiguous_manual_quarantine:int
    acknowledged_read_only:int
    unspecified_original_mail_retained:int
    journal_event_chain_sha256:str
    private_recovery_hmac_sha256:str
    # Host-only classifications in sorted source job ID order. No IDs.
    ordered_recovery_states:tuple[str,...]
    no_cross_sqlite_atomicity_claimed:bool=True
    no_mail_or_provider_contact:bool=True
    automatic_replay_allowed:bool=False
    work_scheduler_mutated:bool=False
    source_v9_mutated:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _private_file(p:Path)->None:
    try:
        s=p.lstat()
        if (
            not p.is_absolute() or p.is_symlink()
            or not stat.S_ISREG(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o600
            or s.st_nlink!=1
            or not 512<=s.st_size<=512*1024*1024
            or p.resolve(strict=True)!=p
        ):
            _deny()
    except (OSError,ValueError):
        _deny()


def _frozen_v3_source_file(p:Path)->None:
    """Preserve EXACT source-v9 file mode inside a 0700 HMAC-pinned backup.

    The original nine-service V3 copier preserves the *original* SQLite
    mode instead of chmodding its byte-identical frozen backup to 0600.
    A valid legacy source can be owner/world-readable 0644 under a fully
    private parent; it must not be group/world WRITABLE, executable, an
    alias, or an unexpected file type. Never chmod or rewrite the backup.
    """
    try:
        s=p.lstat()
        parent=p.parent.lstat()
        backup=p.parent.parent.lstat()
        mode=stat.S_IMODE(s.st_mode)
        if (
            not p.is_absolute() or p.is_symlink()
            or p.parent.is_symlink() or p.parent.parent.is_symlink()
            or p.resolve(strict=True)!=p
            or not stat.S_ISREG(s.st_mode)
            or s.st_uid!=os.geteuid()
            or s.st_nlink!=1
            or not 512<=s.st_size<=512*1024*1024
            or mode&0o111!=0
            or mode&0o022!=0
            or mode&0o400==0
            or not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid!=os.geteuid()
            or not stat.S_ISDIR(backup.st_mode)
            or backup.st_uid!=os.geteuid()
            or stat.S_IMODE(backup.st_mode)!=0o700
        ):
            _deny()
    except (OSError,ValueError):
        _deny()


class OriginalReadOnlyWorkingSchedulerV10:
    """Open ONLY existing canonical working scheduler WAL for post-crash review.

    The genuine SchedulerEngine constructor would call _init_db() and
    _seed_defaults() on a potentially half-claimed DB. After SIGKILL no
    such writer construction is permissible. This exact wrapper has NO
    start, claim, create, delete, pause or scheduler service methods.
    """
    def __init__(self,path:Path)->None:
        if not isinstance(path,Path) or not path.is_absolute():
            _deny()
        _private_file(path)
        self.path=path
        self._lock=threading.RLock()

    def _connect(self,*,read_only:bool=False)->sqlite3.Connection:
        if read_only is not True:
            _deny()
        _private_file(self.path)
        db=None
        try:
            db=sqlite3.connect(
                "file:"+quote(str(self.path),safe="/")+"?mode=ro",
                uri=True,timeout=10,factory=OwnedSQLiteConnection,
            )
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            if (
                db.execute("PRAGMA query_only").fetchone()[0]!=1
                or db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
            ):
                _deny()
            return db
        except BaseException:
            if db is not None:
                db.close()
            _deny()


def _status(original_state:str,mail_state:str)->str:
    if original_state not in VALID_JOB_STATUSES or mail_state not in (
        "held","in_doubt","accepted","operator_review",
    ):
        _deny()
    if mail_state=="held" and original_state in (
        "scheduled","waiting_approval","paused",
    ):
        return "held"
    # No provider receipt, no resend. A sending+held result specifically
    # crosses the non-atomic scheduler/SMTP DB crash window.
    if mail_state=="in_doubt" or mail_state=="operator_review":
        return "quarantined"
    if mail_state=="held" and original_state in ("sending","failed","cancelled"):
        return "quarantined"
    if mail_state=="accepted":
        # Durable original server acceptance only; NOT an assertion that
        # the user's inbox or provider ultimately delivered the message.
        return (
            "acknowledged_read_only"
            if original_state=="completed" else "quarantined"
        )
    # A completed row without a durable source-matched transport receipt
    # must not be presented as sent, failed or re-armable.
    _deny()


def review_original_scheduled_mail_cross_wal_by_host(
    *,scheduler:SchedulerEngine|OriginalReadOnlyWorkingSchedulerV10,
    journal:DurableSMTPHandoffJournalV10,
    original_scheduler_snapshot:Path,
    expected_original_scheduler_sha256:str,
    expected_original_manifest_sha256:str,
    expected_original_replay_sha256:str,
    expected_original_generation_sha256:str,
    verified_original_grants:Mapping[str,OriginalScheduledSMTPSourceGrantV10],
    independent_review_hmac_key:bytes,
    explicit_development_opt_in:bool=False,
)->OriginalCrossWalMailReview:
    """One bounded, fail-closed cross-DB review. NEVER mutate or send mail."""
    if (
        explicit_development_opt_in is not True
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or type(scheduler) not in (
            SchedulerEngine,OriginalReadOnlyWorkingSchedulerV10,
        )
        or not isinstance(journal,DurableSMTPHandoffJournalV10)
        or (
            type(scheduler) is SchedulerEngine
            and (scheduler.mail_client is not None
                or (scheduler._thread is not None
                    and scheduler._thread.is_alive()))
        )
        or not isinstance(original_scheduler_snapshot,Path)
        or not isinstance(verified_original_grants,dict)
        or not 1<=len(verified_original_grants)<=_MAX
        or type(independent_review_hmac_key) is not bytes
        or len(independent_review_hmac_key)<32
        or len(independent_review_hmac_key)>128
        or any(type(value) is not str or _SHA.fullmatch(value) is None for value in (
            expected_original_scheduler_sha256,
            expected_original_manifest_sha256,
            expected_original_replay_sha256,
            expected_original_generation_sha256,
        ))
    ):
        _deny()
    try:
        work=(Path(scheduler.settings.db_path)
              if type(scheduler) is SchedulerEngine else scheduler.path)
        _private_file(work)
        _frozen_v3_source_file(original_scheduler_snapshot)
        if work==original_scheduler_snapshot or work.samefile(original_scheduler_snapshot):
            _deny()
        if journal.path==work or journal.path==original_scheduler_snapshot:
            _deny()
        frozen_bytes=original_scheduler_snapshot.read_bytes()
        if not hmac.compare_digest(
            hashlib.sha256(frozen_bytes).hexdigest(),
            expected_original_scheduler_sha256,
        ):
            _deny()
        if not isinstance(journal.root,Path) or journal.root.is_symlink():
            _deny()
        # The original HMAC journal is authoritative for irreversible
        # attempts. Audit the full chain, not individual rows only.
        first=journal.audit_all(
            expected_source_manifest_sha256=expected_original_manifest_sha256,
        )
        if first["operation_count"]<len(verified_original_grants):
            _deny()
        original_seen=set()
        actual_states={}
        for job_id,grant in sorted(verified_original_grants.items()):
            if (
                type(job_id) is not str
                or not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
                or grant.original_job_id!=job_id
                or grant.original_manifest_sha256!=expected_original_manifest_sha256
                or grant.original_replay_sha256!=expected_original_replay_sha256
                or grant.original_generation_sha256!=expected_original_generation_sha256
            ):
                _deny()
            # This exact native source provenance is reconstructed afresh.
            source=grant_from_source_pinned_original_job(
                scheduler_snapshot=original_scheduler_snapshot,
                expected_original_scheduler_sha256=expected_original_scheduler_sha256,
                original_job_id=job_id,
                original_manifest_sha256=expected_original_manifest_sha256,
                original_replay_sha256=expected_original_replay_sha256,
                original_generation_sha256=expected_original_generation_sha256,
            )
            if source!=grant:
                _deny()
            original_seen.add(job_id)
        with scheduler._lock,scheduler._connect(read_only=True) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                _deny()
            all_original=list(db.execute(
                "SELECT id,owner_id,action_type,status,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' ORDER BY id"
            ))
            if len(all_original)>_MAX:
                _deny()
            for row in all_original:
                if row["id"] in original_seen:
                    # No changed original owner or message payload after
                    # the original owner's signed scheduled-mail consent.
                    grant=verified_original_grants[row["id"]]
                    if (
                        row["owner_id"]!=grant.original_owner_id
                        or not isinstance(row["payload_json"],str)
                        or not hmac.compare_digest(
                            hashlib.sha256(json.dumps(
                                json.loads(row["payload_json"]),sort_keys=True,
                            ).encode("utf-8")).hexdigest(),
                            grant.original_approved_payload_sha256,
                        )
                    ):
                        _deny()
                    actual_states[row["id"]]=row["status"]
            if set(actual_states)!=original_seen:
                _deny()
        counts={kind:0 for kind in _NO_AUTOMATIC}
        private_items=[]
        ordered_states=[]
        for job_id in sorted(original_seen):
            # lookup_original() creates NO claims, no ticket and no worker.
            receipt=journal.lookup_original(original_job_id=job_id)
            grant=verified_original_grants[job_id]
            # In ALL states (including in_doubt and accepted), verify the
            # exact original composer/payload/generation, not merely the
            # signed manifest. No public HMAC key or claim token is emitted.
            with journal._connect() as wal:
                salt=wal.execute(
                    "SELECT salt FROM journal_meta WHERE id=1"
                ).fetchone()["salt"]
                op=journal._hash(
                    salt,"original-v9-scheduled-job",job_id
                )
                binding=wal.execute(
                    "SELECT composer_hash,approved_payload_sha,"
                    "active_generation,source_manifest,original_replay_sha,"
                    "state,attempt_count FROM smtp_handoffs WHERE op_hash=?",
                    (op,),
                ).fetchone()
            if (
                receipt is None or binding is None
                or binding["composer_hash"]!=journal._hash(
                    salt,"composer-idempotency",
                    grant.original_composer_idempotency_key,
                )
                or binding["approved_payload_sha"]!=
                    grant.original_approved_payload_sha256
                or binding["active_generation"]!=
                    expected_original_generation_sha256
                or binding["source_manifest"]!=expected_original_manifest_sha256
                or binding["original_replay_sha"]!=expected_original_replay_sha256
                or binding["state"]!=receipt.state
                or binding["attempt_count"]!=receipt.attempt_count
                or receipt.source_manifest_sha256!=expected_original_manifest_sha256
                or receipt.scheduled_replay_evidence_sha256
                    !=expected_original_replay_sha256
                or receipt.attempt_count not in (0,1)
                or (receipt.state=="held" and receipt.attempt_count!=0)
                or (receipt.state in ("in_doubt","accepted","operator_review")
                    and receipt.attempt_count not in (0,1))
            ):
                _deny()
            state=_status(actual_states[job_id],receipt.state)
            counts[state]+=1
            ordered_states.append(state)
            # HMAC only; never export original job ID or PII.
            private_items.append((
                job_id,actual_states[job_id],receipt.state,
                receipt.operation_fingerprint,receipt.event_count,
            ))
        final=journal.audit_all(
            expected_source_manifest_sha256=expected_original_manifest_sha256,
        )
        if first!=final or hashlib.sha256(
            original_scheduler_snapshot.read_bytes()
        ).hexdigest()!=expected_original_scheduler_sha256:
            _deny()
        # Frozen scheduler database read integrity; preproduction invokes
        # this only under the external original host's exclusive lease.
        with scheduler._lock,scheduler._connect(read_only=True) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                _deny()
            current=list(db.execute(
                "SELECT id,owner_id,action_type,status,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' ORDER BY id"
            ))
        # Defend against a scheduler writer racing between independent
        # journal and private source reads, including new foreign jobs,
        # owner-transfer and payload mutation with unchanged status.
        if len(current)!=len(all_original) or any(
            tuple(after)!=tuple(before)
            for before,after in zip(all_original,current)
        ):
            _deny()
        report=json.dumps([
            _KIND,expected_original_manifest_sha256,
            expected_original_generation_sha256,
            private_items,first["journal_event_chain_sha256"],
        ],separators=(",",":"),sort_keys=True).encode("utf-8")
        digest=hmac.new(
            independent_review_hmac_key,report,hashlib.sha256,
        ).hexdigest()
        return OriginalCrossWalMailReview(
            kind=_KIND,
            original_grants_reviewed=len(original_seen),
            held_without_transport=counts["held"],
            ambiguous_manual_quarantine=counts["quarantined"],
            acknowledged_read_only=counts["acknowledged_read_only"],
            unspecified_original_mail_retained=len(all_original)-len(original_seen),
            journal_event_chain_sha256=first["journal_event_chain_sha256"],
            private_recovery_hmac_sha256=digest,
            ordered_recovery_states=tuple(ordered_states),
        )
    except BaseException:
        _deny()


__all__=(
    "OriginalV10CrossWalMailReviewDenied",
    "OriginalCrossWalMailReview",
    "OriginalReadOnlyWorkingSchedulerV10",
    "review_original_scheduled_mail_cross_wal_by_host",
)

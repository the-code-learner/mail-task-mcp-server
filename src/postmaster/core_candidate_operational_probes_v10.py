"""Independent offline host snapshots of ORIGINAL scheduler and tracking state.

Only immutable, separately WAL-backed-up SQLite COPIES are accepted. None of
the SchedulerEngine, ScheduledEmailService, EmailAnalyticsStore, LinkTrackingStore
or GenericTrackedLinkStore constructors can be called here: they may migrate,
seed, spawn workers, register callbacks, initialize SMTP, or mutate state.

These are semantic integrity probes of the actual v9-compatible schemas, not
claims that a live scheduler is fenced or that real SMTP/HTTP/network side
effects have been prevented. A separate verified host runtime fence remains
mandatory before Core promotion. No v9 data or production volume is touched.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Iterator
from urllib.parse import quote

from .core_candidate_file_store_probe_v10 import (
    FrozenFileStoreDenied, _hash_inode, _path,
)
from .core_candidate_health_v10 import HostServiceEvidenceV10

MAX_DB_BYTES = 512 * 1024 * 1024
MAX_ROWS = 150_000
_SCHEDULER_TABLES = frozenset({
    "owners","projects","execution_profiles","jobs","job_history",
})
_TRACKING_TABLES = frozenset({
    "tracking_campaigns","tracking_deliveries","tracking_opens",
    "tracking_links","tracking_clicks","generic_tracking_links",
    "generic_tracking_clicks",
})
_SCHEDULER_COLUMNS = {
    "owners": {"id","display_name"},
    "projects": {"id","owner_id","active"},
    "execution_profiles": {"id","owner_id","project_id","enabled"},
    "jobs": {"id","owner_id","project_id","action_type","status","approval_mode",
             "schedule_type","payload_json","next_run_utc","timezone",
             "scheduled_for_utc","completed_at_utc"},
    "job_history": {"id","job_id","event_type","result_json"},
}
_TRACKING_COLUMNS = {
    "tracking_campaigns": {"id","account_id"},
    "tracking_deliveries": {"id","campaign_id","account_id","recipient",
                            "tracking_token","amp_token","open_count",
                            "first_open_at","last_open_at"},
    "tracking_opens": {"id","delivery_id","campaign_id","account_id","recipient","opened_at"},
    "tracking_links": {"id","link_id","campaign_id","delivery_id",
                       "account_id","recipient","tracking_token","normalized_url"},
    "tracking_clicks": {"id","link_occurrence_id","link_id","delivery_id",
                        "campaign_id","account_id","recipient"},
    "generic_tracking_links": {"id","owner_id","project_id","status","tracking_token",
                               "target_type","stored_file_id","stored_file_sha256"},
    "generic_tracking_clicks": {"id","tracked_link_id"},
}
_STATUSES=frozenset({
    "scheduled","waiting_approval","paused","completed","failed",
    "sending","cancelled",
})
_SCHEDULED_MAIL="scheduled_email_send"


class FrozenOperationalStateDenied(RuntimeError):
    """Untrusted, incomplete, unquiesced or incompatible offline state."""


@dataclass(frozen=True)
class FrozenOperationalReceiptV10:
    service: str
    record_counts: tuple[tuple[str,int], ...]
    database_sha256: str
    evidence_sha256: str
    synthetic_offline_only: bool = True

    def as_host_tracking_evidence(self) -> HostServiceEvidenceV10:
        if self.service!="tracking":
            raise FrozenOperationalStateDenied("not a tracking receipt")
        return HostServiceEvidenceV10("tracking","read_only",self.evidence_sha256)

    def as_scheduler_data_digest(self) -> str:
        """A fenced scheduler requires an ADDITIONAL real runtime host fence.

        Returning the data digest alone must not qualify as a FENCED
        host-service evidence: no method here claims scheduler is stopped.
        """
        if self.service!="scheduler":
            raise FrozenOperationalStateDenied("not a scheduler receipt")
        return self.evidence_sha256


def _validate_time(value: object, *, required: bool=True) -> None:
    if value is None and not required:
        return
    if type(value) is not str or not value:
        raise FrozenOperationalStateDenied("original scheduled email timestamp missing")
    try:
        dt=datetime.fromisoformat(value.replace("Z","+00:00"))
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError("naive datetime")
    except (ValueError,TypeError,OverflowError) as exc:
        raise FrozenOperationalStateDenied("invalid offset-aware scheduled email timestamp") from exc


@contextmanager
def _frozen_database(
    path: Path, *, required: frozenset[str], columns: dict[str,set[str]],
    max_db_bytes: int, max_rows: int,
) -> Iterator[tuple[sqlite3.Connection,dict[str,int],str]]:
    if (type(max_db_bytes) is not int or not 1<=max_db_bytes<=2**40
        or type(max_rows) is not int or not 1<=max_rows<=2_000_000):
        raise FrozenOperationalStateDenied("invalid independent host resource budget")
    try:
        path=_path(path,directory=False)
        if any(path.with_name(path.name+suffix).exists() for suffix in ("-wal","-shm","-journal")):
            raise FrozenOperationalStateDenied("snapshot has uncheckpointed SQLite sidecars")
        before,physical=_hash_inode(path,max_bytes=max_db_bytes)
        # immutable=1 prevents SQLite from attempting lock creation or WAL
        # replay on this offline artifact; the original WAL-aware backup must
        # have completed before this audit ever runs.
        uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise FrozenOperationalStateDenied("original SQLite integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise FrozenOperationalStateDenied("original relational integrity broken")
            existing={
                str(row[0]) for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if not required<=existing:
                raise FrozenOperationalStateDenied("original versioned tables missing or adapter required")
            counts={}
            grand_total=0
            for table in sorted(required):
                found={str(r[1]) for r in db.execute("PRAGMA table_info("+table+")")}
                if not columns[table]<=found:
                    raise FrozenOperationalStateDenied("original table fields missing; migration adapter required")
                count=int(db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0])
                grand_total+=count
                if grand_total>max_rows:
                    raise FrozenOperationalStateDenied("original event/job audit record budget exceeded")
                counts[table]=count
            yield db,counts,before
        after,_=_hash_inode(path,max_bytes=max_db_bytes)
        if after!=before:
            raise FrozenOperationalStateDenied("original frozen database changed during check")
        if any(path.with_name(path.name+suffix).exists() for suffix in ("-wal","-shm","-journal")):
            raise FrozenOperationalStateDenied("original frozen database became mutable")
    except FrozenFileStoreDenied as exc:
        raise FrozenOperationalStateDenied("offline SQLite snapshot path or inode unsafe") from exc
    except (sqlite3.DatabaseError,sqlite3.OperationalError,OSError) as exc:
        raise FrozenOperationalStateDenied("offline SQLite read-only audit failed") from exc


def _finish(service: str, counts: dict[str,int], snapshot: str) -> FrozenOperationalReceiptV10:
    payload=json.dumps({
        "domain":"postmaster.v10.frozen-original-operational-data.v1",
        "service":service,"database_sha256":snapshot,
        "record_counts":sorted(counts.items()),
    },sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return FrozenOperationalReceiptV10(
        service=service,
        record_counts=tuple(sorted(counts.items())),
        database_sha256=snapshot,
        evidence_sha256=hashlib.sha256(payload).hexdigest(),
    )


def audit_original_frozen_scheduler_v10(
    *, database:Path, max_db_bytes:int=MAX_DB_BYTES,max_rows:int=MAX_ROWS,
) -> FrozenOperationalReceiptV10:
    """Prove original v9/v10 scheduler rows and no at-risk SMTP handoff replay.

    This never starts a scheduler/mail worker. In-doubt 'sending', historical
    claims requeued as 'scheduled' or duplicate idempotency keys deny.
    """
    with _frozen_database(
        database,required=_SCHEDULER_TABLES,columns=_SCHEDULER_COLUMNS,
        max_db_bytes=max_db_bytes,max_rows=max_rows,
    ) as (db,counts,digest):
        orphan_jobs=db.execute("""
            SELECT 1 FROM jobs j
            LEFT JOIN owners o ON o.id=j.owner_id
            LEFT JOIN projects p ON p.id=j.project_id
            WHERE o.id IS NULL OR p.id IS NULL
              OR p.owner_id!=j.owner_id LIMIT 1
        """).fetchone()
        if orphan_jobs:
            raise FrozenOperationalStateDenied("scheduler owner/project boundary inconsistent")
        profile_conflict=db.execute("""
            SELECT 1 FROM jobs j
            JOIN execution_profiles e ON e.id=j.execution_profile_id
            WHERE e.owner_id!=j.owner_id OR e.project_id!=j.project_id LIMIT 1
        """).fetchone()
        if profile_conflict:
            raise FrozenOperationalStateDenied("scheduler execution profile crosses project boundary")
        claims={
            str(row[0]) for row in db.execute(
                "SELECT DISTINCT job_id FROM job_history WHERE event_type='email_send_claimed'"
            )
        }
        seen_keys=set()
        for row in db.execute("""
            SELECT id,action_type,status,approval_mode,schedule_type,
                   next_run_utc,payload_json FROM jobs
        """):
            job_id,action,status,approval,schedule,due,payload_json=row
            if (type(job_id) is not str or not job_id
                or type(action) is not str or not action
                or status not in _STATUSES):
                raise FrozenOperationalStateDenied("unknown original job state or identity")
            if action!=_SCHEDULED_MAIL:
                # Non-email reminders and legacy tasks stay passive.
                continue
            if status=="sending":
                raise FrozenOperationalStateDenied("in-doubt SMTP send must not be replayed")
            if status in {"scheduled","paused","waiting_approval"} and job_id in claims:
                raise FrozenOperationalStateDenied("claimed SMTP job must not be requeued")
            try:
                payload=json.loads(payload_json)
            except (TypeError,ValueError) as exc:
                raise FrozenOperationalStateDenied("scheduled email payload is corrupt") from exc
            if type(payload) is not dict:
                raise FrozenOperationalStateDenied("scheduled email payload is not an object")
            key=payload.get("idempotency_key")
            if type(key) is not str or not key or key in seen_keys:
                raise FrozenOperationalStateDenied("duplicate or missing SMTP idempotency key")
            seen_keys.add(key)
            if status=="scheduled":
                msg=payload.get("message")
                if (
                    approval!="automatic" or schedule!="once"
                    or payload.get("authorization")!="explicit_schedule"
                    or type(payload.get("account_id")) is not str
                    or not payload["account_id"]
                    or type(payload.get("sender_address")) is not str
                    or not payload["sender_address"]
                    or not isinstance(msg,dict) or not isinstance(msg.get("to"),list)
                    or not msg["to"] or not all(type(a) is str and a for a in msg["to"])
                    or not msg.get("subject")
                    or not any(msg.get(key) for key in ("body","body_html","body_amp"))
                    or msg.get("attachments")
                ):
                    raise FrozenOperationalStateDenied("pending scheduled mail has lost original approval")
                _validate_time(due)
                _validate_time(payload.get("send_at"))
                if datetime.fromisoformat(due.replace("Z","+00:00")) != datetime.fromisoformat(
                    payload["send_at"].replace("Z","+00:00")
                ):
                    raise FrozenOperationalStateDenied("pending scheduled mail due time changed")
        return _finish("scheduler",counts,digest)


def audit_original_frozen_tracking_v10(
    *, database:Path, max_db_bytes:int=MAX_DB_BYTES,max_rows:int=MAX_ROWS,
) -> FrozenOperationalReceiptV10:
    """Prove a complete v9.8.3+ tracking DB and its cross-record identity rules.

    Zero events is valid only when the original schema is completely present.
    Analytics keys are intentionally NOT opened or copied into the receipt.
    """
    with _frozen_database(
        database,required=_TRACKING_TABLES,columns=_TRACKING_COLUMNS,
        max_db_bytes=max_db_bytes,max_rows=max_rows,
    ) as (db,counts,digest):
        campaign_scope=db.execute("""
            SELECT 1 FROM tracking_deliveries d
            LEFT JOIN tracking_campaigns c ON c.id=d.campaign_id
            WHERE c.id IS NULL OR c.account_id!=d.account_id LIMIT 1
        """).fetchone()
        if campaign_scope:
            raise FrozenOperationalStateDenied("tracking delivery crosses campaign/account")
        opens=db.execute("""
            SELECT 1 FROM tracking_opens o
            LEFT JOIN tracking_deliveries d ON d.id=o.delivery_id
            WHERE d.id IS NULL OR o.campaign_id!=d.campaign_id
               OR o.account_id!=d.account_id
               OR o.recipient!=d.recipient COLLATE NOCASE LIMIT 1
        """).fetchone()
        if opens:
            raise FrozenOperationalStateDenied("tracking open identity mismatched its delivery")
        aggregate=db.execute("""
            SELECT 1 FROM tracking_deliveries d WHERE
               d.open_count!=(SELECT COUNT(*) FROM tracking_opens o
                               WHERE o.delivery_id=d.id)
            LIMIT 1
        """).fetchone()
        if aggregate:
            raise FrozenOperationalStateDenied("tracking open aggregate has lost event history")
        link_scope=db.execute("""
            SELECT 1 FROM tracking_links l
            LEFT JOIN tracking_deliveries d ON d.id=l.delivery_id
            WHERE d.id IS NULL OR l.campaign_id!=d.campaign_id
               OR l.account_id!=d.account_id
               OR l.recipient!=d.recipient COLLATE NOCASE LIMIT 1
        """).fetchone()
        if link_scope:
            raise FrozenOperationalStateDenied("tracked link outside original recipient/campaign")
        click_scope=db.execute("""
            SELECT 1 FROM tracking_clicks c
            LEFT JOIN tracking_links l ON l.id=c.link_occurrence_id
            WHERE l.id IS NULL OR c.link_id!=l.link_id
               OR c.delivery_id!=l.delivery_id
               OR c.campaign_id!=l.campaign_id
               OR c.account_id!=l.account_id
               OR c.recipient!=l.recipient COLLATE NOCASE LIMIT 1
        """).fetchone()
        if click_scope:
            raise FrozenOperationalStateDenied("tracking click outside original link delivery")
        generic_scope=db.execute("""
            SELECT 1 FROM generic_tracking_clicks c
            LEFT JOIN generic_tracking_links l ON l.id=c.tracked_link_id
            WHERE l.id IS NULL LIMIT 1
        """).fetchone()
        if generic_scope:
            raise FrozenOperationalStateDenied("generic tracking click orphaned")
        token_collision=db.execute("""
            SELECT 1 FROM tracking_links l
            JOIN generic_tracking_links g ON g.tracking_token=l.tracking_token
            LIMIT 1
        """).fetchone()
        if token_collision:
            raise FrozenOperationalStateDenied("ambiguous original tracking callback token")
        invalid_generic=db.execute("""
            SELECT 1 FROM generic_tracking_links
            WHERE (target_type NOT IN ('url','stored_file'))
               OR (target_type='stored_file'
                   AND (stored_file_id IS NULL OR stored_file_sha256=''))
            LIMIT 1
        """).fetchone()
        if invalid_generic:
            raise FrozenOperationalStateDenied("invalid original generic/file tracking target")
        return _finish("tracking",counts,digest)


__all__=[
    "FrozenOperationalStateDenied","FrozenOperationalReceiptV10",
    "audit_original_frozen_scheduler_v10","audit_original_frozen_tracking_v10",
]

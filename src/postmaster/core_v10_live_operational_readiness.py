"""Read-only, source-pinned, ACTUAL Postmaster Scheduler/Tracking/Mail admission.

The FIRST-PARTY v9-compatible SchedulerEngine, ScheduledEmailService,
EmailAnalyticsStore, LinkTrackingStore, GenericTrackedLinkStoreV983 and
MailAccountStore are real, already constructed, disposable in-process objects.
This audit NEVER calls service constructors, start(), process_once(),
record_open(), record_click(), send_email(), SMTP, IMAP, HTTP, or any broker
write. It independently verifies the same host-pinned original frozen v9
source databases and private key bytes against WAL-consistent online backups
of the actual running candidate services.

Even a successful receipt is *not proof of SMTP/IMAP/network sandboxing*.
No kernel confinement, independent signed OCI process identity, production
credentials or actual externally delivered email is established here.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime,timezone
import hashlib
import hmac
from pathlib import Path
import sqlite3
import tempfile
from typing import Mapping
from urllib.parse import quote

from .account_store import MailAccountStore
from .core_candidate_copy_parity_v10 import (
    _check_frozen, _compare_one, FrozenMigrationParityDenied,
)
from .core_candidate_file_store_probe_v10 import _path, FrozenFileStoreDenied
from .core_candidate_mail_identity_parity_v10 import (
    _private_bytes, _mail_database, _pending_mail_accounts,
    FrozenMailIdentityParityDenied,
)
from .core_candidate_operational_probes_v10 import (
    audit_original_frozen_scheduler_v10,
    audit_original_frozen_tracking_v10,
    FrozenOperationalStateDenied,
)
from .email_analytics import EmailAnalyticsStore
from .generic_tracking_v983 import GenericTrackedLinkStoreV983
from .link_tracking import LinkTrackingStore
from .scheduled_email_v98919 import ScheduledEmailService
from .scheduler_engine import SchedulerEngine
from .delivery_reliability import ReliabilityStore
from .core_candidate_reliability_probe_v10 import (
    audit_original_frozen_reliability_v10,
)
from .core_v10_tracking_hmac_restart_v10 import (
    TrackingHmacRestartContinuityDenied,
    validate_original_tracking_hmac_v10,
)

_NAMES=("scheduler","tracking","mail_accounts")
_KEY_NAMES=("tracking","mail_accounts")
_MAX_ROWS=150000
_MAX_BYTES=512*1024*1024


class CoreV10OperationalReadinessDenied(RuntimeError):
    """Original operation, source pin, or active execution fence diverged."""


@dataclass(frozen=True)
class CoreV10OperationalReadinessReceipt:
    """Three real inspected stateful services, but *zero* mail/network sends."""
    verified_services: int
    original_scheduler_jobs: int
    original_tracking_deliveries: int
    original_mail_accounts: int
    original_pending_smtp_send_bindings: int
    verified_mail_credential_tokens: int
    exact_original_crypto_keys: bool
    read_only_scheduler_registry: bool
    tracking_http_callbacks_not_exercised: bool
    smtp_or_imap_connections_attempted: bool = False
    production_ready: bool = False
    source_pinned_offline_only: bool = True
    trusted_evidence_sha256: str = ""
    real_delivery_reliability_verified: bool = False
    original_active_recipient_suppressions: int = 0
    original_suppression_history_events: int = 0
    original_sent_attempt_rows: int = 0


def _safe_temp_path(path:Path, *,directory:bool=False)->Path:
    if not isinstance(path,Path) or not path.is_absolute():
        raise CoreV10OperationalReadinessDenied("absolute disposable Core path required")
    try:
        _path(path,directory=directory)
        root=Path(tempfile.gettempdir()).resolve(strict=True)
        if path==root or not path.is_relative_to(root):
            raise CoreV10OperationalReadinessDenied("source must stay in disposable test volume")
        for parent in path.parents:
            if parent==root:
                break
            if parent.is_symlink():
                raise CoreV10OperationalReadinessDenied("linked Core source ancestor")
    except (OSError,FrozenFileStoreDenied) as exc:
        raise CoreV10OperationalReadinessDenied("unsafe original operational path") from exc
    return path


def _live_sqlite_copy(source:Path,target:Path,*,max_bytes:int)->None:
    """Copy REAL WAL-aware SQLite using SQLite online backup, never the source writer.

    Source URI mode=ro; query_only eliminates SQL updates. In particular,
    do NOT use immutable=1 on live WAL because this would ignore WAL rows.
    The destination is a disposable private file in the temp directory.
    """
    _safe_temp_path(source)
    if source.stat().st_size>max_bytes:
        raise CoreV10OperationalReadinessDenied("live SQLite source too large")
    if target.exists() or target.is_symlink():
        raise CoreV10OperationalReadinessDenied("ephemeral snapshot target already exists")
    uri="file:"+quote(str(source),safe="/")+"?mode=ro"
    try:
        with closing(sqlite3.connect(uri,uri=True,timeout=4)) as live:
            live.execute("PRAGMA query_only=ON")
            live.execute("PRAGMA trusted_schema=OFF")
            with closing(sqlite3.connect(target,timeout=4)) as staged:
                live.backup(staged,pages=128,sleep=0.005)
                staged.execute("PRAGMA journal_mode=DELETE")
                staged.commit()
        target.chmod(0o600)
        _safe_temp_path(target)
        if target.stat().st_size>max_bytes:
            raise CoreV10OperationalReadinessDenied("WAL-aware copy exceeded budget")
    except (OSError,sqlite3.Error,FrozenFileStoreDenied) as exc:
        raise CoreV10OperationalReadinessDenied(
            "live original operational SQLite could not be copied read-only"
        ) from exc


class CoreV10LiveOperationalReadiness:
    """Host-gated real service graph + independently pinned v9 source state.

    The 'original' DBs and keys are frozen host-owned backup snapshots.
    They must already have been pinned by an EXTERNAL verified V3 backup
    manifest. Never use a digest self-calculated from a candidate as trust.
    """

    def __init__(
        self, *, scheduler:SchedulerEngine,
        scheduled_email:ScheduledEmailService,
        analytics:EmailAnalyticsStore,
        link_tracking:LinkTrackingStore,
        generic_tracking:GenericTrackedLinkStoreV983,
        mail_accounts:MailAccountStore,
        original_databases:Mapping[str,Path],
        expected_original_database_sha256:Mapping[str,str],
        original_keys:Mapping[str,Path],
        expected_original_key_sha256:Mapping[str,str],
        reliability:ReliabilityStore|None=None,
        max_rows:int=_MAX_ROWS,max_db_bytes:int=_MAX_BYTES,
        explicit_development_opt_in:bool=False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(scheduler,SchedulerEngine)
            or not isinstance(scheduled_email,ScheduledEmailService)
            or scheduled_email.scheduler is not scheduler
            or scheduler.mail_client is not None
            or not isinstance(analytics,EmailAnalyticsStore)
            or not isinstance(link_tracking,LinkTrackingStore)
            or link_tracking.analytics is not analytics
            or not isinstance(generic_tracking,GenericTrackedLinkStoreV983)
            or generic_tracking.analytics is not analytics
            or not isinstance(mail_accounts,MailAccountStore)
            or (
                reliability is not None and (
                    not isinstance(reliability,ReliabilityStore)
                    or Path(reliability.db_path)!=Path(analytics.db_path)
                )
            )
            or not isinstance(original_databases,Mapping)
            or set(original_databases)!=set(_NAMES)
            or not isinstance(expected_original_database_sha256,Mapping)
            or set(expected_original_database_sha256)!=set(_NAMES)
            or not isinstance(original_keys,Mapping)
            or set(original_keys)!=set(_KEY_NAMES)
            or not isinstance(expected_original_key_sha256,Mapping)
            or set(expected_original_key_sha256)!=set(_KEY_NAMES)
            or type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS
            or type(max_db_bytes) is not int or not 1<=max_db_bytes<=_MAX_BYTES
        ):
            raise CoreV10OperationalReadinessDenied(
                "real paired scheduler/tracking/mail and all independent source pins required"
            )
        self._scheduler=scheduler
        self._scheduled=scheduled_email
        self._analytics=analytics
        self._links=link_tracking
        self._generic=generic_tracking
        self._mail=mail_accounts
        self._reliability=reliability
        self._original=dict(original_databases)
        self._db_pins=dict(expected_original_database_sha256)
        self._keys=dict(original_keys)
        self._key_pins=dict(expected_original_key_sha256)
        self._max_rows=max_rows
        self._max_bytes=max_db_bytes
        self._paths={
            "scheduler":Path(scheduler.settings.db_path),
            "tracking":Path(analytics.db_path),
            "mail_accounts":Path(mail_accounts.db_path),
        }
        self._live_keys={
            "tracking":Path(analytics.key_path),
            "mail_accounts":Path(mail_accounts.key_path),
        }
        if (
            len(set(self._paths.values()))!=len(_NAMES)
            or len(set(self._original.values()))!=len(_NAMES)
            or set(self._paths.values()) & set(self._original.values())
            or len(set(self._live_keys.values()))!=len(_KEY_NAMES)
            or len(set(self._keys.values()))!=len(_KEY_NAMES)
            or set(self._live_keys.values()) & set(self._keys.values())
        ):
            raise CoreV10OperationalReadinessDenied(
                "original frozen inputs and live service stores must be isolated"
            )
        for path in (*self._paths.values(),*self._original.values(),
                     *self._live_keys.values(),*self._keys.values()):
            _safe_temp_path(path)
        # Validate source anchors at construction AND before every call.
        # All rows are reconciled on verify, never on a constructed writer.
        self._verify_sources()

    def _verify_sources(self)->dict[str,bytes]:
        raw_keys={}
        try:
            for name in _NAMES:
                _safe_temp_path(self._original[name])
                _check_frozen(
                    self._original[name],self._db_pins[name],limit=self._max_bytes,
                )
            for name in _KEY_NAMES:
                key=_private_bytes(self._keys[name],key_type=name)
                expected=self._key_pins[name]
                if (
                    type(expected) is not str or len(expected)!=64
                    or any(v not in "0123456789abcdef" for v in expected)
                    or not hmac.compare_digest(
                        hashlib.sha256(key).hexdigest(),expected,
                    )
                ):
                    raise CoreV10OperationalReadinessDenied(
                        "trusted original private mail/tracking key pin changed"
                    )
                runtime=_private_bytes(self._live_keys[name],key_type=name)
                if not hmac.compare_digest(key,runtime):
                    raise CoreV10OperationalReadinessDenied(
                        "actual live email/tracking key differs from original"
                    )
                if name=="tracking":
                    validate_original_tracking_hmac_v10(
                        key,independently_pinned_original_sha256=expected,
                    )
                raw_keys[name]=key
            # A historical v9 key with stripped boundary bytes is
            # ambiguous: original first start and a restarted instance
            # would use different HMACs. Above we require exact raw
            # restart equivalence before comparing in-memory state.
            if not hmac.compare_digest(
                bytes(self._analytics._fingerprint_key),
                raw_keys["tracking"],
            ):
                raise CoreV10OperationalReadinessDenied(
                    "actual runtime tracking HMAC key disagrees with original"
                )
            return raw_keys
        except (
            FrozenMigrationParityDenied,FrozenFileStoreDenied,
            FrozenMailIdentityParityDenied,TrackingHmacRestartContinuityDenied,
            OSError,AttributeError,TypeError,
        ) as exc:
            raise CoreV10OperationalReadinessDenied(
                "original scheduler/tracking/mail baseline unavailable"
            ) from exc

    def _workers_are_fenced(self)->None:
        # Check actual instance linkage each time; a plugin must not
        # substitute a different analytics/key/backend object post-start.
        if (
            self._scheduled.scheduler is not self._scheduler
            or self._scheduler.mail_client is not None
            or self._links.analytics is not self._analytics
            or self._generic.analytics is not self._analytics
            or Path(self._scheduler.settings.db_path)!=self._paths["scheduler"]
            or Path(self._analytics.db_path)!=self._paths["tracking"]
            or Path(self._mail.db_path)!=self._paths["mail_accounts"]
            or Path(self._analytics.key_path)!=self._live_keys["tracking"]
            or Path(self._mail.key_path)!=self._live_keys["mail_accounts"]
            or (
                self._reliability is not None
                and Path(self._reliability.db_path)!=self._paths["tracking"]
            )
        ):
            raise CoreV10OperationalReadinessDenied(
                "real original operational service binding changed"
            )
        for thread in (self._scheduler._thread,self._scheduled._thread):
            if thread is not None:
                # A stopped worker that ran earlier in this same candidate
                # is still an unsafe provenance: it may have claimed/sent
                # a message before readiness checked it. Never re-admit.
                raise CoreV10OperationalReadinessDenied(
                    "candidate scheduler or autonomous SMTP worker was started"
                )

    def verify_by_host(self)->CoreV10OperationalReadinessReceipt:
        self._workers_are_fenced()
        key_bytes=self._verify_sources()
        # Stable read-only SQLite online backups reconcile live WAL without
        # ever opening a writable connection to original v9/candidate data.
        with tempfile.TemporaryDirectory(
            prefix="postmaster-v10-operational-readonly-"
        ) as temp:
            root=Path(temp).resolve(strict=True)
            staged={name:root/(name+".db") for name in _NAMES}
            for name in _NAMES:
                _live_sqlite_copy(
                    self._paths[name],staged[name],
                    max_bytes=self._max_bytes,
                )
            try:
                scheduler=audit_original_frozen_scheduler_v10(
                    database=staged["scheduler"],
                    max_db_bytes=self._max_bytes,max_rows=self._max_rows,
                )
                tracking=audit_original_frozen_tracking_v10(
                    database=staged["tracking"],
                    max_db_bytes=self._max_bytes,max_rows=self._max_rows,
                )
                reliability_evidence=None
                if self._reliability is not None:
                    # An optional NINTH actual in-process service group:
                    # ReliabilityStore shares the analytics SQLite file.
                    # Its ORIGINAL v9 suppression, retry and reply ledger
                    # must be complete, semantically self-consistent and
                    # SOURCE-PINNED, in addition to the prior exact rows.
                    source_rel=audit_original_frozen_reliability_v10(
                        database=self._original["tracking"],
                        max_db_bytes=self._max_bytes,max_rows=self._max_rows,
                    )
                    target_rel=audit_original_frozen_reliability_v10(
                        database=staged["tracking"],
                        max_db_bytes=self._max_bytes,max_rows=self._max_rows,
                    )
                    if source_rel.record_counts!=target_rel.record_counts:
                        raise CoreV10OperationalReadinessDenied(
                            "original recipient suppression/retry ledger rows changed"
                        )
                    reliability_evidence=(source_rel,target_rel)
                accounts,defaults,tokens=_mail_database(
                    staged["mail_accounts"],key_bytes["mail_accounts"],
                    max_accounts=self._max_rows,
                )
                # Non-production startup never processes an email. Even a
                # valid originally queued message needs operator review
                # if it became due while the candidate was held passive.
                uri=("file:"+quote(str(staged["scheduler"]),safe="/")
                     +"?mode=ro&immutable=1")
                with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
                    for (due,) in db.execute(
                        "SELECT next_run_utc FROM jobs "
                        "WHERE action_type='scheduled_email_send' "
                        "AND status='scheduled'"
                    ):
                        if type(due) is not str:
                            raise CoreV10OperationalReadinessDenied(
                                "candidate pending mail due time missing"
                            )
                        try:
                            parsed=datetime.fromisoformat(due.replace("Z","+00:00"))
                            if parsed.tzinfo is None or parsed<=datetime.now(timezone.utc):
                                raise CoreV10OperationalReadinessDenied(
                                    "a previously scheduled SMTP delivery is now past due"
                                )
                        except (TypeError,ValueError,OverflowError) as exc:
                            raise CoreV10OperationalReadinessDenied(
                                "invalid pending mail time"
                            ) from exc
                pending_old=_pending_mail_accounts(
                    self._original["scheduler"],self._original["mail_accounts"],
                    limit=self._max_rows,
                )
                pending_new=_pending_mail_accounts(
                    staged["scheduler"],staged["mail_accounts"],
                    limit=self._max_rows,
                )
                if pending_old!=pending_new:
                    raise CoreV10OperationalReadinessDenied(
                        "live pending mail lost original exact sender identity"
                    )
                root_digest=hashlib.sha256(
                    b"postmaster.v10.real-operational-readonly.v1\0"
                )
                compared=0
                for name in _NAMES:
                    tables,rows,typed_digest=_compare_one(
                        store=name,
                        source=self._original[name],
                        target=staged[name],
                        max_rows=self._max_rows-compared,
                    )
                    compared+=rows
                    root_digest.update(name.encode("ascii")+bytes.fromhex(typed_digest))
                # Account decryption with the *REAL in-memory object* must
                # also succeed; merely checking correct files would miss a
                # previously constructed instance retaining a wrong key.
                uri=("file:"+quote(str(staged["mail_accounts"]),safe="/")
                     +"?mode=ro&immutable=1")
                with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
                    from cryptography.fernet import InvalidToken
                    for (imap,smtp) in db.execute(
                        "SELECT imap_password_enc,smtp_password_enc FROM mail_accounts"
                    ):
                        for ciphertext in (imap,smtp):
                            try:
                                self._mail._fernet.decrypt(ciphertext.encode("ascii"))
                            except (InvalidToken,AttributeError) as exc:
                                raise CoreV10OperationalReadinessDenied(
                                    "actual in-memory original Fernet runtime changed"
                                ) from exc
                for name in _KEY_NAMES:
                    # Only hash protected **private original key bytes into
                    # the non-secret domain root**, never print the key.
                    root_digest.update(
                        name.encode("ascii")+
                        hashlib.sha256(key_bytes[name]).digest()
                    )
                root_digest.update(bytes.fromhex(scheduler.evidence_sha256))
                root_digest.update(bytes.fromhex(tracking.evidence_sha256))
                root_digest.update(str(pending_new).encode("ascii"))
                if reliability_evidence is not None:
                    for observed in reliability_evidence:
                        root_digest.update(bytes.fromhex(observed.evidence_sha256))
                reliability_counts=(
                    dict(reliability_evidence[0].record_counts)
                    if reliability_evidence is not None else {}
                )
                snapshot=CoreV10OperationalReadinessReceipt(
                    verified_services=3+int(reliability_evidence is not None),
                    original_scheduler_jobs=dict(scheduler.record_counts)["jobs"],
                    original_tracking_deliveries=dict(tracking.record_counts)["tracking_deliveries"],
                    original_mail_accounts=accounts,
                    original_pending_smtp_send_bindings=pending_new,
                    verified_mail_credential_tokens=tokens,
                    exact_original_crypto_keys=True,
                    read_only_scheduler_registry=True,
                    tracking_http_callbacks_not_exercised=True,
                    trusted_evidence_sha256=root_digest.hexdigest(),
                    real_delivery_reliability_verified=reliability_evidence is not None,
                    original_active_recipient_suppressions=(
                        reliability_counts.get("active_recipient_suppressions",0)
                    ),
                    original_suppression_history_events=(
                        reliability_counts.get("suppression_events",0)
                    ),
                    original_sent_attempt_rows=(
                        reliability_counts.get("original_sent_attempts",0)
                    ),
                )
            except (
                FrozenOperationalStateDenied,FrozenMigrationParityDenied,
                FrozenMailIdentityParityDenied,sqlite3.Error,UnicodeError,
                TypeError,ValueError,
            ) as exc:
                raise CoreV10OperationalReadinessDenied(
                    "actual read-only scheduler/tracking/mail admission proof failed"
                ) from exc
        # A concurrent source/key mutation during multi-service online
        # snapshots is detected at the second pin check; this is still NOT
        # cross-DB atomicity or a production kernel-level writer fence.
        self._verify_sources()
        self._workers_are_fenced()
        return snapshot


__all__=[
    "CoreV10OperationalReadinessDenied",
    "CoreV10OperationalReadinessReceipt",
    "CoreV10LiveOperationalReadiness",
]

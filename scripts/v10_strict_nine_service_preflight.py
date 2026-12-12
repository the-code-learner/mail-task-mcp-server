#!/usr/bin/env python3
"""Source-pinned original v9 ReliabilityStore semantic NINTH-SERVICE preflight.

The already-pinned EIGHT persisted SQLite databases remain the same.
ReliabilityStore is a ninth ACTUAL original first-party service group
which shares the same v9 EmailAnalyticsStore/Tracking database, not a
ninth SQLite file. The extra source/target semantic audit proves original
unsubscribe/suppress/manual/DSN/send-attempt consistency before considering
the restored candidate safe even for strictly READ-ONLY development.

The complete original v3 backup manifest MUST have an independently
authenticated SHA from before staging. No v9 writer constructors, SMTP,
tracking callbacks, IMAP/network, raw addresses or private keys are opened
or logged. Successful checks CANNOT authorize a production cutover.
"""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Mapping

from postmaster.core_candidate_reliability_probe_v10 import (
    audit_original_frozen_reliability_v10,
)
from postmaster.core_candidate_operational_probes_v10 import (
    FrozenOperationalStateDenied,
)
from v10_cutover_audit import V10DataAuditDenied
from v10_original_smtp_replay_fence import (
    V10OriginalSMTPReplayDenied,audit_original_smtp_replay_fence_v10,
)
from v10_strict_eight_store_preflight import (
    V10StrictEightStoreDenied,
    audit_strict_eight_store_v10_backup,
)
from v10_strict_four_store_preflight import (
    _pinned_backup_records,_require_record,_resolve,
    V10StrictFourStoreDenied,
)


class V10StrictNineServiceDenied(V10DataAuditDenied):
    """Original recipient consent or SMTP at-most-once ledger unproven."""


def audit_strict_nine_service_v10_backup(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],
    candidate_environment:Mapping[str,bytes],
    max_rows:int=150000,max_db_bytes:int=512*1024*1024,
)->dict[str,object]:
    """Full V3 source+target EIGHT-store parity PLUS original mail reliability.

    Adds no databases. Deliberately rejects old versions missing original
    ReliabilityStore tables: they require a versioned legacy adapter, NOT
    a fabricated blank suppression list that could re-send unsubscribed mail.
    """
    if (
        not isinstance(backup,Path) or not backup.is_absolute()
        or not isinstance(stage,Path) or not stage.is_absolute()
        or type(max_rows) is not int or not 1<=max_rows<=150000
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=512*1024*1024
    ):
        raise V10StrictNineServiceDenied(
            "complete host-pinned original backup and bounded source budgets required"
        )
    try:
        # Source-pinned old FileStore, Scheduler, Analytics/Tracking,
        # encrypted Accounts, Knowledge/Skills, MailboxCache, Contacts,
        # TrackingApprovals, and actual raw Unsubscribe/SMTP/HMAC keys
        # are all mandatory BEFORE reliability semantics are considered.
        existing=audit_strict_eight_store_v10_backup(
            backup=backup,stage=stage,
            expected_manifest_sha256=expected_manifest_sha256,
            old_environment=old_environment,
            candidate_environment=candidate_environment,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        if (
            not existing["strict_eight_store_source_pinned"]
            or existing["live_cutover_authorized"]
        ):
            raise V10StrictNineServiceDenied(
                "eight original persisted state stores not independently proven"
            )
        index=_pinned_backup_records(
            backup=backup,manifest_sha256=expected_manifest_sha256,
        )
        original,staged,relative=_resolve(
            key="EMAIL_ANALYTICS_DB_PATH",
            old=old_environment,new=candidate_environment,
            backup=backup,stage=stage,
        )
        original_scheduler,staged_scheduler,scheduler_relative=_resolve(
            key="SCHEDULER_DB_PATH",
            old=old_environment,new=candidate_environment,
            backup=backup,stage=stage,
        )
        # The previous original eight-store audit already ties this exact
        # scheduler database to the trusted externally pinned v3 manifest.
        _require_record(
            index=index,relative=scheduler_relative,kind="sqlite",
        )
        source_digest=_require_record(
            index=index,relative=relative,kind="sqlite",
        )
        source=audit_original_frozen_reliability_v10(
            database=original,max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        target=audit_original_frozen_reliability_v10(
            database=staged,max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        if (
            not hmac.compare_digest(source.database_sha256,source_digest)
            or source.service!="reliability"
            or target.service!="reliability"
            or source.record_counts!=target.record_counts
        ):
            raise V10StrictNineServiceDenied(
                "source-pinned original suppression and send-attempt semantics changed"
            )
        # Reconcile the original queued scheduler SMTP job *against* its
        # independent original shared analytics ReliabilityStore ledger.
        # Neither the scheduled-job audit nor the standalone ReliabilityStore
        # audit can prove this vital cross-database never-resend condition.
        original_replay=audit_original_smtp_replay_fence_v10(
            scheduler=original_scheduler,reliability=original,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        staged_replay=audit_original_smtp_replay_fence_v10(
            scheduler=staged_scheduler,reliability=staged,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        if (
            original_replay!=staged_replay
            or original_replay.production_ready
            or original_replay.live_cutover_authorized
        ):
            raise V10StrictNineServiceDenied(
                "original queued SMTP cross-ledger source and stage differ"
            )
        # Original entire tracking SQLite typed data already compared by
        # prior eight-store. This semantic root binds BOTH SOURCE and
        # staged snapshots, plus their fixed original V3 digest.
        root=hashlib.sha256(
            b"postmaster.v10.nine-original-service-v3-reliability.v1\0"
        )
        root.update(bytes.fromhex(source.evidence_sha256))
        root.update(bytes.fromhex(target.evidence_sha256))
        root.update(bytes.fromhex(source_digest))
        root.update(bytes.fromhex(original_replay.replay_fence_evidence_sha256))
        counts=dict(source.record_counts)
        if any(type(value) is not int or value<0 for value in counts.values()):
            raise V10StrictNineServiceDenied("unbounded reliability source counters")
        return {
            **existing,
            "strict_nine_service_source_pinned":True,
            "original_active_suppressed_recipients":
                counts["active_recipient_suppressions"],
            "original_recipient_suppression_rows":
                counts["recipient_suppressions"],
            "original_unsubscribe_and_suppression_history_events":
                counts["suppression_events"],
            "original_smtp_attempt_history_rows":
                counts["delivery_attempts"],
            "original_already_sent_smtp_attempts":
                counts["original_sent_attempts"],
            "original_inbound_conversation_history_events":
                counts["conversation_events"],
            "original_reliability_semantic_sha256":root.hexdigest(),
            "strict_original_smtp_replay_fence_source_pinned":True,
            "original_smtp_replay_fence_evidence_sha256":
                original_replay.replay_fence_evidence_sha256,
            "original_pending_smtp_replay_safe_jobs":
                original_replay.pending_scheduled_mail_jobs,
            "original_pending_smtp_replay_safe_recipient_bindings":
                original_replay.pending_mail_recipient_bindings,
            "original_smtp_delivery_attempt_rows_cross_checked":
                original_replay.original_smtp_delivery_attempt_rows,
            "original_active_suppressions_cross_checked":
                original_replay.active_original_recipient_suppressions,
            "requires_real_v10_runtime_test":True,
            "requires_mail_network_isolation_and_smtp_rollback":True,
            "live_cutover_authorized":False,
        }
    except (
        V10StrictEightStoreDenied,V10StrictFourStoreDenied,
        FrozenOperationalStateDenied,V10OriginalSMTPReplayDenied,
    ) as exc:
        raise V10StrictNineServiceDenied(
            "original v9 unsubscribed/blocked recipient or SMTP attempt ledger not preserved"
        ) from exc


__all__=[
    "V10StrictNineServiceDenied",
    "audit_strict_nine_service_v10_backup",
]

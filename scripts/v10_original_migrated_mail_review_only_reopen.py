"""Reopen ONLY original source-signed owner review, NEVER SMTP after crash.

OSS preproduction, trusted Core host and immutable original v9 DATA+CODE
only. A crash may leave scheduler= sending/failed while native SMTP WAL is
held/in_doubt/accepted. No SchedulerEngine, ScheduledEmailService, provider,
egress or background worker is constructed. Only signed owner WSGI review
over an already admitted source can acknowledge *uncertain* delivery.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
from types import MappingProxyType
from typing import Any,Callable,Mapping

from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from postmaster.core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
)
from v10_original_migrated_mail_restart_audit import (
    audit_original_migrated_mail_restart,
)
from v10_original_scheduled_mail_no_send_adapter import _input
from v10_original_smtp_replay_fence import (
    audit_original_smtp_replay_fence_v10,
)


class V10OriginalMailReviewReopenDenied(RuntimeError):
    """Fixed redacted deny: do not disclose legacy account, provider or key."""


def _deny()->None:
    raise V10OriginalMailReviewReopenDenied(
        "original signed SMTP review-only restart denied; no mail replay"
    )


@dataclass(frozen=True)
class OriginalMailReviewOnlyReopenV10:
    """Trusted Core-only references for signed WSGI, NEVER expose to plugin.

    The Core may mount the existing owner WebGUI with these host references,
    but MUST NOT instantiate any scheduler, sender, provider or mail worker.
    This is not a production-ready standalone application or migration.
    """
    consent:AuthenticatedOriginalMailOwnerConsentV10
    inventory:SourcePinnedOriginalScheduledMailInventoryV10
    verification:Mapping[str,Any]
    automatic_delivery_allowed:bool=False
    actual_worker_started:bool=False
    original_smtp_sender_available:bool=False
    owner_only_uncertain_review_available:bool=True
    production_ready:bool=False
    live_cutover_authorized:bool=False


def reopen_original_migrated_mail_owner_review_only(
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
)->OriginalMailReviewOnlyReopenV10:
    """OS restart: source-backed signed owner page only, zero worker threads.

    No unique runtime directory is re-created. The previous one-use
    admission and its HMAC witness must still exist, and *all* postclaim
    journal transitions must pass independent integrity/source verification.
    Even a pristine scheduled+held result returns no automatic sender.
    """
    try:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not callable(original_owner_for_verified_identity)
            or runtime_uid!=os.geteuid()
        ):
            _deny()
        verified=audit_original_migrated_mail_restart(
            workspace=workspace,job_id=job_id,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
            candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,
            admission_host_key=admission_host_key,
            no_send_host_key=no_send_host_key,
            adoption_host_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            owner_host_hmac_key=owner_host_hmac_key,
            access_bridge=access_bridge,
            original_owner_for_verified_identity=
                original_owner_for_verified_identity,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        if (
            verified["source_pinned_full_v9_data_code_restore_verified"] is not True
            or verified["signed_original_owner_wal_integrity_verified"] is not True
            or verified["automatic_restart_or_smtp_replay_allowed"] is not False
            or verified["worker_or_smtp_transport_started"] is not False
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
        original_sha=hashlib.sha256(source.read_bytes()).hexdigest()
        journal=DurableSMTPHandoffJournalV10(
            stage/"v10-mail-core-wal-adoption"/"original-core-smtp"
        )
        consent=AuthenticatedOriginalMailOwnerConsentV10(
            journal=journal,access_bridge=access_bridge,
            original_owner_for_verified_identity=
                original_owner_for_verified_identity,
            host_hmac_key=owner_host_hmac_key,
            explicit_development_opt_in=True,initialize_mode=False,
        )
        inventory=SourcePinnedOriginalScheduledMailInventoryV10(
            authority=consent,scheduler_snapshot=source,
            expected_original_scheduler_sha256=original_sha,
            original_v3_manifest_sha256=pinned_manifest_sha256,
            original_smtp_replay_evidence_sha256=
                proof.replay_fence_evidence_sha256,
            current_generation_sha256=runtime_generation_sha256,
            explicit_development_opt_in=True,
        )
        # The second sealed journal readback is not a lease; it merely
        # ensures that the host-only owner portal sees a valid source
        # after constructing its read-only inventory.
        if (
            journal.audit_all(
                expected_source_manifest_sha256=pinned_manifest_sha256,
            )["operation_count"]!=verified["original_scheduled_mail_count"]
            or consent.audit_all(
                expected_source_manifest_sha256=pinned_manifest_sha256,
            )["host_hmac_owner_authority_checked"] is not True
        ):
            _deny()
        return OriginalMailReviewOnlyReopenV10(
            consent=consent,inventory=inventory,
            verification=MappingProxyType(dict(verified)),
        )
    except Exception:
        _deny()


__all__=[
    "V10OriginalMailReviewReopenDenied",
    "OriginalMailReviewOnlyReopenV10",
    "reopen_original_migrated_mail_owner_review_only",
]

"""Reopen ONLY original source-signed owner review, NEVER SMTP after crash.

OSS preproduction, trusted Core host and immutable original v9 DATA+CODE
only. A crash may leave scheduler= sending/failed while native SMTP WAL is
held/in_doubt/accepted. No SchedulerEngine, ScheduledEmailService, provider,
egress or background worker is constructed. Only signed owner WSGI review
over an already admitted source can acknowledge *uncertain* delivery.
"""
from __future__ import annotations

from dataclasses import dataclass,field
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
from v10_original_smtp_cross_wal_startup_review import (
    OriginalReadOnlyWorkingSchedulerV10,
    review_original_scheduled_mail_cross_wal_by_host,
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
    working_scheduler_snapshot:Path
    review_host_key:bytes=field(repr=False)
    automatic_delivery_allowed:bool=False
    actual_worker_started:bool=False
    original_smtp_sender_available:bool=False
    owner_only_uncertain_review_available:bool=True
    production_ready:bool=False
    live_cutover_authorized:bool=False

    def signed_original_cross_wal_recovery_counts(
        self,*,headers:Mapping[str,str],
    )->dict[str,Any]:
        # Preserve the existing counts-only contract for host observers.
        view=self.signed_original_cross_wal_recovery_view(headers=headers)
        return {key:value for key,value in view.items() if key!="source_owned_recovery_rows"}

    def signed_original_cross_wal_recovery_view(
        self,*,headers:Mapping[str,str],
    )->dict[str,Any]:
        """Signed owner-only host view, strictly observational post-SIGKILL recovery.

        Never instantiate SchedulerEngine or ScheduledEmailService, start a
        worker, return recipient/source identifiers to the browser, create a send ticket,
        alter the original scheduler or retry an uncertain SMTP operation.
        """
        try:
            if (
                not isinstance(headers,Mapping)
                or type(headers.get("Cf-Access-Jwt-Assertion")) is not str
                or self.actual_worker_started is not False
                or self.automatic_delivery_allowed is not False
                or self.live_cutover_authorized is not False
                or self.verification.get("automatic_restart_or_smtp_replay_allowed")
                    is not False
                or not isinstance(self.working_scheduler_snapshot,Path)
                or type(self.review_host_key) is not bytes
                or len(self.review_host_key)!=32
            ):
                _deny()
            ctx=self.consent._bridge.authenticate_headers(headers)
            if not isinstance(ctx,CoreRequestIdentity):
                _deny()
            grants=self.inventory(ctx)
            if type(grants) is not tuple or len(grants)>32:
                _deny()
            # A signed owner may see counts only for their own exact
            # original SHA-pinned V3 jobs, NEVER another tenant's jobs.
            if grants:
                selected={g.original_job_id:g for g in grants}
                if len(selected)!=len(grants):
                    _deny()
                report=review_original_scheduled_mail_cross_wal_by_host(
                    scheduler=OriginalReadOnlyWorkingSchedulerV10(
                        self.working_scheduler_snapshot,
                    ),
                    journal=self.consent.journal,
                    original_scheduler_snapshot=self.inventory.snapshot,
                    expected_original_scheduler_sha256=
                        self.inventory.expected_scheduler_sha,
                    expected_original_manifest_sha256=
                        self.inventory.original_manifest_sha,
                    expected_original_replay_sha256=
                        self.inventory.original_replay_sha,
                    expected_original_generation_sha256=self.inventory.generation,
                    verified_original_grants=selected,
                    independent_review_hmac_key=self.review_host_key,
                    explicit_development_opt_in=True,
                )
                held=report.held_without_transport
                uncertain=report.ambiguous_manual_quarantine
                accepted=report.acknowledged_read_only
                ordered=tuple(sorted(grants,key=lambda grant:grant.original_job_id))
                states=report.ordered_recovery_states
                if (type(states) is not tuple or len(states)!=len(ordered)
                    or states.count("held")!=held or states.count("quarantined")!=uncertain
                    or states.count("acknowledged_read_only")!=accepted):
                    _deny()
                rows=tuple((self.consent._digest_grant(grant),state)
                           for grant,state in zip(ordered,states))
                if (
                    not report.no_cross_sqlite_atomicity_claimed
                    or not report.no_mail_or_provider_contact
                    or report.automatic_replay_allowed
                    or held+uncertain+accepted!=len(grants)
                ):
                    _deny()
            else:
                held=uncertain=accepted=0
                rows=()
            if (
                self.consent.audit_all(
                    expected_source_manifest_sha256=
                        self.inventory.original_manifest_sha,
                )["host_hmac_owner_authority_checked"] is not True
                or self.consent._bridge.authenticate_headers(headers)!=ctx
                or self.inventory(ctx)!=grants
            ):
                _deny()
            # Never include the private HMAC digest, original job identity,
            # source URI, sender, credential or all-other-owner counters.
            return {
                "held_without_transport":held,
                "uncertain_manual_review_only":uncertain,
                "accepted_observation_only":accepted,
                "source_owned_job_count":len(grants),
                # Host-only binding to the same full source grants. The
                # HTML never renders these digests or any raw job ID.
                "source_owned_recovery_rows":rows,
                "automatic_replay_allowed":False,
                "smtp_or_mail_worker_started":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            _deny()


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
        # Derived from the operator-held independent owner key, NOT from
        # a request, guest or persisted key in the original v9 backup.
        # The actual working DB is opened only via query_only when a
        # signed owner requests recovery; no SchedulerEngine constructor.
        read_only_work=stage/"v10-migrated-mail-owner-runtime"/"original-working-scheduler.sqlite3"
        if not read_only_work.is_absolute():
            _deny()
        review_key=hmac.new(
            owner_host_hmac_key,
            b"postmaster.v10.original-crash-owner-cross-wal-view.v1",
            hashlib.sha256,
        ).digest()
        return OriginalMailReviewOnlyReopenV10(
            consent=consent,inventory=inventory,
            verification=MappingProxyType(dict(verified)),
            working_scheduler_snapshot=read_only_work,
            review_host_key=review_key,
        )
    except Exception:
        _deny()


__all__=[
    "V10OriginalMailReviewReopenDenied",
    "OriginalMailReviewOnlyReopenV10",
    "reopen_original_migrated_mail_owner_review_only",
]

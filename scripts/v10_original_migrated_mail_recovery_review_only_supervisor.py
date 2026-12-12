"""ORIGINAL signed v9 mail owner-review recovery under one REAL Linux lease.

Joins preexisting source-backed nine-service mail restart audit, original
Cloudflare Access JWT-bound Core owner, owner-only no-send WSGI, and
existing isolated loopback TLS host to the new PID-bound OS-exclusive
recovery lock. The surviving original scheduler row and SMTP FULL-WAL
state are re-audited on every TLS request. No scheduler, mail client,
SMTP transport or worker object is reconstructed here.

An in_doubt or sending+held original mail may ALREADY have been
delivered; a new Core can review and quarantine but NEVER re-send it.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hmac
import os
from pathlib import Path
import threading
from typing import Callable,Any

from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,
)
from v10_original_v9_sqlite_physical_freeze_gate import (
    OriginalV9SQLitePhysicalFreezeGateV10,
)
from v10_original_migrated_mail_recovery_os_lease import (
    OriginalCoreRecoveryOSDenied,
    OriginalCoreMailOSRecoveryLeaseV10,
    OriginalCoreMailRecoveryReadOnlyV10,
)
from v10_original_migrated_mail_review_only_reopen import (
    OriginalMailReviewOnlyReopenV10,
    reopen_original_migrated_mail_owner_review_only,
)
from v10_original_mail_owner_review_only_https import (
    OriginalV10OwnerReviewOnlyASGI,
    OriginalV10OwnerReviewOnlyLoopbackHTTPSHost,
)

_EXPECTED_STATES=(
    "scheduled_no_consent",
    "scheduled_approved_unclaimed",
    "scheduled_owner_revoked",
    "quarantine_claimed_before_smtp_wal",
    "quarantine_pretransport_failure",
    "quarantine_smtp_outcome_unknown",
    "quarantine_server_accepted_before_local_finish",
    "quarantine_operator_review",
    "server_accepted_complete",
)


class OriginalCoreRecoveryReviewOnlyDenied(PermissionError):
    """Fixed redacted no-replay refusal, never a mail credential or ID."""


def _deny()->None:
    raise OriginalCoreRecoveryReviewOnlyDenied(
        "original Core v10 source-signed owner crash review unavailable"
    )


@dataclass(frozen=True,repr=False)
class OriginalMigratedMailRecoverySourceV10:
    """Trusted Core host source provenance. NEVER an MCP/guest wire input."""
    workspace:Path
    job_id:str
    original_backup:Path
    original_v9_data_root:Path
    pinned_manifest_sha256:str
    old_environment:Path
    candidate_environment:Path
    admission_host_key:bytes
    no_send_host_key:bytes
    adoption_host_key:bytes
    runtime_generation_sha256:str
    owner_host_hmac_key:bytes
    access_bridge:CoreAccessSessionBridge
    original_owner_for_verified_identity:Callable[
        [CoreRequestIdentity],str|None,
    ]
    scheduler_relative:str="scheduler.db"
    reliability_relative:str="analytics.db"


class OriginalCoreMailRecoveryOwnerReviewOnlyV10:
    """No-sender host supervision: real source + OS lock + signed owner UI.

    Instances must be held only by the independent Core parent host.
    close() invalidates all subsequent source revalidation and releases
    the OS exclusive lock; child/fork processes may not inherit control.
    """

    def __init__(
        self,*,lease:OriginalCoreMailOSRecoveryLeaseV10,
        source:OriginalMigratedMailRecoverySourceV10,
        frozen_original_source:OriginalV9SQLitePhysicalFreezeGateV10,
        explicit_core_host_review_only:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or explicit_core_host_review_only is not True
            or not isinstance(lease,OriginalCoreMailOSRecoveryLeaseV10)
            or not isinstance(source,OriginalMigratedMailRecoverySourceV10)
            or source.workspace!=lease._workspace
            or not isinstance(frozen_original_source,OriginalV9SQLitePhysicalFreezeGateV10)
            or frozen_original_source._root!=source.original_v9_data_root
            or not isinstance(source.access_bridge,CoreAccessSessionBridge)
            or not callable(source.original_owner_for_verified_identity)
            or type(source.job_id) is not str
            or not source.job_id
            or any(
                type(value) is not bytes or len(value)!=32
                for value in (
                    source.admission_host_key,source.no_send_host_key,
                    source.adoption_host_key,source.owner_host_hmac_key,
                )
            )
            or len({
                source.admission_host_key,source.no_send_host_key,
                source.adoption_host_key,source.owner_host_hmac_key,
            })!=4
        ):
            _deny()
        lease._active()
        self._lease=lease
        self._source=source
        self._source_physical=frozen_original_source
        self._source_physical.audit_exact_original_source_without_sqlite_by_host()
        self._closed=False
        self._state_lock=threading.RLock()
        self._review_tls_host=None
        self._original_count=None
        self._original_history=None
        # The real original nine-service first read and signed SMTP
        # owner source audit occur under the *same* kernel recovery lock.
        first=self.audit_readonly()
        self._original_count=first.original_mail_count
        self._original_history=first.historical_mail_count
        try:
            original=self._source
            review=reopen_original_migrated_mail_owner_review_only(
                workspace=original.workspace,job_id=original.job_id,
                original_backup=original.original_backup,
                pinned_manifest_sha256=original.pinned_manifest_sha256,
                old_environment=original.old_environment,
                candidate_environment=original.candidate_environment,
                runtime_uid=os.geteuid(),
                admission_host_key=original.admission_host_key,
                no_send_host_key=original.no_send_host_key,
                adoption_host_key=original.adoption_host_key,
                runtime_generation_sha256=original.runtime_generation_sha256,
                owner_host_hmac_key=original.owner_host_hmac_key,
                access_bridge=original.access_bridge,
                original_owner_for_verified_identity=
                    original.original_owner_for_verified_identity,
                scheduler_relative=original.scheduler_relative,
                reliability_relative=original.reliability_relative,
            )
            self._assert_original_review(review,first)
            self._review=review
            self.audit_readonly()
        except Exception:
            _deny()

    def _active(self)->None:
        if self._closed:
            _deny()
        self._lease._active()

    @staticmethod
    def _assert_original_review(
        review:OriginalMailReviewOnlyReopenV10,
        first:OriginalCoreMailRecoveryReadOnlyV10,
    )->None:
        if (
            not isinstance(review,OriginalMailReviewOnlyReopenV10)
            or review.automatic_delivery_allowed is not False
            or review.actual_worker_started is not False
            or review.original_smtp_sender_available is not False
            or review.owner_only_uncertain_review_available is not True
            or review.production_ready is not False
            or review.live_cutover_authorized is not False
            or not isinstance(review.verification,Mapping)
        ):
            _deny()
        original=review.verification
        if (
            original.get("original_scheduled_mail_count")
                !=first.original_mail_count
            or original.get("historical_mail_count")
                !=first.historical_mail_count
            or any(
                original.get(name)!=value
                for name,value in first.classification_counts
            )
            or original.get("automatic_restart_or_smtp_replay_allowed")
                is not False
            or original.get("worker_or_smtp_transport_started") is not False
            or original.get("source_pinned_full_v9_data_code_restore_verified")
                is not True
            or original.get("signed_original_owner_wal_integrity_verified")
                is not True
        ):
            _deny()
        for forbidden in (
            "scheduler","worker","guarded_factory","provider",
            "send_email","smtp_transport",
        ):
            if hasattr(review,forbidden):
                _deny()

    def audit_readonly(self)->OriginalCoreMailRecoveryReadOnlyV10:
        """Serialize original source readback with TLS construction and close."""
        with self._state_lock:
            return self._audit_readonly_while_locked()

    def _audit_readonly_while_locked(self)->OriginalCoreMailRecoveryReadOnlyV10:
        """Always re-read true original scheduler+owner WAL, no stale token."""
        self._active()
        # The source guard uses ONLY O_RDONLY/O_NOFOLLOW, not sqlite3;
        # it detects physical file/inode/WAL churn by independent host
        # operations before and AFTER every multi-DB owner source audit.
        self._source_physical.audit_exact_original_source_without_sqlite_by_host()
        source=self._source
        report=self._lease.verify_original_mail_restart_readonly_by_host(
            job_id=source.job_id,
            original_backup=source.original_backup,
            pinned_manifest_sha256=source.pinned_manifest_sha256,
            old_environment=source.old_environment,
            candidate_environment=source.candidate_environment,
            admission_host_key=source.admission_host_key,
            no_send_host_key=source.no_send_host_key,
            adoption_host_key=source.adoption_host_key,
            runtime_generation_sha256=source.runtime_generation_sha256,
            owner_host_hmac_key=source.owner_host_hmac_key,
            access_bridge=source.access_bridge,
            original_owner_for_verified_identity=
                source.original_owner_for_verified_identity,
            scheduler_relative=source.scheduler_relative,
            reliability_relative=source.reliability_relative,
        )
        self._source_physical.audit_exact_original_source_without_sqlite_by_host()
        if (
            self._original_count is not None
            and report.original_mail_count!=self._original_count
            or self._original_history is not None
            and report.historical_mail_count!=self._original_history
        ):
            _deny()
        return report

    def host_may_serve_review_only_now(self)->bool:
        """TLS host calls this before AND after each actual JWT request."""
        try:
            report=self.audit_readonly()
            return (
                report.original_backup_restored_and_verified is True
                and report.signed_owner_journal_verified is True
                and report.mail_sender_or_worker_started is False
                and report.automatic_replay_allowed is False
                and report.live_cutover_authorized is False
            )
        except Exception:
            return False

    def make_original_owner_review_only_tls_host(
        self,*,original_public_host:str,
        csrf_host_key:bytes,
        tls_cert_file:Path,tls_key_file:Path,
        explicit_core_host_review_only:bool=False,
    )->OriginalV10OwnerReviewOnlyLoopbackHTTPSHost:
        """Exactly one managed review TLS host per kernel recovery lease."""
        with self._state_lock:
            return self._make_original_owner_review_tls_host_locked(
                original_public_host=original_public_host,
                csrf_host_key=csrf_host_key,
                tls_cert_file=tls_cert_file,tls_key_file=tls_key_file,
                explicit_core_host_review_only=explicit_core_host_review_only,
            )

    def _make_original_owner_review_tls_host_locked(
        self,*,original_public_host:str,
        csrf_host_key:bytes,
        tls_cert_file:Path,tls_key_file:Path,
        explicit_core_host_review_only:bool=False,
    )->OriginalV10OwnerReviewOnlyLoopbackHTTPSHost:
        """Construct only preexisting isolated owner HTML review TLS host.

        Caller explicitly starts and stops it while retaining THIS lease.
        The real host admission rejects production secrets, network
        interfaces other than 'lo', Docker volumes and external ports.
        """
        self._active()
        if (
            self._review_tls_host is not None
            or explicit_core_host_review_only is not True
            or type(csrf_host_key) is not bytes
            or len(csrf_host_key)!=32
            or any(hmac.compare_digest(csrf_host_key,x) for x in (
                self._source.admission_host_key,
                self._source.no_send_host_key,
                self._source.adoption_host_key,
                self._source.owner_host_hmac_key,
            ))
        ):
            _deny()
        if not self.host_may_serve_review_only_now():
            _deny()
        try:
            app=OriginalV10OwnerReviewOnlyASGI(
                review=self._review,
                access_bridge=self._source.access_bridge,
                original_public_host=original_public_host,
                csrf_host_key=csrf_host_key,
                host_revalidate=self.host_may_serve_review_only_now,
                explicit_development_opt_in=True,
            )
            host=OriginalV10OwnerReviewOnlyLoopbackHTTPSHost(
                app=app,
                tls_cert_file=tls_cert_file,
                tls_key_file=tls_key_file,
                explicit_development_opt_in=True,
            )
            self._active()
            self._review_tls_host=host
            return host
        except Exception:
            _deny()

    def close(self)->None:
        """Real TLS host MUST stop BEFORE the exclusive recovery lock releases.

        This check remains mandatory on an exception path; the parent must
        explicitly await host.stop() before closing the supervisor.
        """
        with self._state_lock:
            if self._closed:
                return
            host=self._review_tls_host
            if host is not None and any((
                host.task is not None,
                host.server is not None,
                host.sock is not None,
                host.port is not None,
            )):
                _deny()
            self._closed=True
            self._lease.release()

    def __enter__(self)->"OriginalCoreMailRecoveryOwnerReviewOnlyV10":
        self._active()
        return self

    def __exit__(self,typ,value,traceback)->None:
        self.close()


__all__=(
    "OriginalCoreRecoveryReviewOnlyDenied",
    "OriginalMigratedMailRecoverySourceV10",
    "OriginalCoreMailRecoveryOwnerReviewOnlyV10",
)

"""Original native v10 Core host-only signed package staging/reinspection.

Durably record a *publisher-verified* and host-digest-pinned WASM archive
as an INERT pending candidate in the SAME original owner-private Core broker.

The exact existing CoreSignedPackageJournal is reused without a new tenant,
secret authority, registry, permission grant, WIT service or Runner.
STAGED != installed/enabled. Only separate new, independently audited Core
kernel + resource consent/owner approval can ever activate a plugin later.

Guest WIT, MCP, WebGUI, package manifest, inherited environment and
untrusted plugin code cannot call this host-only Python service. An
operator may explicitly abandon a still-staged record; failure and
original signed bytes/audit are preserved, never deleted or replayed.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from .plugin_signed_package_journal_v10 import (
    CoreSignedPackageJournal, SignedPackageInventoryEntry,
)
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, SignedWasmPackageDenied,
)
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_signed_candidate_review import (
    NativeV10SignedCandidateReview,NativeV10SignedCandidateDenied,
)

_MAX_PENDING_CANDIDATES=64


class NativeV10SignedStagingDenied(PermissionError):
    """Refuse an unreviewed, stale, forged or enabled signed guest."""


class NativeV10SignedPackageStaging:
    """Trusted Core-only durable staging bound to exact caller and broker."""

    def __init__(
        self, *, authority:CoreAuthorityLedger,
        caller:TrustedCaller,
        reviewer:NativeV10SignedCandidateReview,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(caller,TrustedCaller)
            or not isinstance(reviewer,NativeV10SignedCandidateReview)
            or reviewer._authority is not authority
            or reviewer._caller!=caller
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
        ):
            raise NativeV10SignedStagingDenied(
                "original Core host authority and exact project actor required"
            )
        self._authority=authority
        self._caller=caller
        self._reviewer=reviewer

    def _approve(
        self, *,actor:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->None:
        if (
            not isinstance(actor,TrustedCaller)
            or actor!=self._caller
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
        ):
            raise NativeV10SignedStagingDenied(
                "separate original Core host administrator approval required"
            )

    @staticmethod
    def _journal(
        *,authority:CoreAuthorityLedger,
        verifier:CoreSignedWasmPackageVerifier,
    )->CoreSignedPackageJournal:
        if (
            not isinstance(verifier,CoreSignedWasmPackageVerifier)
            or type(verifier.trust) is not DurablePublisherTrustStore
        ):
            raise NativeV10SignedStagingDenied(
                "original durable Ed25519 publisher trust required"
            )
        return CoreSignedPackageJournal(
            authority=authority,verifier=verifier,
        )

    def _require_recoverable_original_public_trust(
        self, verifier:CoreSignedWasmPackageVerifier,
    )->None:
        """Never stage an archive whose publisher root can be lost on restore.

        Host-only preview may inspect a separately pinned public key, but
        durable staging requires the reviewed root+revocation+public
        historical archive to be included in the SAME original Core
        copy-first private snapshot as its signed package bytes.
        """
        if (
            not isinstance(verifier,CoreSignedWasmPackageVerifier)
            or type(verifier.trust) is not DurablePublisherTrustStore
        ):
            raise NativeV10SignedStagingDenied(
                "durable original Core publisher root required"
            )
        # Both paths originate in the exact original Core configuration;
        # no signed guest supplies either one.
        expected=self._authority._broker._path.parent/"publisher-trust.sqlite"
        if verifier.trust._dbpath!=expected:
            raise NativeV10SignedStagingDenied(
                "signed publisher root must be protected by original Core snapshot"
            )

    def _capacity(self)->None:
        # Keep the native boot's later read-only SHA audit bounded.
        # This is NOT a cleanup API and NEVER deletes old failed stages.
        with self._authority._broker._lock,self._authority._broker._connect() as db:
            count=db.execute(
                "SELECT COUNT(*) FROM v10_signed_packages WHERE tenant_id=?",
                (self._caller.tenant_id,),
            ).fetchone()[0]
        if type(count) is not int or count>=_MAX_PENDING_CANDIDATES:
            raise NativeV10SignedStagingDenied(
                "signed candidate ledger requires explicit host recovery"
            )

    def stage_by_host(
        self, *, package:bytes,installation_id:str,
        expected_package_sha256:str,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,
        host_authenticated:bool,
        host_is_administrator:bool,
        user_confirmed:bool,
    )->dict[str,Any]:
        """Persist only STAGED bytes + audit. NEVER activate Core authority."""
        self._approve(
            actor=actor,host_authenticated=host_authenticated,
            host_is_administrator=host_is_administrator,
            user_confirmed=user_confirmed,
        )
        self._require_recoverable_original_public_trust(verifier)
        try:
            preview=self._reviewer.inspect_by_host(
                package=package,installation_id=installation_id,
                expected_package_sha256=expected_package_sha256,
                verifier=verifier,actor=actor,
                host_authenticated=True,host_is_administrator=True,
                user_confirmed=True,
            )
            journal=self._journal(
                authority=self._authority,verifier=verifier,
            )
            self._capacity()
            record=journal.stage_by_host(
                package=package,tenant_id=self._caller.tenant_id,
                installation_id=installation_id,generation=1,
                actor=self._caller.principal_id,user_confirmed=True,
            )
            if (
                record.status!="staged"
                or record.revision!=1
                or record.package_sha256!=expected_package_sha256
                or record.generation!=1
            ):
                raise NativeV10SignedStagingDenied(
                    "signed candidate journal refused exact inert stage"
                )
        except (SignedWasmPackageDenied,NativeV10SignedCandidateDenied) as exc:
            raise NativeV10SignedStagingDenied(
                "original Core denied durable signed candidate staging"
            ) from exc
        return {
            **preview,
            "inspection_only":False,
            "durable_signed_candidate_staged":True,
            "candidate_status":"staged",
            "candidate_journal_revision":record.revision,
            "candidate_generation":record.generation,
            "signed_archive_persisted_in_original_private_core":True,
            "signed_package_must_be_reverified_before_kernel_admission":True,
            "future_activation_requires_new_operator_review":True,
            "owner_resource_permissions_granted":False,
            "rust_runner_started":False,
            "per_plugin_kernel_isolation_attested":False,
            "plugin_execution_admitted":False,
            "smtp_send_enabled":False,
        }

    def reinspect_staged_by_host(
        self, *,installation_id:str,
        expected_package_sha256:str,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,
        host_authenticated:bool,
        host_is_administrator:bool,
        user_confirmed:bool,
    )->dict[str,Any]:
        """Reverify previously stored inert bytes after native Core restart.

        Check BOTH current Ed25519 trust and the ORIGINAL publisher trust
        revision so revoke-then-retrust cannot resurrect prior review.
        No ledger state is mutated.
        """
        self._approve(
            actor=actor,host_authenticated=host_authenticated,
            host_is_administrator=host_is_administrator,
            user_confirmed=user_confirmed,
        )
        if (
            type(installation_id) is not str or not installation_id
            or type(expected_package_sha256) is not str
            or len(expected_package_sha256)!=64
        ):
            raise NativeV10SignedStagingDenied(
                "exact original host package identity required"
            )
        self._require_recoverable_original_public_trust(verifier)
        try:
            journal=self._journal(authority=self._authority,verifier=verifier)
            record,package=journal._record(
                self._caller.tenant_id,installation_id,
            )
            if (
                record.status!="staged"
                or record.package_sha256!=expected_package_sha256
                or record.generation!=1
                or record.revision!=1
                or len(package)>8*1024*1024
                or hashlib.sha256(package).hexdigest()!=record.package_sha256
            ):
                raise NativeV10SignedStagingDenied(
                    "only exact original inert signed package can be reinspected"
                )
            preview=self._reviewer.inspect_by_host(
                package=package,installation_id=installation_id,
                expected_package_sha256=expected_package_sha256,
                verifier=verifier,actor=actor,
                host_authenticated=True,host_is_administrator=True,
                user_confirmed=True,
            )
            if (
                preview["component_sha256"]!=record.artifact_sha256
                or preview["plugin_id"]!=record.plugin_id
                or preview["plugin_version"]!=record.plugin_version
                or preview["publisher_id"]!=record.publisher_id
                or preview["publisher_key_id"]!=record.publisher_key_id
            ):
                raise NativeV10SignedStagingDenied(
                    "signed candidate persistent identity changed"
                )
            verifier.trust.assert_original_revision(
                publisher_id=record.publisher_id,key_id=record.publisher_key_id,
                plugin_id=record.plugin_id,
                trust_revision=record.publisher_trust_revision,
            )
            # A signed candidate stays inert even after explicit reinspection;
            # no old Core/Runner installation or owner grant can be replayed.
            with self._authority._broker._lock,self._authority._broker._connect() as db:
                audit=db.execute(
                    """SELECT plugin_id,artifact_sha256,package_sha256,generation,event
                       FROM v10_signed_package_audit
                       WHERE tenant_id=? AND installation_id=?
                       ORDER BY id DESC LIMIT 1""",
                    (self._caller.tenant_id,installation_id),
                ).fetchone()
            if (
                audit is None
                or audit["event"]!="stage"
                or any(audit[field]!=getattr(record,field) for field in (
                    "plugin_id","artifact_sha256","package_sha256","generation"
                ))
            ):
                raise NativeV10SignedStagingDenied(
                    "original signed staging journal audit mismatch"
                )
        except (SignedWasmPackageDenied,NativeV10SignedCandidateDenied) as exc:
            raise NativeV10SignedStagingDenied(
                "original signed candidate failed current durable trust"
            ) from exc
        return {
            **preview,
            "inspection_only":True,
            "durable_signed_candidate_staged":True,
            "candidate_status":"staged",
            "candidate_generation":record.generation,
            "candidate_journal_revision":record.revision,
            "signed_package_reverified_after_restart":True,
            "signed_package_original_publisher_revision_current":True,
            "future_activation_requires_new_operator_review":True,
            "owner_resource_permissions_granted":False,
            "rust_runner_started":False,
            "plugin_execution_admitted":False,
        }

    def abandon_staged_by_host(
        self, *, installation_id:str,
        expected_package_sha256:str,expected_journal_revision:int,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->dict[str,Any]:
        """Exact CAS: mark one STAGED record FAILED; do not delete archive/audit."""
        self._approve(
            actor=actor,host_authenticated=host_authenticated,
            host_is_administrator=host_is_administrator,
            user_confirmed=user_confirmed,
        )
        if (
            type(installation_id) is not str or not installation_id
            or type(expected_package_sha256) is not str
            or len(expected_package_sha256)!=64
            or type(expected_journal_revision) is not int
            or expected_journal_revision!=1
        ):
            raise NativeV10SignedStagingDenied(
                "exact original signed staging CAS expected"
            )
        try:
            journal=self._journal(authority=self._authority,verifier=verifier)
            record=journal.current_by_host(
                tenant_id=self._caller.tenant_id,
                installation_id=installation_id,
            )
            if (
                record.status!="staged"
                or record.package_sha256!=expected_package_sha256
                or record.revision!=expected_journal_revision
            ):
                raise NativeV10SignedStagingDenied(
                    "signed candidate changed since last host review"
                )
            if not journal.fail_stage_by_host(
                staged=record,actor=self._caller.principal_id,
                user_confirmed=True,
            ):
                raise NativeV10SignedStagingDenied(
                    "signed candidate was concurrently changed"
                )
        except SignedWasmPackageDenied as exc:
            raise NativeV10SignedStagingDenied(
                "cannot abandon missing or changed signed candidate"
            ) from exc
        return {
            "candidate_status":"failed",
            "durable_signed_candidate_staged":False,
            "candidate_generation":record.generation,
            "candidate_journal_revision":record.revision+1,
            "signed_package_sha256":record.package_sha256,
            "audit_and_package_preserved":True,
            "rust_runner_started":False,
            "plugin_execution_admitted":False,
        }


__all__=[
    "NativeV10SignedPackageStaging",
    "NativeV10SignedStagingDenied",
]

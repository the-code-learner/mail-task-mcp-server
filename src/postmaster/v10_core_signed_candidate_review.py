"""Native OSS v10 Core host-only signed WIT candidate inspection.

A correctly signed package can be *inspected*, but it is NOT an install,
permission grant, namespace/cgroup admission, WIT service registration or
MCP/HTTP tool. The original Core instance and caller are bound at
construction; a candidate's own publisher/plugin manifest cannot change
identity, consent, runtime flags or tenant.

Only a separately provisioned durable Ed25519 publisher trust store can
authorize provenance. The package digest pin supplied by the host is
checked before unzipping. Canonical WIT is inspected, never compiled by
this Core. No signing private keys, dynamic Python plugins or Rust Worker
are imported or started by this module.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, SignedWasmPackageDenied,
)
from .plugin_tool_catalog_v10 import TrustedCaller, TENANT_RE

_SHA256=re.compile(r"[0-9a-f]{64}\Z")
_MAX_SIGNED_BUNDLE=8*1024*1024


class NativeV10SignedCandidateDenied(PermissionError):
    """No signed candidate can acquire Core authority through inspection."""


class NativeV10SignedCandidateReview:
    """Trusted Core-only inspection bound to its exact authenticated actor.

    This operation does not accept paths to original mail/secret volumes.
    The original Core's stage admission and UID/migration proof must be
    checked by its caller before invoking this host-only service.
    """

    def __init__(
        self, *, authority:CoreAuthorityLedger, caller:TrustedCaller,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(caller,TrustedCaller)
            or type(caller.tenant_id) is not str
            or not TENANT_RE.fullmatch(caller.tenant_id)
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
        ):
            raise NativeV10SignedCandidateDenied(
                "original authenticated Core tenant/authority required"
            )
        self._authority=authority
        self._caller=caller

    def inspect_by_host(
        self, *, package:bytes, installation_id:str,
        expected_package_sha256:str,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,
        host_authenticated:bool,
        host_is_administrator:bool,
        user_confirmed:bool,
    )->dict[str,Any]:
        """Verify exact publisher/current durable roots, never change state.

        This local Python API is deliberately NOT a published MCP tool.
        Even a successful inspection cannot become installation authority.
        """
        if (
            not isinstance(actor,TrustedCaller)
            or actor != self._caller
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
            or type(package) is not bytes
            or not 1<=len(package)<=_MAX_SIGNED_BUNDLE
            or type(installation_id) is not str
            or not installation_id
            or type(expected_package_sha256) is not str
            or _SHA256.fullmatch(expected_package_sha256) is None
            or not isinstance(verifier,CoreSignedWasmPackageVerifier)
            or type(verifier.trust) is not DurablePublisherTrustStore
        ):
            raise NativeV10SignedCandidateDenied(
                "host-only actor, durable publisher trust and pinned package required"
            )
        if hashlib.sha256(package).hexdigest()!=expected_package_sha256:
            raise NativeV10SignedCandidateDenied(
                "signed candidate digest differs from trusted host pin"
            )
        try:
            verified=verifier.verify(
                package,installation_id=installation_id,
            )
            verifier.assert_verified_current(verified)
            # Do not let an old installation use this read-only preview
            # as a hidden hot-upgrade, reenabling, or regrant API.
            with self._authority._broker._lock,self._authority._broker._connect() as db:
                occupied=db.execute(
                    """SELECT 1 FROM v10_plugin_installations
                       WHERE installation_id=? LIMIT 1""",
                    (installation_id,),
                ).fetchone()
            if occupied is not None:
                raise NativeV10SignedCandidateDenied(
                    "existing installation requires separate signed upgrade review"
                )
            # Revocations in another process must still fence the local
            # verifier snapshot at the end of read-only inspection.
            verifier.assert_verified_current(verified)
        except NativeV10SignedCandidateDenied:
            raise
        except SignedWasmPackageDenied as exc:
            raise NativeV10SignedCandidateDenied(
                "untrusted or revoked signed plugin candidate"
            ) from exc
        return {
            "inspection_only":True,
            "trusted_host_authenticated":True,
            "publisher_signature_verified":True,
            "publisher_trust_durable_and_current":True,
            "signed_package_sha256":expected_package_sha256,
            "plugin_id":verified.artifact.plugin_id,
            "plugin_version":verified.manifest.plugin_version,
            "publisher_id":verified.manifest.publisher_id,
            "publisher_key_id":verified.manifest.publisher_key_id,
            "component_sha256":verified.artifact.artifact_sha256,
            "wit_abi":verified.wit_contract.abi,
            "wit_contract_version":verified.wit_contract.contract_version,
            "wit_contract_sha256":verified.wit_contract.digest,
            "requested_capabilities":list(verified.manifest.requested_capabilities),
            "wit_import_slot_count":len(verified.wit_contract.imports),
            "typed_wasmtime_guest_compiled":False,
            "owner_resource_permissions_granted":False,
            "reviewed_core_service_bindings_approved":False,
            "rust_runner_started":False,
            "per_plugin_kernel_isolation_attested":False,
            "plugin_execution_admitted":False,
            "smtp_send_enabled":False,
        }


__all__=[
    "NativeV10SignedCandidateReview",
    "NativeV10SignedCandidateDenied",
]

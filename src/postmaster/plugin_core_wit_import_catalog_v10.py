"""Postmaster v10 host-owned, versioned WIT Core import catalog (dev-only).

The trusted Core pins a reviewed, canonical import contract to the **exact**
active tenant/installation/plugin/artifact SHA/generation. A WIT selector
resolves to an already registered Core service; it NEVER creates a permission
grant. Each actual guest callback must still pass the original persisted
actor ACL, session and user-approved selected-resource grant.

This is NOT a package signature verifier or an agent/plugin-writable
registry. Until a verified package installer exists, pinning is a trusted
in-process development API. There is no live MCP or WebGUI route.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
import threading
from typing import Final

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry, CoreServiceDefinition,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_permissions_v10 import PermissionRequest
from .plugin_tool_catalog_v10 import VerifiedArtifact, TENANT_RE

WIT_ABI: Final = "postmaster:core-services/scalar-services@0.1.0"
_CONTRACT_VERSIONS: Final = frozenset({1, 2})
_MAX_IMPORTS: Final = 16
_IDENT = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")


@dataclass(frozen=True)
class WitImportDefinition:
    """Static typed host declaration. No guest-derived capability or resource."""

    slot: int
    service: str
    operation: str
    required_capability: str
    min_value: int
    max_value: int
    max_calls: int = 1

    def __post_init__(self) -> None:
        if (
            type(self.slot) is not int or not 0 <= self.slot < _MAX_IMPORTS
            or not isinstance(self.service, str)
            or not _IDENT.fullmatch(self.service)
            or not isinstance(self.operation, str)
            or not _IDENT.fullmatch(self.operation)
            or not isinstance(self.required_capability, str)
            or self.required_capability.count(".") != 1
            or type(self.min_value) is not int
            or type(self.max_value) is not int
            or not 0 <= self.min_value <= self.max_value <= 7
            or type(self.max_calls) is not int
            or self.max_calls != 1  # fixed u32 fixture has one import/slot
        ):
            raise ValueError("invalid bounded versioned WIT import declaration")
        service, operation = self.required_capability.split(".")
        PermissionRequest(service, operation)


@dataclass(frozen=True)
class WitImportManifest:
    """Canonical, versioned contract reviewed by the trusted installer."""

    abi: str
    contract_version: int
    imports: tuple[WitImportDefinition, ...]

    def __post_init__(self) -> None:
        if (
            type(self.abi) is not str or self.abi != WIT_ABI
            or type(self.contract_version) is not int
            or self.contract_version not in _CONTRACT_VERSIONS
            or type(self.imports) is not tuple
            or not 1 <= len(self.imports) <= _MAX_IMPORTS
            or any(not isinstance(e, WitImportDefinition) for e in self.imports)
            or tuple(sorted(e.slot for e in self.imports))
                != tuple(e.slot for e in self.imports)
            or len({e.slot for e in self.imports}) != len(self.imports)
            or len({(e.service, e.operation) for e in self.imports})
                != len(self.imports)
            # v2 adds a *contiguous, small* bounded slot table, not a way
            # to grant custom WIT imports or arbitrary socket operations.
            or (self.contract_version == 2 and (
                not 3 <= len(self.imports) <= 8
                or tuple(e.slot for e in self.imports) != tuple(range(len(self.imports)))
            ))
        ):
            raise ValueError("unsupported, unordered or duplicate WIT import contract")

    @property
    def digest(self) -> str:
        # Stable, locale/platform-independent canonical JSON. Only reviewed
        # service metadata is hashed; never resource IDs or user grants.
        doc = {
            "abi": self.abi,
            "contract_version": self.contract_version,
            "imports": [
                {
                    "slot": e.slot,
                    "service": e.service,
                    "operation": e.operation,
                    "required_capability": e.required_capability,
                    "min_value": e.min_value,
                    "max_value": e.max_value,
                    "max_calls": e.max_calls,
                } for e in self.imports
            ],
        }
        wire = json.dumps(
            doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        return hashlib.sha256(wire).hexdigest()


@dataclass(frozen=True)
class PinnedWitImportContract:
    """Host-only snapshot: cannot be forged by a guest or arbitrary IPC frame."""

    tenant_id: str
    artifact: VerifiedArtifact
    generation: int
    manifest: WitImportManifest

    @property
    def digest(self) -> str:
        return self.manifest.digest


class CoreWitImportCatalog:
    """Core installation-scoped ABI registry; no user-grant creation.

    Service declarations must match a current trusted Core service with the
    exact same operation, capability and numeric bounds. An incompatible
    upgrade cannot silently inherit a stale manifest or generation.
    """

    def __init__(
        self, *, authority: CoreAuthorityLedger,
        services: CoreInvocationServiceRegistry,
    ) -> None:
        if (
            not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(services, CoreInvocationServiceRegistry)
            or services._authority is not authority
        ):
            raise TypeError("paired trusted Core authority and host-service registry required")
        self._authority = authority
        self._services = services
        self._lock = threading.RLock()
        self._pinned: dict[tuple[str, str], PinnedWitImportContract] = {}
        # Optional Ed25519 provenance for newly signed external packages;
        # prior fixed development fixtures remain deliberately unaffected.
        self._signed_origins: dict[tuple[str, str], tuple[object, object]] = {}
        # Host-only dynamic WIT review witness: revocation of a Core-approved
        # publisher/tenant/manifest immediately denies EVERY later guest WIT
        # import and final proposal, even for an already-running Rust worker.
        self._reviewed_origins: dict[tuple[str, str], tuple[object, object, object]] = {}

    def _active(self, snap: PinnedWitImportContract) -> bool:
        return self._authority.is_active_installation(
            snap.artifact, tenant_id=snap.tenant_id, generation=snap.generation,
        )

    def _check_services(self, manifest: WitImportManifest) -> None:
        registered = {
            (s.service, s.operation): s
            for s in self._services.definitions_by_host()
        }
        for item in manifest.imports:
            current = registered.get((item.service, item.operation))
            if current != CoreServiceDefinition(
                item.service, item.operation,
                item.required_capability, item.min_value, item.max_value,
            ):
                raise SurfaceDenied("WIT import not bound to exact trusted Core service")

    def pin_by_host(
        self, *, tenant_id: str, artifact: VerifiedArtifact,
        generation: int, manifest: WitImportManifest,
        verified_installer: bool,
    ) -> PinnedWitImportContract:
        """Trusted installer entry point; *not* callable via guest/MCP tools.

        verified_installer is a deliberate dev-host gate, NOT a signature
        proof. A future installer must verify package signatures and
        extracted WIT metadata *before* calling this method.
        """
        if (
            verified_installer is not True
            or not isinstance(artifact, VerifiedArtifact)
            or type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or type(generation) is not int or generation < 1
            or not isinstance(manifest, WitImportManifest)
        ):
            raise SurfaceDenied("trusted versioned WIT installer context required")
        snap = PinnedWitImportContract(tenant_id, artifact, generation, manifest)
        if not self._active(snap):
            raise SurfaceDenied("WIT contract installation disabled or replaced")
        self._check_services(manifest)
        key = (tenant_id, artifact.installation_id)
        with self._lock:
            current = self._pinned.get(key)
            if current is not None and self._active(current):
                raise SurfaceDenied("active WIT contract already pinned; retire first")
            self._pinned[key] = snap
            self._signed_origins.pop(key, None)
            self._reviewed_origins.pop(key, None)
        return snap

    def bind_signed_package_by_host(
        self, *, snapshot: PinnedWitImportContract,
        verifier: object, verified: object,
    ) -> None:
        """Attach independently checked Ed25519 provenance to THIS snapshot.

        All future assert_current()/resolve_by_host() calls then reject a
        publisher key revoked by Core even if the plugin installation remains
        in the development ledger. This is a Core-only API, never a guest RPC.
        """
        from .plugin_signed_wasm_package_v10 import (
            CoreSignedWasmPackageVerifier, VerifiedSignedWasm,
        )
        if (
            not isinstance(snapshot, PinnedWitImportContract)
            or not isinstance(verifier, CoreSignedWasmPackageVerifier)
            or not isinstance(verified, VerifiedSignedWasm)
            or snapshot.artifact != verified.artifact
            or snapshot.manifest != verified.wit_contract
        ):
            raise SurfaceDenied("invalid signed WIT contract provenance")
        verifier.assert_verified_current(verified)
        key = (snapshot.tenant_id, snapshot.artifact.installation_id)
        with self._lock:
            if self._pinned.get(key) is not snapshot:
                raise SurfaceDenied("signed package bound to expired WIT contract")
            if key in self._signed_origins:
                raise SurfaceDenied("signed plugin origin already bound")
            self._signed_origins[key] = (verifier, verified)

    def bind_reviewed_policy_by_host(
        self, *, snapshot: PinnedWitImportContract,
        policy: object, review: object, verified: object,
    ) -> None:
        """Pin original, revocable host decision alongside signed package.

        Trusted Core installer only. No plugin can promote its signed
        manifest to an approved Core service or user permission.
        """
        from .plugin_core_reviewed_wit_policy_v10 import (
            CoreReviewedSignedWitPolicy, ReviewedSignedWitContract,
        )
        from .plugin_signed_wasm_package_v10 import VerifiedSignedWasm
        if (
            not isinstance(snapshot, PinnedWitImportContract)
            or not isinstance(policy, CoreReviewedSignedWitPolicy)
            or not isinstance(review, ReviewedSignedWitContract)
            or not isinstance(verified, VerifiedSignedWasm)
            or snapshot.artifact != verified.artifact
            or snapshot.manifest != verified.wit_contract
        ):
            raise SurfaceDenied("invalid reviewed signed WIT policy binding")
        policy.assert_current_by_host(
            review,tenant_id=snapshot.tenant_id,verified=verified,
        )
        key=(snapshot.tenant_id,snapshot.artifact.installation_id)
        with self._lock:
            if (
                self._pinned.get(key) is not snapshot
                or key not in self._signed_origins
                or self._signed_origins[key][1] is not verified
                or key in self._reviewed_origins
            ):
                raise SurfaceDenied("Core WIT policy binding altered or reused")
            self._reviewed_origins[key]=(policy,review,verified)

    def current_for_host(
        self, *, tenant_id: str,
        artifact: VerifiedArtifact, generation: int,
        abi: str,
    ) -> PinnedWitImportContract:
        if (
            not isinstance(artifact, VerifiedArtifact)
            or not isinstance(tenant_id, str)
            or not TENANT_RE.fullmatch(tenant_id)
            or type(generation) is not int
            or abi != WIT_ABI
        ):
            raise SurfaceDenied("invalid WIT ABI/install identity")
        with self._lock:
            snap = self._pinned.get((tenant_id, artifact.installation_id))
            if (
                snap is None or snap.artifact != artifact
                or snap.generation != generation
                or snap.manifest.abi != abi
            ):
                raise SurfaceDenied("unrecognized or stale WIT Core import contract")
        self.assert_current(snap)
        return snap

    def assert_current(self, snap: PinnedWitImportContract) -> None:
        if not isinstance(snap, PinnedWitImportContract):
            raise SurfaceDenied("trusted WIT snapshot required")
        key = (snap.tenant_id, snap.artifact.installation_id)
        with self._lock:
            if self._pinned.get(key) is not snap:
                raise SurfaceDenied("WIT contract retired, changed or forged")
            origin = self._signed_origins.get(key)
            reviewed=self._reviewed_origins.get(key)
        if reviewed is not None:
            policy,review,verified=reviewed
            policy.assert_current_by_host(
                review,tenant_id=snap.tenant_id,verified=verified,
            )
        if origin is not None:
            verifier, verified = origin
            verifier.assert_verified_current(verified)
        if not self._active(snap):
            raise SurfaceDenied("plugin installation revoked or upgraded")
        self._check_services(snap.manifest)

    def resolve_by_host(
        self, snap: PinnedWitImportContract, slot: int,
    ) -> WitImportDefinition:
        self.assert_current(snap)
        if type(slot) is not int:
            raise SurfaceDenied("invalid WIT import selector")
        for entry in snap.manifest.imports:
            if entry.slot == slot:
                return entry
        raise SurfaceDenied("WIT import not declared for this plugin installation")

    def retire_by_host(
        self, *, tenant_id: str, artifact: VerifiedArtifact, generation: int,
    ) -> bool:
        """Retire only the exact old installation, never a later upgrade."""
        with self._lock:
            key = (tenant_id, artifact.installation_id)
            snap = self._pinned.get(key)
            if (
                snap is None or snap.artifact != artifact
                or snap.generation != generation
            ):
                return False
            del self._pinned[key]
            self._signed_origins.pop(key, None)
            self._reviewed_origins.pop(key, None)
        return True

    def pinned_count_by_host(self) -> int:
        with self._lock:
            return len(self._pinned)


def contact_fixture_manifest() -> WitImportManifest:
    """Hardcoded *development* manifest corresponding to fixed fixture WAT."""
    return WitImportManifest(WIT_ABI, 1, (
        WitImportDefinition(
            0, "contacts", "read_engagement", "contacts.list_full", 0, 5,
        ),
        WitImportDefinition(
            1, "contacts", "read_priority", "contacts.priority_view", 0, 3,
        ),
    ))


def signed_mixed_provider_read_manifest() -> WitImportManifest:
    """Second EXACT approved signed fixture: contacts + typed provider read.

    The guest's existing two-slot Component Model ABI is unchanged. The
    verified signer must explicitly request both exact capabilities;
    future/different services need their OWN reviewed ABI/manifest version.
    """
    return WitImportManifest(WIT_ABI, 1, (
        WitImportDefinition(
            0, "contacts", "read_engagement", "contacts.list_full", 0, 5,
        ),
        WitImportDefinition(
            1, "provider", "read_scalar", "provider.read_scalar", 0, 1,
        ),
    ))


def bounded_three_slot_manifest() -> WitImportManifest:
    """Reviewed v2 WIT contract for one real 3-slot signed Component Model.

    Slot 0/1 require independently approved selected Core contacts grants;
    slot 2 uses a separately approved typed provider scalar WIT grant AND
    an independent network.http.request Core grant during the actual GET.
    """
    return WitImportManifest(WIT_ABI, 2, (
        WitImportDefinition(
            0, "contacts", "read_engagement", "contacts.list_full", 0, 5,
        ),
        WitImportDefinition(
            1, "contacts", "read_priority", "contacts.priority_view", 0, 3,
        ),
        WitImportDefinition(
            2, "provider", "read_scalar", "provider.read_scalar", 0, 1,
        ),
    ))


__all__ = [
    "WIT_ABI", "WitImportDefinition", "WitImportManifest",
    "PinnedWitImportContract", "CoreWitImportCatalog",
    "contact_fixture_manifest", "signed_mixed_provider_read_manifest",
    "bounded_three_slot_manifest",
]

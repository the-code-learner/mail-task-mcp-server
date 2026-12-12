"""Read-only, host-owned signed WIT capability and Android-style grant review.

This is a dev-only Core review *model* for a future UI. A publisher signature
proves package provenance; a permission preview cannot issue, renew or copy
any user's grant. In particular, reinstall/upgrade requires approval of
EVERY selected resource, even when the capability string is unchanged.

Host-only package and selected resources are checked against the exact
registered services and approved destination policy. Agent summaries never
include resource IDs, endpoint URLs, credentials, sessions or grant tokens.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import hashlib
import json
from typing import Callable

from .plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner,CoreHttpsDestination,
)
from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog,PinnedWitImportContract,
    contact_fixture_manifest,signed_mixed_provider_read_manifest,
    bounded_three_slot_manifest,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_core_reviewed_wit_policy_v10 import (
    CoreReviewedSignedWitPolicy,ReviewedSignedWitContract,
)
from .plugin_permissions_v10 import RESOURCE_ID
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier,VerifiedSignedWasm,
)
from .plugin_tool_catalog_v10 import TrustedCaller,TENANT_RE

_REVIEW_DOMAIN=b"postmaster.v10.signed-wit.permission-review.v1\0"
_REVIEWED_MANIFESTS=(
    contact_fixture_manifest(),
    signed_mixed_provider_read_manifest(),
    bounded_three_slot_manifest(),
)


@dataclass(frozen=True,repr=False)
class SignedWitRequirement:
    """One explicit independent selected-resource grant shown to a human."""

    slot:int
    service:str
    operation:str
    capability:str
    resource_id:str = field(repr=False)
    scope:str="selected"
    visibility:str="full"
    risk:str="data_read"
    change:str="new"
    requires_reapproval:bool=True

    def human_view(self)->dict:
        return {
            "slot":self.slot,"service":self.service,
            "operation":self.operation,"capability":self.capability,
            "resource_id":self.resource_id,
            "scope":self.scope,"visibility":self.visibility,
            "risk":self.risk,"change":self.change,
            "requires_reapproval":self.requires_reapproval,
        }


@dataclass(frozen=True,repr=False)
class SignedWitPermissionReview:
    """Host-only reviewed immutable snapshot, NOT a permission or a token."""

    tenant_id:str
    principal_id:str
    plugin_id:str
    installation_id:str
    generation:int
    artifact_sha256:str
    manifest_sha256:str
    publisher_key_id:str
    review_digest:str
    requirements:tuple[SignedWitRequirement,...]=field(repr=False)
    removed_requirements:tuple[tuple[str,str,str],...]=field(repr=False)
    prior_generation:int|None=None
    _verified:VerifiedSignedWasm=field(repr=False,compare=False,default=None)
    _prior:PinnedWitImportContract|None=field(repr=False,compare=False,default=None)
    _destinations:tuple[tuple[str,CoreHttpsDestination],...]=field(
        repr=False,compare=False,default=(),
    )
    _reviewed_policy:CoreReviewedSignedWitPolicy|None=field(
        repr=False,compare=False,default=None,
    )
    _reviewed_witness:ReviewedSignedWitContract|None=field(
        repr=False,compare=False,default=None,
    )


class CoreSignedWitPermissionReviewer:
    """Preview signed install/upgrade privilege changes without granting.

    A future WebUI is responsible for binding trusted caller/session/admin
    flags to real authentication, showing human_view and separately calling
    the existing permission broker *only after* explicit user confirmation.
    """

    def __init__(
        self,*,verifier:CoreSignedWasmPackageVerifier,
        catalog:CoreWitImportCatalog,
        egress:CoreEgressPolicyPlanner,
        reviewed_policy:CoreReviewedSignedWitPolicy|None=None,
    ):
        if (
            not isinstance(verifier,CoreSignedWasmPackageVerifier)
            or not isinstance(catalog,CoreWitImportCatalog)
            or not isinstance(egress,CoreEgressPolicyPlanner)
            or catalog._authority is not egress._authority
            or catalog._services._scoped is not egress._scoped
            or (reviewed_policy is not None and (
                not isinstance(reviewed_policy,CoreReviewedSignedWitPolicy)
                or reviewed_policy._verifier is not verifier
                or reviewed_policy._catalog is not catalog
            ))
        ):
            raise TypeError("paired Core signed verifier/WIT catalog/HTTPS authority required")
        self._verifier=verifier
        self._catalog=catalog
        self._egress=egress
        self._reviewed_policy=reviewed_policy

    def _requirements(
        self,*,tenant_id:str,contract,resources:tuple[str,...],
        enforce_current_destinations:bool,
    )->tuple[tuple[int,str,str,str,str,str,str],...]:
        if (
            type(resources) is not tuple
            or len(resources)!=len(contract.imports)
            or any(type(r) is not str or not RESOURCE_ID.fullmatch(r)
                   for r in resources)
        ):
            raise SurfaceDenied("host must choose exact selected WIT resources")
        selected=[]
        for entry,resource in zip(contract.imports,resources):
            selected.append((
                entry.slot,entry.service,entry.operation,
                entry.required_capability,resource,"full","data_read",
            ))
            if entry.required_capability=="provider.read_scalar":
                if enforce_current_destinations:
                    with self._egress._lock:
                        destination=self._egress._destinations.get(
                            (tenant_id,resource),
                        )
                    if (
                        not isinstance(destination,CoreHttpsDestination)
                        or destination.method!="GET"
                    ):
                        raise SurfaceDenied(
                            "host selected provider WIT endpoint not approved for GET"
                        )
                # Independent Core HTTP grant; visibility none, even when
                # provider result is full scalar. No URL/secret is exposed.
                selected.append((
                    entry.slot,"network.http","request",
                    "network.http.request",resource,"none","external_read",
                ))
        # Dedupe same grant requirements but preserve first occurrence and
        # signature-reviewed slot order.
        seen=set()
        unique=[]
        for req in selected:
            identity=(req[3],req[4],req[5])
            if identity not in seen:
                seen.add(identity)
                unique.append(req)
        return tuple(unique)

    def preview_by_host(
        self,*,caller:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,
        verified:VerifiedSignedWasm,tenant_id:str,generation:int,
        selected_resources:tuple[str,...],
        previous:PinnedWitImportContract|None=None,
        previous_resources:tuple[str,...]|None=None,
    )->SignedWitPermissionReview:
        if (
            not isinstance(caller,TrustedCaller)
            or caller.tenant_id!=tenant_id
            or type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or type(caller.principal_id) is not str
            or not caller.principal_id
            or host_authenticated is not True
            or host_is_administrator is not True
            or type(generation) is not int
            or not 1<=generation<=1_000_000
            or not isinstance(verified,VerifiedSignedWasm)
        ):
            raise SurfaceDenied("authenticated administrator and signed host package required")
        self._verifier.assert_verified_current(verified)
        policy_witness=None
        if verified.wit_contract not in _REVIEWED_MANIFESTS:
            if self._reviewed_policy is None:
                raise SurfaceDenied(
                    "unreviewed WIT import contract cannot be previewed as grantable",
                )
            policy_witness=self._reviewed_policy.match_signed_package_by_host(
                tenant_id=tenant_id,verified=verified,
            )
        # A publisher can request a capability, but only a separate trusted
        # host service registration makes the declaration reviewable.
        self._catalog._check_services(verified.wit_contract)

        previous_keys=frozenset()
        prior_generation=None
        if previous is not None:
            if (
                not isinstance(previous,PinnedWitImportContract)
                or previous.tenant_id!=tenant_id
                or previous.artifact.plugin_id!=verified.artifact.plugin_id
                or previous.artifact.installation_id!=verified.artifact.installation_id
                or previous.generation>=generation
                or previous_resources is None
            ):
                raise SurfaceDenied("cross-tenant or stale signed upgrade comparison")
            self._catalog.assert_current(previous)
            old=self._requirements(
                tenant_id=tenant_id,contract=previous.manifest,
                resources=previous_resources,
                enforce_current_destinations=False,
            )
            previous_keys=frozenset((r[3],r[4],r[5]) for r in old)
            prior_generation=previous.generation
        elif previous_resources is not None:
            raise SurfaceDenied("prior resources require original signed installed manifest")

        desired=self._requirements(
            tenant_id=tenant_id,contract=verified.wit_contract,
            resources=selected_resources,enforce_current_destinations=True,
        )
        desired_keys=frozenset((r[3],r[4],r[5]) for r in desired)
        approved_endpoints=[]
        with self._egress._lock:
            for _,_,_,capability,resource,_,_ in desired:
                if capability=="network.http.request":
                    endpoint=self._egress._destinations.get((tenant_id,resource))
                    if (
                        not isinstance(endpoint,CoreHttpsDestination)
                        or endpoint.method!="GET"
                    ):
                        raise SurfaceDenied(
                            "approved provider HTTPS endpoint changed during review"
                        )
                    approved_endpoints.append((resource,endpoint))
        requirements=tuple(
            SignedWitRequirement(
                slot=slot,service=service,operation=operation,
                capability=capability,resource_id=resource,
                visibility=visibility,risk=risk,
                change=(
                    "retained_needs_reapproval"
                    if (capability,resource,visibility) in previous_keys
                    else "new_needs_approval"
                ),
                requires_reapproval=True,
            )
            for slot,service,operation,capability,resource,visibility,risk
            in desired
        )
        removed=tuple(sorted(previous_keys-desired_keys))
        fingerprint={
            "v":1,"tenant":tenant_id,
            "principal":caller.principal_id,
            "plugin":verified.artifact.plugin_id,
            "installation":verified.artifact.installation_id,
            "generation":generation,
            "sha":verified.artifact.artifact_sha256,
            "publisher_key":verified.manifest.publisher_key_id,
            "signed_wit":verified.wit_contract.digest,
            "old_generation":prior_generation,
            "old_manifest":(
                previous.manifest.digest if previous is not None else None
            ),
            "requested":[
                [r.capability,r.resource_id,r.visibility,r.slot]
                for r in requirements
            ],
            "removed":[list(row) for row in removed],
            # The exact destination policy is hashed, never printed in
            # agent summaries. A host/path/auth change invalidates approval.
            "approved_endpoints":[
                [resource,endpoint.origin,endpoint.path,
                 endpoint.method,endpoint.auth_mode]
                for resource,endpoint in approved_endpoints
            ],
        }
        review_digest=hashlib.sha256(
            _REVIEW_DOMAIN+json.dumps(
                fingerprint,sort_keys=True,separators=(",",":"),
                ensure_ascii=True,allow_nan=False,
            ).encode("ascii")
        ).hexdigest()
        return SignedWitPermissionReview(
            tenant_id=tenant_id,principal_id=caller.principal_id,
            plugin_id=verified.artifact.plugin_id,
            installation_id=verified.artifact.installation_id,
            generation=generation,
            artifact_sha256=verified.artifact.artifact_sha256,
            manifest_sha256=verified.wit_contract.digest,
            publisher_key_id=verified.manifest.publisher_key_id,
            review_digest=review_digest,
            requirements=requirements,removed_requirements=removed,
            prior_generation=prior_generation,_verified=verified,
            _prior=previous,
            _destinations=tuple(approved_endpoints),
            _reviewed_policy=self._reviewed_policy if policy_witness is not None else None,
            _reviewed_witness=policy_witness,
        )

    def assert_current_by_host(self,plan:SignedWitPermissionReview)->None:
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or not isinstance(plan._verified,VerifiedSignedWasm)
        ):
            raise SurfaceDenied("invalid current Core permission review")
        self._verifier.assert_verified_current(plan._verified)
        self._catalog._check_services(plan._verified.wit_contract)
        if plan._reviewed_witness is not None:
            if plan._reviewed_policy is not self._reviewed_policy or self._reviewed_policy is None:
                raise SurfaceDenied("original signed WIT policy review not valid")
            self._reviewed_policy.assert_current_by_host(
                plan._reviewed_witness,tenant_id=plan.tenant_id,
                verified=plan._verified,
            )
        if plan._prior is not None:
            self._catalog.assert_current(plan._prior)
        with self._egress._lock:
            for resource,original in plan._destinations:
                endpoint=self._egress._destinations.get((
                    plan.tenant_id,resource,
                ))
                if endpoint is not original or endpoint.method!="GET":
                    raise SurfaceDenied(
                        "approved provider endpoint changed after permission review"
                    )

    def human_view_by_host(
        self,plan:SignedWitPermissionReview,*,caller:TrustedCaller,
        host_authenticated:bool,host_is_administrator:bool,
    )->dict:
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or caller!=TrustedCaller(plan.principal_id,plan.tenant_id)
            or host_authenticated is not True
            or host_is_administrator is not True
        ):
            raise SurfaceDenied("signed WIT admin-only resource review denied")
        self.assert_current_by_host(plan)
        return {
            "tenant_id":plan.tenant_id,
            "plugin_id":plan.plugin_id,
            "installation_id":plan.installation_id,
            "generation":plan.generation,
            "publisher_key_id":plan.publisher_key_id,
            "signed_wit_sha256":plan.manifest_sha256,
            "review_digest":plan.review_digest,
            "previous_generation":plan.prior_generation,
            "requires_explicit_approval":True,
            "grants_issued":False,
            "requirements":[x.human_view() for x in plan.requirements],
            "removed":[
                {"capability":cap,"resource_id":resource,"visibility":vis}
                for cap,resource,vis in plan.removed_requirements
            ],
        }

    def agent_summary_by_host(
        self,plan:SignedWitPermissionReview,*,caller:TrustedCaller,
        may_discover:Callable[[TrustedCaller,str],bool],
    )->dict:
        """Progressive capability names only; never export resource IDs.

        A host-supplied discovery ACL must be checked separately. Seeing a
        permission requirement is NOT being approved to invoke anything.
        """
        if (
            not isinstance(plan,SignedWitPermissionReview)
            or caller!=TrustedCaller(plan.principal_id,plan.tenant_id)
            or not callable(may_discover)
            or may_discover(caller,plan.plugin_id) is not True
        ):
            raise SurfaceDenied("unauthorized signed WIT capability discovery")
        self.assert_current_by_host(plan)
        return {
            "plugin_id":plan.plugin_id,
            "signed_contract_version":plan._verified.wit_contract.contract_version,
            "declared_services":tuple(
                item.capability for item in plan.requirements
            ),
            "approval_state":"requires_explicit_user_approval",
            "note":"Capability discovery is not permission to execute a tool.",
        }


__all__=[
    "CoreSignedWitPermissionReviewer","SignedWitPermissionReview",
    "SignedWitRequirement",
]

"""Host-owned typed external-provider read adapter for the v10 Core WIT registry.

A guest never chooses the external host, URL, verb, headers, request body,
provider token, JSON selector or network timeout. All of these stay in the
Core's administrator-reviewed service registration. An approved external
read returns ONLY one bounded, typed scalar (0..7) to the existing signed
Component Model service import. The raw remote response remains Core-only.

This is NOT a generic WIT HTTP client, remote API scripting surface, POST
transport, installed provider plugin or production MCP tool registration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Literal

from .plugin_core_egress_credentials_v10 import CoreBearerCredentialVault
from .plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner, CoreHttpsDestination, EgressDenied, _Pending,
)
from .plugin_core_egress_quota_v10 import CoreEgressQuotaGate
from .plugin_core_shared_egress_quota_v10 import CoreSqliteSharedEgressQuotaGate
from .plugin_core_pinned_https_v10 import CorePinnedHttpsTransport
from .plugin_core_service_registry_v10 import (
    CoreInvocationContext, CoreInvocationServiceRegistry,
    CoreServiceDefinition, CoreServiceRead,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied

_DEST=re.compile(r"[a-z][a-z0-9_]{2,63}\Z")
_FIELD=re.compile(r"[a-z][a-z0-9_]{0,47}\Z")


@dataclass(frozen=True)
class CoreJsonScalarProjection:
    """Static trusted-host JSON object projection, never plugin supplied."""

    path: tuple[str,...]
    kind: Literal["boolean","integer","enum"]
    enum_values: tuple[str,...] = ()

    def __post_init__(self):
        if (
            type(self.path) is not tuple
            or not 1<=len(self.path)<=4
            or any(type(p) is not str or not _FIELD.fullmatch(p)
                   for p in self.path)
            or type(self.kind) is not str
            or self.kind not in ("boolean","integer","enum")
            or type(self.enum_values) is not tuple
        ):
            raise ValueError("fixed bounded Core JSON scalar projection required")
        if self.kind=="enum":
            if (
                not 1<=len(self.enum_values)<=8
                or len(set(self.enum_values))!=len(self.enum_values)
                or any(type(v) is not str or not 1<=len(v)<=32
                       or not v.isascii()
                       or any(ord(c)<32 or ord(c)>126 for c in v)
                       for v in self.enum_values)
            ):
                raise ValueError("static closed provider enum map required")
        elif self.enum_values:
            raise ValueError("non-enum scalar cannot carry mappings")

    def project_from_core_only(self, parsed_response:object) -> int:
        """Only 0..7 crosses the existing WIT scalar boundary.

        The JSON tree may contain untrusted extra fields or provider secrets;
        neither this projection nor any exception includes those values.
        """
        node=parsed_response
        for key in self.path:
            if type(node) is not dict or key not in node:
                raise SurfaceDenied("external provider field unavailable")
            node=node[key]
        if self.kind=="boolean":
            if type(node) is not bool:
                raise SurfaceDenied("external provider boolean schema mismatch")
            return int(node)
        if self.kind=="integer":
            if type(node) is not int or not 0<=node<=7:
                raise SurfaceDenied("external provider bounded integer mismatch")
            return node
        if type(node) is not str or node not in self.enum_values:
            raise SurfaceDenied("external provider enum schema mismatch")
        return self.enum_values.index(node)


@dataclass(frozen=True)
class CoreTypedProviderDefinition:
    service: CoreServiceDefinition
    destination_id: str
    projection: CoreJsonScalarProjection

    def __post_init__(self):
        if (
            not isinstance(self.service,CoreServiceDefinition)
            or type(self.destination_id) is not str
            or not _DEST.fullmatch(self.destination_id)
            or not isinstance(self.projection,CoreJsonScalarProjection)
            or self.service.capability != (
                self.service.service+"."+self.service.operation
            )
        ):
            raise ValueError("exact host-defined typed provider binding required")


@dataclass(frozen=True, repr=False)
class _ProviderReadReceipt:
    """Original, individually revocable Core/WIT AND HTTP grant snapshots."""

    context: CoreInvocationContext = field(repr=False)
    pending: _Pending = field(repr=False)
    definition: CoreTypedProviderDefinition = field(repr=False)


class CoreTypedProviderWitBridge:
    """Registers trusted, read-only API scalar imports with the Core registry.

    Both permissions are independently mandatory:
    - Provider WIT service original grant: visibility=full, selected resource.
    - External HTTP original grant: visibility=none, selected destination.
    The same actor/session/installed generation must pass both checks.
    """

    def __init__(
        self, *, registry:CoreInvocationServiceRegistry,
        planner:CoreEgressPolicyPlanner,
        transport:CorePinnedHttpsTransport,
        quota_gate:CoreEgressQuotaGate | CoreSqliteSharedEgressQuotaGate,
        credential_vault:object | None=None,
    ):
        if (
            not isinstance(registry,CoreInvocationServiceRegistry)
            or not isinstance(planner,CoreEgressPolicyPlanner)
            or registry._authority is not planner._authority
            or registry._scoped is not planner._scoped
            or not isinstance(transport,CorePinnedHttpsTransport)
            or transport.total_deadline_seconds is None
            or not isinstance(
                quota_gate,(CoreEgressQuotaGate,CoreSqliteSharedEgressQuotaGate),
            )
        ):
            raise TypeError(
                "paired Core WIT/HTTPS grants and strict deadline+quota required"
            )
        self._registry=registry
        self._planner=planner
        self._transport=transport
        self._quota=quota_gate
        self._credential_vault=credential_vault

    def register_by_host(
        self, definition:CoreTypedProviderDefinition, *,
        authorized_actor:str,user_confirmed:bool,
    ) -> None:
        if (
            not isinstance(definition,CoreTypedProviderDefinition)
            or type(authorized_actor) is not str
            or not authorized_actor or authorized_actor.startswith("plugin:")
            or user_confirmed is not True
        ):
            raise SurfaceDenied("host-reviewed typed API service required")

        def read(context:CoreInvocationContext)->CoreServiceRead:
            if (
                not isinstance(context,CoreInvocationContext)
                or context.resource_id!=definition.destination_id
                or context.capability!=definition.service.capability
            ):
                raise SurfaceDenied("Core WIT provider scope mismatch")
            self._registry._verify_original(context)
            # Fixed destination selected by trusted Core registration. It
            # MUST be GET; external side-effecting POST is not a WIT read.
            with self._planner._lock:
                endpoint=self._planner._destinations.get((
                    context.caller.tenant_id,definition.destination_id,
                ))
            if not isinstance(endpoint,CoreHttpsDestination) or endpoint.method!="GET":
                raise SurfaceDenied("provider WIT read requires approved GET endpoint")
            try:
                lease=self._planner.prepare_by_host(
                    caller=context.caller,artifact=context.artifact,
                    runner_generation=context.installation_generation,
                    host_session_id=context.authority_ticket.session_id,
                    destination_id=definition.destination_id,
                )
            except EgressDenied as exc:
                raise SurfaceDenied("provider WIT network grant unavailable") from exc
            try:
                pending=self._planner._snapshot_for_host_service_by_host(lease)
                # Revalidate original service scope after opening HTTP grant.
                self._registry._verify_original(context)
                response=self._transport.execute_by_host(
                    planner=self._planner,lease=lease,
                    credential_vault=self._credential_vault,
                    quota_gate=self._quota,
                )
                scalar=definition.projection.project_from_core_only(
                    response.json_value,
                )
                if not (
                    definition.service.min_value<=scalar<=definition.service.max_value
                ):
                    raise SurfaceDenied("provider scalar outside approved WIT range")
                return CoreServiceRead(
                    scalar=scalar,
                    receipt=_ProviderReadReceipt(context,pending,definition),
                )
            finally:
                # The transport normally consumed the lease; if any earlier
                # Core error occurred, never keep an unused pending lease.
                self._planner.abort_by_host(lease)

        def revalidate(read:CoreServiceRead)->None:
            receipt=read.receipt if isinstance(read,CoreServiceRead) else None
            if (
                not isinstance(receipt,_ProviderReadReceipt)
                or receipt.definition is not definition
                or not isinstance(receipt.context,CoreInvocationContext)
            ):
                raise SurfaceDenied("provider result has no trusted Core receipt")
            # Verify BOTH original ACL/grant tickets, not a fresh grant from
            # a different user, resource or newer signed installation.
            self._registry._verify_original(receipt.context)
            self._planner._verify_live_transport_by_host(receipt.pending)
            with self._planner._lock:
                endpoint=self._planner._destinations.get((
                    receipt.context.caller.tenant_id,definition.destination_id,
                ))
                if endpoint is not receipt.pending.endpoint or endpoint.method!="GET":
                    raise SurfaceDenied("provider destination changed after remote read")

        self._registry.register_by_host(
            definition.service,read=read,revalidate=revalidate,
        )


__all__=[
    "CoreJsonScalarProjection","CoreTypedProviderDefinition",
    "CoreTypedProviderWitBridge",
]

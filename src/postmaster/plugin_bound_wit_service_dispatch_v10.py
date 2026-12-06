"""Real WIT guest Core service callback through host-only invocation registry.

Separate from the older PR #158 fixed service adapter for compatibility.
Every guest-initiated read must resolve an unguessable Core-issued invocation
ID to the *original* tenant/caller/plugin/installation/digest/generation,
session, ACL and explicitly selected contact grant; the Runner never
authorizes, broadens or fabricates these decisions.

The Core service registry is dynamic for TRUSTED HOST registration. The
development WIT guest is still limited to one hard-coded contact-read import,
not arbitrary Core services or production email/contacts.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_contact_read_wit_v10 import (
    CoreContactReadGateway, _AuthorizedContactSnapshot,
)
from .plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry, CoreInvocationContext,
    CoreServiceDefinition, CoreServiceRead,
)
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from .plugin_runner_brokered_import_ipc_v10 import RunnerBrokeredContactClient
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_scoped_permissions_v10 import ScopedPermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller

_PLUGIN = "com.postmaster.brokered-contact"
_SURFACE = "contacts.service.lookup"
_SERVICE = "contacts"
_OPERATION = "read_engagement"
_CAPABILITY = "contacts.list_full"


@dataclass(frozen=True)
class BoundContactServiceProposal:
    tenant_id: str
    contact_id: str
    contact_revision: int
    scalar_value: int


class CoreBoundInvocationContactAdapter:
    """One real guest WIT import mediated through the Core service registry."""

    def __init__(
        self, *, registry: SurfaceRegistry,
        gateway: CoreContactReadGateway,
        runner: RunnerBrokeredContactClient,
        scoped: ScopedPermissionBroker,
        authority: CoreAuthorityLedger,
        actor_may_dispatch: Callable[[TrustedCaller, ActiveContribution, Surface, str], bool],
        core_services: CoreInvocationServiceRegistry | None = None,
        timeout_seconds: float = 3.5,
    ) -> None:
        if (
            not isinstance(registry, SurfaceRegistry) or not registry.multi_tenant
            or not isinstance(gateway, CoreContactReadGateway)
            or gateway._expected_plugin_id != _PLUGIN
            or not isinstance(runner, RunnerBrokeredContactClient)
            or not isinstance(scoped, ScopedPermissionBroker)
            or not isinstance(authority, CoreAuthorityLedger)
            or gateway._authority is not authority
            or gateway._scoped is not scoped
            or not callable(actor_may_dispatch)
            or isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not .1 <= timeout_seconds <= 3.5
        ):
            raise TypeError("paired Core registry/authority/broker/Runner dependencies required")
        if core_services is not None and (
            not isinstance(core_services, CoreInvocationServiceRegistry)
            or core_services._scoped is not scoped
            or core_services._authority is not authority
        ):
            raise TypeError("Core service registry must share same persisted broker")
        self._surface = registry
        self._gateway = gateway
        self._runner = runner
        self._may_dispatch = actor_may_dispatch
        self._timeout = float(timeout_seconds)
        self._services = core_services or CoreInvocationServiceRegistry(
            authority=authority, scoped=scoped,
        )
        self._services.register_by_host(
            CoreServiceDefinition(
                _SERVICE, _OPERATION, _CAPABILITY, 0, 5,
            ),
            read=self._read_contact_by_host,
            revalidate=self._revalidate_contact_by_host,
        )

    def _read_contact_by_host(
        self, context: CoreInvocationContext,
    ) -> CoreServiceRead:
        # This is called ONLY after the real Rust WIT guest asks the
        # Core for the registered service. Fenced domain read occurs here.
        snapshot = self._gateway.read(
            context.caller, context.artifact, context.resource_id,
        )
        if (
            snapshot.ticket != context.authority_ticket
            or snapshot.decision != context.decision
        ):
            raise SurfaceDenied("original Core session/ACL/grant superseded during guest callback")
        return CoreServiceRead(snapshot.engagement_level, snapshot)

    def _revalidate_contact_by_host(self, read: CoreServiceRead) -> None:
        if (
            not isinstance(read, CoreServiceRead)
            or not isinstance(read.receipt, _AuthorizedContactSnapshot)
        ):
            raise SurfaceDenied("untrusted Core contact receipt")
        self._gateway.revalidate(read.receipt)

    def _authorize_surface(
        self, caller: TrustedCaller,
        entry: ActiveContribution, resource_id: str,
    ) -> None:
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(entry, ActiveContribution)
            or entry.tenant_id != caller.tenant_id
            or entry.identity.plugin_id != _PLUGIN
            or entry.declaration.surface_name != _SURFACE
            or entry.declaration.export_name != "on_service"
        ):
            raise SurfaceDenied("untrusted plugin service surface")
        point = self._surface.authorize_dispatch(
            caller, entry, expected_kind="service",
            may_consume=lambda actor, contribution, surface:
                self._may_dispatch(actor, contribution, surface, resource_id) is True,
        )
        if point.name != _SURFACE or point.required_capability != _CAPABILITY:
            raise SurfaceDenied("unapproved Core contact service capability")

    async def evaluate(
        self, caller: TrustedCaller, entry: ActiveContribution, *,
        contact_id: str,
    ) -> BoundContactServiceProposal:
        self._authorize_surface(caller, entry, contact_id)
        self._gateway._validate(caller, entry.identity, contact_id)
        context = self._services.open_by_host(
            caller=caller, artifact=entry.identity,
            runner_generation=self._gateway._generation,
            resource_id=contact_id, capability=_CAPABILITY,
            host_session_id=self._gateway._session_for(caller),
            service=_SERVICE, operation=_OPERATION,
        )
        try:
            def read_from_guest() -> int:
                self._authorize_surface(caller, entry, contact_id)
                return self._services.call_from_runner(
                    context,
                    invocation_id=context.invocation_id,
                    service=_SERVICE, operation=_OPERATION,
                )

            try:
                candidate = await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.invoke_bound, entry.identity,
                        runner_generation=context.installation_generation,
                        invocation_id=context.invocation_id,
                        read_engagement=read_from_guest,
                    ),
                    timeout=self._timeout,
                )
            except (RunnerIPCError, RunnerIPCRejected, asyncio.TimeoutError) as exc:
                raise SurfaceDenied("Core WIT service transport rejected or timed out") from exc
            self._authorize_surface(caller, entry, contact_id)
            read = self._services.finish_by_host(
                context, proposed_scalar=candidate,
            )
            snap = read.receipt
            if not isinstance(snap, _AuthorizedContactSnapshot):
                raise SurfaceDenied("Core contact service returned unexpected snapshot")
            return BoundContactServiceProposal(
                tenant_id=context.caller.tenant_id,
                contact_id=context.resource_id,
                contact_revision=snap.revision,
                scalar_value=candidate,
            )
        finally:
            # Remove live context even on cancellation or guest exception.
            # A late callback on a blocked worker will refuse to disclose
            # Core data. No process/cgroup hard kill exists in this draft.
            self._services.close_by_host(context)


__all__ = ["CoreBoundInvocationContactAdapter", "BoundContactServiceProposal"]

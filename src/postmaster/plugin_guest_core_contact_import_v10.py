"""Postmaster v10 first *guest-initiated* WIT Core service import.

Unlike PR #157 (where Core prefetched a scalar), this fixed Component Model
guest actively calls a typed read-engagement import. The Rust Runner relays
that single call over the SAME authenticated, framed Unix socket to the
trusted Core; the Core decides the resource, validates scoped grant/ACL,
executes a paired-transaction SQLite domain read, and returns at most u32
in 0..5. Guest never sees contact ID, tenant/session, grant or Core DB.

Import and result are independently fenced. This is a fixed development
vertical slice, not a generic service registry or production contacts API.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable

from .plugin_authority_ledger_v10 import (
    AuthorityDenied, CoreAuthorityLedger,
)
from .plugin_core_contact_read_wit_v10 import (
    CoreContactReadGateway, _AuthorizedContactSnapshot,
)
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from .plugin_permissions_v10 import PermissionRequest, PluginPermissionDenied
from .plugin_runner_brokered_import_ipc_v10 import RunnerBrokeredContactClient
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from .plugin_tool_catalog_v10 import TrustedCaller

_SURFACE = "contacts.service.lookup"
_PLUGIN = "com.postmaster.brokered-contact"
_CAPABILITY = "contacts.list_full"


@dataclass(frozen=True)
class BrokeredContactProposal:
    tenant_id: str
    contact_id: str
    contact_revision: int
    scalar_value: int


class CoreGuestImportContactAdapter:
    """One trusted service surface, one guest-initiated imported Core read."""

    def __init__(
        self, *, registry: SurfaceRegistry,
        gateway: CoreContactReadGateway,
        runner: RunnerBrokeredContactClient,
        scoped: ScopedPermissionBroker,
        authority: CoreAuthorityLedger,
        actor_may_dispatch: Callable[[TrustedCaller, ActiveContribution, Surface, str], bool],
        timeout_seconds: float = 3.5,
    ) -> None:
        if (
            not isinstance(registry, SurfaceRegistry) or not registry.multi_tenant
            or not isinstance(gateway, CoreContactReadGateway)
            or not isinstance(runner, RunnerBrokeredContactClient)
            or not isinstance(scoped, ScopedPermissionBroker)
            or not isinstance(authority, CoreAuthorityLedger)
            or gateway._expected_plugin_id != _PLUGIN
            or gateway._authority is not authority
            or gateway._scoped is not scoped
            or not callable(actor_may_dispatch)
            or isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0.1 <= timeout_seconds <= 3.5
        ):
            raise TypeError("trusted guest-initiated Core WIT import stack required")
        self._registry = registry
        self._gateway = gateway
        self._runner = runner
        self._scoped = scoped
        self._authority = authority
        self._may_dispatch = actor_may_dispatch
        self._timeout = float(timeout_seconds)

    def _authorize_surface(
        self, caller: TrustedCaller, entry: ActiveContribution, contact_id: str,
    ) -> None:
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(entry, ActiveContribution)
            or entry.tenant_id != caller.tenant_id
            or entry.identity.plugin_id != _PLUGIN
            or entry.declaration.surface_name != _SURFACE
            or entry.declaration.export_name != "on_service"
        ):
            raise SurfaceDenied("unavailable Core contact import surface")
        point = self._registry.authorize_dispatch(
            caller, entry, expected_kind="service",
            may_consume=lambda actor, contribution, surface:
                self._may_dispatch(actor, contribution, surface, contact_id) is True,
        )
        if point.name != _SURFACE or point.required_capability != _CAPABILITY:
            raise SurfaceDenied("Core contact import requires explicit read capability")

    async def evaluate(
        self, caller: TrustedCaller, entry: ActiveContribution,
        *, contact_id: str,
    ) -> BrokeredContactProposal:
        self._authorize_surface(caller, entry, contact_id)
        self._gateway._validate(caller, entry.identity, contact_id)
        request = PermissionRequest("contacts", "list_full", contact_id)
        try:
            ticket = self._authority.issue_ticket(
                caller, entry.identity,
                host_session_id=self._gateway._session_for(caller),
                resource_id=contact_id, capability=_CAPABILITY,
            )
            if ticket.installation_generation != self._gateway._generation:
                raise SurfaceDenied("stale contact host import generation")
            identity = ScopedInstallation.from_host(
                caller.tenant_id, entry.identity, self._gateway._generation,
            )
            initial = self._scoped.authorize(identity, request)
            if (
                initial.scope != "selected" or initial.visibility != "full"
                or initial.resource_id != contact_id
            ):
                raise SurfaceDenied("contact must be individually approved for reading")
        except (AuthorityDenied, PluginPermissionDenied, KeyError) as exc:
            raise SurfaceDenied("Core service preflight denied") from exc

        snapshots: list[_AuthorizedContactSnapshot] = []

        def host_import() -> int:
            # This callback is invoked ONLY after the real guest executes
            # the WIT import and the Rust Runner relays the fixed request.
            # Core does not read a single contact field during preflight.
            if snapshots:
                raise SurfaceDenied("duplicate imported contact read denied")
            self._authorize_surface(caller, entry, contact_id)
            snap = self._gateway.read(caller, entry.identity, contact_id)
            if (
                snap.decision.grant_id != initial.grant_id
                or snap.ticket.session_id != ticket.session_id
                or snap.ticket.session_revision != ticket.session_revision
                or snap.ticket.installation_revision != ticket.installation_revision
                or snap.ticket.acl_revision != ticket.acl_revision
            ):
                raise SurfaceDenied("Core WIT service preflight superseded before import")
            snapshots.append(snap)
            return snap.engagement_level

        try:
            proposed = await asyncio.wait_for(
                asyncio.to_thread(
                    self._runner.invoke, entry.identity,
                    runner_generation=self._gateway._generation,
                    read_engagement=host_import,
                ),
                timeout=self._timeout,
            )
        except (RunnerIPCError, RunnerIPCRejected, asyncio.TimeoutError) as exc:
            # Cancelling an asyncio thread is NOT a hard kill. This opt-in
            # development runner requires a process supervisor in production.
            raise SurfaceDenied("brokered Core WIT import unavailable") from exc

        if (
            not snapshots or len(snapshots) != 1
            or type(proposed) is not int
            or proposed != 48 + snapshots[0].engagement_level
        ):
            raise SurfaceDenied("untrusted guest Core import result rejected")

        self._authorize_surface(caller, entry, contact_id)
        self._gateway.revalidate(snapshots[0])
        return BrokeredContactProposal(
            tenant_id=caller.tenant_id,
            contact_id=contact_id,
            contact_revision=snapshots[0].revision,
            scalar_value=proposed,
        )


__all__ = ["CoreGuestImportContactAdapter", "BrokeredContactProposal"]

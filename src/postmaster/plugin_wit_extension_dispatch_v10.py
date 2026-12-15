"""Host-brokered pure WIT extension proposal execution for Postmaster v10.

Development-only bridge between the strict tenant-keyed SurfaceRegistry,
Core-authenticated session/actor/installation authority, exact scoped SQLite
grant, and the real Rust/Wasmtime import-free extension test fixture.

Unlike a plugin event bus, this executes ONLY a hard-coded numeric pure WIT
proposal. It does NOT send email, execute arbitrary handlers, render plugin UI,
call external services, or commit Core data. Guest output is UNTRUSTED.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable

from .plugin_authority_ledger_v10 import (
    AuthorityDenied, CoreAuthorityLedger, verify_authority_under_broker_fence,
)
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from .plugin_permissions_v10 import (
    PermissionRequest, PluginPermissionDenied,
)
from .plugin_runner_ipc_v10 import (
    RunnerIPCError, RunnerIPCRejected, RunnerProbeClient,
    NativeEventPayloadV10,NATIVE_EVENT_SCHEMA_SHA256,
)
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from .plugin_tool_catalog_v10 import TrustedCaller

_EXTENSION_PLUGIN = "com.postmaster.extensions"
_KINDS = frozenset({"event", "filter", "guard", "service", "provider", "ui_slot"})


class ExtensionProposalRejected(ValueError):
    """Malformed or disallowed untrusted proposal, never a Core action."""


@dataclass(frozen=True)
class ExtensionProposal:
    """Host-visible sanitized WIT proposal, not a Core mutation or grant."""

    surface_name: str
    surface_kind: str
    tenant_id: str
    installation_id: str
    scalar_value: int
    typed_payload_sha256: str | None = None
    typed_result_u64: int | None = None


class CoreWitExtensionDispatcher:
    """Opt-in Core dispatch of six fixed typed WIT extension-proposal kinds.

    The registry's tenant scope, host-authenticated principal, resource ACL,
    scoped grant and Core installation revision are checked independently.
    The capability is from a trusted host Surface, never from plugin JSON.
    """

    def __init__(
        self, *, runner: RunnerProbeClient,
        surfaces: SurfaceRegistry,
        authority: CoreAuthorityLedger,
        scoped: ScopedPermissionBroker,
        runner_generation: int,
        host_session_for: Callable[[TrustedCaller], str],
        actor_may_consume: Callable[
            [TrustedCaller, ActiveContribution, Surface, str], bool
        ],
        max_wait_seconds: float = 3.5,
    ) -> None:
        if (
            not isinstance(runner, RunnerProbeClient)
            or not isinstance(surfaces, SurfaceRegistry)
            or not surfaces.multi_tenant
            or not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(scoped, ScopedPermissionBroker)
            or authority._broker is not scoped._broker
            or type(runner_generation) is not int
            or runner_generation < 1
            or not callable(host_session_for)
            or not callable(actor_may_consume)
            or isinstance(max_wait_seconds, bool)
            or not isinstance(max_wait_seconds, (int, float))
            or not 0.1 <= max_wait_seconds <= 3.5
        ):
            raise TypeError("authenticated Core WIT extension dependencies required")
        self._runner = runner
        self._surfaces = surfaces
        self._authority = authority
        self._scoped = scoped
        self._generation = runner_generation
        self._session_for = host_session_for
        self._actor = actor_may_consume
        self._timeout = float(max_wait_seconds)

    def _authorize_surface(
        self, caller: TrustedCaller, entry: ActiveContribution,
        surface_kind: str, resource_id: str,
    ) -> Surface:
        return self._surfaces.authorize_dispatch(
            caller, entry, expected_kind=surface_kind,
            may_consume=lambda actor, contribution, point:
                self._actor(actor, contribution, point, resource_id) is True,
        )

    async def propose(
        self, caller: TrustedCaller, entry: ActiveContribution, *,
        surface_kind: str,
        resource_id: str,
        scalar_input: int,
        native_event: NativeEventPayloadV10 | None = None,
    ) -> ExtensionProposal:
        """Call pure WIT guest once after Core checks; revalidate after await.

        Input is a host-sanitized numeric context, not email/contact data.
        No Core effect occurs here. Revocation is fenced at the final SQLite
        check; result delivery to remote clients is NOT atomic with revoke.
        """
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(entry, ActiveContribution)
            or surface_kind not in _KINDS
            or type(scalar_input) is not int
            or not 0 <= scalar_input <= 7
            or entry.identity.plugin_id != _EXTENSION_PLUGIN
            or entry.declaration.export_name != "on_" + surface_kind
        ):
            raise SurfaceDenied("unsupported or untrusted WIT extension callback")
        # Host caller + registered kind + tenant + persisted installation
        # are checked BEFORE running potentially malicious guest code.
        point = self._authorize_surface(caller, entry, surface_kind, resource_id)
        # A reviewed native event ABI must never downgrade to the old
        # numeric smoke path. The full source proof is verified separately
        # by the native bridge before/after the durable one-use arm.
        typed=point.schema_digest==NATIVE_EVENT_SCHEMA_SHA256
        if typed!=(native_event is not None):
            raise SurfaceDenied("native event schema requires exact typed payload")
        if typed:
            if (type(native_event) is not NativeEventPayloadV10
                or surface_kind!="event" or point.phase!="after_commit"
                or native_event.event_name!=point.name
                or native_event.resource_handle!=resource_id):
                raise SurfaceDenied("native event scope or ABI mismatch")
            try:
                native_event.words()
            except ValueError as exc:
                raise SurfaceDenied("malformed typed native event") from exc
        capability = point.required_capability
        try:
            service, operation = capability.rsplit(".", 1)
            request = PermissionRequest(service, operation, resource_id)
            session = self._session_for(caller)
            ticket = self._authority.issue_ticket(
                caller, entry.identity,
                host_session_id=session, resource_id=resource_id,
                capability=capability,
            )
            if ticket.installation_generation != self._generation:
                raise SurfaceDenied("stale extension Runner incarnation")
            identity = ScopedInstallation.from_host(
                caller.tenant_id, entry.identity, self._generation,
            )
            decision = self._scoped.authorize(identity, request)
        except (AuthorityDenied, PluginPermissionDenied, ValueError, KeyError) as exc:
            raise SurfaceDenied("Core session, actor or scoped permission denied") from exc

        typed_result=None
        payload_sha=None
        try:
            if typed:
                typed_result=await asyncio.wait_for(asyncio.to_thread(
                    self._runner.evaluate_native_event_v1,entry.identity,
                    runner_generation=self._generation,payload=native_event,
                ),timeout=self._timeout)
                if (type(typed_result) is not int
                    or typed_result!=native_event.expected_fixture_result()):
                    raise ExtensionProposalRejected("typed WIT fixture result differs")
                payload_sha=native_event.sha256()
                # Legacy receipt scalar is only a bounded compatibility
                # projection; the full u64 and typed hash are also sealed.
                proposed=typed_result & 127
            else:
                proposed = await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.evaluate_extension, entry.identity,
                        runner_generation=self._generation,
                        surface_kind=surface_kind, input_value=scalar_input,
                    ),
                    timeout=self._timeout,
                )
        except (RunnerIPCError, RunnerIPCRejected, asyncio.TimeoutError) as exc:
            # The async timeout refuses output, but cannot forcibly kill a
            # blocked host thread or replace Linux cgroup/runtime supervision.
            raise SurfaceDenied("extension Runner unavailable or timed out") from exc

        if (
            type(proposed) is not int
            or not 0 <= proposed <= 127
        ):
            raise ExtensionProposalRejected("untrusted WIT proposal outside Core contract")
        # No await while holding broker DB/actor Python lock. Re-check the
        # surface metadata and host policies, which may have changed mid-Wasm.
        checked = self._authorize_surface(caller, entry, surface_kind, resource_id)
        if checked != point:
            raise SurfaceDenied("extension surface changed during execution")
        # This is ONE local SQLite write-reservation for the session, actor
        # ACL, installed incarnation and *original* grant row. A revoke that
        # commits before this barrier fails closed; a later revoke waits.
        broker = self._scoped._broker
        try:
            with broker._lock, broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                verify_authority_under_broker_fence(
                    db, ticket, caller=caller, artifact=entry.identity,
                    resource_id=resource_id, capability=capability,
                )
                self._scoped.verify_decision_under_broker_fence(
                    db, decision, request,
                )
        except (AuthorityDenied, PluginPermissionDenied) as exc:
            raise SurfaceDenied("extension Core authority revoked during guest execution") from exc

        return ExtensionProposal(
            surface_name=point.name,
            surface_kind=point.kind,
            tenant_id=caller.tenant_id,
            installation_id=entry.identity.installation_id,
            scalar_value=proposed,
            typed_payload_sha256=payload_sha,typed_result_u64=typed_result,
        )


__all__ = [
    "CoreWitExtensionDispatcher", "ExtensionProposal", "ExtensionProposalRejected",
]

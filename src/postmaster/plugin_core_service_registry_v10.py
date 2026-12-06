"""Core-owned, host-only service registry and per-call plugin invocation scope.

One bounded WIT import = one Core-owned service dispatch. An opaque invocation
ID identifies the exact, preapproved caller/installation/session/ACL/grant
context *inside the Core*, not a capability that a guest can mint.

The Runner receives a random identifier only for strict request/reply
correlation. Tenant/actor/resource/grant/capability never cross the WIT
boundary. All authority decisions remain in the Core and are rechecked
on EVERY service call, and on final proposal delivery.

Development v10 only; not wired into the production MCP/mail runtime.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import secrets
import threading
from typing import Callable, Any

from .plugin_authority_ledger_v10 import (
    AuthorityDenied, AuthorityTicket, CoreAuthorityLedger,
    verify_authority_under_broker_fence,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_permissions_v10 import (
    PermissionRequest, PluginPermissionDenied,
)
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation, ScopedPermissionDecision,
)
from .plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact


_KEY = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
_OP = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
_HEX = re.compile(r"[0-9a-f]{32}\Z")


@dataclass(frozen=True)
class CoreInvocationContext:
    """Immutable host assertion: NEVER send this to a Runner/guest/MCP client."""

    invocation_id: str
    caller: TrustedCaller
    artifact: VerifiedArtifact
    installation_generation: int
    resource_id: str
    capability: str
    authority_ticket: AuthorityTicket = field(repr=False)
    decision: ScopedPermissionDecision = field(repr=False)


@dataclass(frozen=True)
class CoreServiceDefinition:
    service: str
    operation: str
    capability: str
    min_value: int
    max_value: int

    def __post_init__(self):
        if (
            not isinstance(self.service, str) or not _KEY.fullmatch(self.service)
            or not isinstance(self.operation, str) or not _OP.fullmatch(self.operation)
            or not isinstance(self.capability, str)
            or self.capability.count(".") < 1
            or type(self.min_value) is not int
            or type(self.max_value) is not int
            or self.min_value < 0
            or self.min_value > self.max_value
            or self.max_value > 7
        ):
            raise ValueError("fixed typed Core host service descriptor required")


@dataclass(frozen=True, repr=False)
class CoreServiceRead:
    """Host-only scalar + domain-owned snapshot/revision receipt."""

    scalar: int
    receipt: Any = field(repr=False)


@dataclass(frozen=True)
class _HostService:
    definition: CoreServiceDefinition
    read: Callable[[CoreInvocationContext], CoreServiceRead]
    revalidate: Callable[[CoreServiceRead], None]


@dataclass
class _Lease:
    context: CoreInvocationContext
    service: _HostService
    used: bool = False
    read: CoreServiceRead | None = None


class CoreInvocationServiceRegistry:
    """Trusted Core service registry with exact per-invocation grant fencing.

    Service registration is an in-process trusted Core API, not an MCP tool or
    a plugin import. Registration cannot create a grant or authorize a caller.
    Host service methods are responsible for protected domain reads and their
    own snapshot/revision checks, which this registry invokes at finish.
    """

    def __init__(
        self, *, authority: CoreAuthorityLedger,
        scoped: ScopedPermissionBroker,
    ) -> None:
        if (
            not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(scoped, ScopedPermissionBroker)
            or authority._broker is not scoped._broker
        ):
            raise TypeError("paired Core authority and scoped broker required")
        self._authority = authority
        self._scoped = scoped
        self._lock = threading.RLock()
        self._services: dict[tuple[str, str], _HostService] = {}
        self._leases: dict[str, _Lease] = {}

    def register_by_host(
        self, definition: CoreServiceDefinition, *,
        read: Callable[[CoreInvocationContext], CoreServiceRead],
        revalidate: Callable[[CoreServiceRead], None],
    ) -> None:
        if (
            not isinstance(definition, CoreServiceDefinition)
            or not callable(read) or not callable(revalidate)
        ):
            raise TypeError("trusted Core host service and snapshot validator required")
        key = (definition.service, definition.operation)
        with self._lock:
            if key in self._services:
                raise ValueError("Core service already registered")
            self._services[key] = _HostService(definition, read, revalidate)

    def retire_by_host(self, service: str, operation: str) -> bool:
        """Removing a service revokes any in-flight use of its old binding."""
        with self._lock:
            return self._services.pop((service, operation), None) is not None

    def definitions_by_host(self) -> tuple[CoreServiceDefinition, ...]:
        """Diagnostic-only host metadata. Never expose as a guest capability."""
        with self._lock:
            return tuple(s.definition for s in self._services.values())

    def _verify_original(self, context: CoreInvocationContext) -> None:
        if not isinstance(context, CoreInvocationContext):
            raise SurfaceDenied("host-issued invocation context required")
        ticket, decision = context.authority_ticket, context.decision
        if (
            not isinstance(ticket, AuthorityTicket)
            or not isinstance(decision, ScopedPermissionDecision)
            or not isinstance(context.caller, TrustedCaller)
            or not isinstance(context.artifact, VerifiedArtifact)
            or type(context.installation_generation) is not int
            or context.installation_generation < 1
            or not isinstance(context.invocation_id, str)
            or not _HEX.fullmatch(context.invocation_id)
            or ticket.tenant_id != context.caller.tenant_id
            or ticket.principal_id != context.caller.principal_id
            or ticket.installation_id != context.artifact.installation_id
            or ticket.artifact_sha256 != context.artifact.artifact_sha256
            or ticket.installation_generation != context.installation_generation
            or ticket.resource_id != context.resource_id
            or ticket.capability != context.capability
            or decision.installation != ScopedInstallation.from_host(
                context.caller.tenant_id, context.artifact, context.installation_generation,
            )
            or decision.service + "." + decision.operation != context.capability
            or decision.resource_id != context.resource_id
            or decision.scope != "selected"
            or decision.visibility != "full"
        ):
            raise SurfaceDenied("invalid Core invocation scope or visibility")
        request = PermissionRequest(decision.service, decision.operation, context.resource_id)
        broker = self._scoped._broker
        try:
            with broker._lock, broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                verify_authority_under_broker_fence(
                    db, ticket, caller=context.caller, artifact=context.artifact,
                    resource_id=context.resource_id, capability=context.capability,
                )
                self._scoped.verify_decision_under_broker_fence(db, decision, request)
        except (AuthorityDenied, PluginPermissionDenied) as exc:
            raise SurfaceDenied("invocation Core authorization revoked") from exc

    def open_by_host(
        self, *, caller: TrustedCaller, artifact: VerifiedArtifact,
        runner_generation: int, resource_id: str, capability: str,
        host_session_id: str, service: str, operation: str,
    ) -> CoreInvocationContext:
        """Preflight original session/actor/installation/grant, no data read.

        Core defines service+operation; plugin cannot request a different
        capability, resource or host-authenticated principal here.
        """
        key = (service, operation)
        with self._lock:
            binding = self._services.get(key)
        if binding is None or binding.definition.capability != capability:
            raise SurfaceDenied("unregistered Core service capability")
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(artifact, VerifiedArtifact)
            or type(runner_generation) is not int or runner_generation < 1
        ):
            raise SurfaceDenied("verified caller and installed plugin required")
        try:
            ticket = self._authority.issue_ticket(
                caller, artifact, host_session_id=host_session_id,
                resource_id=resource_id, capability=capability,
            )
            if ticket.installation_generation != runner_generation:
                raise SurfaceDenied("stale Core invocation generation")
            identity = ScopedInstallation.from_host(
                caller.tenant_id, artifact, runner_generation,
            )
            service_name, operation_name = capability.rsplit(".", 1)
            grant = self._scoped.authorize(
                identity, PermissionRequest(service_name, operation_name, resource_id),
            )
        except (AuthorityDenied, PluginPermissionDenied, KeyError, ValueError) as exc:
            raise SurfaceDenied("Core service invocation preflight denied") from exc
        context = CoreInvocationContext(
            invocation_id=secrets.token_hex(16),
            caller=caller, artifact=artifact,
            installation_generation=runner_generation,
            resource_id=resource_id, capability=capability,
            authority_ticket=ticket, decision=grant,
        )
        self._verify_original(context)
        with self._lock:
            if self._services.get(key) is not binding:
                raise SurfaceDenied("Core service retired before invocation")
            self._leases[context.invocation_id] = _Lease(context, binding)
        return context

    def _lease(self, context: CoreInvocationContext) -> _Lease:
        if not isinstance(context, CoreInvocationContext):
            raise SurfaceDenied("invalid Core invocation")
        with self._lock:
            current = self._leases.get(context.invocation_id)
            if current is None or current.context is not context:
                raise SurfaceDenied("expired, foreign or replaced invocation context")
            return current

    def call_from_runner(
        self, context: CoreInvocationContext, *,
        invocation_id: str, service: str, operation: str,
    ) -> int:
        """Authorize EACH actual guest callback, never issue a fresh grant."""
        if (
            not isinstance(invocation_id, str)
            or not _HEX.fullmatch(invocation_id)
            or not isinstance(context, CoreInvocationContext)
            or invocation_id != context.invocation_id
        ):
            raise SurfaceDenied("WIT import invocation correlation mismatch")
        with self._lock:
            lease = self._lease(context)
            if (
                lease.used
                or self._services.get((service, operation)) is not lease.service
                or (service, operation) != (
                    lease.service.definition.service, lease.service.definition.operation,
                )
                or context.capability != lease.service.definition.capability
            ):
                raise SurfaceDenied("unauthorized, repeated or retired Core service import")
            lease.used = True
        self._verify_original(context)
        result = lease.service.read(context)
        if (
            not isinstance(result, CoreServiceRead)
            or type(result.scalar) is not int
            or not lease.service.definition.min_value <= result.scalar <= lease.service.definition.max_value
        ):
            raise SurfaceDenied("Core host service returned an invalid scalar")
        # A timed-out invocation cannot emit a later value from a blocked
        # Core read, even if it completed just after its remote deadline.
        with self._lock:
            if (
                self._leases.get(invocation_id) is not lease
                or self._services.get((service, operation)) is not lease.service
            ):
                raise SurfaceDenied("Core service invocation closed during domain read")
            lease.read = result
        return result.scalar

    def finish_by_host(
        self, context: CoreInvocationContext, *,
        proposed_scalar: int,
    ) -> CoreServiceRead:
        """Final Core broker + service snapshot fence; always close after call."""
        with self._lock:
            lease = self._lease(context)
            if (
                not lease.used or lease.read is None
                or self._services.get((
                    lease.service.definition.service, lease.service.definition.operation,
                )) is not lease.service
                or type(proposed_scalar) is not int
                or proposed_scalar != 48 + lease.read.scalar
            ):
                raise SurfaceDenied("invalid or retired guest Core proposal")
            read, revalidate = lease.read, lease.service.revalidate
        self._verify_original(context)
        revalidate(read)
        with self._lock:
            if self._leases.get(context.invocation_id) is not lease:
                raise SurfaceDenied("Core invocation closed while finalizing")
            if self._services.get((
                lease.service.definition.service, lease.service.definition.operation,
            )) is not lease.service:
                raise SurfaceDenied("Core service retired while finalizing")
            del self._leases[context.invocation_id]
        return read

    def close_by_host(self, context: CoreInvocationContext) -> None:
        """Invalidate the local invocation even after a timeout/cancellation."""
        if not isinstance(context, CoreInvocationContext):
            return
        with self._lock:
            lease = self._leases.get(context.invocation_id)
            if lease is not None and lease.context is context:
                del self._leases[context.invocation_id]


__all__ = [
    "CoreInvocationServiceRegistry", "CoreInvocationContext",
    "CoreServiceDefinition", "CoreServiceRead",
]

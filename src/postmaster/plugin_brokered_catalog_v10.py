"""Host-only bridge: progressive MCP Tool Catalog -> exact-artifact Permission Broker.

Development-only integration. No v9 runtime imports this module. The trusted
host injects tenant ownership, actor ACLs, resource resolution, audit and
Runner transport; none of those authoritative values come from guest JSON.

WARNING: the trusted transport MUST call the supplied synchronous pre-effect
check within the resource transaction immediately before committing an effect.
This prototype cannot make an external service transaction atomic with the
SQLite broker's grant ledger. Runtime revocation/transaction barriers and
durable audit must precede production activation.
"""
from __future__ import annotations

import inspect
from typing import Any, Awaitable, Callable, Mapping

from .plugin_permissions_v10 import (
    InvalidPluginPermission,
    PermissionBroker,
    PermissionDecision,
    PermissionRequest,
    PluginIdentity,
    PluginPermissionDenied,
)
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation, ScopedPermissionDecision,
)
from .plugin_tool_catalog_v10 import (
    CatalogDenied,
    ToolCatalog,
    ToolEntry,
    TrustedCaller,
)

RunnerHandler = Callable[
    [TrustedCaller, ToolEntry, dict[str, Any], Callable[[], tuple[PermissionDecision | ScopedPermissionDecision, ...]]],
    Awaitable[Any] | Any,
]
TenantResolver = Callable[[ToolEntry], str]
ResourceResolver = Callable[[TrustedCaller, ToolEntry, PermissionRequest, Mapping[str, Any]], str | None]
ActorPolicy = Callable[[TrustedCaller, ToolEntry], bool]
ResourceAcl = Callable[[TrustedCaller, ToolEntry, PermissionRequest, PermissionDecision], bool]
AuditSink = Callable[[str, TrustedCaller, ToolEntry], None]


class BrokeredToolHost:
    """Build a catalog with independent actor and plugin grants.

    Only Core may instantiate this with trusted host callbacks. No insecure
    default or guessed owner/tenant. The original PermissionBroker v1 supports a restricted
    service vocabulary; unsupported capabilities fail closed.
    """

    def __init__(
        self,
        *,
        broker: PermissionBroker,
        tenant_of_installation: TenantResolver,
        can_discover: ActorPolicy,
        actor_may_invoke: ActorPolicy,
        resource_for_capability: ResourceResolver,
        actor_resource_acl: ResourceAcl,
        audit: AuditSink,
        dispatch_to_runner: RunnerHandler,
        installation_active: Callable[[TrustedCaller, ToolEntry], bool] | None = None,
        scoped_broker: ScopedPermissionBroker | None = None,
        installation_generation: Callable[[ToolEntry], int] | None = None,
    ) -> None:
        deps = (
            tenant_of_installation, can_discover, actor_may_invoke,
            resource_for_capability, actor_resource_acl, audit,
            dispatch_to_runner,
        )
        if not isinstance(broker, PermissionBroker) or any(not callable(x) for x in deps):
            raise TypeError("authenticated Core broker and policy callbacks required")
        self._broker = broker
        self._tenant = tenant_of_installation
        self._discover = can_discover
        self._actor = actor_may_invoke
        self._resource = resource_for_capability
        self._acl = actor_resource_acl
        self._audit = audit
        self._dispatch = dispatch_to_runner
        if installation_active is not None and not callable(installation_active):
            raise TypeError("host installation authority policy must be callable")
        self._install_active = installation_active
        if (scoped_broker is None) != (installation_generation is None):
            raise TypeError("scoped broker and trusted installation generation must be paired")
        if scoped_broker is not None and (
            not isinstance(scoped_broker, ScopedPermissionBroker)
            or not callable(installation_generation)
        ):
            raise TypeError("trusted scoped grants and installed Runner generation required")
        self._scoped_broker = scoped_broker
        self._generation = installation_generation

    def _same_tenant(self, caller: TrustedCaller, entry: ToolEntry) -> bool:
        return (
            isinstance(caller, TrustedCaller)
            and bool(caller.principal_id)
            and bool(caller.tenant_id)
            and caller.tenant_id == self._tenant(entry)
            and (entry.tenant_id is None or entry.tenant_id == caller.tenant_id)
        )

    def may_discover(self, caller: TrustedCaller, entry: ToolEntry) -> bool:
        return (
            self._same_tenant(caller, entry)
            and (self._install_active is None or self._install_active(caller, entry) is True)
            and self._discover(caller, entry) is True
        )

    def may_invoke(self, caller: TrustedCaller, entry: ToolEntry) -> bool:
        return self.may_discover(caller, entry) and self._actor(caller, entry) is True

    def catalog(self, *, multi_tenant: bool = False) -> ToolCatalog:
        """One opt-in registry for many tenants; no production FastMCP install.

        Strict multi-tenant registration requires an authenticated, Core-owned
        tenant_id for each published installation. Resource/grant validation
        remains independent and uses the scoped Permission Broker.
        """
        if multi_tenant and (self._scoped_broker is None or self._install_active is None):
            raise TypeError("multi-tenant MCP catalog requires persisted install and scoped grants")
        return ToolCatalog(
            can_discover=self.may_discover,
            can_invoke=self.may_invoke,
            execute=self.execute,
            multi_tenant=multi_tenant,
        )

    def _check_grants(
        self, caller: TrustedCaller, entry: ToolEntry, args: Mapping[str, Any],
        is_current: Callable[[], bool],
    ) -> tuple[PermissionDecision | ScopedPermissionDecision, ...]:
        if not is_current() or not self.may_invoke(caller, entry):
            raise CatalogDenied("tool unavailable or permission denied")
        # No privileged tool can become callable by omitting its capability
        # declaration. Every invocation needs at least one broker grant.
        if not entry.required_capabilities:
            raise CatalogDenied("tool unavailable or permission denied")
        if self._scoped_broker is not None:
            scoped_identity = ScopedInstallation.from_host(
                caller.tenant_id, entry.identity, self._generation(entry),
            )
        else:
            identity = PluginIdentity(entry.identity.plugin_id, entry.identity.artifact_sha256)
        decisions: list[PermissionDecision | ScopedPermissionDecision] = []
        for capability in entry.required_capabilities:
            try:
                service, operation = capability.rsplit(".", 1)
                # Resolve only the *resource*, never identity or service/op, from
                # trusted host logic. A plugin cannot escalate by claiming a grant.
                skeleton = PermissionRequest(service, operation)
                resource_id = self._resource(caller, entry, skeleton, args)
                if resource_id is not None and not isinstance(resource_id, str):
                    raise InvalidPluginPermission("invalid host resource resolution")
                request = PermissionRequest(service, operation, resource_id)
                if self._scoped_broker is not None:
                    decision = self._scoped_broker.authorize(scoped_identity, request)
                else:
                    # Legacy metadata-only development fallback. Protected v10
                    # tool invocation MUST supply the scoped broker.
                    decision = self._broker.authorize(identity, request)
                # Core actor and account/project ACL are additional, even for
                # an all_authorized plugin grant.
                if self._acl(caller, entry, request, decision) is not True:
                    raise PluginPermissionDenied("actor resource ACL denied")
            except (ValueError, PluginPermissionDenied, InvalidPluginPermission) as exc:
                raise CatalogDenied("tool unavailable or permission denied") from exc
            decisions.append(decision)
        if not is_current():
            raise CatalogDenied("tool retired during permission evaluation")
        return tuple(decisions)

    async def execute(
        self, caller: TrustedCaller, entry: ToolEntry, args: dict[str, Any],
        is_current: Callable[[], bool],
    ) -> Any:
        # Durable host audit is mandatory, including for denied invocations.
        # Fail closed if audit cannot record the attempt.
        self._audit("attempt", caller, entry)
        try:
            self._check_grants(caller, entry, args, is_current)
        except Exception:
            self._audit("denied", caller, entry)
            raise
        self._audit("authorized", caller, entry)

        def pre_effect() -> tuple[PermissionDecision | ScopedPermissionDecision, ...]:
            # Call AFTER any await, ideally under the Core transaction lock.
            decisions = self._check_grants(caller, entry, args, is_current)
            self._audit("pre_effect", caller, entry)
            return decisions

        # Handler is trusted Core transport only; never plugin Python.
        # The handler is contractually required to call pre_effect before any
        # irreversible mutation, including after awaits or queuing.
        result = self._dispatch(caller, entry, args, pre_effect)
        if inspect.isawaitable(result):
            result = await result
        self._audit("completed", caller, entry)
        return result


__all__ = ["BrokeredToolHost"]

"""Core-owned, separately authorized TWO-service Wasmtime WIT integration.

A synthetic v10 CRM guest chooses slot 0 (contact engagement) and slot 1
(contact priority). Each slot is resolved solely by trusted Core host code
into a separately registered service, resource ACL and *original exact*
installation-scoped grant. The Runner has no decision authority.

No production Postmaster contacts, email/HTTP, plugin DB, UI or Portainer
runtime is touched. This fixed Component Model fixture is development-only.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import secrets
from typing import Callable

from .plugin_atomic_permission_v10 import (
    SqliteAtomicGrantFence, AtomicFenceUnavailable,
)
from .plugin_authority_ledger_v10 import (
    AuthorityDenied, CoreAuthorityLedger,
)
from .plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry, CoreInvocationContext,
    CoreServiceDefinition, CoreServiceRead,
)
from .plugin_crm_wit_adapter_v10 import ContactStore, CONTACT_RE
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from .plugin_permissions_v10 import PluginPermissionDenied
from .plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from .plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_scoped_permissions_v10 import ScopedPermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller

_PLUGIN = "com.postmaster.multi-service"
_SURFACE = "contacts.service.lookup"
_FIELDS = ("engagement_level", "priority")
_CAPABILITIES = ("contacts.list_full", "contacts.priority_view")
_OPERATIONS = ("read_engagement", "read_priority")
_MAX_VALUES = (5, 3)


@dataclass(frozen=True)
class MultiServiceProposal:
    tenant_id: str
    contact_id: str
    contact_revision: int
    proposed_scalar: int


@dataclass(frozen=True, repr=False)
class _FieldReadReceipt:
    """Host-only domain revision and field identity evidence."""

    context: CoreInvocationContext = field(repr=False)
    slot: int
    revision: int
    scalar: int


class CoreMultiWitServiceAdapter:
    """Run a real guest selecting 2 Core services with 2 independent grants."""

    def __init__(
        self, *, contacts: ContactStore,
        authority: CoreAuthorityLedger,
        scoped: ScopedPermissionBroker,
        registry: SurfaceRegistry,
        runner: RunnerMultiServiceClient,
        runner_generation: int,
        host_session_for: Callable[[TrustedCaller], str],
        actor_may_read: Callable[[TrustedCaller, str, int], bool],
        actor_may_dispatch: Callable[[TrustedCaller, ActiveContribution, Surface, str], bool],
        services: CoreInvocationServiceRegistry | None = None,
        timeout_seconds: float = 3.5,
    ) -> None:
        if (
            not isinstance(contacts, ContactStore)
            or not contacts._authority_required or not contacts._scoped_required
            or not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(scoped, ScopedPermissionBroker)
            or contacts._fence._broker is not scoped._broker
            or authority._broker is not scoped._broker
            or not isinstance(registry, SurfaceRegistry) or not registry.multi_tenant
            or not isinstance(
                runner, (RunnerMultiServiceClient,RunnerFlexibleServiceClient),
            )
            or type(runner_generation) is not int or runner_generation < 1
            or not callable(host_session_for)
            or not callable(actor_may_read) or not callable(actor_may_dispatch)
            or type(timeout_seconds) not in (int, float)
            or not .1 <= timeout_seconds <= 3.5
        ):
            raise TypeError("paired Core registry, authenticated actor, broker and domain service required")
        self._contacts = contacts
        self._authority = authority
        self._scoped = scoped
        self._surfaces = registry
        self._runner = runner
        self._generation = runner_generation
        self._session_for = host_session_for
        self._may_read = actor_may_read
        self._may_dispatch = actor_may_dispatch
        self._fence = SqliteAtomicGrantFence(scoped._broker)
        self._timeout = float(timeout_seconds)
        if services is not None and (
            not isinstance(services, CoreInvocationServiceRegistry)
            or services._authority is not authority
            or services._scoped is not scoped
        ):
            raise TypeError("Core service registry must use same authority ledger")
        self.services = services or CoreInvocationServiceRegistry(
            authority=authority, scoped=scoped,
        )
        for slot in (0, 1):
            self.services.register_by_host(
                CoreServiceDefinition(
                    "contacts", _OPERATIONS[slot],
                    _CAPABILITIES[slot], 0, _MAX_VALUES[slot],
                ),
                read=lambda context, selected=slot: self._read_field(context, selected),
                revalidate=self._revalidate,
            )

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
            or not isinstance(contact_id, str)
            or not CONTACT_RE.fullmatch(contact_id)
        ):
            raise SurfaceDenied("unrecognized authorized WIT multi-service surface")
        point = self._surfaces.authorize_dispatch(
            caller, entry, expected_kind="service",
            may_consume=lambda actor, contribution, surface:
                self._may_dispatch(actor, contribution, surface, contact_id) is True,
        )
        if point.name != _SURFACE or point.required_capability != _CAPABILITIES[0]:
            raise SurfaceDenied("Core multi-service surface lacks fixed read capability")

    def _validate_read(self, context: CoreInvocationContext, slot: int) -> None:
        if (
            not isinstance(context, CoreInvocationContext)
            or type(slot) is not int or slot not in (0, 1)
            or context.artifact.plugin_id != _PLUGIN
            or context.installation_generation != self._generation
            or context.capability != _CAPABILITIES[slot]
            or not CONTACT_RE.fullmatch(context.resource_id)
            or self._may_read(context.caller, context.resource_id, slot) is not True
        ):
            raise SurfaceDenied("Core field service actor/slot/capability denied")

    def _read_field(
        self, context: CoreInvocationContext, slot: int,
    ) -> CoreServiceRead:
        """Read only one field after paired-domain Core+broker SQL reservation."""
        self._validate_read(context, slot)
        try:
            with self._contacts._lock, self._contacts._db() as db:
                with self._fence.transaction(db) as locked:
                    locked.verify_authority(
                        context.authority_ticket,
                        caller=context.caller, artifact=context.artifact,
                        resource_id=context.resource_id, capability=context.capability,
                    )
                    locked.verify_scoped(
                        context.decision.installation, (context.decision,),
                    )
                    row = db.execute(
                        """SELECT engagement_level, priority, revision
                           FROM crm_fixture_contacts
                           WHERE tenant_id=? AND contact_id=?""",
                        (context.caller.tenant_id, context.resource_id),
                    ).fetchone()
                    if row is None:
                        raise SurfaceDenied("Core contact unavailable")
                    val = int(row[_FIELDS[slot]])
                    revision = int(row["revision"])
                    if not (0 <= val <= _MAX_VALUES[slot]
                            and 1 <= revision <= 2_000_000_000):
                        raise SurfaceDenied("Core field value outside service contract")
                    return CoreServiceRead(
                        val, _FieldReadReceipt(context, slot, revision, val),
                    )
        except (AuthorityDenied, PluginPermissionDenied, AtomicFenceUnavailable) as exc:
            raise SurfaceDenied("Core field grant unavailable") from exc

    def _revalidate(self, read: CoreServiceRead) -> None:
        if (
            not isinstance(read, CoreServiceRead)
            or not isinstance(read.receipt, _FieldReadReceipt)
            or type(read.scalar) is not int
            or read.scalar != read.receipt.scalar
        ):
            raise SurfaceDenied("untrusted Core field receipt")
        receipt = read.receipt
        context, slot = receipt.context, receipt.slot
        self._validate_read(context, slot)
        try:
            with self._contacts._lock, self._contacts._db() as db:
                with self._fence.transaction(db) as locked:
                    locked.verify_authority(
                        context.authority_ticket,
                        caller=context.caller, artifact=context.artifact,
                        resource_id=context.resource_id, capability=context.capability,
                    )
                    locked.verify_scoped(
                        context.decision.installation, (context.decision,),
                    )
                    row = db.execute(
                        """SELECT engagement_level, priority, revision
                           FROM crm_fixture_contacts
                           WHERE tenant_id=? AND contact_id=?""",
                        (context.caller.tenant_id, context.resource_id),
                    ).fetchone()
                    if (
                        row is None
                        or int(row["revision"]) != receipt.revision
                        or int(row[_FIELDS[slot]]) != receipt.scalar
                    ):
                        raise SurfaceDenied("Core field changed during WIT execution")
        except (AuthorityDenied, PluginPermissionDenied, AtomicFenceUnavailable) as exc:
            raise SurfaceDenied("Core field authorization revoked") from exc

    async def evaluate(
        self, caller: TrustedCaller, entry: ActiveContribution,
        *, contact_id: str,
    ) -> MultiServiceProposal:
        self._authorize_surface(caller, entry, contact_id)
        contexts: dict[int, CoreInvocationContext] = {}
        outer_id = secrets.token_hex(16)
        read_values: dict[int, int] = {}
        try:
            # Core preflights BOTH independent actor ACLs, exact tenant
            # installation and selected grants BEFORE opening a Runner socket.
            # Neither field is read until WASM requests its slot.
            for slot in (0, 1):
                contexts[slot] = self.services.open_by_host(
                    caller=caller, artifact=entry.identity,
                    runner_generation=self._generation,
                    resource_id=contact_id,
                    capability=_CAPABILITIES[slot],
                    host_session_id=self._session_for(caller),
                    service="contacts", operation=_OPERATIONS[slot],
                )

            def requested_service(slot: int) -> int:
                if type(slot) is not int or slot not in contexts or slot in read_values:
                    raise SurfaceDenied("guest requested unauthorized or duplicate Core service")
                self._authorize_surface(caller, entry, contact_id)
                ctx = contexts[slot]
                value = self.services.call_from_runner(
                    ctx, invocation_id=ctx.invocation_id,
                    service="contacts", operation=_OPERATIONS[slot],
                )
                read_values[slot] = value
                return value

            try:
                proposal = await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.invoke, entry.identity,
                        runner_generation=self._generation,
                        invocation_id=outer_id,
                        read_slot=requested_service,
                    ),
                    timeout=self._timeout,
                )
            except (RunnerIPCError, RunnerIPCRejected, asyncio.TimeoutError) as exc:
                raise SurfaceDenied("typed WIT services transport unavailable") from exc

            if (
                set(read_values) != {0, 1}
                or type(proposal) is not int
                or proposal != 100 + 8 * read_values[0] + read_values[1]
            ):
                raise SurfaceDenied("guest returned incomplete or forged service proposal")

            self._authorize_surface(caller, entry, contact_id)
            receipts = [
                self.services.finish_by_host(
                    contexts[slot], proposed_scalar=48 + read_values[slot],
                )
                for slot in (0, 1)
            ]
            if any(not isinstance(read.receipt, _FieldReadReceipt) for read in receipts):
                raise SurfaceDenied("invalid Core field revision receipt")
            if receipts[0].receipt.revision != receipts[1].receipt.revision:
                raise SurfaceDenied("Core fields have inconsistent revisions")
            return MultiServiceProposal(
                caller.tenant_id, contact_id,
                receipts[0].receipt.revision, proposal,
            )
        finally:
            # Fail closed even when a grant is missing, WASM errors, services
            # are retired or async timeout leaves a Python worker running.
            for ctx in contexts.values():
                self.services.close_by_host(ctx)


__all__ = ["CoreMultiWitServiceAdapter", "MultiServiceProposal"]

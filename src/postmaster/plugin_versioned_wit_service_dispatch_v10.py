"""Versioned WIT import dispatch pinned by trusted Core to installed plugin.

This is the v10 development fixture implementation of the host-owned Core
WIT import catalog. The guest chooses a numeric slot, NOT a capability.
Each imported slot is resolved through the exact installation-pinned,
canonical-hash versioned WIT contract and independently approved scoped grant.
The Rust Runner echoes the contract hash, but has no grant issuing authority.

No installed runtime/contacts/mail/real plugins are activated.
"""
from __future__ import annotations

import asyncio
import secrets

from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog, WitImportDefinition, PinnedWitImportContract,
    WIT_ABI, contact_fixture_manifest,
)
from .plugin_core_service_registry_v10 import CoreInvocationContext
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, SurfaceDenied,
)
from .plugin_multi_wit_service_dispatch_v10 import (
    CoreMultiWitServiceAdapter, MultiServiceProposal, _FieldReadReceipt,
)
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_tool_catalog_v10 import TrustedCaller


class CoreVersionedMultiWitServiceAdapter(CoreMultiWitServiceAdapter):
    """Fixed two-field guest backed by independently pinned versioned ABI."""

    def __init__(
        self, *, catalog: CoreWitImportCatalog | None = None, **kwargs,
    ) -> None:
        # The base initializes protected SQL Core field handlers; these
        # are trusted host registrations, not guest-provided services.
        super().__init__(**kwargs)
        if catalog is None:
            catalog = CoreWitImportCatalog(
                authority=self._authority, services=self.services,
            )
        elif (
            not isinstance(catalog, CoreWitImportCatalog)
            or catalog._authority is not self._authority
            or catalog._services is not self.services
        ):
            raise TypeError("paired Core WIT catalog and service authority required")
        self.catalog = catalog

    @staticmethod
    def _fixture_contract(snapshot: PinnedWitImportContract) -> tuple[WitImportDefinition, ...]:
        """Actual compiled WAT fixture allows precisely these two slots.

        The trusted Core catalog can represent additional services, but this
        *concrete* fixture cannot automatically add/reorder imported host
        functions or reuse a slot for a different privilege.
        """
        expected = contact_fixture_manifest()
        if (
            not isinstance(snapshot, PinnedWitImportContract)
            or snapshot.manifest != expected
            or snapshot.digest != expected.digest
            or snapshot.manifest.abi != WIT_ABI
        ):
            raise SurfaceDenied("installed WIT contract differs from fixed compiled guest ABI")
        return snapshot.manifest.imports

    async def evaluate(
        self, caller: TrustedCaller, entry: ActiveContribution, *,
        contact_id: str,
    ) -> MultiServiceProposal:
        self._authorize_surface(caller, entry, contact_id)
        snapshot = self.catalog.current_for_host(
            tenant_id=caller.tenant_id,
            artifact=entry.identity,
            generation=self._generation,
            abi=WIT_ABI,
        )
        manifest = self._fixture_contract(snapshot)
        contexts: dict[int, CoreInvocationContext] = {}
        values: dict[int, int] = {}
        outer_id = secrets.token_hex(16)

        try:
            # Each declared slot is independently preflighted. The catalog
            # never grants rights: Core still requires the original exact
            # persisted actor ACL, session, installation and user approval.
            for declaration in manifest:
                self.catalog.assert_current(snapshot)
                contexts[declaration.slot] = self.services.open_by_host(
                    caller=caller, artifact=entry.identity,
                    runner_generation=self._generation,
                    resource_id=contact_id,
                    capability=declaration.required_capability,
                    host_session_id=self._session_for(caller),
                    service=declaration.service, operation=declaration.operation,
                )

            def requested_service(slot: int) -> int:
                self._authorize_surface(caller, entry, contact_id)
                declared = self.catalog.resolve_by_host(snapshot, slot)
                context = contexts.get(slot)
                if (
                    context is None or slot in values
                    or context.capability != declared.required_capability
                ):
                    raise SurfaceDenied("undeclared, duplicate or unapproved WIT service")
                value = self.services.call_from_runner(
                    context, invocation_id=context.invocation_id,
                    service=declared.service, operation=declared.operation,
                )
                # Contract revocation after SQLite read also fails closed,
                # before its scalar can be returned through the Runner.
                self.catalog.assert_current(snapshot)
                if (
                    type(value) is not int
                    or not declared.min_value <= value <= declared.max_value
                ):
                    raise SurfaceDenied("Core service returned outside WIT contract")
                values[slot] = value
                return value

            try:
                proposal = await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.invoke_versioned, entry.identity,
                        runner_generation=self._generation,
                        invocation_id=outer_id,
                        abi=snapshot.manifest.abi,
                        manifest_sha256=snapshot.digest,
                        read_slot=requested_service,
                    ),
                    timeout=self._timeout,
                )
            except (RunnerIPCError, RunnerIPCRejected, asyncio.TimeoutError) as exc:
                raise SurfaceDenied("versioned Core WIT import IPC denied or timed out") from exc

            if (
                set(values) != {0, 1}
                or type(proposal) is not int
                or proposal != 100 + 8 * values[0] + values[1]
            ):
                raise SurfaceDenied("untrusted versioned WIT guest proposal rejected")
            self._authorize_surface(caller, entry, contact_id)
            self.catalog.assert_current(snapshot)

            receipts = []
            for item in manifest:
                self.catalog.assert_current(snapshot)
                receipts.append(self.services.finish_by_host(
                    contexts[item.slot],
                    proposed_scalar=48 + values[item.slot],
                ))
            if (
                any(not isinstance(read.receipt, _FieldReadReceipt)
                    for read in receipts)
                or receipts[0].receipt.revision != receipts[1].receipt.revision
            ):
                raise SurfaceDenied("Core WIT service contact revisions disagree")

            # Core grants can change between the two independent
            # finalizations: check original authority again for *both*
            # before returning to caller. This is a local read-only
            # proposal, not an atomic distributed-effects guarantee.
            for item in manifest:
                self.services._verify_original(contexts[item.slot])
            self.catalog.assert_current(snapshot)
            self._authorize_surface(caller, entry, contact_id)
            return MultiServiceProposal(
                caller.tenant_id, contact_id,
                receipts[0].receipt.revision, proposal,
            )
        finally:
            for ctx in contexts.values():
                self.services.close_by_host(ctx)


__all__ = ["CoreVersionedMultiWitServiceAdapter"]

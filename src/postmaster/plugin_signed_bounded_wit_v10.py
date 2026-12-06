"""Core-v10 reviewed flexible signed WIT: two Core reads + one provider read.

The signed package pins an exact canonical WIT v2 manifest with 3 slots.
The Rust Runner can enforce 3..8 scalar slots using only trusted numeric
bounds, but this first Core adapter deliberately supports EXACTLY the one
reviewed 3-service arrangement, never dynamically guest-defined rights.

All three WIT grants and the independent HTTPS grant remain Core-owned.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import secrets

from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog, WIT_ABI, bounded_three_slot_manifest,
)
from .plugin_core_service_registry_v10 import CoreInvocationContext
from .plugin_core_typed_provider_v10 import (
    CoreTypedProviderDefinition,_ProviderReadReceipt,
)
from .plugin_extension_surfaces_v10 import ActiveContribution,SurfaceDenied
from .plugin_multi_wit_service_dispatch_v10 import (
    CoreMultiWitServiceAdapter,_FieldReadReceipt,
)
from .plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from .plugin_runner_ipc_v10 import RunnerIPCError,RunnerIPCRejected
from .plugin_tool_catalog_v10 import TrustedCaller


@dataclass(frozen=True)
class BoundedWitThreeServiceProposal:
    tenant_id:str
    contact_id:str
    contact_revision:int
    provider_scalar:int
    proposed_scalar:int


class CoreSignedBoundedWitAdapter(CoreMultiWitServiceAdapter):
    """Actual signed three-service guest with per-slot original grant fences."""

    def __init__(
        self,*,catalog:CoreWitImportCatalog,
        provider_definition:CoreTypedProviderDefinition,**kwargs,
    ):
        super().__init__(**kwargs)
        if (
            not isinstance(self._runner,RunnerFlexibleServiceClient)
            or not isinstance(catalog,CoreWitImportCatalog)
            or catalog._authority is not self._authority
            or catalog._services is not self.services
            or not isinstance(provider_definition,CoreTypedProviderDefinition)
            or provider_definition.service.service!="provider"
            or provider_definition.service.operation!="read_scalar"
            or provider_definition.service.capability!="provider.read_scalar"
            or provider_definition.service.min_value!=0
            or provider_definition.service.max_value!=1
            or provider_definition.projection.kind!="boolean"
            or provider_definition.service not in self.services.definitions_by_host()
        ):
            raise TypeError("paired Core signed 3-slot WIT and typed provider service required")
        self.catalog=catalog
        self.provider_definition=provider_definition

    async def evaluate(
        self,caller:TrustedCaller,entry:ActiveContribution,*,
        contact_id:str,
    )->BoundedWitThreeServiceProposal:
        self._authorize_surface(caller,entry,contact_id)
        snapshot=self.catalog.current_for_host(
            tenant_id=caller.tenant_id,artifact=entry.identity,
            generation=self._generation,abi=WIT_ABI,
        )
        expected=bounded_three_slot_manifest()
        if snapshot.manifest!=expected:
            raise SurfaceDenied("signed flexible WIT contract not explicitly reviewed")
        declared={e.slot:e for e in snapshot.manifest.imports}
        if tuple(sorted(declared))!=(0,1,2):
            raise SurfaceDenied("signed bounded WIT requires 3 exact slots")
        expected_resource={
            0:contact_id,1:contact_id,
            2:self.provider_definition.destination_id,
        }
        contexts:dict[int,CoreInvocationContext]={}
        values:dict[int,int]={}
        outer_id=secrets.token_hex(16)
        try:
            # Three distinct selected WIT grants and their actor ACLs MUST
            # exist before sending even the first Runner IPC request.
            session=self._session_for(caller)
            for slot in (0,1,2):
                self.catalog.assert_current(snapshot)
                contract=declared[slot]
                contexts[slot]=self.services.open_by_host(
                    caller=caller,artifact=entry.identity,
                    runner_generation=self._generation,
                    resource_id=expected_resource[slot],
                    capability=contract.required_capability,
                    host_session_id=session,
                    service=contract.service,
                    operation=contract.operation,
                )

            def requested_service(slot:int)->int:
                self._authorize_surface(caller,entry,contact_id)
                declared_now=self.catalog.resolve_by_host(snapshot,slot)
                context=contexts.get(slot)
                if (
                    type(slot) is not int or slot in values
                    or context is None or declared_now!=declared[slot]
                    or context.resource_id!=expected_resource[slot]
                    or context.caller!=caller
                    or context.artifact!=entry.identity
                    or context.installation_generation!=self._generation
                ):
                    raise SurfaceDenied("signed WIT slot/resource altered during callback")
                scalar=self.services.call_from_runner(
                    context,invocation_id=context.invocation_id,
                    service=declared_now.service,
                    operation=declared_now.operation,
                )
                if (
                    type(scalar) is not int
                    or not declared_now.min_value<=scalar<=declared_now.max_value
                ):
                    raise SurfaceDenied("signed WIT Core scalar outside review")
                self.catalog.assert_current(snapshot)
                values[slot]=scalar
                return scalar

            try:
                proposed=await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.invoke_signed,entry.identity,
                        runner_generation=self._generation,
                        invocation_id=outer_id,
                        contract=snapshot,
                        read_slot=requested_service,
                    ),
                    timeout=self._timeout,
                )
            except (RunnerIPCError,RunnerIPCRejected,asyncio.TimeoutError) as exc:
                raise SurfaceDenied("signed flexible WIT Runner transport denied") from exc
            if (
                set(values)!={0,1,2}
                or type(proposed) is not int
                or proposed!=1000+64*values[0]+8*values[1]+values[2]
            ):
                raise SurfaceDenied("signed flexible WIT proposal not justified by original reads")
            self._authorize_surface(caller,entry,contact_id)
            self.catalog.assert_current(snapshot)
            receipts=[
                self.services.finish_by_host(
                    contexts[slot],proposed_scalar=48+values[slot],
                )
                for slot in (0,1,2)
            ]
            if (
                any(not isinstance(read.receipt,_FieldReadReceipt)
                    for read in receipts[:2])
                or receipts[0].receipt.context is not contexts[0]
                or receipts[1].receipt.context is not contexts[1]
                or receipts[0].receipt.revision!=receipts[1].receipt.revision
                or not isinstance(receipts[2].receipt,_ProviderReadReceipt)
                or receipts[2].receipt.context is not contexts[2]
            ):
                raise SurfaceDenied("signed WIT contact revision or provider grant invalidated")
            self.catalog.assert_current(snapshot)
            return BoundedWitThreeServiceProposal(
                caller.tenant_id,contact_id,receipts[0].receipt.revision,
                values[2],proposed,
            )
        finally:
            # A late callback on a timed-out Python worker sees closed WIT
            # leases and refuses access; no grant authority is retained.
            for context in contexts.values():
                self.services.close_by_host(context)


__all__=["CoreSignedBoundedWitAdapter","BoundedWitThreeServiceProposal"]

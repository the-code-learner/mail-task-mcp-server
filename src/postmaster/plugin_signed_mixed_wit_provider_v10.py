"""Real signed multi-service WIT guest: one Core contact + one provider read.

The signed guest uses the existing fixed Component Model import and calls
read-scalar(0) then read-scalar(1). Slot 0 binds a real transactional Core
contact snapshot; slot 1 binds a Core-reviewed external GET returning ONLY
one bounded scalar. This is a fixed two-slot *reviewed* fixture, not a
generic dynamic WIT/network interface. Both original WIT grants and the
provider HTTP grant are independently checked again at finalization.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import secrets

from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog, WIT_ABI, signed_mixed_provider_read_manifest,
)
from .plugin_core_service_registry_v10 import (
    CoreInvocationContext, CoreInvocationServiceRegistry,
)
from .plugin_core_typed_provider_v10 import (
    CoreTypedProviderDefinition, _ProviderReadReceipt,
)
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, SurfaceDenied,
)
from .plugin_multi_wit_service_dispatch_v10 import (
    CoreMultiWitServiceAdapter, _FieldReadReceipt,
)
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_tool_catalog_v10 import TrustedCaller


@dataclass(frozen=True)
class MixedTypedProviderProposal:
    """Safe Core-only proposal: no provider URL, token or JSON receipt."""

    tenant_id: str
    contact_id: str
    contact_revision: int
    provider_scalar: int
    proposed_scalar: int


class CoreSignedMixedWitProviderAdapter(CoreMultiWitServiceAdapter):
    """Signed installed WIT -> contact+external GET with exact triple grants."""

    def __init__(
        self, *, catalog:CoreWitImportCatalog,
        provider_definition:CoreTypedProviderDefinition, **kwargs,
    ):
        super().__init__(**kwargs)
        if (
            not isinstance(catalog,CoreWitImportCatalog)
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
            raise TypeError("paired Core signed typed-provider WIT fixture required")
        self.catalog=catalog
        self.provider_definition=provider_definition

    async def evaluate(
        self, caller:TrustedCaller, entry:ActiveContribution, *,
        contact_id:str,
    ) -> MixedTypedProviderProposal:
        self._authorize_surface(caller,entry,contact_id)
        snapshot=self.catalog.current_for_host(
            tenant_id=caller.tenant_id,artifact=entry.identity,
            generation=self._generation,abi=WIT_ABI,
        )
        manifest=signed_mixed_provider_read_manifest()
        if snapshot.manifest!=manifest:
            raise SurfaceDenied("signed WIT package does not declare approved mixed service ABI")
        definitions={item.slot:item for item in snapshot.manifest.imports}
        if tuple(sorted(definitions))!=(0,1):
            raise SurfaceDenied("unexpected signed mixed WIT service slots")
        expected_resource={
            0: contact_id,
            1: self.provider_definition.destination_id,
        }
        contexts:dict[int,CoreInvocationContext]={}
        values:dict[int,int]={}
        outer_id=secrets.token_hex(16)
        try:
            # The Core preflights BOTH independent original selected WIT
            # grants before the Runner socket is opened. Provider read will
            # require a THIRD independently approved network.http grant.
            host_session=self._session_for(caller)
            for slot in (0,1):
                self.catalog.assert_current(snapshot)
                declared=definitions[slot]
                contexts[slot]=self.services.open_by_host(
                    caller=caller,artifact=entry.identity,
                    runner_generation=self._generation,
                    resource_id=expected_resource[slot],
                    capability=declared.required_capability,
                    host_session_id=host_session,
                    service=declared.service,operation=declared.operation,
                )

            def requested_service(slot:int)->int:
                self._authorize_surface(caller,entry,contact_id)
                declared=self.catalog.resolve_by_host(snapshot,slot)
                context=contexts.get(slot)
                if (
                    type(slot) is not int or slot in values
                    or context is None or declared != definitions[slot]
                    or context.resource_id!=expected_resource[slot]
                    or context.caller!=caller
                    or context.artifact!=entry.identity
                    or context.installation_generation!=self._generation
                ):
                    raise SurfaceDenied("unexpected signed WIT import or Core resource")
                value=self.services.call_from_runner(
                    context,invocation_id=context.invocation_id,
                    service=declared.service,operation=declared.operation,
                )
                if type(value) is not int or not declared.min_value<=value<=declared.max_value:
                    raise SurfaceDenied("provider returned invalid signed WIT scalar")
                # Reject a publisher/grant/catalog retirement during a
                # blocked provider HTTP read before the guest sees its scalar.
                self.catalog.assert_current(snapshot)
                values[slot]=value
                return value

            try:
                proposed=await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.invoke_versioned,entry.identity,
                        runner_generation=self._generation,
                        invocation_id=outer_id,
                        abi=WIT_ABI,manifest_sha256=snapshot.digest,
                        read_slot=requested_service,
                    ),
                    timeout=self._timeout,
                )
            except (RunnerIPCError,RunnerIPCRejected,asyncio.TimeoutError) as exc:
                raise SurfaceDenied("signed WIT provider Runner transport failed") from exc
            if (
                set(values)!={0,1} or type(proposed) is not int
                or proposed!=100+8*values[0]+values[1]
            ):
                raise SurfaceDenied("signed mixed WIT returned an invalid proposal")
            self._authorize_surface(caller,entry,contact_id)
            self.catalog.assert_current(snapshot)
            # Finish rechecks ORIGINAL session, selected service grants,
            # exact contact revision AND provider's original HTTP grant,
            # not any replacement grant minted after the network request.
            first=self.services.finish_by_host(
                contexts[0],proposed_scalar=48+values[0],
            )
            second=self.services.finish_by_host(
                contexts[1],proposed_scalar=48+values[1],
            )
            if (
                not isinstance(first.receipt,_FieldReadReceipt)
                or not isinstance(second.receipt,_ProviderReadReceipt)
                or first.receipt.context is not contexts[0]
                or second.receipt.context is not contexts[1]
            ):
                raise SurfaceDenied("signed WIT Core service receipts invalid")
            self.catalog.assert_current(snapshot)
            return MixedTypedProviderProposal(
                caller.tenant_id,contact_id,first.receipt.revision,
                values[1],proposed,
            )
        finally:
            # Includes a callback racing a supervisor timeout or a revoked
            # package: a late WIT import can no longer read any Core service.
            for context in contexts.values():
                self.services.close_by_host(context)


__all__=[
    "CoreSignedMixedWitProviderAdapter","MixedTypedProviderProposal",
]

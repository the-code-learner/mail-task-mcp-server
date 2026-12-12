"""Host-owned signed WIT v2 dispatch for independently reviewed 3–8 slots.

This adapter works over the existing exact numeric Wasmtime/Unix IPC ABI;
slot->service->resource is resolved exclusively by trusted Core host code.
The publisher signature and Core-reviewed contract are independently required,
but neither is a permission: EVERY selected resource and actor session is
checked by the existing Core service ledger at preflight, callback and finish.

No extra HTTP, WASI, filesystem, raw message or credential import is created.
This development adapter currently extends the contacts.service.lookup
surface with additional reviewed, independently authorized services.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import secrets
from typing import Callable

from .plugin_core_reviewed_wit_policy_v10 import (
    CoreReviewedSignedWitPolicy,
)
from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog,PinnedWitImportContract,WIT_ABI,
)
from .plugin_core_service_registry_v10 import CoreInvocationContext
from .plugin_extension_surfaces_v10 import (
    ActiveContribution,SurfaceDenied,
)
from .plugin_multi_wit_service_dispatch_v10 import CoreMultiWitServiceAdapter
from .plugin_permissions_v10 import RESOURCE_ID
from .plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from .plugin_runner_ipc_v10 import RunnerIPCError,RunnerIPCRejected
from .plugin_tool_catalog_v10 import TrustedCaller


@dataclass(frozen=True)
class ReviewedWitNumericProposal:
    """Safe Core-only summary; no resource grants or raw provider response."""

    tenant_id:str
    contact_id:str
    contact_revision:int
    signed_wit_sha256:str
    slot_count:int
    proposed_scalar:int


class CoreReviewedSignedWitServiceAdapter(CoreMultiWitServiceAdapter):
    """Fixed host-controlled service composition over signed 3–8 slot ABI.

    The host must provide:
      - resource_for_slot: never plugin-generated; resolve each signed
        service to a concrete Core-owned selected resource ID
      - validate_proposal: an independently reviewed business formula; a
        numeric WASM return is NEVER trusted as a self-validating outcome
    """

    def __init__(
        self,*,catalog:CoreWitImportCatalog,
        policy:CoreReviewedSignedWitPolicy,
        resource_for_slot:Callable[
            [TrustedCaller,ActiveContribution,str,PinnedWitImportContract,int],
            str,
        ],
        validate_proposal:Callable[[tuple[int,...],int],bool],
        **kwargs,
    ):
        super().__init__(**kwargs)
        if (
            not isinstance(self._runner,RunnerFlexibleServiceClient)
            or not isinstance(catalog,CoreWitImportCatalog)
            or not isinstance(policy,CoreReviewedSignedWitPolicy)
            or catalog._authority is not self._authority
            or catalog._services is not self.services
            or policy._catalog is not catalog
            or not callable(resource_for_slot)
            or not callable(validate_proposal)
        ):
            raise TypeError("paired Core signed WIT v2 review and host mappings required")
        self.catalog=catalog
        self.policy=policy
        self._resource_for_slot=resource_for_slot
        self._validate_proposal=validate_proposal

    async def evaluate(
        self,caller:TrustedCaller,entry:ActiveContribution,*,
        contact_id:str,
    )->ReviewedWitNumericProposal:
        self._authorize_surface(caller,entry,contact_id)
        snapshot=self.catalog.current_for_host(
            tenant_id=caller.tenant_id,artifact=entry.identity,
            generation=self._generation,abi=WIT_ABI,
        )
        if (
            snapshot.manifest.contract_version!=2
            or not 3<=len(snapshot.manifest.imports)<=8
        ):
            raise SurfaceDenied("signed WIT v2 import bounds or host review missing")
        key=(caller.tenant_id,entry.identity.installation_id)
        with self.catalog._lock:
            original=self.catalog._reviewed_origins.get(key)
        if original is None or original[0] is not self.policy:
            raise SurfaceDenied("signed WIT is not linked to its original Core review")
        # Catalog.assert_current checks signer, policy witness, service
        # implementation identity and signed incarnation on every call.
        self.catalog.assert_current(snapshot)
        slots=tuple(range(len(snapshot.manifest.imports)))
        requirements={x.slot:x for x in snapshot.manifest.imports}
        if tuple(sorted(requirements))!=slots:
            raise SurfaceDenied("noncontiguous signed WIT slots unavailable")

        resources={}
        # Host resolution performed before any Runner/guest interaction.
        for slot in slots:
            resource=self._resource_for_slot(
                caller,entry,contact_id,snapshot,slot,
            )
            if (
                type(resource) is not str
                or not RESOURCE_ID.fullmatch(resource)
                or (slot in (0,1) and resource!=contact_id)
            ):
                raise SurfaceDenied("signed Core WIT resource mapping not host-approved")
            resources[slot]=resource

        contexts:dict[int,CoreInvocationContext]={}
        values:dict[int,int]={}
        invocation_id=secrets.token_hex(16)
        try:
            session=self._session_for(caller)
            # Original actor session, signed generation, resource ACL and
            # each distinct selected user permission BEFORE any guest runs.
            for slot in slots:
                self.catalog.assert_current(snapshot)
                decl=requirements[slot]
                contexts[slot]=self.services.open_by_host(
                    caller=caller,artifact=entry.identity,
                    runner_generation=self._generation,
                    resource_id=resources[slot],
                    capability=decl.required_capability,
                    host_session_id=session,
                    service=decl.service,operation=decl.operation,
                )

            def requested_service(slot:int)->int:
                self._authorize_surface(caller,entry,contact_id)
                declared=self.catalog.resolve_by_host(snapshot,slot)
                context=contexts.get(slot)
                if (
                    type(slot) is not int
                    or slot in values
                    or context is None
                    or declared!=requirements[slot]
                    or context.resource_id!=resources[slot]
                    or context.caller!=caller
                    or context.artifact!=entry.identity
                    or context.installation_generation!=self._generation
                ):
                    raise SurfaceDenied("unexpected signed WIT Core service/resource callback")
                scalar=self.services.call_from_runner(
                    context,invocation_id=context.invocation_id,
                    service=declared.service,operation=declared.operation,
                )
                if (
                    type(scalar) is not int
                    or not declared.min_value<=scalar<=declared.max_value
                ):
                    raise SurfaceDenied("signed Core WIT scalar outside host contract")
                self.catalog.assert_current(snapshot)
                values[slot]=scalar
                return scalar

            try:
                proposed=await asyncio.wait_for(
                    asyncio.to_thread(
                        self._runner.invoke_signed,entry.identity,
                        runner_generation=self._generation,
                        invocation_id=invocation_id,
                        contract=snapshot,
                        read_slot=requested_service,
                    ),
                    timeout=self._timeout,
                )
            except (RunnerIPCError,RunnerIPCRejected,asyncio.TimeoutError) as exc:
                raise SurfaceDenied("signed reviewed WIT Runner IPC unavailable") from exc
            if (
                set(values)!=set(slots)
                or type(proposed) is not int
                or self._validate_proposal(
                    tuple(values[slot] for slot in slots),proposed,
                ) is not True
            ):
                raise SurfaceDenied("signed WIT guest numeric proposal is not justified")
            self._authorize_surface(caller,entry,contact_id)
            self.catalog.assert_current(snapshot)
            originals=[]
            for slot in slots:
                self.catalog.assert_current(snapshot)
                read=self.services.finish_by_host(
                    contexts[slot],proposed_scalar=48+values[slot],
                )
                originals.append(read)
            # Correlate revisions from all independently authorized Core
            # contact domain reads; provider services validate their own
            # original network grant in CoreServiceRegistry.finish_by_host.
            contact_revisions=[]
            for slot,read in zip(slots,originals):
                if requirements[slot].service=="contacts":
                    receipt=read.receipt
                    revision=getattr(receipt,"revision",None)
                    if (
                        type(revision) is not int or revision<1
                        or getattr(receipt,"context",None) is not contexts[slot]
                    ):
                        raise SurfaceDenied("Core contact service has no trusted revision receipt")
                    contact_revisions.append(revision)
            if (
                not contact_revisions
                or len(set(contact_revisions))!=1
            ):
                raise SurfaceDenied("signed WIT combined Core contact snapshot inconsistent")
            self.catalog.assert_current(snapshot)
            return ReviewedWitNumericProposal(
                caller.tenant_id,contact_id,contact_revisions[0],
                snapshot.digest,len(slots),proposed,
            )
        finally:
            # Timeouts/revocation close exact original invocation receipts.
            # A late Python IPC callback sees a missing original lease.
            for context in contexts.values():
                self.services.close_by_host(context)


__all__=[
    "CoreReviewedSignedWitServiceAdapter","ReviewedWitNumericProposal",
]

"""ONE original Core first-party native event -> REAL typed source-built Rust WIT.

This is a nondeployable host-only typed import-free acceptance bridge:
 * genuine signed JWT and first-party Knowledge/Scheduler source WAL event;
 * separately HMAC-attested native->generic outbox link;
 * reviewed, active tenant installation and owner selected resource scope;
 * same original Core-authority broker, original Core+kernel Runner parent;
 * irreversible generic WAL prepared->in_doubt BEFORE any Unix socket IPC;
 * one import-free typed WIT proposal, result checks and terminal HMAC.
No auto-retry, SMTP/IMAP/network, worker, guest imports, Core SQL from guest
or production plugin can be introduced through this fixture-only boundary.
"""
from __future__ import annotations

import os
from typing import Mapping

from postmaster.plugin_access_jwt_v10 import (
    CoreRequestIdentity,
)
from postmaster.plugin_core_event_handoff_v10 import CoreGenericEventHandoffV10
from postmaster.plugin_core_original_wit_event_bridge_v10 import (
    OriginalCorePureWitEventBridgeV10,OriginalPureWitEventReceiptV10,
)
from postmaster.plugin_extension_surfaces_v10 import ActiveContribution
from postmaster.plugin_runner_ipc_v10 import NativeEventPayloadV10,NATIVE_EVENT_SCHEMA_SHA256
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_wit_extension_dispatch_v10 import (
    CoreWitExtensionDispatcher,
)
from v10_original_mutable_core_runner_supervisor import (
    OriginalV10MutableCoreRunnerSupervisor,
)
from v10_original_native_event_outbox_materializer import (
    NativeCoreSourceEventMaterializer,
    NativeCoreOutboxVerifiedSource,
)
from v10_original_native_owner_event_subscriptions import (
    OriginalOwnerNativeEventSubscriptionLedger,
)


class OriginalNativeFirstPartyWitDenied(PermissionError):
    """Fixed refusal; original source body and event metadata never echoed."""


def _deny()->None:
    raise OriginalNativeFirstPartyWitDenied(
        "original first-party signed Core to numeric WIT delivery denied"
    )


class OriginalNativeFirstPartyPureWitBridge(OriginalCorePureWitEventBridgeV10):
    """Extend the EXISTING one-use Rust adapter with original source proof.

    The upstream adapter still performs every broker/grant/active generation
    fence and the real Rust evaluation, including irreversible in_doubt
    HMAC WAL before IPC and post-WIT broker recheck. Only its synthetic
    numeric SOURCE fingerprint is replaced with the *real original*
    native event + generic link proof, which is independently HMAC-audited.
    """

    def __init__(
        self,*,materializer:NativeCoreSourceEventMaterializer,
        handoff:CoreGenericEventHandoffV10,
        dispatcher:CoreWitExtensionDispatcher,
        identity:CoreRequestIdentity,
        domain:str,original_native_event_id:str,
        generic_queued_event_id:str,
        proof:NativeCoreOutboxVerifiedSource,
        subscription_ledger:OriginalOwnerNativeEventSubscriptionLedger,
        contribution:ActiveContribution,
        source_cursor:str|None=None,
    )->None:
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(materializer,NativeCoreSourceEventMaterializer)
            or not isinstance(handoff,CoreGenericEventHandoffV10)
            or handoff.source is not materializer.outbox
            or not isinstance(dispatcher,CoreWitExtensionDispatcher)
            or not isinstance(
                subscription_ledger,OriginalOwnerNativeEventSubscriptionLedger,
            )
            or subscription_ledger.materializer is not materializer
            or subscription_ledger.dispatcher is not dispatcher
            or getattr(
                handoff._owner_subscription_arm_guard,"__self__",None,
            ) is not subscription_ledger
            or getattr(
                handoff._owner_subscription_arm_guard,"__func__",None,
            ) is not (
                OriginalOwnerNativeEventSubscriptionLedger
                .assert_live_under_generic_arm_transaction_by_host
            )
            or dispatcher._surfaces is not handoff.source._surfaces
            or not isinstance(identity,CoreRequestIdentity)
            or not isinstance(identity.caller,TrustedCaller)
            or not identity.host_session_id
            or identity.caller.principal_id.startswith("plugin:")
            or not isinstance(proof,NativeCoreOutboxVerifiedSource)
            or not isinstance(
                subscription_ledger,OriginalOwnerNativeEventSubscriptionLedger,
            )
            or subscription_ledger.materializer is not materializer
            or subscription_ledger.dispatcher is not dispatcher
            or getattr(
                handoff._owner_subscription_arm_guard,"__self__",None,
            ) is not subscription_ledger
            or getattr(
                handoff._owner_subscription_arm_guard,"__func__",None,
            ) is not (
                OriginalOwnerNativeEventSubscriptionLedger
                .assert_live_under_generic_arm_transaction_by_host
            )
            or not isinstance(contribution,ActiveContribution)
            or type(proof.typed_payload) is not NativeEventPayloadV10
            or proof.typed_payload.event_name!=proof.event_name
            or proof.typed_payload.event_id!=generic_queued_event_id
            or proof.typed_payload.resource_handle!=proof.resource_handle
            or proof.original_native_event_id!=original_native_event_id
            or proof.queued_event_id!=generic_queued_event_id
            or proof.external_effects_authorized is not False
            or proof.auto_replay_allowed is not False
            or domain not in ("knowledge","scheduler")
            or dispatcher._session_for(identity.caller)!=identity.host_session_id
        ):
            _deny()
        super().__init__(
            handoff=handoff,dispatcher=dispatcher,
            explicit_import_free_fixture_only=True,
        )
        self.materializer=materializer
        self.identity=identity
        self.domain=domain
        self.native_event_id=original_native_event_id
        self.generic_queued_event_id=generic_queued_event_id
        self.source_cursor=source_cursor
        self.proof=proof
        self.subscription_ledger=subscription_ledger
        self.contribution=contribution

    def _broker_fence(
        self,caller:TrustedCaller,contribution:ActiveContribution,
        *,resource_id:str,
    )->None:
        """Recheck consent at EACH Core broker barrier, not only preflight.

        The original bridge calls this before prepare, AGAIN before the
        irreversible in_doubt WAL arm and AFTER the real Wasmtime callback.
        Revoking the owner subscription before arm prevents guest IPC;
        revoking it after arm leaves the attempt in_doubt, never retried.
        """
        super()._broker_fence(
            caller,contribution,resource_id=resource_id,
        )
        try:
            if (
                resource_id!=self.proof.resource_handle
                or caller!=self.identity.caller
                or self.subscription_ledger.authorize_original_native_event_by_host(
                    identity=self.identity,contribution=contribution,
                    domain=self.domain,
                    original_native_event_id=self.native_event_id,
                    generic_queued_event_id=self.generic_queued_event_id,
                ) is not True
            ):
                _deny()
        except BaseException:
            _deny()

    def _assert_original_numeric_source(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,event_id:str,
        resource_id:str,scalar_input:int,
    )->None:
        """Never trust a guest/model numeric value or forged source UUID."""
        try:
            if (
                caller!=self.identity.caller
                or event_id!=self.generic_queued_event_id
                or resource_id!=self.proof.resource_handle
                or type(scalar_input) is not int
                or scalar_input!=self.proof.deterministic_source_scalar
                or contribution.declaration.surface_name!=self.proof.event_name
                or contribution.identity.plugin_id!="com.postmaster.extensions"
                or contribution.identity.installation_id!="inst_extensions123"
                or contribution.declaration.export_name!="on_event"
            ):
                _deny()
            current=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain=self.domain,
                original_native_event_id=self.native_event_id,
                generic_queued_event_id=self.generic_queued_event_id,
                cursor=self.source_cursor,
            )
            if (current!=self.proof
                or self._dispatcher._surfaces.surface(caller,self.proof.event_name).schema_digest
                    !=NATIVE_EVENT_SCHEMA_SHA256):
                _deny()
            if self.subscription_ledger.authorize_original_native_event_by_host(
                identity=self.identity,contribution=contribution,
                domain=self.domain,original_native_event_id=self.native_event_id,
                generic_queued_event_id=self.generic_queued_event_id,
            ) is not True:
                _deny()
        except BaseException:
            _deny()


    async def _propose_after_arm_by_host(self,*,caller,contribution,
                                        resource_id,scalar_input):
        # The durable attempt was already burned. Re-audit exact source,
        # schema and owner-selected scope immediately before typed IPC.
        # Any mismatch leaves in_doubt, never falls back to numeric WIT.
        self._assert_original_numeric_source(caller=caller,contribution=contribution,
            event_id=self.generic_queued_event_id,resource_id=resource_id,
            scalar_input=scalar_input)
        payload=self.proof.typed_payload
        result=await self._dispatcher.propose(caller,contribution,surface_kind="event",
            resource_id=resource_id,scalar_input=scalar_input,native_event=payload)
        if (result.typed_payload_sha256!=payload.sha256()
            or result.typed_result_u64!=payload.expected_fixture_result()):
            _deny()
        return result


async def dispatch_original_native_first_party_wit_once_by_host(
    *,supervisor:OriginalV10MutableCoreRunnerSupervisor,
    materializer:NativeCoreSourceEventMaterializer,
    handoff:CoreGenericEventHandoffV10,
    dispatcher:CoreWitExtensionDispatcher,
    subscription_ledger:OriginalOwnerNativeEventSubscriptionLedger,
    signed_access_headers:Mapping[str,str],
    contribution:ActiveContribution,
    domain:str,original_native_event_id:str,
    generic_queued_event_id:str,
    source_cursor:str|None=None,
    explicit_owner_approval:bool=False,
)->OriginalPureWitEventReceiptV10:
    """Trusted Core-parent manual ONE-USE real Wasmtime numeric event.

    Not a FastMCP tool or operator web endpoint. The original source
    audit, generic HMAC link and owner/revocation proof run BEFORE invoking
    the existing supervisor's exact original authenticated WIT contract.
    The existing handoff claims in_doubt before any real Rust IPC and
    forbids an uncertain retry, even after host SIGKILL.
    """
    try:
        if (
            explicit_owner_approval is not True
            or not isinstance(supervisor,OriginalV10MutableCoreRunnerSupervisor)
            or supervisor.phase!="live"
            or not supervisor._runner_ready_by_host()
            or not isinstance(materializer,NativeCoreSourceEventMaterializer)
            or materializer.host is not supervisor.core
            or not isinstance(handoff,CoreGenericEventHandoffV10)
            or handoff.source is not materializer.outbox
            or not isinstance(dispatcher,CoreWitExtensionDispatcher)
            or dispatcher._surfaces is not handoff.source._surfaces
            or dispatcher._authority is not supervisor.core.access_bridge._authority
            or dispatcher._scoped._broker is not
               supervisor.core.access_bridge._authority._broker
            or dispatcher._generation!=3
            or not isinstance(signed_access_headers,Mapping)
            or not isinstance(contribution,ActiveContribution)
            or contribution.identity.plugin_id!="com.postmaster.extensions"
            or contribution.identity.installation_id!="inst_extensions123"
            or contribution.declaration.export_name!="on_event"
            or domain not in ("knowledge","scheduler")
            or not isinstance(original_native_event_id,str)
            or not isinstance(generic_queued_event_id,str)
        ):
            _deny()
        supervisor.core.recheck_by_host()
        identity=supervisor.core.access_bridge.authenticate_headers(
            signed_access_headers,
        )
        proof=materializer.prove_native_event_and_generic_link_by_host(
            identity=identity,domain=domain,
            original_native_event_id=original_native_event_id,
            generic_queued_event_id=generic_queued_event_id,
            cursor=source_cursor,
        )
        if (contribution.declaration.surface_name!=proof.event_name
            or dispatcher._surfaces.surface(identity.caller,proof.event_name).schema_digest
                !=NATIVE_EVENT_SCHEMA_SHA256):
            _deny()
        if subscription_ledger.authorize_original_native_event_by_host(
            identity=identity,contribution=contribution,
            domain=domain,original_native_event_id=original_native_event_id,
            generic_queued_event_id=generic_queued_event_id,
        ) is not True:
            _deny()
        bridge=OriginalNativeFirstPartyPureWitBridge(
            materializer=materializer,handoff=handoff,
            dispatcher=dispatcher,identity=identity,
            domain=domain,original_native_event_id=original_native_event_id,
            generic_queued_event_id=generic_queued_event_id,
            proof=proof,subscription_ledger=subscription_ledger,
            contribution=contribution,source_cursor=source_cursor,
        )
        result=await supervisor.dispatch_pure_original_wit_event_by_host(
            bridge=bridge,
            signed_access_headers=signed_access_headers,
            contribution=contribution,
            event_id=generic_queued_event_id,
            original_host_resource_id=proof.resource_handle,
            original_source_resource_handle=proof.resource_handle,
            pure_scalar_input=proof.deterministic_source_scalar,
            explicit_owner_approval=True,
        )
        if (
            not isinstance(result,OriginalPureWitEventReceiptV10)
            or result.source_event_id!=generic_queued_event_id
            or result.status!="accepted"
            or result.typed_payload_sha256!=proof.typed_payload.sha256()
            or result.typed_result_u64!=proof.typed_payload.expected_fixture_result()
            or result.external_effects_authorized is not False
            or result.auto_replay_allowed is not False
            or result.production_ready is not False
        ):
            _deny()
        materializer.audit_by_host()
        supervisor.core.recheck_by_host()
        return result
    except BaseException:
        _deny()


__all__=("OriginalNativeFirstPartyWitDenied",
         "OriginalNativeFirstPartyPureWitBridge",
         "dispatch_original_native_first_party_wit_once_by_host")

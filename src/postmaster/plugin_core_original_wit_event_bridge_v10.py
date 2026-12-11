"""First actual Core after-commit event -> real Rust/Wasmtime WIT proof.

This is deliberately limited to the ORIGINAL import-free, pure numeric
com.postmaster.extensions fixture. It must NEVER be used for SMTP, provider
requests, network, guest imports, a user-data mutation or production events.
Unlike the previous separately tested v10 primitives, this joins:
  1. committed Core domain SQLite event + HMAC source audit;
  2. authenticated, resource-scoped Core broker and exact session;
  3. durable prepared -> in_doubt WAL commit BEFORE real guest IPC;
  4. actual authenticated Unix socket Rust Wasmtime numeric proposal;
  5. repeat host broker and WIT contract verification + terminal receipt.
A crash at any moment after (3) is in_doubt, never automatically repeated.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass

from .plugin_authority_ledger_v10 import (
    AuthorityDenied, verify_authority_under_broker_fence,
)
from .plugin_core_event_handoff_v10 import (
    CoreEventHandoffReceiptV10, CoreGenericEventHandoffV10,
    CoreV10EventHandoffDenied,
)
from .plugin_extension_surfaces_v10 import ActiveContribution, SurfaceDenied
from .plugin_permissions_v10 import (
    PermissionRequest, PluginPermissionDenied,
)
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_scoped_permissions_v10 import ScopedInstallation
from .plugin_tool_catalog_v10 import TrustedCaller
from .plugin_wit_extension_dispatch_v10 import (
    CoreWitExtensionDispatcher, ExtensionProposal,
)

_PURE_FIXTURE_PLUGIN="com.postmaster.extensions"
_PURE_EVENT_EXPORT="on_event"


class CoreOriginalWitEventDenied(PermissionError):
    """Fixed refusal; neither source data nor Core security details exposed."""


def _deny()->None:
    raise CoreOriginalWitEventDenied(
        "original Core v10 source-authorized WIT event unavailable; no replay"
    )


@dataclass(frozen=True)
class OriginalPureWitEventReceiptV10:
    """A proposal receipt, NOT a provider acceptance or production event."""
    source_event_id:str
    claim_hash:str
    result_sha256:str
    proposal_scalar:int
    status:str="accepted"
    real_rust_wasmtime_ipc_checked:bool=True
    external_effects_authorized:bool=False
    auto_replay_allowed:bool=False
    production_ready:bool=False


class OriginalCorePureWitEventBridgeV10:
    """Development-only, non-autonomous Core -> pure WIT integration.

    All authoritative callbacks, sessions, installations, source handles
    and WASM fixture bytes originate in trusted Core host test plumbing.
    """

    def __init__(
        self,*,handoff:CoreGenericEventHandoffV10,
        dispatcher:CoreWitExtensionDispatcher,
        explicit_import_free_fixture_only:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or explicit_import_free_fixture_only is not True
            or not isinstance(handoff,CoreGenericEventHandoffV10)
            or not isinstance(dispatcher,CoreWitExtensionDispatcher)
            or dispatcher._surfaces is not handoff.source._surfaces
        ):
            _deny()
        self._handoff=handoff
        self._dispatcher=dispatcher

    def _broker_fence(
        self,caller:TrustedCaller,contribution:ActiveContribution,
        *,resource_id:str,
    )->None:
        """Real Core SQLite BEGIN IMMEDIATE: owner/session/resource/SCOPED grant."""
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(contribution,ActiveContribution)
            or contribution.tenant_id!=caller.tenant_id
            or contribution.identity.plugin_id!=_PURE_FIXTURE_PLUGIN
            or contribution.declaration.export_name!=_PURE_EVENT_EXPORT
            or type(resource_id) is not str
            or not 1<=len(resource_id)<=128
        ):
            _deny()
        dispatch=self._dispatcher
        try:
            point=dispatch._authorize_surface(
                caller,contribution,"event",resource_id,
            )
            if point.phase!="after_commit":
                _deny()
            capability=point.required_capability
            service,operation=capability.rsplit(".",1)
            request=PermissionRequest(service,operation,resource_id)
            session_id=dispatch._session_for(caller)
            ticket=dispatch._authority.issue_ticket(
                caller,contribution.identity,
                host_session_id=session_id,
                resource_id=resource_id,capability=capability,
            )
            if ticket.installation_generation!=dispatch._generation:
                _deny()
            installation=ScopedInstallation.from_host(
                caller.tenant_id,contribution.identity,dispatch._generation,
            )
            decision=dispatch._scoped.authorize(installation,request)
            broker=dispatch._scoped._broker
            with broker._lock,broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                verify_authority_under_broker_fence(
                    db,ticket,caller=caller,artifact=contribution.identity,
                    resource_id=resource_id,capability=capability,
                )
                dispatch._scoped.verify_decision_under_broker_fence(
                    db,decision,request,
                )
        except (
            AuthorityDenied,PluginPermissionDenied,ValueError,TypeError,
            KeyError,SurfaceDenied,
        ) as exc:
            raise CoreOriginalWitEventDenied(
                "original Core v10 signed WIT resource grant denied; no replay"
            ) from exc

    async def evaluate_original_after_commit_once(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,
        event_id:str,
        original_host_resource_id:str,
        pure_scalar_input:int,
        explicit_owner_approval:bool=False,
    )->OriginalPureWitEventReceiptV10:
        """Burn one WAL attempt BEFORE calling an authenticated real WIT guest.

        A prepared record is created only after full real Core broker
        preflight; after it is armed, all failures keep in_doubt. The
        caller must NEVER wrap this in an automatic retry.
        """
        if (
            explicit_owner_approval is not True
            or not isinstance(caller,TrustedCaller)
            or not isinstance(contribution,ActiveContribution)
            or type(event_id) is not str
            or type(pure_scalar_input) is not int
            or not 0<=pure_scalar_input<=7
        ):
            _deny()
        self._broker_fence(
            caller,contribution,resource_id=original_host_resource_id,
        )
        generation=self._dispatcher._generation
        prepared=self._handoff.prepare_once_by_host(
            caller=caller,contribution=contribution,
            generation=generation,event_id=event_id,
            explicit_owner_approval=True,
        )
        # Permission/actor/host session could change AFTER source review.
        # If revoked, retain prepared and refuse to mark uncertain.
        self._broker_fence(
            caller,contribution,resource_id=original_host_resource_id,
        )
        armed=self._handoff.arm_before_any_guest_ipc_by_host(
            caller=caller,contribution=contribution,
            generation=generation,event_id=event_id,
            claim_hash=prepared.claim_hash,explicit_core_dispatch=True,
        )
        if armed.status!="in_doubt" or armed.attempt_count!=1:
            _deny()

        # NO further Core mutation or guest I/O before the in_doubt
        # transaction is committed. This real probe is import-free and
        # returns a pure bounded scalar, never performing external effects.
        proposal=await self._dispatcher.propose(
            caller,contribution,surface_kind="event",
            resource_id=original_host_resource_id,
            scalar_input=pure_scalar_input,
        )
        if (
            not isinstance(proposal,ExtensionProposal)
            or proposal.tenant_id!=caller.tenant_id
            or proposal.installation_id!=contribution.identity.installation_id
            or proposal.surface_name!=contribution.declaration.surface_name
            or proposal.surface_kind!="event"
            or type(proposal.scalar_value) is not int
            or not 0<=proposal.scalar_value<=127
        ):
            _deny()
        # The signed Core host checked the real IPC result, and then
        # verifies the scoped grant + session AGAIN before acknowledging.
        # An eventual effectful WIT adapter must instead demand a genuine
        # independently verified provider receipt/no-replay protocol.
        self._broker_fence(
            caller,contribution,resource_id=original_host_resource_id,
        )
        body=json.dumps(
            ["postmaster.v10.pure-wit-event-receipt.v1",
             event_id,armed.claim_hash,caller.tenant_id,
             contribution.identity.installation_id,
             contribution.identity.artifact_sha256,generation,
             proposal.surface_name,proposal.scalar_value],
            separators=(",",":"),ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        digest=hashlib.sha256(body).hexdigest()
        terminal=self._handoff.acknowledge_only_after_verified_result_by_host(
            caller=caller,contribution=contribution,
            generation=generation,event_id=event_id,
            claim_hash=armed.claim_hash,
            evidence_sha256=digest,verified_host_outcome=True,
        )
        if terminal.status!="accepted":
            _deny()
        return OriginalPureWitEventReceiptV10(
            source_event_id=event_id,claim_hash=armed.claim_hash,
            result_sha256=digest,proposal_scalar=proposal.scalar_value,
        )


__all__=(
    "CoreOriginalWitEventDenied",
    "OriginalPureWitEventReceiptV10",
    "OriginalCorePureWitEventBridgeV10",
)

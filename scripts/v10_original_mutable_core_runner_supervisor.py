"""ONE original v9 source-migrated writable Core + kernel-child Rust Runner.

True original nonroot nine-service-v9 → eight PRIVATE SQLite+StoredFile
three writable-domain signed TLS/ASGI/FastMCP/Core and the ORIGINAL compiled
SHA-pinned Rust/Wasmtime smoke-only Runner now have a single lifetime.

Rust Runner starts BEFORE the original TLS host arms its irreversible live
Python fork fence. The same Core PID is the exact Runner OS parent; Linux
pidfd, SO_PEERCRED and Unix socket identity are checked continuously before
every signed MCP request. On child death, source tamper, or TLS termination
all Core ingress is revoked, then Uvicorn/SDK drains BEFORE both original
private kernel locks are released; no generation is sealed on failure.

PREPRODUCTION ONLY. No arbitrary plugin ZIP/WASM install, scheduled jobs,
SMTP/IMAP/network, sender, live v9 DATA, Portainer or production service.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
from pathlib import Path
import socket
from typing import Any,Mapping

from postmaster.plugin_access_jwt_v10 import (
    CoreRequestIdentity,AccessAuthenticationDenied,
)
from postmaster.plugin_core_original_wit_event_bridge_v10 import (
    OriginalCorePureWitEventBridgeV10,OriginalPureWitEventReceiptV10,
)
from postmaster.plugin_extension_surfaces_v10 import ActiveContribution,SurfaceRegistry
from postmaster.plugin_wit_extension_dispatch_v10 import CoreWitExtensionDispatcher
from v10_original_core_native_event_persistent_reattach import (
    OriginalNativeEventPersistentCore,
    attach_original_native_event_persistent_core_by_host,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient

from postmaster.plugin_runner_process_host_v10 import (
    OriginalV10CoreRunnerProcessHost,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCore,
)
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
)
from v10_original_external_head_anchor import OriginalOutsideHostHead

_SMOKE=hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest()
_ID=("com.postmaster.smoke","inst_smoke123",_SMOKE)


class OriginalV10MutableCoreRunnerDenied(RuntimeError):
    """Fixed refusal, never leak mail data, HMAC, source or Runner path."""


def _deny()->None:
    raise OriginalV10MutableCoreRunnerDenied(
        "original source-migrated signed Core and Rust Runner unavailable"
    )


class OriginalV10MutableCoreRunnerSupervisor:
    """Trusted Core parent controls both signed real HTTPS and Rust child."""

    def __init__(
        self,*,core:OriginalV10ThreeDomainCore,
        tls_cert_file:Path,tls_key_file:Path,
        runner_binary:Path,expected_original_runner_sha256:str,
        runner_private_directory:Path,
        startup_signed_wit_identity:VerifiedArtifact,
        runner_max_connections:int=8,
        generation_seal_host_parameters:dict[str,Any]|None=None,
        host_head_witness_parameters:dict[str,Any]|None=None,
        outside_original_head_anchor_by_host:OriginalOutsideHostHead|None=None,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {name for _,name in socket.if_nameindex()}!={"lo"}
            or not isinstance(core,OriginalV10ThreeDomainCore)
            or core.owner_pid!=os.getpid() or core._closed
            or not isinstance(startup_signed_wit_identity,VerifiedArtifact)
            or (
                startup_signed_wit_identity.plugin_id,
                startup_signed_wit_identity.installation_id,
                startup_signed_wit_identity.artifact_sha256,
            )!=_ID
            or host_head_witness_parameters is not None
               and generation_seal_host_parameters is None
        ):
            _deny()
        self.core=core
        self._owner_pid=os.getpid()
        self._identity=startup_signed_wit_identity
        self._runner=OriginalV10CoreRunnerProcessHost(
            binary=runner_binary,
            expected_original_binary_sha256=expected_original_runner_sha256,
            private_ipc_directory=runner_private_directory,
            max_connections=runner_max_connections,
            explicit_development_opt_in=True,
        )
        self._phase="unstarted"
        self._native_event_state:OriginalNativeEventPersistentCore|None=None
        self._admission=False
        self._failed=False
        self._watch:asyncio.Task|None=None
        self._auto_stop:asyncio.Task|None=None
        self._stopped=asyncio.Event()
        self._failure=asyncio.Event()
        self._tls=OriginalV10MutableCoreLoopbackTLS(
            core=core,
            tls_cert_file=tls_cert_file,tls_key_file=tls_key_file,
            generation_seal_host_parameters=generation_seal_host_parameters,
            host_head_witness_parameters=host_head_witness_parameters,
            outside_original_head_anchor_by_host=outside_original_head_anchor_by_host,
            additional_host_only_admission=self._runner_ready_by_host,
            recovery_extension_request_admission=(
                self._recovery_extension_ingress_ready_by_host
            ),
            explicit_development_opt_in=True,
        )

    def attach_original_native_events_by_host(
        self,*,dispatcher:CoreWitExtensionDispatcher,
        surfaces:SurfaceRegistry,
        trusted_host_keys:tuple[bytes,bytes,bytes,bytes],
        initialize_new_private_state:bool=False,
        explicit_development_opt_in:bool=False,
    )->OriginalNativeEventPersistentCore:
        """Attach 4 durable event ledgers to THIS live Core+kernel Rust host.

        Host-only, never an MCP tool or guest-accessible SDK. Exact live
        Runner kernel PID/UID, active original first-party Core authority
        and existing surface policy are required before creating or reopening
        any private extension SQL. One attachment per host OS lifetime;
        never auto-recreate a missing WAL or reissue an in_doubt claim.
        """
        try:
            if (
                explicit_development_opt_in is not True
                or self._phase!="live" or not self._runner_ready_by_host()
                or self._owner_pid!=os.getpid()
                or self._native_event_state is not None
                or self._tls._native_event_snapshot_by_host is not None
                or self._tls._host_head_witness is None
                or type(trusted_host_keys) is not tuple
                or len(trusted_host_keys)!=4
                or any(
                    type(k) is not bytes or len(k)!=32
                    for k in trusted_host_keys
                )
                or any(
                    hmac.compare_digest(key,host_key)
                    for key in trusted_host_keys
                    for host_key in (
                        self._tls._host_head_witness["witness_host_key"],
                        self._tls._generation_seal["host_key"],
                    )
                )
                or not isinstance(dispatcher,CoreWitExtensionDispatcher)
                or not isinstance(surfaces,SurfaceRegistry)
                or dispatcher._surfaces is not surfaces
                or dispatcher._authority is not self.core.access_bridge._authority
                or dispatcher._scoped._broker is not
                   self.core.access_bridge._authority._broker
                or dispatcher._runner.path!=self._runner._socket
                or dispatcher._runner.expected_runner_uid!=os.geteuid()
                or dispatcher._runner.expected_runner_pid
                    !=self._runner.pinned_child_pid
                or dispatcher._generation!=3
                or not self.core.files.lease.active
            ):
                _deny()
            self.core.recheck_by_host()
            state=attach_original_native_event_persistent_core_by_host(
                host=self.core,dispatcher=dispatcher,surfaces=surfaces,
                trusted_host_keys=trusted_host_keys,
                initialize_new_private_state=initialize_new_private_state,
                explicit_development_opt_in=True,
            )
            state.audit_by_host()
            native_snapshot=state.snapshot_sha256_by_host()
            if type(native_snapshot) is not str or len(native_snapshot)!=64:
                _deny()
            # A fully HMAC-valid whole SQLite sidecar can still be an
            # OLD signed snapshot. Bind this restored state to the exact
            # native digest in the independently witnessed predecessor HEAD
            # BEFORE publishing attachment or admitting ANY MCP request.
            # Later legitimate Core events may advance the snapshot, so
            # this is a one-time trusted generation reattach barrier.
            recovered=self.core.files.recovered_clean_generation
            guard=getattr(recovered,"host_head_guard",None)
            pinned=getattr(
                guard,"expected_native_extension_snapshot_sha256",None,
            )
            if pinned is not None and (
                type(pinned) is not str or len(pinned)!=64
                or not hmac.compare_digest(native_snapshot,pinned)
            ):
                _deny()
            self._tls._native_event_snapshot_by_host=(
                state.snapshot_sha256_by_host
            )
            self._native_event_state=state
            return state
        except BaseException:
            _deny()

    def audit_attached_original_native_events_by_host(self)->dict[str,Any]:
        """No recovery mutation or WIT callback on inventory/recheck."""
        try:
            if (
                self._phase!="live" or not self._runner_ready_by_host()
                or self._native_event_state is None
            ):
                _deny()
            return self._native_event_state.audit_by_host()
        except BaseException:
            _deny()

    def _recovery_extension_ingress_ready_by_host(self)->bool:
        """No authenticated MCP traffic before extension HEAD/WAL reattach.

        A real original recovered generation may boot its signed TLS and
        pinned Rust child to permit trusted HOST-ONLY private WAL reattach.
        Until the four independent signed ledgers match the PREVIOUS
        signed host generation HEAD, reject *all* HTTP/WebSocket requests,
        even read-only catalog or first-party writes. No response body may
        disclose the old events. This gate cannot be released by a guest.
        """
        recovered=self.core.files.recovered_clean_generation
        guard=getattr(recovered,"host_head_guard",None)
        expected=getattr(
            guard,"expected_native_extension_snapshot_sha256",None,
        )
        if expected is None:
            return True
        if (
            self._owner_pid!=os.getpid()
            or type(expected) is not str or len(expected)!=64
            or any(c not in "0123456789abcdef" for c in expected)
        ):
            _deny()
        state=self._native_event_state
        if state is None:
            return False
        if (
            state.host is not self.core or state.owner_pid!=os.getpid()
            or self._tls._native_event_snapshot_by_host is None
        ):
            _deny()
        state.audit_by_host()
        return True

    def _runner_ready_by_host(self)->bool:
        return bool(
            self._owner_pid==os.getpid()
            and self._admission
            and self._phase in {"starting","live","stopping"}
            and self._runner.healthy_by_host()
        )

    def _fence(self)->None:
        self._admission=False
        self._failed=True
        if self._phase in {"starting","live"}:
            self._phase="fenced"
        self._tls._revoked=True
        self._failure.set()

    async def start(self)->dict[str,Any]:
        if self._phase!="unstarted" or self._owner_pid!=os.getpid():
            _deny()
        self._phase="starting"
        try:
            runner=await self._runner.start()
            if (
                runner.get("production_ready") is not False
                or runner.get("core_parent_kernel_uid_and_pid_required") is not True
                or self._runner.probe(self._identity,generation=1)!=1
                or not self._runner.healthy_by_host()
            ):
                _deny()
            self._admission=True
            tls=await self._tls.start()
            if (
                tls.get("production_ready") is not False
                or tls.get("ephemeral_tls_port") is None
                or tls.get("three_original_writable_domains_on_one_signed_https_core") is not (not self.core.source._native_ninth_by_host)
                or (self.core.source._native_ninth_by_host and (
                    tls.get("four_original_writable_domains_on_one_signed_https_core") is not True
                    or tls.get("original_sqlite_source_physical_sha256_fenced")!=9
                ))
                or not self._runner_ready_by_host()
            ):
                _deny()
            self._phase="live"
            self._watch=asyncio.create_task(self._monitor())
            return {
                "kind":"postmaster.v10.preproduction.original-mutable-core-plus-original-rust-runner.v1",
                "actual_one_original_nine_service_source_migrated_writable_core":True,
                "three_first_party_writable_SQLite_domains_same_signed_MCP":not self.core.source._native_ninth_by_host,
                **({"four_first_party_writable_SQLite_domains_same_signed_MCP":True}
                   if self.core.source._native_ninth_by_host else {}),
                "optional_host_approved_readonly_original_mailbox_remains_fenced":True,
                "actual_source_compiled_rust_wasmtime_kernel_child":True,
                "runner_starts_before_original_live_python_fork_fence":True,
                "exact_parent_pid_UID_and_pidfd_runner_verified":True,
                "same_host_owned_signed_WIT_smoke_only":True,
                "original_core_TLS_ASGI_MCP_and_runner_one_lifetime":True,
                "original_SQLite_and_blob_leases_remain_until_MCP_drain":True,
                "real_original_loopback_TLS_port":tls["ephemeral_tls_port"],
                "source_v9_and_independent_rollback_unchanged":True,
                "smtp_imap_scheduler_workers_or_plugins_enabled":False,
                "unreviewed_plugin_executable_or_provider_network_enabled":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            self._fence()
            try:
                await self.stop()
            except BaseException:
                pass
            _deny()

    async def _monitor(self)->None:
        try:
            while self._phase=="live":
                await asyncio.sleep(.035)
                task=self._tls._task
                if (
                    not self._runner_ready_by_host()
                    or task is None or task.done()
                    or self._tls._revoked
                ):
                    self._fence()
                    self._auto_stop=asyncio.create_task(self._fenced_stop())
                    return
                try:
                    self.core.recheck_by_host()
                except BaseException:
                    self._fence()
                    self._auto_stop=asyncio.create_task(self._fenced_stop())
                    return
        except asyncio.CancelledError:
            raise
        except BaseException:
            self._fence()
            self._auto_stop=asyncio.create_task(self._fenced_stop())

    async def _fenced_stop(self)->None:
        try:
            # 503 audit window precedes the SSL listener termination;
            # never reopen a revoked signed SDK session to race with SQL.
            await asyncio.sleep(.3)
            await self.stop()
        except asyncio.CancelledError:
            raise
        except BaseException:
            self._fence()
            self._stopped.set()

    async def stop(self)->None:
        if self._phase=="stopped":
            return
        if self._owner_pid!=os.getpid():
            _deny()
        healthy=bool(
            self._phase=="live" and not self._failed
            and not self._tls._revoked and self._runner_ready_by_host()
            and self._tls._task is not None and not self._tls._task.done()
        )
        # A corrupt private native event/outbox/consent/in_doubt WAL can
        # NEVER be treated as an independently clean signed Core stop.
        # This does not claim that the original eight-DB HEAD has attested
        # the separate event sidecar; external HEAD is still required.
        sidecar_damaged=False
        if self._native_event_state is not None:
            try:
                self._native_event_state.audit_by_host()
            except BaseException:
                sidecar_damaged=True
                healthy=False
                self._fence()
        self._phase="stopping"
        current=asyncio.current_task()
        for task in (self._watch,self._auto_stop):
            if task is not None and task is not current and not task.done():
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
        self._watch=None
        self._auto_stop=None
        failed=sidecar_damaged
        try:
            # Clean only if Uvicorn and the SAME PID-fenced Rust Runner were
            # healthy all the way through a trusted host-initiated stop.
            # The TLS host owns two DB/blob flocks and handles their fsynced
            # generation/independent host HEAD acknowledgement while STILL
            # retaining Runner, and ONLY after Uvicorn/SDK fully drained.
            await self._tls.stop(allow_clean_seal=healthy)
        except BaseException:
            failed=True
            self._fence()
        self._admission=False
        try:
            await self._runner.stop()
        except BaseException:
            failed=True
            self._fence()
        self._native_event_state=None
        self._phase="stopped"
        self._stopped.set()
        if failed:
            _deny()

    async def dispatch_pure_original_wit_event_by_host(
        self,*,bridge:OriginalCorePureWitEventBridgeV10,
        signed_access_headers:Mapping[str,str],
        contribution:ActiveContribution,event_id:str,
        original_host_resource_id:str,original_source_resource_handle:str,
        pure_scalar_input:int,explicit_owner_approval:bool=False,
    )->OriginalPureWitEventReceiptV10:
        """One real source-committed event through SAME signed Core and Runner.

        This HOST-ONLY method is intentionally NOT registered in FastMCP,
        WebGUI, task scheduler or guest WIT; no plugin may invoke it.
        All real Core access session, original source owner/project scope,
        active plugin generation, scoped grant and source-data HMAC are
        independently checked. The existing generic bridge commits a
        one-attempt in_doubt WAL BEFORE any pure numeric WIT IPC; a crash
        never automatically retries that event or replays SMTP.
        """
        if (
            self._phase!="live" or not self._runner_ready_by_host()
            or not isinstance(bridge,OriginalCorePureWitEventBridgeV10)
            or not isinstance(signed_access_headers,Mapping)
            or not isinstance(contribution,ActiveContribution)
            or contribution.identity.plugin_id!="com.postmaster.extensions"
            or contribution.identity.installation_id!="inst_extensions123"
            or contribution.declaration.export_name!="on_event"
            or not isinstance(event_id,str)
            or type(original_host_resource_id) is not str
            or type(original_source_resource_handle) is not str
            or type(pure_scalar_input) is not int
            or not 0<=pure_scalar_input<=7
            or explicit_owner_approval is not True
            or bridge._dispatcher._authority
                is not self.core.access_bridge._authority
            or bridge._dispatcher._scoped._broker
                is not self.core.access_bridge._authority._broker
            or bridge._dispatcher._generation!=3
            or bridge._dispatcher._runner.path!=self._runner._socket
            or bridge._dispatcher._runner.expected_runner_uid!=os.geteuid()
            or bridge._dispatcher._runner.expected_runner_pid
                !=self._runner.pinned_child_pid
            or not self.core.files.lease.active
        ):
            _deny()
        try:
            self.core.recheck_by_host()
            identity=self.core.access_bridge.authenticate_headers(
                signed_access_headers,
            )
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not isinstance(identity.caller,TrustedCaller)
                or identity.caller.tenant_id!=contribution.tenant_id
                or bridge._dispatcher._session_for(identity.caller)
                    !=identity.host_session_id
            ):
                _deny()
            # Exact JWT → Core owner/project resolution: neither a guest
            # event nor the model's payload can supply a historical owner.
            owner,project=self.core.effective_scope_by_host(identity)
            if not owner or not project:
                _deny()
            source=bridge._handoff.source
            source.audit_all()
            with source._connect(readonly=True) as db:
                row=db.execute(
                    "SELECT tenant,principal_hash,resource_hash "
                    "FROM v10_extension_events WHERE event_id=?",
                    (event_id,),
                ).fetchone()
            if (
                row is None or row["tenant"]!=identity.caller.tenant_id
                or row["principal_hash"]!=source._seal(
                    "principal",identity.caller.tenant_id,
                    identity.caller.principal_id,
                )
                or row["resource_hash"]!=source._seal(
                    "resource",identity.caller.tenant_id,
                    original_source_resource_handle,
                )
            ):
                _deny()
            # Runner carries multiple fixed Wasmtime fixture identities.
            # Preflight the ACTUAL source-built extension, not the smoke
            # identity that opened the HTTPS listener.
            if self._runner.probe(contribution.identity,generation=3)!=3:
                _deny()
            if not self._runner_ready_by_host():
                _deny()
            value=await bridge.evaluate_original_after_commit_once(
                caller=identity.caller,contribution=contribution,
                event_id=event_id,
                original_host_resource_id=original_host_resource_id,
                pure_scalar_input=pure_scalar_input,
                explicit_owner_approval=True,
            )
            if (
                not isinstance(value,OriginalPureWitEventReceiptV10)
                or value.source_event_id!=event_id
                or value.external_effects_authorized is not False
                or value.auto_replay_allowed is not False
                or value.production_ready is not False
                or not self._runner_ready_by_host()
            ):
                _deny()
            self.core.recheck_by_host()
            return value
        except BaseException:
            if not self._runner_ready_by_host():
                self._fence()
            _deny()

    async def wait_for_failure(self)->None:
        await self._failure.wait()

    async def wait_for_stopped(self)->None:
        await self._stopped.wait()

    @property
    def bound_port(self)->int|None:
        return self._tls.bound_port if self._phase in {"starting","live","fenced"} else None

    @property
    def runner_pid(self)->int|None:
        return self._runner.pinned_child_pid

    @property
    def failed_closed(self)->bool:
        return self._failed

    @property
    def phase(self)->str:
        return self._phase

    @property
    def clean_generation_receipt(self)->dict[str,Any]|None:
        return self._tls.clean_generation_receipt

    @property
    def clean_host_witness_receipt(self)->dict[str,Any]|None:
        return self._tls.clean_host_witness_receipt

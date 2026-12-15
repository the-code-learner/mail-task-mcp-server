"""True fresh first-install signed FastMCP Core + SAME kernel-child Rust Runner.

No v9 source or fake migration. Boot from verified source-free fresh native
FileStore/Knowledge/Scheduler with original JWT/ASGI host, original
source-compiled SHA-pinned Wasmtime Rust Runner child, pidfd/SO_PEERCRED,
single real loopback TLS/SDK lifetime and ordered shutdown.

PROOF ONLY. Clean source-free generations now produce an independent HMAC
witness HEAD and require an independently pinned exact SHA on next startup.
A crash is NOT a clean generation. Native event HMAC, mail, trusted real
external anchor publication, packaged production image are still absent.
"""
from __future__ import annotations

import asyncio
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import socket
import time
from typing import Any

from postmaster.core_v10_supervised_https_host import _private_tls_file
from postmaster.core_v10_asgi_assembly import _reject
from postmaster.plugin_runner_process_host_v10 import (
    OriginalV10CoreRunnerProcessHost,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from v10_original_core_no_live_fork_gate import OriginalV10CoreNoLiveForkGuard
from v10_fresh_first_party_signed_core import FreshFirstPartyCore
from v10_fresh_external_head_anchor import FreshOutsideHostHead
from v10_fresh_generation_witness import (
    seal_fresh_clean_host_head_under_core_lock_by_host,
)
from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)


_SMOKE=hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest()
_ID=("com.postmaster.smoke","inst_smoke123",_SMOKE)


class V10FreshNativeCoreRustDenied(RuntimeError):
    """Fixed redacted no-TLS/no-plugin error; no tenant or secret."""


def _deny()->None:
    raise V10FreshNativeCoreRustDenied(
        "fresh first-party v10 signed Core+Rust service denied"
    )


class _FreshRevocableIngress:
    def __init__(self,owner:"FreshNativeCoreRustLifetime"):
        self._owner=owner

    async def __call__(self,scope,receive,send):
        if scope.get("type")=="lifespan":
            await self._owner.core.app(scope,receive,send)
            return
        try:
            if (
                self._owner._revoked or self._owner._owner_pid!=os.getpid()
                or self._owner._phase not in ("starting","live","stopping")
                or not self._owner._runner.healthy_by_host()
            ):
                _deny()
            self._owner.core.recheck_by_host()
        except BaseException:
            self._owner._revoked=True
            if self._owner._server is not None:
                self._owner._server.should_exit=True
            if scope.get("type")=="http":
                await _reject(send,503)
            elif scope.get("type")=="websocket":
                await send({"type":"websocket.close","code":1013})
            return
        await self._owner.core.app(scope,receive,send)


class FreshNativeCoreRustLifetime:
    """One-use signed Core+original compiled Rust parent/child service."""

    def __init__(
        self,*,core:FreshFirstPartyCore,
        runner_binary:Path,expected_original_runner_sha256:str,
        runner_private_directory:Path,startup_signed_wit_identity:VerifiedArtifact,
        tls_cert_file:Path,tls_key_file:Path,
        preview_parameters:dict[str,Any],
        offline_install_parameters:dict[str,Any],
        expected_source_commit:str,
        external_anchor_by_host:FreshOutsideHostHead|None=None,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
            or not isinstance(core,FreshFirstPartyCore)
            or core._closed or core.owner_pid!=os.getpid()
            or not isinstance(startup_signed_wit_identity,VerifiedArtifact)
            or (
                startup_signed_wit_identity.plugin_id,
                startup_signed_wit_identity.installation_id,
                startup_signed_wit_identity.artifact_sha256,
            )!=_ID
            or not isinstance(preview_parameters,dict)
            or not isinstance(offline_install_parameters,dict)
            or preview_parameters.get("mode")!="fresh"
            or offline_install_parameters.get("mode")!="fresh"
            or (
                external_anchor_by_host is not None and (
                    not isinstance(external_anchor_by_host,FreshOutsideHostHead)
                    or external_anchor_by_host.private_root!=core.private_root
                    or external_anchor_by_host.source_commit!=expected_source_commit
                    or external_anchor_by_host.archive_sha256!=
                        core.signed_archive_sha256
                    or external_anchor_by_host.prior()!=(
                        (core.recovered_head.generation,
                         core.recovered_head.head_sha256)
                        if core.recovered_head is not None else None
                    )
                )
            )
        ):
            _deny()
        _private_tls_file(tls_cert_file)
        _private_tls_file(tls_key_file)
        if tls_cert_file==tls_key_file:
            _deny()
        self.core=core
        self._preview=dict(preview_parameters)
        self._offline=dict(offline_install_parameters)
        self._source_commit=expected_source_commit
        self._outside_anchor=external_anchor_by_host
        self._owner_pid=os.getpid()
        self._identity=startup_signed_wit_identity
        self._runner=OriginalV10CoreRunnerProcessHost(
            binary=runner_binary,
            expected_original_binary_sha256=expected_original_runner_sha256,
            private_ipc_directory=runner_private_directory,
            max_connections=8,explicit_development_opt_in=True,
        )
        self._cert=tls_cert_file
        self._key=tls_key_file
        self._phase="unstarted"
        self._revoked=False
        self._started=False
        self._server=None
        self._external_process_signal_owner=False
        self._server_task=None
        self._listener=None
        self._bound_port=None
        self._ready=asyncio.Event()
        self._shutdown=asyncio.Event()
        self._fork_guard=OriginalV10CoreNoLiveForkGuard(
            explicit_development_opt_in=True,
        )
        self._signed_source_check()

    def _signed_source_check(self)->None:
        self.core.recheck_by_host()
        try:
            receipt=verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=self._preview,
                offline_install_parameters=self._offline,
            )
            if (
                receipt.get("install_mode")!="fresh"
                or receipt.get("pinned_source_commit")!=self._source_commit
                or receipt.get("original_smtp_core_wal_jobs_held")!=0
                or receipt.get("original_v9_data_code_rollback_verified") is not False
                or receipt.get("signed_oci_archive_and_compose_verified") is not True
                or receipt.get("production_ready") is not False
                or receipt.get("live_cutover_authorized") is not False
            ):
                _deny()
        except BaseException:
            _deny()

    def request_shutdown_by_host(self,reason:str="operator")->None:
        if (
            reason!="operator" or os.getpid()!=self._owner_pid
            or self._phase not in ("starting","live","stopping")
        ):
            _deny()
        self._shutdown.set()

    async def wait_until_ready(self)->int:
        await self._ready.wait()
        if self._phase!="live" or self._bound_port is None:
            _deny()
        return self._bound_port

    @property
    def runner_pid(self)->int|None:
        return self._runner.pinned_child_pid

    async def serve(self)->dict[str,Any]:
        if (
            self._started or self._phase!="unstarted"
            or os.getpid()!=self._owner_pid
        ):
            _deny()
        self._started=True
        self._phase="starting"
        clean=False
        drained=False
        fault=False
        sealed=None
        published=None
        try:
            self._signed_source_check()
            receipt=await self._runner.start()
            if (
                receipt.get("core_parent_kernel_uid_and_pid_required") is not True
                or self._runner.probe(self._identity,generation=1)!=1
                or not self._runner.healthy_by_host()
            ):
                _deny()
            # Spawn exact Rust OS child BEFORE arming Python's irreversible
            # process-global fork-denial audit for active MCP/TLS.
            self._fork_guard.arm_by_host()
            listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            self._listener=listener
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,0)
            listener.bind(("127.0.0.1",0))
            listener.listen(16)
            listener.setblocking(False)
            addr=listener.getsockname()
            if (
                len(addr)!=2 or addr[0]!="127.0.0.1"
                or type(addr[1]) is not int or not 1<=addr[1]<=65535
            ):
                _deny()
            import uvicorn
            config=uvicorn.Config(
                _FreshRevocableIngress(self),
                host="127.0.0.1",port=addr[1],
                ssl_certfile=str(self._cert),ssl_keyfile=str(self._key),
                proxy_headers=False,forwarded_allow_ips="",
                log_level="error",access_log=False,server_header=False,
                date_header=False,lifespan="on",workers=1,reload=False,
                timeout_keep_alive=2,timeout_graceful_shutdown=5,
            )
            server=uvicorn.Server(config)
            # Only the explicitly admitted outer one-use Core process
            # lifecycle may own SIGTERM/SIGINT. Uvicorn otherwise installs
            # its own process handlers and can bypass ordered Core sealing.
            if self._external_process_signal_owner is True:
                if not callable(getattr(server,"capture_signals",None)):
                    _deny()
                server.capture_signals=nullcontext
            self._server=server
            self._server_task=asyncio.create_task(server.serve(sockets=[listener]))
            deadline=time.monotonic()+30
            while not server.started and not self._server_task.done():
                if time.monotonic()>deadline or not self._runner.healthy_by_host():
                    _deny()
                await asyncio.sleep(.035)
            if not server.started or self._server_task.done():
                _deny()
            if len(server.servers)!=1 or len(server.servers[0].sockets)!=1:
                _deny()
            bound=server.servers[0].sockets[0]
            if bound.family!=socket.AF_INET or bound.getsockname()!=addr:
                _deny()
            self._bound_port=addr[1]
            self._phase="live"
            self._ready.set()
            while not self._shutdown.is_set():
                if (
                    self._revoked
                    or self._server_task.done()
                    or not self._runner.healthy_by_host()
                ):
                    _deny()
                self.core.recheck_by_host()
                await asyncio.sleep(.07)
            if (
                self._revoked or self._server_task.done()
                or not self._runner.healthy_by_host()
            ):
                _deny()
            self._phase="stopping"
            clean=True
        except BaseException:
            fault=True
            self._revoked=True
            raise
        finally:
            self._revoked=True
            self._ready.set()
            if self._server is not None:
                self._server.should_exit=True
            if self._server_task is not None:
                try:
                    await asyncio.wait_for(self._server_task,timeout=12)
                    drained=True
                except BaseException:
                    if self._server is not None:
                        self._server.force_exit=True
                    # An undrained SDK may still be writing private SQLite.
                    # Never release the exclusive kernel root lock, nor
                    # advertise a clean generation, after uncertain drain.
                    fault=True
            if self._listener is not None:
                self._listener.close()
            # The fresh Core STILL HOLDS the exclusive kernel root lock.
            # Seal all first-party SQLite/WAL/blobs only AFTER SDK drain,
            # while the original signed Rust child is still healthy.
            if clean and drained and not fault:
                try:
                    self._signed_source_check()
                    sealed=seal_fresh_clean_host_head_under_core_lock_by_host(
                        core=self.core,
                        host_key=self.core.witness_host_key,
                        expected_source_commit=self._source_commit,
                        expected_archive_sha256=
                            self.core.signed_archive_sha256,
                        verified_no_further_sdk_writes=True,
                        verified_runner_still_healthy=
                            self._runner.healthy_by_host(),
                    )
                    # Genuine host-outside monotonic CONTINUITY journal:
                    # append the independently HMACed accepted SHA while
                    # the original first-party root flock is STILL held.
                    # If the process crashes between local seal and append,
                    # the next Core cannot silently recover or replay.
                    if self._outside_anchor is not None:
                        prior=self.core.recovered_head
                        published=self._outside_anchor.publish(
                            generation=sealed["clean_signed_fresh_generation"],
                            head_sha256=sealed[
                                "trusted_external_head_sha256_for_next_process"
                            ],
                            expected_previous_head_sha256=(
                                prior.head_sha256 if prior else None
                            ),
                        )
                except BaseException:
                    fault=True
            # SDK writers fully drained BEFORE any lock release. Failure
            # is never sealed; later explicit restart must present the
            # independently pinned prior HEAD, which no longer matches.
            if drained:
                self.core.close()
            if self._outside_anchor is not None:
                self._outside_anchor.close()
            self._fork_guard.disarm_by_host()
            await self._runner.stop()
            self._bound_port=None
            self._phase="stopped"
        if (fault or not clean or not drained or sealed is None
            or self.runner_pid is not None):
            _deny()
        self._signed_install_only_after_stop()
        return {
            "kind":"postmaster.v10.preproduction.first-source-free-fresh-Core-Rust-TLS.v1",
            "source_free_fresh_original_first_party_Core_plus_compiled_Rust":True,
            "original_signed_JWT_FastMCP_TLS_port_served_then_drained":True,
            "real_linux_kernel_parent_pidfd_runner_probed_and_reaped":True,
            "fresh_private_Knowledge_FileStore_Scheduler_same_Core_lifetime":True,
            "signed_developer_OCI_and_no_v9_fresh_install_reverified":True,
            "source_v9_rollback_or_mail_imported":False,
            "unsealed_restart_automatic_or_safe":False,
            "original_smtp_imap_network_plugin_guest_execution_allowed":False,
            "durable_fresh_independent_signed_generation_HEAD_completed":True,
            "clean_signed_fresh_generation":
                sealed["clean_signed_fresh_generation"],
            "trusted_independent_host_generation_head_sha256":
                sealed["trusted_external_head_sha256_for_next_process"],
            "fresh_external_anchor_must_be_independently_pinned":(
                self._outside_anchor is None
            ),
            "fresh_host_outside_durable_head_published":(
                published is not None
                and published.get("external_host_append_only_head_published")
                    is True
            ),
            "independent_signed_remote_monotonic_HEAD_committed":(
                published is not None and published.get(
                    "independent_signed_remote_monotonic_HEAD_committed") is True
            ),
            "production_external_monotonic_publisher_still_required":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    def _signed_install_only_after_stop(self)->None:
        try:
            result=verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=self._preview,
                offline_install_parameters=self._offline,
            )
            if (
                result.get("install_mode")!="fresh"
                or result.get("pinned_source_commit")!=self._source_commit
                or result.get("fresh_has_zero_phantom_v9_mail") is not True
                or result.get("production_ready") is not False
            ):
                _deny()
        except BaseException:
            _deny()


__all__=("V10FreshNativeCoreRustDenied","FreshNativeCoreRustLifetime")

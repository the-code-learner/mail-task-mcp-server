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
import os
from pathlib import Path
import socket
from typing import Any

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
            additional_host_only_admission=self._runner_ready_by_host,
            explicit_development_opt_in=True,
        )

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
                or tls.get("three_original_writable_domains_on_one_signed_https_core") is not True
                or not self._runner_ready_by_host()
            ):
                _deny()
            self._phase="live"
            self._watch=asyncio.create_task(self._monitor())
            return {
                "kind":"postmaster.v10.preproduction.original-mutable-core-plus-original-rust-runner.v1",
                "actual_one_original_nine_service_source_migrated_writable_core":True,
                "three_first_party_writable_SQLite_domains_same_signed_MCP":True,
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
        self._phase="stopping"
        current=asyncio.current_task()
        for task in (self._watch,self._auto_stop):
            if task is not None and task is not current and not task.done():
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
        self._watch=None
        self._auto_stop=None
        failed=False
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
        self._phase="stopped"
        self._stopped.set()
        if failed:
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

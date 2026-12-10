"""Source-backed preproduction supervisor for original Core HTTPS + Rust Runner.

This is the FIRST single owned, continuously observed lifetime for the
already genuine original eight-service HTTPS/MCP Core and original compiled
Rust/Wasmtime Runner. The Python process running this supervisor remains
the Runner's EXACT kernel Core parent, never a same-UID socket broker.
All signed Core JWT/owner permission checks remain in the original Core.

NO production install, cloud provider egress, live v9 account or arbitrary
plugin import. Only the already original dev-only bounded WIT fixture is
admitted. No normal daemon/service installer is exposed.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from starlette.applications import Starlette

from .core_v10_live_readiness import CoreV10LiveFileMcpReadiness
from .core_v10_supervised_https_host import OriginalV10LoopbackHTTPSHost
from .plugin_runner_process_host_v10 import OriginalV10CoreRunnerProcessHost
from .plugin_tool_catalog_v10 import VerifiedArtifact


class V10OriginalCoreRunnerSupervisorDenied(RuntimeError):
    """Fixed fail-closed host diagnostic; no JWT, key, paths or private data."""


def _deny()->None:
    raise V10OriginalCoreRunnerSupervisorDenied(
        "original Core and parent-pinned Rust Runner supervisor denied"
    )


class OriginalV10CoreRunnerSupervisor:
    """One-use Core-parent, Linux pidfd Runner + verified HTTPS lifecycle.

    This is trusted HOST construction: a signed original Starlette app,
    original Rust executable SHA and reviewed fixture identity arrive
    from host-only setup and NEVER from an HTTP/MCP/guest request.
    """

    def __init__(
        self,*,app:Starlette,
        tls_cert_file:Path,tls_key_file:Path,
        runner_binary:Path,expected_original_runner_sha256:str,
        runner_private_directory:Path,
        startup_signed_wit_identity:VerifiedArtifact,
        runner_max_connections:int=8,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(app,Starlette)
            or not isinstance(startup_signed_wit_identity,VerifiedArtifact)
            or not isinstance(
                getattr(app.state,"v10_live_readiness_policy",None),
                CoreV10LiveFileMcpReadiness,
            )
        ):
            _deny()
        self._app=app
        self._policy=app.state.v10_live_readiness_policy
        self._identity=startup_signed_wit_identity
        self._runner=OriginalV10CoreRunnerProcessHost(
            binary=runner_binary,
            expected_original_binary_sha256=expected_original_runner_sha256,
            private_ipc_directory=runner_private_directory,
            max_connections=runner_max_connections,
            explicit_development_opt_in=True,
        )
        self._admission_enabled=False
        self._https=OriginalV10LoopbackHTTPSHost(
            app=app,
            tls_cert_file=tls_cert_file,tls_key_file=tls_key_file,
            additional_host_only_admission=self._runner_ready_by_host,
            explicit_development_opt_in=True,
        )
        self._phase="unstarted"
        self._watch_task:asyncio.Task|None=None
        self._auto_stop_task:asyncio.Task|None=None
        self._failure=asyncio.Event()
        self._stopped=asyncio.Event()

    def _runner_ready_by_host(self)->bool:
        # Called synchronously by the ASGI wrapper BEFORE any original
        # Core JWT/browser/MCP request. A killed or socket-swapped child
        # becomes a hard 503 even if the async watcher hasn't run yet.
        return bool(
            self._admission_enabled
            and self._phase in {"starting","live"}
            and self._runner.healthy_by_host()
        )

    def _fence(self)->None:
        # Order is intentional: close ingress BEFORE stopping the listener
        # or reaping the Rust child; original ASGI then always returns 503.
        self._admission_enabled=False
        self._policy.stop_by_host()
        if self._phase=="live":
            self._phase="fenced"
        self._failure.set()

    async def start(self)->dict[str,Any]:
        if self._phase!="unstarted":
            _deny()
        self._phase="starting"
        try:
            runner_receipt=await self._runner.start()
            if (
                runner_receipt.get("production_ready") is not False
                or runner_receipt.get("core_parent_kernel_uid_and_pid_required") is not True
                or self._runner.probe(self._identity,generation=1)!=1
                or not self._runner.healthy_by_host()
            ):
                _deny()
            self._admission_enabled=True
            https_receipt=await self._https.start()
            if (
                https_receipt.get("production_ready") is not False
                or not self._policy.active
                or not self._runner.healthy_by_host()
                or self._https.bound_port is None
            ):
                _deny()
            self._phase="live"
            self._watch_task=asyncio.create_task(self._monitor())
            return {
                "kind":"postmaster.v10.preproduction.original-core-runner-supervisor.v1",
                "actual_compiled_rust_wasmtime_startup_wit_verified":True,
                "original_core_parent_kernel_uid_pid_and_pidfd":True,
                "real_original_signed_eight_service_core_https_started":True,
                "actual_https_loopback_port":self._https.bound_port,
                "original_core_mcp_jwt_authentication_remains_required":True,
                "one_owner_starts_runner_before_original_core_ingress":True,
                "one_runner_death_immediately_revokes_core_readiness":True,
                "background_liveness_and_ordered_failclose":True,
                "actual_smtp_or_scheduler_workers_started":False,
                "external_network_and_host_port_enabled":False,
                "full_v10_daemon_operational":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            self._fence()
            try:
                await self.stop()
            except Exception:
                pass
            _deny()

    async def _monitor(self)->None:
        try:
            while self._phase=="live":
                await asyncio.sleep(.035)
                task=self._https._task
                if (
                    not self._runner_ready_by_host()
                    or task is None or task.done()
                    or not self._policy.active
                ):
                    self._fence()
                    self._auto_stop_task=asyncio.create_task(
                        self._drain_fenced_and_stop()
                    )
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            self._fence()
            self._auto_stop_task=asyncio.create_task(
                self._drain_fenced_and_stop()
            )

    async def _drain_fenced_and_stop(self)->None:
        # The already revoked first-party HTTPS ingress can return 503 to
        # clients during a bounded error-drain window. No Core operation
        # is admitted; shutdown follows automatically and unconditionally.
        try:
            await asyncio.sleep(.45)
            await self.stop()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Even a failed cleanup cannot reinstate readiness.
            self._fence()
            self._stopped.set()

    async def stop(self)->None:
        if self._phase=="stopped":
            return
        self._admission_enabled=False
        self._policy.stop_by_host()
        self._phase="stopping"
        current=asyncio.current_task()
        for task in (self._watch_task,self._auto_stop_task):
            if task is not None and task is not current and not task.done():
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
        self._watch_task=None
        self._auto_stop_task=None
        failed=False
        try:
            await self._https.stop()
        except Exception:
            failed=True
        try:
            await self._runner.stop()
        except Exception:
            failed=True
        self._phase="stopped"
        self._stopped.set()
        if failed:
            _deny()

    async def wait_for_failure(self)->None:
        """Wait for a source-verified liveness revocation; no auto timeout."""
        await self._failure.wait()

    async def wait_for_stopped(self)->None:
        await self._stopped.wait()

    @property
    def bound_port(self)->int|None:
        return self._https.bound_port if self._phase in {"live","fenced"} else None

    @property
    def child_pid(self)->int|None:
        return self._runner.pinned_child_pid

    @property
    def failed_closed(self)->bool:
        return self._failure.is_set()

    @property
    def phase(self)->str:
        return self._phase

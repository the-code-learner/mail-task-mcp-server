"""Long-lived original Core-parent Rust Runner HTTPS service lifetime.

Reusable ACTIVE event-loop entrypoint (not a finite CI probe): start one
real source-verified eight-service Core and exact kernel-child Rust Runner,
serve until SIGTERM/SIGINT, trusted host shutdown or process fault, then
revoke Core admission BEFORE stopping HTTPS and reaping the Rust child.

This is still a *guarded read-only preproduction lifetime*; the independent
Core factory must be constructed from real host-verified policy/readiness.
It neither bootstraps v9 identity/data nor permits provider SMTP/IMAP,
automatic mail retries, public ingress, unreviewed plugin ZIP/WASM,
operator migration/cutover or production deployment.
"""
from __future__ import annotations

import asyncio
import os
import signal
import threading
from typing import Any

from .core_v10_runner_supervisor import OriginalV10CoreRunnerSupervisor


class V10OriginalServiceLifetimeDenied(RuntimeError):
    """Fixed redacted refusal, never TLS/JWT/service-account details."""


def _deny()->None:
    raise V10OriginalServiceLifetimeDenied(
        "original v10 Core-parent Runner service lifetime denied"
    )


class OriginalV10CoreRunnerServiceLifetime:
    """One-use true async service lifecycle with signal and failure handling.

    The caller must be the same kernel Core PID that spawns the Runner;
    external HTTP requests are NEVER allowed to control this lifetime.
    The original Supervisor remains the sole owner of the actual
    HTTPS socket, authenticated MCP and Rust child, pidfd, UDS and reaper.
    """

    def __init__(
        self,supervisor:OriginalV10CoreRunnerSupervisor,*,
        explicit_development_opt_in:bool=False,
        register_process_signals:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(supervisor,OriginalV10CoreRunnerSupervisor)
            or os.name!="posix" or os.geteuid()==0
            or type(register_process_signals) is not bool
            or supervisor.phase!="unstarted"
        ):
            _deny()
        self._supervisor=supervisor
        self._core_pid=os.getpid()
        self._signals=register_process_signals
        self._shutdown=asyncio.Event()
        self._ready=asyncio.Event()
        self._stopped=asyncio.Event()
        self._phase="unstarted"
        self._reason:str|None=None
        self._receipt:dict[str,Any]|None=None
        self._ever_started=False
        self._bound_port:int|None=None

    def request_shutdown_by_host(self,reason:str="operator")->None:
        """Trusted owner process only; never export as MCP/browser tool."""
        if (
            os.getpid()!=self._core_pid
            or type(reason) is not str
            or reason not in ("operator","SIGTERM","SIGINT")
            or self._phase not in ("starting","live","stopping")
        ):
            _deny()
        if self._reason is None:
            self._reason=reason
        self._shutdown.set()

    @property
    def phase(self)->str:
        return self._phase

    @property
    def bound_port(self)->int|None:
        return self._bound_port if self._phase=="live" else None

    @property
    def requested_stop(self)->bool:
        return self._shutdown.is_set()

    async def wait_until_ready(self)->int:
        """Wait for a *real* bound original HTTPS listener or refuse."""
        await self._ready.wait()
        if self._phase!="live" or self._bound_port is None:
            _deny()
        return self._bound_port

    async def wait_until_stopped(self)->None:
        await self._stopped.wait()

    async def serve(self)->dict[str,Any]:
        """Run the actual Core/Runner until a host stop, signal or failure.

        A normal return *always* proves the Rust child was reaped,
        the Core HTTPS socket stopped and original request admission
        revoked. Crash/fault never produces a success/production receipt.
        """
        if (
            self._ever_started or self._phase!="unstarted"
            or self._supervisor.phase!="unstarted"
            or os.getpid()!=self._core_pid
            or self._shutdown.is_set()
            or (self._signals and threading.current_thread()
                is not threading.main_thread())
        ):
            _deny()
        self._ever_started=True
        self._phase="starting"
        loop=asyncio.get_running_loop()
        handlers:list[signal.Signals]=[]
        waits:list[asyncio.Task]=[]
        failed=False
        stopped=False
        try:
            if self._signals:
                for which in (signal.SIGTERM,signal.SIGINT):
                    loop.add_signal_handler(
                        which,self.request_shutdown_by_host,which.name,
                    )
                    handlers.append(which)
            started=await self._supervisor.start()
            if (
                started.get("real_original_signed_eight_service_core_https_started") is not True
                or started.get("actual_compiled_rust_wasmtime_startup_wit_verified") is not True
                or started.get("original_core_parent_kernel_uid_pid_and_pidfd") is not True
                or started.get("actual_smtp_or_scheduler_workers_started") is not False
                or started.get("production_ready") is not False
                or started.get("live_cutover_authorized") is not False
                or self._supervisor.phase!="live"
                or self._supervisor.child_pid is None
                or self._supervisor.bound_port is None
            ):
                _deny()
            self._bound_port=self._supervisor.bound_port
            self._phase="live"
            self._ready.set()
            waits=[
                asyncio.create_task(self._shutdown.wait()),
                asyncio.create_task(self._supervisor.wait_for_failure()),
                asyncio.create_task(self._supervisor.wait_for_stopped()),
            ]
            finished,_=await asyncio.wait(
                waits,return_when=asyncio.FIRST_COMPLETED,
            )
            # A simultaneous host stop and Runner crash MUST classify as a
            # fault. There is no auto-restart or SMTP replay after a fault.
            failed=(
                self._supervisor.failed_closed
                or self._supervisor.phase in {"fenced","stopped"}
                and not self._shutdown.is_set()
                or waits[1] in finished
                or waits[2] in finished
                and not self._shutdown.is_set()
            )
            stopped=self._shutdown.is_set() and not failed
            self._phase="stopping"
        except asyncio.CancelledError:
            self._reason="cancelled"
            raise
        except BaseException:
            failed=True
            raise
        finally:
            # Even a failing/cancelled startup may already have launched a
            # child. Always fence, stop and reap on the SAME Core process.
            # The original Supervisor owns the ordered Core→Runner cleanup.
            self._phase="stopping"
            for task in waits:
                if not task.done():
                    task.cancel()
            if waits:
                await asyncio.gather(*waits,return_exceptions=True)
            cleanup_error=None
            try:
                await self._supervisor.stop()
            except BaseException as exc:
                cleanup_error=exc
            for which in handlers:
                loop.remove_signal_handler(which)
            self._bound_port=None
            self._phase="stopped"
            self._stopped.set()
            self._ready.set()
            if cleanup_error is not None:
                _deny()
        if (
            self._supervisor.phase!="stopped"
            or self._supervisor.child_pid is not None
            or self._supervisor.bound_port is not None
        ):
            _deny()
        self._receipt={
            "kind":"postmaster.v10.preproduction.original-long-lived-core-parent-runner.v1",
            "host_shutdown_requested":stopped,
            "stop_reason":(
                "runner_or_original_https_failed" if failed
                else self._reason
            ),
            "original_core_https_listener_closed":True,
            "rust_runner_kernel_child_reaped":True,
            "core_mcp_readiness_revoked":True,
            "original_sender_or_scheduler_worker_launched":False,
            "automatic_restart_or_mail_replay":False,
            "independent_operator_v9_stack_unchanged":True,
            "kernel_parent_pid_required":True,
            "long_lived_service_loop_executed":True,
            "all_service_writers_fenced_by_operator":False,
            "signed_production_image_deployed":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
        if failed:
            _deny()
        return dict(self._receipt)

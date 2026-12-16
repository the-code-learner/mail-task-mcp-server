"""Long-lived real ORIGINAL source-migrated writable Core+Rust service.

Extends the existing strictly offline/source-backed nine-service-v9 to
eight-private-SQLite signed Core plus original source-compiled Rust Runner
supervisor. Unlike a finite test probe, this is a one-use ACTIVE asyncio
service lifetime until a trusted host stop, real SIGTERM/SIGINT, or a
fenced Runner/TLS/first-party source fault. No daemon installer exists.

IMPORTANT: No automatic SMTP/IMAP, no scheduled workers, no arbitrary
plugin ZIP, no network beyond real loopback TLS, no production cutover.
This is PREPRODUCTION evidence only. A host caller may NOT infer clean
recovery from this method if an in-flight writer/Runner/SDK has failed.
"""
from __future__ import annotations

import asyncio
import os
import signal
import threading
from typing import Any

from v10_original_mutable_core_runner_supervisor import (
    OriginalV10MutableCoreRunnerSupervisor,
)


class OriginalV10MutableCoreRunnerServiceDenied(RuntimeError):
    """Fixed diagnostic; never log source email, env, JWT, key or body."""


def _deny()->None:
    raise OriginalV10MutableCoreRunnerServiceDenied(
        "original source-migrated v10 writable Core and Rust service denied"
    )


class OriginalV10MutableCoreRunnerServiceLifetime:
    """ONE kernel Core PID, real long-lived TLS/MCP/Wasmtime, ordered stop."""

    def __init__(
        self,supervisor:OriginalV10MutableCoreRunnerSupervisor,*,
        explicit_development_opt_in:bool=False,
        register_process_signals:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(supervisor,OriginalV10MutableCoreRunnerSupervisor)
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or type(register_process_signals) is not bool
            or supervisor.phase!="unstarted"
            or supervisor.core._closed
            or supervisor.core.owner_pid!=os.getpid()
            or register_process_signals
               and threading.current_thread() is not threading.main_thread()
        ):
            _deny()
        self._supervisor=supervisor
        self._owner_pid=os.getpid()
        self._signals=register_process_signals
        self._shutdown=asyncio.Event()
        self._ready=asyncio.Event()
        self._stopped=asyncio.Event()
        self._phase="unstarted"
        self._reason:str|None=None
        self._port:int|None=None
        self._ever_started=False

    def request_shutdown_by_host(self,reason:str="operator")->None:
        """Only the original owner PID; no WebGUI/MCP/event/guest endpoint."""
        if (
            os.getpid()!=self._owner_pid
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
        return self._port if self._phase=="live" else None

    @property
    def requested_stop(self)->bool:
        return self._shutdown.is_set()

    async def wait_until_ready(self)->int:
        """Real TLS must be bound, not merely a Python 'running' flag."""
        await self._ready.wait()
        if self._phase!="live" or self._port is None:
            _deny()
        return self._port

    async def wait_until_stopped(self)->None:
        await self._stopped.wait()

    async def serve(self)->dict[str,Any]:
        """Run until trusted clean shutdown or fault, NEVER auto-retry.

        On successful return, ALL original SQL/blob kernel locks are
        released AFTER SDK/TLS drain and the exact Rust child was reaped.
        Clean source-bound HMAC generation and independent host HEAD
        receipts are required; missing receipts cannot be manufactured.
        A cancellation or simultaneous Runner death counts as FAILURE,
        never a 'clean stop' even if a SIGTERM arrived at the same time.
        """
        sup=self._supervisor
        if (
            self._ever_started or self._phase!="unstarted"
            or sup.phase!="unstarted"
            or os.getpid()!=self._owner_pid
            or self._shutdown.is_set()
            or self._signals and threading.current_thread()
               is not threading.main_thread()
        ):
            _deny()
        self._ever_started=True
        self._phase="starting"
        loop=asyncio.get_running_loop()
        handlers=[]
        waits:list[asyncio.Task]=[]
        fault=False
        clean=False
        started=False
        try:
            if self._signals:
                for sig in (signal.SIGTERM,signal.SIGINT):
                    loop.add_signal_handler(
                        sig,self.request_shutdown_by_host,sig.name,
                    )
                    handlers.append(sig)
            receipt=await sup.start()
            if (
                receipt.get("actual_one_original_nine_service_source_migrated_writable_core")
                is not True
                or receipt.get("actual_source_compiled_rust_wasmtime_kernel_child")
                   is not True
                or receipt.get("exact_parent_pid_UID_and_pidfd_runner_verified")
                   is not True
                or receipt.get("smtp_imap_scheduler_workers_or_plugins_enabled")
                   is not False
                or receipt.get("production_ready") is not False
                or sup.phase!="live"
                or sup.runner_pid is None
                or sup.bound_port is None
                or not sup._runner.healthy_by_host()
            ):
                _deny()
            started=True
            self._port=sup.bound_port
            self._phase="live"
            self._ready.set()
            waits=[
                asyncio.create_task(self._shutdown.wait()),
                asyncio.create_task(sup.wait_for_failure()),
                asyncio.create_task(sup.wait_for_stopped()),
            ]
            finished,_=await asyncio.wait(
                waits,return_when=asyncio.FIRST_COMPLETED,
            )
            # Conservative policy: a simultaneous process death and
            # operator shutdown is ALWAYS a fault. If no PID-fenced
            # Runner remains, Core must not append a clean generation.
            fault=(
                sup.failed_closed
                or sup.phase!="live"
                or not sup._runner.healthy_by_host()
                or waits[1] in finished or waits[2] in finished
            )
            clean=self._shutdown.is_set() and not fault
            if not clean:
                sup._fence()
            self._phase="stopping"
        except asyncio.CancelledError:
            fault=True
            sup._fence()
            raise
        except BaseException:
            fault=True
            sup._fence()
            raise
        finally:
            self._phase="stopping"
            for task in waits:
                if not task.done():
                    task.cancel()
            if waits:
                await asyncio.gather(*waits,return_exceptions=True)
            cleanup_error=None
            try:
                # The actual original supervisor refuses clean HMAC on
                # any previously revoked first-party/Runner/TLS state.
                await sup.stop()
            except BaseException as exc:
                cleanup_error=exc
            for sig in handlers:
                loop.remove_signal_handler(sig)
            self._port=None
            self._phase="stopped"
            self._stopped.set()
            self._ready.set()
            if cleanup_error is not None:
                _deny()
        if (
            fault or not clean or not started
            or sup.phase!="stopped"
            or sup.runner_pid is not None
            or sup.bound_port is not None
            or sup.clean_generation_receipt is None
            or sup.clean_host_witness_receipt is None
            or sup.clean_generation_receipt["sha256"]
                !=sup.clean_host_witness_receipt["generation_receipt_sha256"]
            or sup.clean_generation_receipt["generation"]
                !=sup.clean_host_witness_receipt["generation"]
            or sup.core.files.lease.active
            or (
                sup._tls._native_event_snapshot_by_host is not None
                and (
                    type(sup.clean_host_witness_receipt.get(
                        "original_native_extension_snapshot_sha256",
                    )) is not str
                    or len(sup.clean_host_witness_receipt[
                        "original_native_extension_snapshot_sha256"
                    ])!=64
                )
            )
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-mutable-core-runner-long-lived-lifetime.v1",
            "host_shutdown_requested":True,
            "trusted_host_stop_reason":self._reason,
            "real_signed_jwt_ASGI_FastMCP_listener_drained":True,
            "original_first_party_three_writable_SQLite_domains":not sup.core.source._native_ninth_by_host,
            **({"original_first_party_four_writable_SQLite_domains":True}
               if sup.core.source._native_ninth_by_host else {}),
            "original_fourth_readonly_mailbox_requires_separate_account_grant":True,
            "actual_compiled_rust_runner_exact_kernel_child_reaped":True,
            "original_source_kernel_SQLite_and_blobs_leases_released_after_sdk_drain":True,
            "clean_signed_original_generation":sup.clean_generation_receipt["generation"],
            "clean_signed_original_generation_sha256":sup.clean_generation_receipt["sha256"],
            "trusted_independent_host_generation_head_sha256":
                sup.clean_host_witness_receipt["host_witness_sha256"],
            # Operator/controller MUST pin this along with the independent
            # original host SHA outside the Core's mutable data volume.
            # No value means that generation never attached native events.
            "trusted_native_extension_snapshot_sha256":
                sup.clean_host_witness_receipt.get(
                    "original_native_extension_snapshot_sha256",
                ),
            "source_v9_and_independent_rollback_preserved":True,
            "automatic_restart_or_mail_replay_allowed":False,
            "arbitrary_plugin_ZIP_or_provider_network_enabled":False,
            "external_monotonic_host_HEAD_still_required":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

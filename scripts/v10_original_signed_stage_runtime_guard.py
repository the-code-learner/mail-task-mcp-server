"""Bind a REAL original signed/offline stage to a sustained Core/Runner lifetime.

This is a read-only PREPRODUCTION run gate. It joins the ORIGINAL complete
one-use source-backed v9 DATA+CODE upgrade / fresh-install verifier, host
Ed25519 release identity, physical OCI bytes and independently inspected
Docker volume identities with the actual long-lived first-party
HTTPS/MCP Core and exact kernel-child Rust Runner lifecycle.

A guarded Core is NOT YET ASSEMBLED FROM THE MIGRATED STAGED DATA: original
Core HTTPS still uses host-constructed source-pinned development stores.
This bridge refuses startup if the migrated stage is invalid, periodically
re-runs original source+key+SMTP-held-WAL and signed archive checks, and
revokes Core ingress/reaps Rust on any drift. It never authorizes:
production Core boot, activation, real v9 mounts/writer fence, Portainer,
external ingress, SMTP, plugins, or source cutover.

This is deliberately in scripts/, outside the v10 Core public HTTP/MCP
dependency graph, so guest tools cannot request a release/staging action.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import socket
from typing import Any

from postmaster.core_v10_service_lifetime import (
    OriginalV10CoreRunnerServiceLifetime,
)
from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)
from v10_original_eight_service_strict_core_assembly import (
    OriginalV10EightStoreStagedCoreAssembly,
)
from v10_original_core_no_live_fork_gate import (
    OriginalV10CoreNoLiveForkGuard,
)
from v10_original_stage_sqlite_core_mount import (
    open_original_migrated_eight_sqlite_in_core,
    OriginalV10MountedEightSQLiteSource,
)


class V10OriginalSignedStageRuntimeDenied(RuntimeError):
    """Fixed refusal: no operator path, HMAC key or original mail account."""


def _deny()->None:
    raise V10OriginalSignedStageRuntimeDenied(
        "original signed offline stage Core runtime refused; no cutover"
    )


class OriginalV10SignedStageCoreRuntimeGuard:
    """One-use read-only source->live supervisor, never a deployment right.

    The host owns the signed Ed25519 trust policy, archive, actual staged
    transaction, private config/HMAC keys and Core-parent service. No
    untrusted MCP/browser/plugin inputs or externally supplied 'verified'
    receipt booleans are admitted in place of source recomputation.
    """

    def __init__(
        self,*,runtime:OriginalV10CoreRunnerServiceLifetime,
        preview_parameters:dict[str,Any],
        offline_install_parameters:dict[str,Any],
        monitoring_interval_seconds:float=0.25,
        strict_original_eight_service_core:OriginalV10EightStoreStagedCoreAssembly|None=None,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists()
            or Path("/var/run/docker.sock").exists()
            or not isinstance(runtime,OriginalV10CoreRunnerServiceLifetime)
            or runtime.phase!="unstarted"
            or runtime._core_pid!=os.getpid()
            or runtime._supervisor.phase!="unstarted"
            or not isinstance(preview_parameters,dict)
            or not isinstance(offline_install_parameters,dict)
            or (
                strict_original_eight_service_core is not None
                and (
                    not isinstance(strict_original_eight_service_core,
                                   OriginalV10EightStoreStagedCoreAssembly)
                    or runtime._supervisor._app is not strict_original_eight_service_core.app
                    or offline_install_parameters.get("mode")!="upgrade"
                    or strict_original_eight_service_core.owner_pid!=os.getpid()
                    or strict_original_eight_service_core.mount._owner_pid!=os.getpid()
                    or strict_original_eight_service_core.mount._stage!=
                       offline_install_parameters.get("workspace") /
                       offline_install_parameters.get("job_id") / "candidate-v10"
                    or strict_original_eight_service_core.mount._backup !=
                       offline_install_parameters.get("original_backup")
                    or not strict_original_eight_service_core.mount.open
                )
            )
            or type(monitoring_interval_seconds) not in (float,int)
            or not 0.05<=monitoring_interval_seconds<=2.0
            or any(os.environ.get(k) for k in (
                "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
        ):
            _deny()
        # Copy host-selected parameters; do not retain mutable caller maps.
        # Nested untrusted metadata is verified on every actual source read.
        self._preview=dict(preview_parameters)
        self._offline=dict(offline_install_parameters)
        self._runtime=runtime
        self._poll=float(monitoring_interval_seconds)
        self._owner_pid=os.getpid()
        self._phase="unstarted"
        self._ever_started=False
        self._stage_failed=False
        self._initial:dict[str,Any]|None=None
        # These are genuine physically opened original staged SQLite
        # databases in this Core process, NOT the synthetic 8-service ASGI
        # app's storage wiring. Fresh install has no historical DBs.
        self._mounted:OriginalV10MountedEightSQLiteSource|None=None
        self._strict_original_eight=strict_original_eight_service_core
        self._stopped=asyncio.Event()
        self._fork_guard=OriginalV10CoreNoLiveForkGuard(
            explicit_development_opt_in=True,
        )

    def _verify_sources(self)->dict[str,Any]:
        try:
            proof=verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=self._preview,
                offline_install_parameters=self._offline,
            )
            if (
                proof.get("full_first_party_offline_transaction_reverified") is not True
                or proof.get("signed_oci_archive_and_compose_verified") is not True
                or proof.get("production_ready") is not False
                or proof.get("live_cutover_authorized") is not False
                or proof.get("source_writers_realtime_fenced") is not False
                or proof.get("new_signed_image_deployed") is not False
                or proof.get("post_restart_smtp_replay_authorized") is not False
                or proof.get("full_v10_daemon_operational") is not False
                or type(proof.get("full_stage_signed_preview_hmac_sha256")) is not str
                or len(proof["full_stage_signed_preview_hmac_sha256"])!=64
            ):
                _deny()
            return proof
        except Exception:
            _deny()

    def _verify_same_original_physical_app_by_host(self)->None:
        """No independent/foreign app mount can pass signed guard startup.

        The Core ASGI policy and our separate stage observer must hold their
        own FD handles to the SAME v9 source inode, SHA256 and original
        rollback, rather than merely compare two self-reported receipts.
        This method runs on the owner Python event-loop thread.
        """
        if self._strict_original_eight is None:
            return
        try:
            app=self._strict_original_eight
            own=self._mounted
            if (
                own is None or not own.open or not app.mount.open
                or app.owner_pid!=self._owner_pid
                or app.mount._owner_pid!=self._owner_pid
                or self._runtime._supervisor._app is not app.app
                or app.mount._stage!=own._stage
                or app.mount._backup!=own._backup
                or set(app.mount._stores)!=set(own._stores)
                or len(own._stores)!=8
            ):
                _deny()
            for name, original in own._stores.items():
                candidate=app.mount._stores[name]
                if (
                    candidate.path!=original.path
                    or candidate.identity!=original.identity
                    or candidate.physical_sha256!=original.physical_sha256
                    or candidate.relative!=original.relative
                    or os.fstat(candidate.fd).st_ino!=os.fstat(original.fd).st_ino
                    or os.fstat(candidate.fd).st_dev!=os.fstat(original.fd).st_dev
                ):
                    _deny()
            receipt=app.verify_by_host()
            if (
                receipt.get("actual_staged_original_sqlite_store_classes_bound")!=8
                or receipt.get("production_ready") is not False
                or receipt.get("live_cutover_authorized") is not False
                or receipt.get("smtp_or_imap_network_started") is not False
                or receipt.get("scheduler_worker_or_mail_sender_started") is not False
            ):
                _deny()
        except BaseException:
            _deny()

    def _fence_by_host(self)->None:
        """Only this ORIGINAL Core PID can fail-close the existing ingress."""
        self._stage_failed=True
        self._phase="fenced"
        try:
            self._runtime._supervisor._fence()
        except BaseException:
            # Even an abnormal Core host cannot be counted as verified.
            _deny()

    async def _watch(self,service_task:asyncio.Task)->None:
        while not service_task.done():
            await asyncio.sleep(self._poll)
            if service_task.done():
                return
            try:
                fresh=await asyncio.to_thread(self._verify_sources)
                if fresh!=self._initial:
                    _deny()
                if self._mounted is not None:
                    report=self._mounted.audit_by_core()
                    if report["actual_migrated_sqlite_connections_open"]!=8:
                        _deny()
                if self._strict_original_eight is not None:
                    self._verify_same_original_physical_app_by_host()
            except asyncio.CancelledError:
                raise
            except Exception:
                self._fence_by_host()
                return

    async def serve(self)->dict[str,Any]:
        """Run actual HTTPS/Wasm until host shutdown or signed data drift.

        Verification happens BEFORE any new Core socket/Runner. During
        operation original signed source, 9 services, secret inventory,
        staged v9 restore and SMTP ALL-HELD WAL are RE-READ from disk.
        Evidence drift is a fault, never silent admission or auto-restart.
        """
        if (
            self._ever_started or self._phase!="unstarted"
            or os.getpid()!=self._owner_pid
            or self._runtime.phase!="unstarted"
        ):
            _deny()
        self._ever_started=True
        self._phase="verifying"
        service_task:asyncio.Task|None=None
        watch_task:asyncio.Task|None=None
        service_receipt=None
        try:
            initial=await asyncio.to_thread(self._verify_sources)
            self._initial=initial
            if initial["install_mode"]=="upgrade":
                self._mounted=open_original_migrated_eight_sqlite_in_core(
                    offline_install_parameters=self._offline,
                    explicit_readonly_core_opt_in=True,
                )
                if self._mounted.audit_by_core()[
                    "actual_migrated_sqlite_connections_open"
                ]!=8:
                    _deny()
            elif initial["install_mode"]!="fresh":
                _deny()
            # No Python fork after original SQLite handles are opened and
            # before real TLS HTTPS/Rust starts. Exec child via the existing
            # supervised runner remains allowed and closes inherited FDs.
            # Source/app pairing must be complete BEFORE a TLS listener or
            # guest Rust subprocess can exist. No permissive fallback.
            # Close the last fork window immediately after original SQLite
            # mount admission, before the independent signed app proof.
            self._fork_guard.arm_by_host()
            self._verify_same_original_physical_app_by_host()
            self._phase="starting"
            service_task=asyncio.create_task(self._runtime.serve())
            watch_task=asyncio.create_task(self._watch(service_task))
            # The watchdog is itself part of the trust boundary: if it
            # unexpectedly exits, raises, or is cancelled while HTTPS is
            # live, never await the Core indefinitely with an unguarded
            # listener. Fence the original supervisor immediately.
            completed,_=await asyncio.wait(
                (service_task,watch_task),return_when=asyncio.FIRST_COMPLETED,
            )
            if watch_task in completed:
                observer_failed=(
                    watch_task.cancelled()
                    or watch_task.exception() is not None
                    or not service_task.done()
                )
                if observer_failed:
                    self._fence_by_host()
            service_receipt=await service_task
            if self._stage_failed:
                _deny()
            final=await asyncio.to_thread(self._verify_sources)
            if final!=initial:
                _deny()
            if self._mounted is not None and self._mounted.audit_by_core()[
                "actual_migrated_sqlite_connections_open"
            ]!=8:
                _deny()
            self._verify_same_original_physical_app_by_host()
            if (
                service_receipt.get("original_core_https_listener_closed") is not True
                or service_receipt.get("rust_runner_kernel_child_reaped") is not True
                or service_receipt.get("core_mcp_readiness_revoked") is not True
                or service_receipt.get("original_sender_or_scheduler_worker_launched") is not False
                or service_receipt.get("production_ready") is not False
                or service_receipt.get("live_cutover_authorized") is not False
            ):
                _deny()
            return {
                "kind":"postmaster.v10.preproduction.signed-staged-core-lifetime.v1",
                "install_mode":initial["install_mode"],
                "pinned_source_commit":initial["pinned_source_commit"],
                "reverified_original_complete_offline_install":True,
                "original_v9_data_code_rollback_verified":initial["original_v9_data_code_rollback_verified"],
                "original_smtp_core_wal_jobs_held":initial["original_smtp_core_wal_jobs_held"],
                "verified_signed_oci_compose_volume_binding":True,
                "original_https_mcp_and_rust_service_served_and_stopped":True,
                "signed_stage_periodically_reverified_while_live":True,
                "signed_stage_reverified_after_stop":True,
                "unsafe_original_core_live_python_fork_denied":True,
                "strict_original_eight_source_bound_to_running_signed_core_app":(
                    self._strict_original_eight is not None
                ),
                "actual_core_datastores_mounted_from_staged_install":False,
                "original_eight_staged_sqlite_connections_opened_in_same_core_process":(
                    8 if self._mounted is not None else 0
                ),
                "app_services_bound_to_real_migrated_sqlite_connections":False,
                "hostwide_original_v9_writers_fenced":False,
                "portainer_stack_modified":False,
                "mail_egress_or_scheduler_activated":False,
                "automatic_mail_replay_or_runtime_restart":False,
                "full_v10_daemon_operational":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            # The existing original supervisor is sole Core+Rust process
            # owner. On ANY failure/cancellation, require its own fail-close
            # then stop it, without admitting mail or restoring a v9 daemon.
            self._phase="stopping"
            if watch_task is not None:
                watch_task.cancel()
                await asyncio.gather(watch_task,return_exceptions=True)
            if service_task is not None and not service_task.done():
                self._fence_by_host()
                try:
                    await asyncio.wait_for(service_task,timeout=12)
                except BaseException:
                    pass
            if self._runtime._supervisor.phase!="stopped":
                try:
                    await self._runtime._supervisor.stop()
                except BaseException:
                    pass
            try:
                if self._mounted is not None:
                    self._mounted.close()
                # Guard owns the complete original strict app stage for its
                # one-use lifetime: close ALL external reader handles too.
                if self._strict_original_eight is not None:
                    self._strict_original_eight.mount.close()
            finally:
                # Never permit a late Python fork after a partially failed
                # shutdown. The process-level audit hook remains armed if
                # the original TLS/Rust supervisor or a staged SQLite
                # source handle is still live.
                if (
                    self._runtime._supervisor.phase!="stopped"
                    or (self._mounted is not None and self._mounted.open)
                    or (self._strict_original_eight is not None
                        and self._strict_original_eight.mount.open)
                ):
                    _deny()
                self._fork_guard.disarm_by_host()
            self._phase="stopped"
            self._stopped.set()

    @property
    def original_migrated_sqlite_mount(self)->OriginalV10MountedEightSQLiteSource|None:
        # Host-only Python property; no HTTP/MCP endpoint or guest mount.
        return self._mounted if self._phase in ("starting","live") else None

    @property
    def phase(self)->str:
        return self._phase

    @property
    def stage_failed_closed(self)->bool:
        return self._stage_failed

    async def wait_until_stopped(self)->None:
        await self._stopped.wait()

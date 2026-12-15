"""ONE signed owner HMAC+OCI handoff to BOTH actual Core+Rust host modes.

Fresh is genuinely source-free (nine pristine first-party native stores),
upgrade is lossless original nine-service v9 DATA+CODE with separate rollback.
This ONLY enables a private loopback TLS/MCP service on source-built
networkless UID65532 CI; it cannot start the image's production Core role,
publish OCI, touch Portainer/v9, send SMTP or execute arbitrary plugins.

The actual same first-party runtime host builds only AFTER independently
reopening the one-use owner-HMAC receipt, real original signed OCI TAR,
original v9 preservation (upgrade) OR zero-legacy fresh gate (fresh), and
immutable single-image YAML. No second installer or source scanning.
"""
from __future__ import annotations

import asyncio
import hmac
import os
from pathlib import Path
import re
import socket
import signal
import threading
from typing import Any

from v10_offline_handoff_cli import _require_owner_context
from v10_single_offline_handoff_bundle import (
    verify_v10_one_use_signed_offline_handoff_bundle,
)
from v10_both_modes_original_host_boot import (
    V10BothModesOriginalHost,
    assemble_original_v10_both_modes_core_runner_by_host,
)

_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_SHA256=re.compile(r"[0-9a-f]{64}\Z")
_DENY="v10 one signed fresh-or-upgrade Core Rust source host denied"


class V10BothModesReceiptHostDenied(PermissionError):
    """Fixed refusal; do not print source account IDs, HMAC or archive."""


def _deny()->None:
    raise V10BothModesReceiptHostDenied(_DENY)


def _signed_receipt(
    *,mode:str,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,expected_source_commit:str,
)->dict[str,Any]:
    try:
        _require_owner_context()
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists() or Path("/var/run/docker.sock").exists()
            or mode not in ("fresh","upgrade")
            or type(expected_source_commit) is not str
            or _SHA1.fullmatch(expected_source_commit) is None
            or type(preview_parameters) is not dict
            or type(offline_install_parameters) is not dict
            or type(planned_new_volume_names) is not dict
            or not isinstance(output_compose,Path)
            or not isinstance(output_receipt,Path)
            or preview_parameters.get("mode")!=mode
            or offline_install_parameters.get("mode")!=mode
            or preview_parameters.get("expected_source_commit")
                !=expected_source_commit
        ):
            _deny()
        # This is real first-party re-verification of Ed25519 signature
        # on exact release manifest, OCI runnable SHA leaf and ALL TAR
        # bytes, canonical single YAML SHA, original immutable source
        # transaction and locally sealed 0600 operator receipt. It is
        # NOT a caller-supplied "verified" status or digest shortcut.
        record=verify_v10_one_use_signed_offline_handoff_bundle(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=True,
        )
        if (
            record.get("mode")!=mode
            or record.get("source_commit")!=expected_source_commit
            or record.get("original_nine_service_source_migrated")
                is not (mode=="upgrade")
            or record.get("fresh_has_zero_original_v9_mail")
                is not (mode=="fresh")
            or record.get("original_v9_rollback_verified")
                is not (mode=="upgrade")
            or record.get("all_original_v9_DATA_CODE_secrets_and_rollback_preserved")
                is not True
            or record.get("one_use_offline_first_party_install") is not True
            or record.get("signed_actual_OCI_leaf_and_full_archive_verified")
                is not True
            or record.get("no_provider_SMTP_IMAP_or_plugin_worker") is not True
            or record.get("operator_v9_restart_and_global_writer_fence_proved")
                is not False
            or record.get("publisher_registry_provenance_verified") is not False
            or record.get("actual_Core_Rust_lifetime_started") is not False
            or record.get("production_ready") is not False
            or record.get("live_cutover_authorized") is not False
            or type(record.get("original_pending_mail_in_core_full_WAL_held"))
                is not int
            or record["original_pending_mail_in_core_full_WAL_held"]<0
            or (
                mode=="fresh" and
                record["original_pending_mail_in_core_full_WAL_held"]!=0
            )
            or type(record.get("archive_sha256")) is not str
            or _SHA256.fullmatch(record["archive_sha256"]) is None
            or type(record.get("hmac_sha256")) is not str
            or _SHA256.fullmatch(record["hmac_sha256"]) is None
            or type(record.get("single_immutable_image_compose_sha256"))
                is not str
            or _SHA256.fullmatch(
                record["single_immutable_image_compose_sha256"]
            ) is None
            or type(record.get("bound_original_source_preview_hmac_sha256"))
                is not str
            or _SHA256.fullmatch(
                record["bound_original_source_preview_hmac_sha256"]
            ) is None
        ):
            _deny()
        return record
    except BaseException:
        _deny()


class OriginalV10BothModesReceiptBoundHost:
    """One-use signed first-party service; same owner on each lifecycle edge."""

    def __init__(
        self,*,host:V10BothModesOriginalHost,
        mode:str,preview_parameters:dict[str,Any],
        offline_install_parameters:dict[str,Any],
        planned_new_volume_names:dict[str,str],
        output_compose:Path,output_receipt:Path,
        expected_source_commit:str,
        explicit_preproduction_only:bool=False,
    )->None:
        if (
            explicit_preproduction_only is not True
            or not isinstance(host,V10BothModesOriginalHost)
            or host.mode!=mode
            or host._owner_pid!=os.getpid()
            or host._served
            or host.runner_pid is not None
            or host.runtime._preview!=preview_parameters
            or host.runtime._offline!=offline_install_parameters
            or host.runtime._source_commit!=expected_source_commit
        ):
            _deny()
        self._owner_pid=os.getpid()
        self._host=host
        self.mode=mode
        self._args={
            "mode":mode,
            "preview_parameters":dict(preview_parameters),
            "offline_install_parameters":dict(offline_install_parameters),
            "planned_new_volume_names":dict(planned_new_volume_names),
            "output_compose":output_compose,
            "output_receipt":output_receipt,
            "expected_source_commit":expected_source_commit,
        }
        self._started=False
        signed=_signed_receipt(**self._args)
        self._hmac=signed["hmac_sha256"]
        self._compose_sha=signed["single_immutable_image_compose_sha256"]
        self._source_witness=signed["bound_original_source_preview_hmac_sha256"]
        self._archive_sha=signed["archive_sha256"]
        self._held_original_mail=signed["original_pending_mail_in_core_full_WAL_held"]
        self._prove_exact_host_and_signed_source()

    def _prove_exact_host_and_signed_source(self)->None:
        host=self._host
        if (
            os.getpid()!=self._owner_pid
            or host._owner_pid!=self._owner_pid
            or host.mode!=self.mode
        ):
            _deny()
        try:
            if self.mode=="upgrade":
                if (
                    host.host is not host.runtime.host
                    or host.host._owner_pid!=self._owner_pid
                    or host.host.core is not host.core
                    or host.runtime._archive_sha256!=self._archive_sha
                    or host.runtime._first_witness!=self._source_witness
                ):
                    _deny()
                host.runtime._reverify_signed_source()
                host.runtime._bound_source()
            else:
                if (
                    host.host is not None
                    or host.runtime.core is not host.core
                    or host.core.owner_pid!=self._owner_pid
                    or host.core._closed
                    or host.core.signed_archive_sha256!=self._archive_sha
                ):
                    _deny()
                host.runtime._signed_source_check()
                fresh=host.core.recheck_by_host()
                if (
                    fresh.get("installed_v9_source_required") is not False
                    or fresh.get("original_first_party_eight_native_store_schemas_bound")
                       is not True
                    or fresh.get(
                        "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite"
                    ) is not True
                    or fresh.get("fresh_native_SMTP_attempts_suppression_and_DSN_events")
                       !=0
                    or fresh.get("fresh_native_reliability_send_retry_egress_enabled")
                       is not False
                    or fresh.get("production_ready") is not False
                ):
                    _deny()
        except BaseException:
            _deny()

    def _check(self,*,after_clean_stop:bool=False)->dict[str,Any]:
        if os.getpid()!=self._owner_pid:
            _deny()
        data=_signed_receipt(**self._args)
        if (
            not hmac.compare_digest(data["hmac_sha256"],self._hmac)
            or data["archive_sha256"]!=self._archive_sha
            or data["original_pending_mail_in_core_full_WAL_held"]!=self._held_original_mail
            or data["single_immutable_image_compose_sha256"]
                !=self._compose_sha
            or data["bound_original_source_preview_hmac_sha256"]
                !=self._source_witness
        ):
            _deny()
        if after_clean_stop and self.mode=="fresh":
            # The first-party fresh service has already CLOSED its
            # originally writable Core databases and released all
            # kernel locks. Never re-open/construct it for readback:
            # reuse the genuine frozen offline install verifier and
            # demand the original lifetime's clean stopped identity.
            if (
                self._host.runtime._phase!="stopped"
                or not self._host.core._closed
                or self._host.runner_pid is not None
            ):
                _deny()
            self._host.runtime._signed_install_only_after_stop()
        else:
            self._prove_exact_host_and_signed_source()
        return data

    def preflight_by_host(self)->dict[str,Any]:
        if self._started or self._host._served:
            _deny()
        self._check()
        evidence=self._host.preflight_by_host()
        if (
            evidence.get("install_mode")!=self.mode
            or evidence.get("host_release_manifest_and_installation_bound")
               is not True
            or evidence.get("actual_signed_source_bound_first_party_Core_plus_Rust")
               is not True
            or evidence.get("production_ready") is not False
            or evidence.get("live_cutover_authorized") is not False
            or self._host.runner_pid is not None
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.one-HMAC-both-modes-Core-Rust.v1",
            "install_mode":self.mode,
            "same_owner_private_OCI_signed_receipt_verified_before_TLS":True,
            "first_party_v10_Core_Rust_same_source_host":True,
            "upgrade_original_v9_DATA_CODE_rollback_safe":self.mode=="upgrade",
            "fresh_has_zero_original_v9_SOURCE":self.mode=="fresh",
            "SMTP_IMAP_or_plugin_egress_enabled":False,
            "global_v9_Portainer_restart_fenced":False,
            "publisher_registry_provenance_verified":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    async def serve(self)->dict[str,Any]:
        self.preflight_by_host()
        self._started=True
        try:
            done=await self._host.serve()
            final=self._check(after_clean_stop=True)
            generation=done.get(
                "clean_signed_original_generation" if self.mode=="upgrade"
                else "clean_signed_fresh_generation"
            )
            head_sha=done.get("trusted_independent_host_generation_head_sha256")
            if (
                done.get("install_mode")!=self.mode
                or done.get("real_original_first_party_signed_Core_Rust_TLS_same_lifetime")
                   is not True
                or type(head_sha) is not str or _SHA256.fullmatch(head_sha) is None
                or type(generation) is not int or generation<1
                or done.get("production_ready") is not False
                or done.get("live_cutover_authorized") is not False
                or final["original_pending_mail_in_core_full_WAL_held"]
                    !=self._held_original_mail
                or self._host.runner_pid is not None
            ):
                _deny()
            return {
                "kind":"postmaster.v10.preproduction.one-HMAC-both-modes-Core-Rust.v1",
                "install_mode":self.mode,
                "same_OCI_HMAC_and_original_install_reverified_after_clean_stop":True,
                "actual_signed_TLS_MCP_and_compiled_Rust_one_lifetime":True,
                "original_v9_rollback_preserved":self.mode=="upgrade",
                "clean_signed_generation":generation,
                "original_held_mail_count_unchanged":True,
                "independent_host_generation_HEAD_sha256_verified":True,
                "independent_signed_remote_monotonic_HEAD_committed":(
                    done.get("independent_signed_remote_monotonic_HEAD_committed") is True
                ),
                "trusted_independent_host_generation_head_sha256":head_sha,
                "automatically_restarted_or_legacy_mail_replayed":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            _deny()

    async def serve_with_process_signals_by_host(self)->dict[str,Any]:
        """Run the already admitted first-party service until a real OS signal.

        The outer owner alone handles SIGTERM/SIGINT. A signal before
        confirmed readiness, service fault, cancellation or timed-out
        drain cannot return a clean generation receipt. No new installer,
        signal from an MCP/HTTP endpoint, provider or live cutover.
        """
        if (
            os.getpid()!=self._owner_pid
            or threading.current_thread() is not threading.main_thread()
            or self._started or self._host._served
        ):
            _deny()
        self.preflight_by_host()
        runtime=self._host.runtime
        if self.mode=="upgrade":
            if self._host.host.service._signals:
                _deny()  # Never two owners of process-global handlers.
            tls=self._host.host.supervisor._tls
        else:
            tls=runtime
        if tls._server is not None or tls._external_process_signal_owner is not False:
            _deny()
        loop=asyncio.get_running_loop()
        stop=asyncio.Event()
        previous={}
        tasks=[]
        tls._external_process_signal_owner=True
        def on_signal(_signum,_frame):
            # The Python signal handler must not access SQLite or TLS.
            loop.call_soon_threadsafe(stop.set)
        try:
            for sig in (signal.SIGTERM,signal.SIGINT):
                old=signal.getsignal(sig)
                if old not in (signal.SIG_DFL,signal.SIG_IGN) and not callable(old):
                    _deny()
                signal.signal(sig,on_signal)
                previous[sig]=old
            service=asyncio.create_task(self.serve())
            ready=asyncio.create_task(self.wait_until_ready())
            requested=asyncio.create_task(stop.wait())
            tasks=[service,ready,requested]
            finished,_=await asyncio.wait(
                tasks,timeout=120,return_when=asyncio.FIRST_COMPLETED,
            )
            # Do not publish readiness or a clean stop after an early
            # signal, startup fault, timeout or simultaneously dead Core.
            if (
                ready not in finished or requested in finished or service in finished
                or stop.is_set() or service.done()
            ):
                _deny()
            port=ready.result()
            if type(port) is not int or not 1<=port<=65535 or self._host.runner_pid is None:
                _deny()
            finished,_=await asyncio.wait(
                (service,requested),return_when=asyncio.FIRST_COMPLETED,
            )
            if requested not in finished or service in finished or service.done():
                _deny()
            self.request_shutdown_by_host("operator")
            report=await asyncio.wait_for(service,timeout=120)
            if (
                report.get("same_OCI_HMAC_and_original_install_reverified_after_clean_stop")
                    is not True
                or report.get("actual_signed_TLS_MCP_and_compiled_Rust_one_lifetime")
                    is not True
                or report.get("original_held_mail_count_unchanged") is not True
                or report.get("independent_host_generation_HEAD_sha256_verified") is not True
                or self._host.runner_pid is not None
                or report.get("production_ready") is not False
                or report.get("live_cutover_authorized") is not False
            ):
                _deny()
            return {**report,"clean_process_signal_shutdown_by_host":True}
        except BaseException:
            _deny()
        finally:
            # Await the real host cancellation and cleanup, never
            # manufacture a receipt when the real runtime is unhealthy.
            for task in tasks:
                if not task.done():
                    task.cancel()
            try:
                if tasks:
                    await asyncio.gather(*tasks,return_exceptions=True)
            finally:
                for sig,old in previous.items():
                    signal.signal(sig,old)
                tls._external_process_signal_owner=False

    async def wait_until_ready(self)->int:
        if os.getpid()!=self._owner_pid:
            _deny()
        return await self._host.wait_until_ready()

    def request_shutdown_by_host(self,reason:str="operator")->None:
        if (
            os.getpid()!=self._owner_pid or not self._started
            or reason!="operator"
        ):
            _deny()
        self._host.request_shutdown_by_host(reason)


def admit_original_v10_both_modes_receipt_bound_host_by_host(
    *,host:V10BothModesOriginalHost,mode:str,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    expected_source_commit:str,
    explicit_preproduction_only:bool=False,
)->OriginalV10BothModesReceiptBoundHost:
    try:
        return OriginalV10BothModesReceiptBoundHost(
            host=host,mode=mode,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            expected_source_commit=expected_source_commit,
            explicit_preproduction_only=explicit_preproduction_only,
        )
    except BaseException:
        _deny()


def assemble_original_v10_both_modes_receipt_bound_host_by_host(
    *,mode:str,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,expected_source_commit:str,
    upgrade_host_parameters:dict[str,Any]|None=None,
    fresh_core_parameters:dict[str,Any]|None=None,
    fresh_runner_parameters:dict[str,Any]|None=None,
    explicit_preproduction_only:bool=False,
)->OriginalV10BothModesReceiptBoundHost:
    """Canonical: verify complete original owner HMAC BEFORE any Core ctor."""
    host=None
    try:
        if explicit_preproduction_only is not True:
            _deny()
        # The source-pinned signing and complete install HMAC must be
        # accepted BEFORE a private Core Sqlite/FileStore exists.
        _signed_receipt(
            mode=mode,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            expected_source_commit=expected_source_commit,
        )
        host=assemble_original_v10_both_modes_core_runner_by_host(
            mode=mode,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            expected_source_commit=expected_source_commit,
            upgrade_host_parameters=upgrade_host_parameters,
            fresh_core_parameters=fresh_core_parameters,
            fresh_runner_parameters=fresh_runner_parameters,
            explicit_development_opt_in=True,
        )
        return OriginalV10BothModesReceiptBoundHost(
            host=host,mode=mode,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            expected_source_commit=expected_source_commit,
            explicit_preproduction_only=True,
        )
    except BaseException:
        if host is not None:
            try:
                if host.runner_pid is None and not host._served:
                    if mode=="upgrade" and host.host is not None:
                        host.host.close_unstarted_by_host()
                    elif mode=="fresh":
                        host.core.close()
            except BaseException:
                pass
        _deny()


__all__=(
    "V10BothModesReceiptHostDenied",
    "OriginalV10BothModesReceiptBoundHost",
    "admit_original_v10_both_modes_receipt_bound_host_by_host",
    "assemble_original_v10_both_modes_receipt_bound_host_by_host",
)

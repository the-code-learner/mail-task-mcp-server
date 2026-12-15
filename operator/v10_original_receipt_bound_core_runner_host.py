"""Bind the one-use owner-HMAC INSTALL RECEIPT to actual original Core+Rust.

This is the missing pre-ingress and post-shutdown HOST-only proof that the
previously fully source-verified original first-party service is authorized
by the SAME physical signed TAR+OCI Compose+HMAC handoff that the real
operator assembled. Source/rollback/signing evidence is independently
REOPENED, not trusted as a caller supplied green status or boolean.

The original Core / Rust Runner supervisor keeps actual TLS readiness,
kernel PID binding, held legacy SMTP, clean generation and no restart.
No general deployment controller, Docker socket or provider access.
"""
from __future__ import annotations

import hmac
import os
from pathlib import Path
import re
import socket
from typing import Any

from v10_offline_handoff_cli import _require_owner_context
from v10_single_offline_handoff_bundle import (
    verify_v10_one_use_signed_offline_handoff_bundle,
)
from v10_original_signed_install_live_host_admission import (
    OriginalV10SignedInstalledHost,
    assemble_original_v10_signed_installed_live_host_by_host,
)

_SHA64=re.compile(r"[a-f0-9]{64}\Z")
_KIND="postmaster.v10.preproduction.original-receipt-bound-core-rust-host.v1"
_DENIAL="v10 original one-use signed owner receipt Core+Rust host admission denied"


class V10OriginalReceiptBoundCoreRunnerDenied(PermissionError):
    """Fixed diagnostic. Never emit host paths, signed mail or HMAC."""


def _deny()->None:
    raise V10OriginalReceiptBoundCoreRunnerDenied(_DENIAL)


def _require_host(
    *,host:OriginalV10SignedInstalledHost,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    expected_source_commit:str,
)->dict[str,Any]:
    _require_owner_context()
    if (
        os.name!="posix" or os.geteuid()!=65532
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or not isinstance(host,OriginalV10SignedInstalledHost)
        or type(preview_parameters) is not dict
        or type(offline_install_parameters) is not dict
        or type(planned_new_volume_names) is not dict
        or not isinstance(output_compose,Path)
        or not isinstance(output_receipt,Path)
        or type(expected_source_commit) is not str
        or re.fullmatch(r"[a-f0-9]{40}",expected_source_commit) is None
        or preview_parameters.get("mode")!="upgrade"
        or offline_install_parameters.get("mode")!="upgrade"
        or preview_parameters.get("expected_source_commit")
            !=expected_source_commit
        or preview_parameters.get("proposed_new_volume_names")
            !=planned_new_volume_names
        or host._preview!=preview_parameters
        or host._offline!=offline_install_parameters
        or host._source_commit!=expected_source_commit
        or host._owner_pid!=os.getpid()
        or host.host._owner_pid!=os.getpid()
        or host._started
        or host.host.service.phase!="unstarted"
    ):
        _deny()
    try:
        # Original positive proof: real HMAC receipt, real OCI TAR primary
        # leaf, canonical Compose sha and original full DATA+CODE/rollback.
        # Both signed source and physical receipt are re-read every time.
        record=verify_v10_one_use_signed_offline_handoff_bundle(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=True,
        )
        if (
            record.get("kind")!=
              "postmaster.v10.preproduction.one-offline-real-install-signed-oci-and-compose.v1"
            or record.get("mode")!="upgrade"
            or record.get("original_nine_service_source_migrated") is not True
            or record.get("original_v9_rollback_verified") is not True
            or record.get("all_original_v9_DATA_CODE_secrets_and_rollback_preserved")
               is not True
            or record.get("one_use_offline_first_party_install") is not True
            or record.get("signed_actual_OCI_leaf_and_full_archive_verified")
               is not True
            or record.get("operator_v9_restart_and_global_writer_fence_proved")
               is not False
            or record.get("publisher_registry_provenance_verified") is not False
            or record.get("actual_Core_Rust_lifetime_started") is not False
            or record.get("no_provider_SMTP_IMAP_or_plugin_worker") is not True
            or record.get("production_ready") is not False
            or record.get("live_cutover_authorized") is not False
            or record.get("source_commit")!=expected_source_commit
            or record.get("archive_sha256")!=host._archive_sha256
            or record.get("bound_original_source_preview_hmac_sha256")
                !=host._first_witness
            or type(record.get("hmac_sha256")) is not str
            or _SHA64.fullmatch(record["hmac_sha256"]) is None
        ):
            _deny()
        # This also independently rechecks source Core's exact stage
        # inodes and original 8 SQLite read-only immutable witnesses.
        host._reverify_signed_source()
        return record
    except BaseException:
        _deny()


class OriginalV10ReceiptBoundCoreRunnerHost:
    """One-use signed Core+Rust entry; operator HMAC rechecked at every edge."""

    def __init__(
        self,*,host:OriginalV10SignedInstalledHost,
        preview_parameters:dict[str,Any],
        offline_install_parameters:dict[str,Any],
        planned_new_volume_names:dict[str,str],
        output_compose:Path,output_receipt:Path,
        expected_source_commit:str,
        explicit_preproduction_only:bool=False,
    )->None:
        if explicit_preproduction_only is not True:
            _deny()
        self._owner_pid=os.getpid()
        self._host=host
        self._args=dict(
            host=host,preview_parameters=dict(preview_parameters),
            offline_install_parameters=dict(offline_install_parameters),
            planned_new_volume_names=dict(planned_new_volume_names),
            output_compose=output_compose,output_receipt=output_receipt,
            expected_source_commit=expected_source_commit,
        )
        self._started=False
        record=_require_host(**self._args)
        self._receipt_hmac=record["hmac_sha256"]
        self._signed_source_sha=record["bound_original_source_preview_hmac_sha256"]
        self._compose_sha=record["single_immutable_image_compose_sha256"]

    def _recheck_receipt(self)->dict[str,Any]:
        if os.getpid()!=self._owner_pid:
            _deny()
        # A previously valid receipt cannot authorize a different
        # Compose, source stage, signer, volume or host process.
        try:
            record=verify_v10_one_use_signed_offline_handoff_bundle(
                preview_parameters=self._args["preview_parameters"],
                offline_install_parameters=self._args["offline_install_parameters"],
                planned_new_volume_names=self._args["planned_new_volume_names"],
                output_compose=self._args["output_compose"],
                output_receipt=self._args["output_receipt"],
                explicit_offline_preproduction_only=True,
            )
            if (
                type(record) is not dict
                or type(record.get("hmac_sha256")) is not str
                or not hmac.compare_digest(
                    record["hmac_sha256"],self._receipt_hmac,
                )
                or record.get("single_immutable_image_compose_sha256")
                    !=self._compose_sha
                or record.get("bound_original_source_preview_hmac_sha256")
                    !=self._signed_source_sha
                or record.get("source_commit")
                    !=self._args["expected_source_commit"]
                or record.get("operator_v9_restart_and_global_writer_fence_proved")
                    is not False
                or record.get("production_ready") is not False
                or record.get("live_cutover_authorized") is not False
            ):
                _deny()
            self._host._reverify_signed_source()
            return record
        except BaseException:
            _deny()

    def preflight_by_host(self)->dict[str,Any]:
        if self._started:
            _deny()
        self._recheck_receipt()
        verified=self._host.preflight_by_host()
        if (
            verified.get("one_real_signed_Core_and_compiled_Rust_Runner_preflight")
                is not True
            or verified.get("host_release_manifest_and_installation_bound")
                is not True
            or verified.get("production_ready") is not False
            or verified.get("live_cutover_authorized") is not False
        ):
            _deny()
        # No HMAC, source/path/account/smtp recipient may be exposed.
        return {
            "kind":_KIND,
            "original_nine_service_HMAC_receipt_reopened_before_TLS":True,
            "same_signed_OCI_archive_source_and_Compose_verified":True,
            "same_original_CORE_mount_and_rollback_bound":True,
            "original_core_rust_live_service_preflight_verified":True,
            "original_v9_global_writers_fenced":False,
            "publisher_registry_provenance_verified":False,
            "mail_replay_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    async def serve(self)->dict[str,Any]:
        self.preflight_by_host()
        self._started=True
        try:
            receipt=await self._host.serve()
            final=self._recheck_receipt()
            if (
                receipt.get(
                    "signed_original_OFFLINE_install_and_archive_reverified_after_stop"
                ) is not True
                or receipt.get("original_full_host_composite_boot_and_clean_stop")
                   is not True
                or receipt.get("clean_signed_original_generation") is None
                or receipt.get("trusted_independent_host_generation_head_sha256")
                   is None
                or receipt.get("production_ready") is not False
                or receipt.get("live_cutover_authorized") is not False
                or final.get("original_pending_mail_in_core_full_WAL_held") is None
            ):
                _deny()
            return {
                "kind":_KIND,
                "same_original_signed_Core_Rust_lifetime_cleanly_stopped":True,
                "same_owner_private_HMAC_receipt_reverified_after_stop":True,
                "original_v9_DATA_CODE_rollback_still_preserved":True,
                "signed_original_clean_generation":receipt[
                    "clean_signed_original_generation"
                ],
                "provider_SMTP_or_IMAP_started":False,
                "automatic_mail_replay_allowed":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            # Never grant authority to restart after unknown service crash,
            # partial SQLite WAL, SIGKILL or disabled kernel child.
            _deny()

    async def wait_until_ready(self)->int:
        if os.getpid()!=self._owner_pid:
            _deny()
        return await self._host.wait_until_ready()

    def request_shutdown_by_host(self,reason:str="operator")->None:
        if os.getpid()!=self._owner_pid or not self._started:
            _deny()
        self._host.request_shutdown_by_host(reason)

    @property
    def host(self)->OriginalV10SignedInstalledHost:
        return self._host


def admit_preexisting_original_v10_receipt_bound_core_runner_by_host(
    *,host:OriginalV10SignedInstalledHost,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    expected_source_commit:str,
    explicit_preproduction_only:bool=False,
)->OriginalV10ReceiptBoundCoreRunnerHost:
    """Bind an already-constructed ORIGINAL Core host; reverify all source."""
    try:
        return OriginalV10ReceiptBoundCoreRunnerHost(
            host=host,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            expected_source_commit=expected_source_commit,
            explicit_preproduction_only=explicit_preproduction_only,
        )
    except BaseException:
        _deny()


def assemble_original_v10_receipt_bound_core_runner_by_host(
    *,original_host_parameters:dict[str,Any],
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    expected_source_commit:str,
    explicit_preproduction_only:bool=False,
)->OriginalV10ReceiptBoundCoreRunnerHost:
    """Preferred: require the HMAC and signed OCI BEFORE mutable Core ctor.

    This canonical construction is the safe source-backed entrance to the
    actual original TLS/MCP/compiled Rust service; still only networkless
    preproduction and never a real deployment authorization.
    """
    host=None
    try:
        if explicit_preproduction_only is not True:
            _deny()
        # Verify the original completed installation, independent signer,
        # exact signed whole OCI TAR, immutable Compose and host-owned HMAC
        # BEFORE constructing any first-party mutable Core SQLite store.
        checked=verify_v10_one_use_signed_offline_handoff_bundle(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=True,
        )
        if (
            checked.get("mode")!="upgrade"
            or checked.get("source_commit")!=expected_source_commit
            or checked.get("production_ready") is not False
            or checked.get("live_cutover_authorized") is not False
        ):
            _deny()
        host=assemble_original_v10_signed_installed_live_host_by_host(
            original_host_parameters=original_host_parameters,
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            expected_source_commit=expected_source_commit,
            explicit_development_opt_in=True,
        )
        return OriginalV10ReceiptBoundCoreRunnerHost(
            host=host,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            expected_source_commit=expected_source_commit,
            explicit_preproduction_only=True,
        )
    except BaseException:
        if host is not None:
            try:
                if host.host.service.phase=="unstarted":
                    host.host.close_unstarted_by_host()
            except BaseException:
                pass
        _deny()


__all__=(
    "V10OriginalReceiptBoundCoreRunnerDenied",
    "OriginalV10ReceiptBoundCoreRunnerHost",
    "admit_preexisting_original_v10_receipt_bound_core_runner_by_host",
    "assemble_original_v10_receipt_bound_core_runner_by_host",
)

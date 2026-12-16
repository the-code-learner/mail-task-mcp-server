"""Bind the real original signed OFFLINE v9 upgrade to one live Core+Rust host.

This is the missing host-only pre-ingress bridge between:
  * Ed25519-signed source/release archive, inert Compose/volume preview;
  * original 9-service full DATA+CODE, secrets, rollback and SMTP-held WAL;
  * original source-mounted eight private SQL databases and StoredFile blobs;
  * the ACTUAL original signed Core+Rust Runner live MCP/TLS service.

The bridge verifies all real source/OCI bytes AGAIN immediately before the
host's single serve attempt, not merely a caller-supplied receipt. It cannot
activate a v10 image, run an installer, auto-recover uncertain mail, expose
a public socket or approve real v9 cutover. No plugin/guest/MCP API.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)
from v10_original_single_host_core_runner_boot import (
    OriginalV10CompositeHostBoot,
    assemble_original_v10_complete_one_host_core_runner_by_host,
)
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)

_SHA1 = re.compile(r"[a-f0-9]{40}\Z")
_SHA256 = re.compile(r"[a-f0-9]{64}\Z")


class OriginalV10SignedInstalledHostDenied(PermissionError):
    """Fixed redacted refusal: no operator path, volume, token or mail."""


def _deny() -> None:
    raise OriginalV10SignedInstalledHostDenied(
        "original signed offline install to live Core+Rust host denied"
    )


class OriginalV10SignedInstalledHost:
    """One-use signed-archive + real-upgrade + actual host admission.

    The caller cannot treat a returned preview dictionary as a trust token.
    Every admission, including the final clean-shutdown report, verifies the
    signed archive and the ORIGINAL first-party one-use installation AGAIN.
    """

    def __init__(
        self, *, host: OriginalV10CompositeHostBoot,
        preview_parameters: dict[str, Any],
        offline_install_parameters: dict[str, Any],
        expected_source_commit: str,
        explicit_development_opt_in: bool = False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or os.name != "posix" or os.geteuid() == 0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or not isinstance(host, OriginalV10CompositeHostBoot)
            or not isinstance(preview_parameters, dict)
            or not isinstance(offline_install_parameters, dict)
            or type(expected_source_commit) is not str
            or _SHA1.fullmatch(expected_source_commit) is None
            or preview_parameters.get("mode") != "upgrade"
            or offline_install_parameters.get("mode") != "upgrade"
        ):
            _deny()
        self._owner_pid = os.getpid()
        self.host = host
        self._preview = dict(preview_parameters)
        self._offline = dict(offline_install_parameters)
        self._source_commit = expected_source_commit
        self._started = False
        # The trusted host and the independently signed installation must
        # refer to EXACTLY the same original stage and rollback. Never
        # accept an unrelated valid installation as authority for this Core.
        self._bound_source()
        host.preflight_by_host()
        receipt = self._reverify_signed_source()
        self._first_witness = receipt["full_stage_signed_preview_hmac_sha256"]
        self._archive_sha256 = receipt["signed_archive_sha256"]

    def _bound_source(self) -> None:
        try:
            mount = self.host.source._mount
            args = self._offline
            workspace = args["workspace"]
            job = args["job_id"]
            backup = args["original_backup"]
            original_sha = args["pinned_manifest_sha256"]
            preview_archive = self._preview["archive_path"]
            if (
                os.getpid() != self._owner_pid
                or self.host._owner_pid != self._owner_pid
                or self.host.core.owner_pid != self._owner_pid
                or not mount.open or mount._owner_pid != self._owner_pid
                or not isinstance(workspace, Path)
                or not workspace.is_absolute()
                or type(job) is not str
                or not isinstance(backup, Path)
                or not isinstance(preview_archive, Path)
                or type(original_sha) is not str
                or _SHA256.fullmatch(original_sha) is None
                or mount._stage != workspace / job / "candidate-v10"
                or mount._backup != backup
                or preview_archive.is_relative_to(mount._stage)
                or preview_archive.is_relative_to(backup)
                or self.host.source._owner_pid != self._owner_pid
            ):
                _deny()
            self.host._source_unchanged()
        except BaseException:
            _deny()

    def _reverify_signed_source(self) -> dict[str, Any]:
        self._bound_source()
        try:
            # This is the actual ORIGINAL source/release validator, not a
            # boolean receipt supplied by a caller or an HMAC copied from
            # a previous process. It reopens the signed archive and all
            # nine original v9 DATA+CODE staging/rollback evidence.
            ninth=self.host.source._native_ninth_by_host
            receipt = verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=self._preview,
                offline_install_parameters=self._offline,
                explicit_native_ninth_stage_by_host=ninth,
            )
            if (
                receipt.get("install_mode") != "upgrade"
                or receipt.get("pinned_source_commit") != self._source_commit
                or receipt.get("full_first_party_offline_transaction_reverified")
                   is not True
                or receipt.get("original_v9_data_code_rollback_verified")
                   is not True
                or receipt.get("original_nine_service_and_secret_admission_verified")
                   is not (not ninth)
                or (ninth and (
                    receipt.get("original_native_ninth_signed_stage_verified") is not True
                    or receipt.get("native_ninth_runtime_admission_verified") is not False
                ))
                or receipt.get("signed_oci_archive_and_compose_verified")
                   is not True
                or receipt.get("legacy_volume_source_identity_verified")
                   is not True
                or receipt.get("source_writers_realtime_fenced") is not False
                or receipt.get("new_signed_image_deployed") is not False
                or receipt.get("post_restart_smtp_replay_authorized") is not False
                or receipt.get("portainer_stack_replaced") is not False
                or receipt.get("production_ready") is not False
                or receipt.get("live_cutover_authorized") is not False
                or type(receipt.get("original_smtp_core_wal_jobs_held")) is not int
                or receipt["original_smtp_core_wal_jobs_held"] < 0
                or type(receipt.get("signed_archive_sha256")) is not str
                or _SHA256.fullmatch(receipt["signed_archive_sha256"]) is None
                or type(receipt.get("full_stage_signed_preview_hmac_sha256"))
                   is not str
                or _SHA256.fullmatch(
                    receipt["full_stage_signed_preview_hmac_sha256"]
                ) is None
            ):
                _deny()
            if hasattr(self, "_first_witness") and (
                receipt["full_stage_signed_preview_hmac_sha256"]
                    != self._first_witness
                or receipt["signed_archive_sha256"] != self._archive_sha256
            ):
                _deny()
            self._bound_source()
            return receipt
        except BaseException:
            _deny()

    def preflight_by_host(self) -> dict[str, Any]:
        if self._started or self.host.service.phase != "unstarted":
            _deny()
        self.host.preflight_by_host()
        receipt = self._reverify_signed_source()
        return {
            "kind": "postmaster.v10.preproduction.signed-install-live-host-admission.v1",
            "source_original_nine_services_verified_at_actual_host_start": True,
            "original_v9_DATA_CODE_secrets_and_rollback_unchanged": True,
            "full_signed_ed25519_OCI_archive_bytes_reverified": True,
            "original_legacy_volume_identification_reverified": True,
            "original_core_smtp_WAL_held_jobs": receipt[
                "original_smtp_core_wal_jobs_held"
            ],
            "one_real_signed_Core_and_compiled_Rust_Runner_preflight": True,
            "host_release_manifest_and_installation_bound": True,
            **({"original_native_ninth_signed_stage_verified":True}
               if self.host.source._native_ninth_by_host else {}),
            "actual_OCI_release_image_running": False,
            "original_v9_global_writers_fenced": False,
            "external_provider_mail_or_plugin_execution_allowed": False,
            "automatic_restart_or_mail_replay_allowed": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }

    async def serve(self) -> dict[str, Any]:
        # Only the original trusted Core PID, not an MCP request, can reach
        # the underlying live service. Never retry a failed/crashed attempt.
        self.preflight_by_host()
        self._started = True
        receipt = await self.host.serve()
        final = self._reverify_signed_source()
        if (
            receipt.get("original_full_host_composite_boot_and_clean_stop")
               is not True
            or receipt.get("operator_v9_source_and_rollback_unchanged")
               is not True
            or receipt.get("clean_signed_original_generation") is None
            or receipt.get("trusted_independent_host_generation_head_sha256")
               is None
            or receipt.get("production_ready") is not False
            or receipt.get("live_cutover_authorized") is not False
            or final.get("post_restart_smtp_replay_authorized") is not False
        ):
            _deny()
        return {
            **receipt,
            "signed_original_OFFLINE_install_and_archive_reverified_after_stop": True,
            "signed_archive_activation_or_release_publication_performed": False,
            "original_v9_global_writers_fenced": False,
            "automatic_mail_or_plugin_effect_dispatch_enabled": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }

    async def wait_until_ready(self) -> int:
        # A caller may schedule serve() and then race this coroutine before
        # its first event-loop step. The genuine Core service's readiness
        # event remains authoritative and cannot return a false live port.
        if os.getpid() != self._owner_pid:
            _deny()
        return await self.host.wait_until_ready()

    def request_shutdown_by_host(self, reason: str = "operator") -> None:
        if not self._started or os.getpid() != self._owner_pid:
            _deny()
        self.host.request_shutdown_by_host(reason)


def admit_original_v10_signed_installed_host_by_host(
    *, host: OriginalV10CompositeHostBoot,
    preview_parameters: dict[str, Any],
    offline_install_parameters: dict[str, Any],
    expected_source_commit: str,
    explicit_development_opt_in: bool = False,
) -> OriginalV10SignedInstalledHost:
    try:
        return OriginalV10SignedInstalledHost(
            host=host, preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            expected_source_commit=expected_source_commit,
            explicit_development_opt_in=explicit_development_opt_in,
        )
    except BaseException:
        _deny()


def assemble_original_v10_signed_installed_live_host_by_host(
    *, original_host_parameters: dict[str, Any],
    preview_parameters: dict[str, Any],
    offline_install_parameters: dict[str, Any],
    expected_source_commit: str,
    explicit_development_opt_in: bool = False,
) -> OriginalV10SignedInstalledHost:
    """Canonical fail-closed construction: sign/verify BEFORE writable Core.

    Unlike binding an already constructed Core, this entrypoint refuses
    a bad original signed archive or mismatched v9 DATA+CODE stage *before*
    any new private SQLite/FileStore/Knowledge/Scheduler constructor or
    Core/Runner TLS service is created. The returned host is still
    development-only; never publish an OCI image or cut over Portainer.
    """
    host = None
    try:
        if (
            explicit_development_opt_in is not True
            or os.name != "posix" or os.geteuid() == 0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or type(expected_source_commit) is not str
            or _SHA1.fullmatch(expected_source_commit) is None
            or not isinstance(original_host_parameters, dict)
            or not isinstance(preview_parameters, dict)
            or not isinstance(offline_install_parameters, dict)
            or preview_parameters.get("mode") != "upgrade"
            or offline_install_parameters.get("mode") != "upgrade"
            or original_host_parameters.get("explicit_development_opt_in")
               is not True
        ):
            _deny()
        source = original_host_parameters.get("source")
        if not isinstance(source, OriginalV10MigratedCoreReadOnlyFileStore):
            _deny()
        mount = source._mount
        workspace = offline_install_parameters["workspace"]
        job = offline_install_parameters["job_id"]
        backup = offline_install_parameters["original_backup"]
        if (
            not isinstance(workspace, Path) or not workspace.is_absolute()
            or type(job) is not str
            or not isinstance(backup, Path)
            or not mount.open or mount._owner_pid != os.getpid()
            or mount._stage != workspace / job / "candidate-v10"
            or mount._backup != backup
        ):
            _deny()
        source.prove_migrated_original_source()
        ninth=source._native_ninth_by_host
        if ninth:
            # One archive/installation identity must bind both the signed
            # host admission and the initial private derivative.
            db=original_host_parameters["blob_derivative_parameters"]["database_derivative_parameters"]
            if (db.get("mount") is not mount
                or db.get("offline_install_parameters")!=offline_install_parameters
                or db.get("preview_parameters")!=preview_parameters
                or original_host_parameters.get("approved_native_catalog_by_host") is not True
                or original_host_parameters.get("outside_original_head_anchor_by_host") is None):_deny()
        initial = verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            explicit_native_ninth_stage_by_host=ninth,
        )
        if (
            initial.get("pinned_source_commit") != expected_source_commit
            or initial.get("original_v9_data_code_rollback_verified") is not True
            or (ninth and initial.get("original_native_ninth_signed_stage_verified") is not True)
            or initial.get("signed_oci_archive_and_compose_verified") is not True
            or initial.get("new_signed_image_deployed") is not False
            or initial.get("production_ready") is not False
            or initial.get("live_cutover_authorized") is not False
        ):
            _deny()
        # First private writable constructors become reachable only now.
        host = assemble_original_v10_complete_one_host_core_runner_by_host(
            **original_host_parameters
        )
        bound = OriginalV10SignedInstalledHost(
            host=host, preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            expected_source_commit=expected_source_commit,
            explicit_development_opt_in=True,
        )
        if (
            bound._archive_sha256 != initial["signed_archive_sha256"]
            or bound._first_witness != initial[
                "full_stage_signed_preview_hmac_sha256"
            ]
        ):
            _deny()
        return bound
    except BaseException:
        # Never leave half-constructed first-party Core-owned writable
        # kernel leases or TLS candidates alive after a signed gate error.
        # This is NOT a rollback of legitimate, committed user writes.
        if host is not None:
            try:
                if host.service.phase == "unstarted":
                    host.close_unstarted_by_host()
            except BaseException:
                pass
        _deny()


__all__ = [
    "OriginalV10SignedInstalledHostDenied",
    "OriginalV10SignedInstalledHost",
    "admit_original_v10_signed_installed_host_by_host",
    "assemble_original_v10_signed_installed_live_host_by_host",
]

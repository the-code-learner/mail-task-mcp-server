"""ONE trusted v10 install-mode router to actual Core+compiled Rust service.

The original v9 upgrade path and the truly source-free first install now
converge on ONE host-only entrypoint, serving the same first-party signed
JWT/ASGI/FastMCP+Rust Wasmtime child. No unrelated independent sub-proofs
can be presented as a completed system: the exact signed OCI/staged install
is verified BEFORE mode-specific native Core construction.

OFFLINE, NETWORKLESS, PREPRODUCTION. Fresh generation HEAD/event journals
and whole operator/publisher/SMTP/plugin lifecycle are not yet completed.
This is never an MCP/HTTP/guest/CLI command or a release cutover switch.
"""
from __future__ import annotations

import os
from typing import Any

from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)
from v10_original_signed_install_live_host_admission import (
    OriginalV10SignedInstalledHost,
    assemble_original_v10_signed_installed_live_host_by_host,
)
from v10_fresh_first_party_signed_core import (
    FreshFirstPartyCore,
    assemble_original_v10_first_fresh_signed_core_by_host,
)
from v10_fresh_core_rust_lifetime import FreshNativeCoreRustLifetime
from v10_fresh_external_head_anchor import FreshOutsideHostHead
from v10_original_external_head_anchor import OriginalOutsideHostHead
from v10_remote_monotonic_head_client import (
    V10TrustedRemoteHeadClient,expected_remote_head_stream_for_host,
)
from v10_offline_transactional_candidate_controller import _verify_workspace
from pathlib import Path


class V10BothModesOriginalHostDenied(PermissionError):
    """Fixed refusal with neither v9 account nor host secret information."""


def _deny()->None:
    raise V10BothModesOriginalHostDenied(
        "v10 original complete signed fresh-or-upgrade Core+Rust host denied"
    )


class V10BothModesOriginalHost:
    """One-use signed Core+Rust owner (upgrade OR true first install)."""

    def __init__(
        self,*,mode:str,
        runtime:OriginalV10SignedInstalledHost|FreshNativeCoreRustLifetime,
    )->None:
        if (
            mode not in ("fresh","upgrade")
            or not isinstance(
                runtime,(OriginalV10SignedInstalledHost,FreshNativeCoreRustLifetime)
            )
            or (mode=="upgrade")!=isinstance(runtime,OriginalV10SignedInstalledHost)
        ):
            _deny()
        self.mode=mode
        self.runtime=runtime
        self.host=runtime.host if mode=="upgrade" else None
        self.core=(runtime.host.core if mode=="upgrade" else runtime.core)
        self._owner_pid=os.getpid()
        self._served=False

    def preflight_by_host(self)->dict[str,Any]:
        if os.getpid()!=self._owner_pid or self._served:
            _deny()
        if self.mode=="upgrade":
            result=self.runtime.preflight_by_host()
            if result.get("host_release_manifest_and_installation_bound") is not True:
                _deny()
        else:
            result=self.core.recheck_by_host()
            if (
                result.get("installed_v9_source_required") is not False
                or result.get("original_first_party_FileStore_Knowledge_Scheduler_bound")
                   is not True
                or result.get("original_first_party_MailAccountStore_EmailAnalyticsStore_bound")
                   is not True
                or type(result.get("fresh_encrypted_mail_accounts")) is not int
                or not 0<=result["fresh_encrypted_mail_accounts"]<=128
                or result.get("fresh_signed_dormant_owner_accounts_HMAC_bound")
                   is not True
                or result.get("fresh_owner_account_web_enrollment_no_provider_enabled")
                   is not True
                or result.get("fresh_tracking_campaigns_or_events")!=0
                or result.get("native_email_account_owner_provisioning_enabled") is not False
                or result.get("original_first_party_eight_native_store_schemas_bound")
                   is not True
                or result.get(
                    "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite"
                ) is not True
                or result.get("fresh_native_SMTP_attempts_suppression_and_DSN_events")!=0
                or result.get("fresh_native_reliability_send_retry_egress_enabled")
                   is not False
                or any(result.get(key)!=0 for key in (
                    "fresh_native_mailbox_cache_messages",
                    "fresh_native_contacts","fresh_native_tracking_approvals",
                ))
                or result.get("production_ready") is not False
            ):
                _deny()
            self.runtime._signed_source_check()
        return {
            "kind":"postmaster.v10.preproduction.both-install-modes-host.v1",
            "install_mode":self.mode,
            "actual_signed_source_bound_first_party_Core_plus_Rust":True,
            "host_release_manifest_and_installation_bound":True,
            "real_signed_JWT_ASGI_FastMCP_TLS_service_source_available":True,
            "source_free_fresh_or_original_v9_full_DATA_CODE_migration":True,
            "upgrade_has_legacy_original_v9_DATA":self.mode=="upgrade",
            "fresh_has_zero_original_v9_DATA":self.mode=="fresh",
            "plugin_guest_execution_or_smtp_mail_enabled":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    async def serve(self)->dict[str,Any]:
        self.preflight_by_host()
        self._served=True
        receipt=await self.runtime.serve()
        if (
            receipt.get("production_ready") is not False
            or receipt.get("live_cutover_authorized") is not False
            or (
                self.mode=="upgrade" and (
                    receipt.get("trusted_independent_host_generation_head_sha256")
                       is None
                    or receipt.get("clean_signed_original_generation") is None
                )
            )
            or (
                self.mode=="fresh" and (
                    receipt.get("durable_fresh_independent_signed_generation_HEAD_completed")
                       is not True
                    or type(receipt.get("clean_signed_fresh_generation")) is not int
                    or receipt.get("trusted_independent_host_generation_head_sha256")
                       is None
                )
            )
        ):
            _deny()
        return {
            **receipt,
            "install_mode":self.mode,
            "real_original_first_party_signed_Core_Rust_TLS_same_lifetime":True,
            "fresh_clean_signed_generation_HEAD_still_required":False,
            "fresh_independent_EXTERNAL_head_anchor_publication_required":(
                self.mode=="fresh"
                and receipt.get("fresh_host_outside_durable_head_published")
                    is not True
            ),
            "operator_host_cutover_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    @property
    def runner_pid(self)->int|None:
        if os.getpid()!=self._owner_pid:
            _deny()
        return (
            self.runtime.host.supervisor.runner_pid
            if self.mode=="upgrade" else self.runtime.runner_pid
        )

    async def wait_until_ready(self)->int:
        if os.getpid()!=self._owner_pid:
            _deny()
        return await self.runtime.wait_until_ready()

    def request_shutdown_by_host(self,reason:str="operator")->None:
        if os.getpid()!=self._owner_pid:
            _deny()
        self.runtime.request_shutdown_by_host(reason)


def assemble_original_v10_both_modes_core_runner_by_host(
    *,mode:str,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    expected_source_commit:str,
    upgrade_host_parameters:dict[str,Any]|None=None,
    fresh_core_parameters:dict[str,Any]|None=None,
    fresh_runner_parameters:dict[str,Any]|None=None,
    explicit_development_opt_in:bool=False,
)->V10BothModesOriginalHost:
    """Single host factory, actual signed OCI/install FIRST, no fake v9.

    The caller is the original trusted Core HOST, never an MCP model,
    browser, WIT plugin or operator-controlled HTTP request. Exactly ONE
    installation mode is valid. Every unused mode's arguments MUST be absent.
    """
    fresh_core=None
    upgrade=None
    outside_anchor=None
    try:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or type(mode) is not str
            or mode not in ("fresh","upgrade")
            or not isinstance(preview_parameters,dict)
            or not isinstance(offline_install_parameters,dict)
            or preview_parameters.get("mode")!=mode
            or offline_install_parameters.get("mode")!=mode
            or (
                mode=="upgrade" and (
                    not isinstance(upgrade_host_parameters,dict)
                    or fresh_core_parameters is not None
                    or fresh_runner_parameters is not None
                )
            )
            or (
                mode=="fresh" and (
                    upgrade_host_parameters is not None
                    or not isinstance(fresh_core_parameters,dict)
                    or not isinstance(fresh_runner_parameters,dict)
                )
            )
        ):
            _deny()
        ninth=offline_install_parameters.get("native_ninth_staging_only",False)
        if type(ninth) is not bool or (ninth and (
            mode!="upgrade"
            or upgrade_host_parameters.get("approved_native_catalog_by_host") is not True
            or upgrade_host_parameters.get("external_anchor_root") is None
            or upgrade_host_parameters.get("external_anchor_host_key") is None
        )):_deny()
        signed=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            explicit_native_ninth_stage_by_host=ninth,
        )
        if (
            signed.get("install_mode")!=mode
            or signed.get("pinned_source_commit")!=expected_source_commit
            or signed.get("signed_oci_archive_and_compose_verified") is not True
            or signed.get("production_ready") is not False
            or signed.get("live_cutover_authorized") is not False
            or (
                mode=="fresh" and (
                    signed.get("fresh_has_zero_phantom_v9_mail") is not True
                    or signed.get("original_smtp_core_wal_jobs_held")!=0
                    or signed.get("original_v9_data_code_rollback_verified")
                       is not False
                )
            )
            or (
                mode=="upgrade" and (
                    signed.get("original_v9_data_code_rollback_verified") is not True
                    or signed.get("original_nine_service_and_secret_admission_verified")
                       is not (not ninth)
                    or (ninth and signed.get("original_native_ninth_signed_stage_verified") is not True)
                    or signed.get("legacy_volume_source_identity_verified")
                       is not True
                )
            )
        ):
            _deny()
        if mode=="upgrade":
            upgrade_args=dict(upgrade_host_parameters)
            outside_root=upgrade_args.pop("external_anchor_root",None)
            outside_key=upgrade_args.pop("external_anchor_host_key",None)
            remote=upgrade_args.pop(
                "remote_monotonic_head_client_by_host",None,
            )
            if (
                (outside_root is None)!=(outside_key is None)
                or (remote is not None and outside_root is None)
                or (remote is not None and not isinstance(
                    remote,V10TrustedRemoteHeadClient
                ))
            ):
                _deny()
            if outside_root is not None:
                native=upgrade_args["generation_seal_host_parameters"]
                witness=upgrade_args["host_head_witness_parameters"]
                if (
                    type(outside_key) is not bytes
                    or any(outside_key==key for key in (
                        native.get("host_key"),
                        witness.get("witness_host_key"),
                        upgrade_args.get(
                            "approved_original_knowledge_event_host_key"
                        ),
                        upgrade_args.get(
                            "approved_original_scheduler_event_host_key"
                        ),
                    ) if key is not None)
                ):
                    _deny()
                # The actual original private SQL/blob generation roots
                # live at the trusted workspace level, *not* at the
                # transaction's separately staged candidate-v10 subdir.
                # All host factories/TLS and the outside HMAC source pin
                # must refer to the SAME canonical private Core root.
                private_stage=_verify_workspace(
                    offline_install_parameters["workspace"]
                )
                if remote is not None and remote._stream!=(
                    expected_remote_head_stream_for_host(
                        mode="upgrade",private_core_root=private_stage,
                    )
                ):
                    _deny()
                outside_anchor=OriginalOutsideHostHead(
                    anchor_root=outside_root,
                    private_core_root=private_stage,
                    expected_source_commit=expected_source_commit,
                    expected_archive_sha256=signed["signed_archive_sha256"],
                    host_key=outside_key,
                    remote_monotonic_client_by_host=remote,
                )
                prior=outside_anchor.prior()
                recovered=upgrade_args.get(
                    "recovered_clean_generation_by_host"
                )
                previous=witness.get("previous_witness_sha256")
                if (
                    (prior is None and (
                        previous is not None or recovered is not None
                    ))
                    or (prior is not None and (
                        previous!=prior[1]
                        or recovered is None
                        or recovered.generation_index!=prior[0]
                        or recovered.host_head_guard is None
                        or recovered.host_head_guard.expected_witness_sha256
                            !=prior[1]
                    ))
                ):
                    _deny()
                upgrade_args[
                    "outside_original_head_anchor_by_host"
                ]=outside_anchor
            upgrade=assemble_original_v10_signed_installed_live_host_by_host(
                original_host_parameters=upgrade_args,
                preview_parameters=preview_parameters,
                offline_install_parameters=offline_install_parameters,
                expected_source_commit=expected_source_commit,
                explicit_development_opt_in=True,
            )
            result=V10BothModesOriginalHost(mode=mode,runtime=upgrade)
        else:
            core_args=dict(fresh_core_parameters)
            runner_args=dict(fresh_runner_parameters)
            # Optional trusted HOST-owned independent durable HEAD journal.
            # Derive the prior generation/HEAD ONLY from its HMAC chain,
            # before any FileStore/Knowledge/Scheduler opens SQLite.
            # Guest-provided pin overrides are never trusted.
            outside_root=runner_args.pop("external_anchor_root",None)
            outside_key=runner_args.pop("external_anchor_host_key",None)
            remote=runner_args.pop(
                "remote_monotonic_head_client_by_host",None,
            )
            if (
                (outside_root is None)!=(outside_key is None)
                or (remote is not None and outside_root is None)
                or (remote is not None and not isinstance(
                    remote,V10TrustedRemoteHeadClient
                ))
            ):
                _deny()
            if outside_root is not None:
                if type(outside_key) is not bytes or outside_key in (
                    core_args.get("fresh_witness_host_key"),
                    core_args.get("fresh_knowledge_event_host_key"),
                    core_args.get("fresh_scheduler_event_host_key"),
                ):
                    _deny()
                private_root=(
                    _verify_workspace(offline_install_parameters["workspace"])
                    /("fresh-first-party-native-core-"
                      +offline_install_parameters["job_id"])
                )
                if remote is not None and remote._stream!=(
                    expected_remote_head_stream_for_host(
                        mode="fresh",private_core_root=private_root,
                    )
                ):
                    _deny()
                outside_anchor=FreshOutsideHostHead(
                    anchor_root=outside_root,
                    private_core_root=private_root,
                    expected_source_commit=expected_source_commit,
                    expected_archive_sha256=signed["signed_archive_sha256"],
                    host_key=outside_key,
                    remote_monotonic_client_by_host=remote,
                )
                prior=outside_anchor.prior()
                if prior is not None:
                    if (
                        core_args.get("externally_pinned_fresh_head_sha256")
                            not in (None,prior[1])
                        or core_args.get("expected_prior_clean_fresh_generation")
                            not in (None,prior[0])
                    ):
                        _deny()
                    core_args["externally_pinned_fresh_head_sha256"]=prior[1]
                    core_args["expected_prior_clean_fresh_generation"]=prior[0]
                elif (
                    core_args.get("externally_pinned_fresh_head_sha256") is not None
                    or core_args.get("expected_prior_clean_fresh_generation")
                        is not None
                ):
                    _deny()
            fresh_core=assemble_original_v10_first_fresh_signed_core_by_host(
                preview_parameters=preview_parameters,
                offline_install_parameters=offline_install_parameters,
                expected_source_commit=expected_source_commit,
                **core_args,
            )
            lifetime=FreshNativeCoreRustLifetime(
                core=fresh_core,preview_parameters=preview_parameters,
                offline_install_parameters=offline_install_parameters,
                expected_source_commit=expected_source_commit,
                external_anchor_by_host=outside_anchor,
                **runner_args,
            )
            result=V10BothModesOriginalHost(mode=mode,runtime=lifetime)
        result.preflight_by_host()
        return result
    except BaseException:
        # A late signed-source/preflight revocation must not leave the
        # already-built original Core retaining a never-started kernel
        # lease and no host owner. Never close a started, uncertain writer.
        if upgrade is not None:
            try:
                if upgrade.host.service.phase=="unstarted":
                    upgrade.host.close_unstarted_by_host()
            except BaseException:
                pass
        if fresh_core is not None:
            try:
                fresh_core.close()
            except BaseException:
                pass
        if outside_anchor is not None:
            try:
                outside_anchor.close()
            except BaseException:
                pass
        _deny()


__all__=(
    "V10BothModesOriginalHostDenied",
    "V10BothModesOriginalHost",
    "assemble_original_v10_both_modes_core_runner_by_host",
)

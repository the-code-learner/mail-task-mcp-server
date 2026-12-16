"""ONE host-only first boot for TRUE original v9→v10 source, Core and Runner.

The existing nine-service ORIGINAL v9 DATA+CODE staging and independent
rollback remain immutable. This is a genuine composite host factory of:
  8 original source-pinned private SQLite + Blob clone,
  canonical writable FileStore/Knowledge/Scheduler + optional mailbox,
  original signed RS256 Access/ASGI/FastMCP/Core and progressive catalog,
  single source-compiled SHA-pinned Rust/Wasmtime kernel-child Runner,
  long-lived single signed TLS/Core/Runner owner service,
  original HMAC clean-generation + independent HMAC host HEAD.

A fresh boot and a SHA-exact, externally HEAD-pinned recovery use THE SAME
factory; the host never auto-restores an unsealed crash or scans for a
latest generation. This does not migrate real v9, enable mail/providers or
publish a production installer. It ONLY runs in the restricted original
nonroot network-disabled source-backed preproduction environment.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import re
import socket
from typing import Any,Callable

from postmaster.file_store import FileStore
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from postmaster.plugin_tool_catalog_v10 import ToolCatalog,VerifiedArtifact
from postmaster.system_settings_v10 import SystemSettingsV10
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)
from v10_original_signed_project_owner_adoption import (
    OriginalV10ApprovedOwnerAdoption,
)
from v10_original_signed_mailbox_read_core import (
    OriginalV10ApprovedMailboxAccounts,
)
from v10_original_mutable_generation_recovery import (
    OriginalV10CleanGeneration,
)
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCore,
    assemble_first_original_three_domain_signed_core,
)
from v10_original_mutable_core_runner_supervisor import (
    OriginalV10MutableCoreRunnerSupervisor,
)
from v10_original_mutable_core_runner_long_lived_service import (
    OriginalV10MutableCoreRunnerServiceLifetime,
)
from v10_original_external_head_anchor import OriginalOutsideHostHead


class OriginalV10CompositeHostBootDenied(PermissionError):
    """Fixed diagnostic. No source path, HMAC, TLS or mail secret disclosed."""


def _deny()->None:
    raise OriginalV10CompositeHostBootDenied(
        "original source-pinned v10 one-host Core and Runner boot denied"
    )


def _distinct(keys:list[bytes])->bool:
    return all(
        not hmac.compare_digest(x,y)
        for i,x in enumerate(keys) for y in keys[i+1:]
    )


class OriginalV10CompositeHostBoot:
    """Single-use host-owned bundle. No plugin/agent construction route."""

    def __init__(
        self,*,source:OriginalV10MigratedCoreReadOnlyFileStore,
        core:OriginalV10ThreeDomainCore,
        supervisor:OriginalV10MutableCoreRunnerSupervisor,
        service:OriginalV10MutableCoreRunnerServiceLifetime,
        original_immutable_source_evidence:Any,
        outside_original_head_anchor_by_host:OriginalOutsideHostHead|None=None,
    )->None:
        self.source=source
        self.core=core
        self.supervisor=supervisor
        self.service=service
        self._source_evidence=original_immutable_source_evidence
        self._outside_head=outside_original_head_anchor_by_host
        self._owner_pid=os.getpid()

    def _source_unchanged(self)->None:
        if self._owner_pid!=os.getpid():
            _deny()
        try:
            if (
                self.source.prove_migrated_original_source()!=self._source_evidence
                or self.source._mount.audit_by_core()[
                    "actual_migrated_sqlite_connections_open"
                ]!=(9 if self.source._native_ninth_by_host else 8)
            ):
                _deny()
        except BaseException:
            _deny()

    def preflight_by_host(self)->dict[str,Any]:
        """Report only booleans. Never return source credentials or paths."""
        self._source_unchanged()
        if self._outside_head is not None:
            self._outside_head._active()
            if self.supervisor._tls._outside_head is not self._outside_head:
                _deny()
        if (
            self.supervisor.core is not self.core
            or self.service._supervisor is not self.supervisor
            or self.core._closed
            or self.core.owner_pid!=self._owner_pid
            or self.service.phase!="unstarted"
            or self.supervisor.phase!="unstarted"
            or not self.core.files.lease.active
        ):
            _deny()
        status=self.core.recheck_by_host()
        if (
            status.get("production_ready") is not False
            or status.get("live_cutover_authorized") is not False
            or status.get("legacy_smtp_and_automatic_worker_allowed") is not False
            or status.get("actual_first_party_writable_core_domains")!=(4 if self.source._native_ninth_by_host else 3)
            or status.get("source_original_sqlite_stores_unchanged")!=(9 if self.source._native_ninth_by_host else 8)
            or status.get("original_native_structured_data_attached") is not self.source._native_ninth_by_host
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-composite-host-bootstrap.v1",
            "one_signed_first_party_Core_plus_compiled_Rust_Runner":True,
            "actual_original_nine_service_source_immutable":True,
            "original_eight_private_SQLite_and_blobs_bound":not self.source._native_ninth_by_host,
            **({"original_nine_private_SQLite_and_blobs_bound":True}
               if self.source._native_ninth_by_host else {}),
            "signed_original_MCP_Access_session_and_owner_project_scope":True,
            "real_loopback_TLS_and_Wasmtime_rust_lifetime_ready":True,
            "original_clean_generation_and_host_head_required_for_recovery":True,
            "plugin_package_installation_or_external_network_enabled":False,
            "legacy_SMTP_IMAP_and_scheduler_execution_enabled":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    async def serve(self)->dict[str,Any]:
        """Actual active service until operator stop, fault or cancellation."""
        self.preflight_by_host()
        receipt=await self.service.serve()
        self._source_unchanged()
        if (
            receipt.get("production_ready") is not False
            or receipt.get("live_cutover_authorized") is not False
            or receipt.get("clean_signed_original_generation") is None
            or receipt.get("trusted_independent_host_generation_head_sha256") is None
            or receipt.get("automatic_restart_or_mail_replay_allowed") is not False
            or self.supervisor.runner_pid is not None
            or self.core.files.lease.active
        ):
            _deny()
        outside=self._outside_head
        outside_receipt=None
        if outside is not None:
            witness=self.supervisor.clean_host_witness_receipt
            outside_receipt=self.supervisor._tls.clean_outside_head_receipt
            if (
                witness is None or outside_receipt is None
                or outside_receipt.get("external_host_append_only_head_published")
                    is not True
                or outside_receipt.get("trusted_host_anchor_head_sha256")
                    !=witness.get("host_witness_sha256")
                or outside_receipt.get("trusted_host_anchor_generation")
                    !=witness.get("generation")
                or outside.prior()!=(
                    witness.get("generation"),witness.get("host_witness_sha256"),
                )
            ):
                _deny()
            # Core and both original kernel DB/blob locks are now retired.
            # Do not release independent host anchor on an unclean stop.
            outside.close()
        return {
            **receipt,
            "original_outside_host_HEAD_verified_and_published":(
                outside is not None
            ),
            "independent_signed_remote_monotonic_HEAD_committed":(
                outside_receipt is not None and outside_receipt.get(
                    "independent_signed_remote_monotonic_HEAD_committed") is True
            ),
            "original_full_host_composite_boot_and_clean_stop":True,
            "operator_v9_source_and_rollback_unchanged":True,
            "original_Knowledge_Scheduler_mailbox_and_plugin_catalog_opt_ins_honored":True,
            "safe_unsealed_crash_auto_recovery_allowed":False,
        }

    def request_shutdown_by_host(self,reason:str="operator")->None:
        if self._owner_pid!=os.getpid():
            _deny()
        self.service.request_shutdown_by_host(reason)

    async def wait_until_ready(self)->int:
        return await self.service.wait_until_ready()

    def close_unstarted_by_host(self)->None:
        """Release *never started* first-party clone without HMAC sealing."""
        if (
            self._owner_pid!=os.getpid()
            or self.service.phase!="unstarted"
            or self.supervisor.phase!="unstarted"
        ):
            _deny()
        self.core.close()
        self._source_unchanged()
        if self._outside_head is not None:
            self._outside_head.close()


def assemble_original_v10_complete_one_host_core_runner_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    blob_derivative_parameters:dict[str,Any],
    settings:SystemSettingsV10,
    access_bridge:CoreAccessSessionBridge,
    original_signed_gateway_factory:Callable[[FileStore],CoreSignedWitAccessGateway],
    public_host:str,
    tls_cert_file:Path,tls_key_file:Path,
    runner_binary:Path,expected_original_runner_sha256:str,
    runner_private_directory:Path,
    startup_signed_wit_identity:VerifiedArtifact,
    generation_seal_host_parameters:dict[str,Any],
    host_head_witness_parameters:dict[str,Any],
    outside_original_head_anchor_by_host:OriginalOutsideHostHead|None=None,
    approved_owner_adoption_by_host:OriginalV10ApprovedOwnerAdoption|None=None,
    approved_mailbox_accounts_by_host:OriginalV10ApprovedMailboxAccounts|None=None,
    approved_original_knowledge_event_host_key:bytes|None=None,
    approved_original_scheduler_event_host_key:bytes|None=None,
    approved_plugin_catalog_by_host:ToolCatalog|None=None,
    approved_native_catalog_by_host:bool=False,
    recovered_clean_generation_by_host:OriginalV10CleanGeneration|None=None,
    register_process_signals:bool=False,
    explicit_development_opt_in:bool=False,
)->OriginalV10CompositeHostBoot:
    """All-or-nothing original host construction, no live v9 auto-cutover.

    Source and both independent signing journals MUST remain in the same
    private original staging workspace; a fresh non-recovery candidate is
    never inferred from an existing generation. The host supplies the exact
    generation SHA + external HEAD witness separately BEFORE this function
    if recovery is needed. This function never auto-discovers a HEAD.
    """
    if (
        explicit_development_opt_in is not True
        or os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or os.path.exists("/var/run/docker.sock")
        or os.path.exists("/data")
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
        or not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
        or type(approved_native_catalog_by_host) is not bool
        or (source._native_ninth_by_host and (
            approved_native_catalog_by_host is not True
            or outside_original_head_anchor_by_host is None
        ))
        or not isinstance(blob_derivative_parameters,dict)
        or not isinstance(settings,SystemSettingsV10)
        or not isinstance(access_bridge,CoreAccessSessionBridge)
        or not callable(original_signed_gateway_factory)
        or not isinstance(tls_cert_file,Path)
        or not isinstance(tls_key_file,Path)
        or not isinstance(runner_binary,Path)
        or not isinstance(runner_private_directory,Path)
        or not isinstance(startup_signed_wit_identity,VerifiedArtifact)
        or type(expected_original_runner_sha256) is not str
        or re.fullmatch(r"[a-f0-9]{64}",expected_original_runner_sha256)
           is None
        or not isinstance(generation_seal_host_parameters,dict)
        or set(generation_seal_host_parameters)!={
            "root_db","root_blobs","journal","candidate","host_key",
        }
        or not isinstance(host_head_witness_parameters,dict)
        or set(host_head_witness_parameters)!={
            "root","witness_host_key","previous_witness_sha256",
        }
        or type(register_process_signals) is not bool
        or (
            outside_original_head_anchor_by_host is not None and
            not isinstance(outside_original_head_anchor_by_host,
                           OriginalOutsideHostHead)
        )
        or (
            recovered_clean_generation_by_host is not None
            and (
                not isinstance(recovered_clean_generation_by_host,
                               OriginalV10CleanGeneration)
                or recovered_clean_generation_by_host.spent
                or recovered_clean_generation_by_host.source is not source
                or recovered_clean_generation_by_host.host_head_guard is None
            )
        )
        or (
            recovered_clean_generation_by_host is None
            and host_head_witness_parameters["previous_witness_sha256"] is not None
        )
    ):
        _deny()
    workspace=source._mount._stage.parents[1]
    gen=generation_seal_host_parameters
    head=host_head_witness_parameters
    if (
        source._owner_pid!=os.getpid()
        or not source._mount.open or source._mount._owner_pid!=os.getpid()
        or gen["root_db"]!=workspace/"candidate-derived-v10-sqlite"
        or gen["root_blobs"]!=workspace/"candidate-derived-v10-blobs"
        or gen["journal"]!=workspace/"candidate-mutable-generation-journal"
        or head["root"]!=workspace/"candidate-host-generation-head-witness"
        or not all(isinstance(gen[k],Path)
                   for k in ("root_db","root_blobs","journal"))
        or not isinstance(head["root"],Path)
        or type(gen["host_key"]) is not bytes
        or not 32<=len(gen["host_key"])<=64
        or type(head["witness_host_key"]) is not bytes
        or not 32<=len(head["witness_host_key"])<=64
        or any(
            x is not None
            and (type(x) is not bytes or not 32<=len(x)<=64)
            for x in (
                approved_original_knowledge_event_host_key,
                approved_original_scheduler_event_host_key,
            )
        )
        or not _distinct([gen["host_key"],head["witness_host_key"]]+[
            k for k in (
                approved_original_knowledge_event_host_key,
                approved_original_scheduler_event_host_key,
            ) if k is not None
        ])
        or (
            outside_original_head_anchor_by_host is not None and (
                outside_original_head_anchor_by_host.private_root
                    !=workspace
                or outside_original_head_anchor_by_host._key in (
                    gen["host_key"],head["witness_host_key"],
                )
            )
        )
        or (
            recovered_clean_generation_by_host is not None
            and (
                recovered_clean_generation_by_host.candidate!=gen["candidate"]
                or recovered_clean_generation_by_host.journal!=gen["journal"]
                or recovered_clean_generation_by_host.host_key!=gen["host_key"]
                or head["previous_witness_sha256"] is None
            )
        )
    ):
        _deny()
    try:
        if outside_original_head_anchor_by_host is not None:
            outside_original_head_anchor_by_host._active()
            prior=outside_original_head_anchor_by_host.prior()
            expected_previous=head["previous_witness_sha256"]
            if (
                (prior is None and expected_previous is not None)
                or (prior is not None and (
                    prior[1]!=expected_previous
                    or recovered_clean_generation_by_host is None
                    or recovered_clean_generation_by_host.generation_index!=prior[0]
                    or recovered_clean_generation_by_host.host_head_guard is None
                    or recovered_clean_generation_by_host.host_head_guard
                        .expected_witness_sha256!=prior[1]
                ))
            ):
                _deny()
        frozen_source=source.prove_migrated_original_source()
    except BaseException:
        _deny()
    core=None
    try:
        core=assemble_first_original_three_domain_signed_core(
            source=source,
            blob_derivative_parameters=blob_derivative_parameters,
            settings=settings,access_bridge=access_bridge,
            original_signed_gateway_factory=original_signed_gateway_factory,
            public_host=public_host,
            approved_owner_adoption_by_host=approved_owner_adoption_by_host,
            approved_mailbox_accounts_by_host=approved_mailbox_accounts_by_host,
            approved_original_knowledge_event_host_key=
                approved_original_knowledge_event_host_key,
            approved_original_scheduler_event_host_key=
                approved_original_scheduler_event_host_key,
            approved_plugin_catalog_by_host=approved_plugin_catalog_by_host,
            approved_native_catalog_by_host=approved_native_catalog_by_host,
            recovered_clean_generation_by_host=
                recovered_clean_generation_by_host,
            explicit_development_opt_in=True,
        )
        sup=OriginalV10MutableCoreRunnerSupervisor(
            core=core,
            tls_cert_file=tls_cert_file,tls_key_file=tls_key_file,
            runner_binary=runner_binary,
            expected_original_runner_sha256=expected_original_runner_sha256,
            runner_private_directory=runner_private_directory,
            startup_signed_wit_identity=startup_signed_wit_identity,
            generation_seal_host_parameters=gen,
            host_head_witness_parameters=head,
            outside_original_head_anchor_by_host=outside_original_head_anchor_by_host,
            explicit_development_opt_in=True,
        )
        life=OriginalV10MutableCoreRunnerServiceLifetime(
            sup,register_process_signals=register_process_signals,
            explicit_development_opt_in=True,
        )
        result=OriginalV10CompositeHostBoot(
            source=source,core=core,supervisor=sup,service=life,
            original_immutable_source_evidence=frozen_source,
            outside_original_head_anchor_by_host=outside_original_head_anchor_by_host,
        )
        result.preflight_by_host()
        return result
    except BaseException:
        if core is not None:
            try:
                core.close()
            except BaseException:
                pass
        _deny()


__all__=(
    "OriginalV10CompositeHostBootDenied",
    "OriginalV10CompositeHostBoot",
    "assemble_original_v10_complete_one_host_core_runner_by_host",
)

"""Strict HOST-ONLY original eight SQLite service assembly for signed staged Core.

All eight original v9 V3 source-backed database services must be constructed
from ONE verified same-PID, same-stage readonly mount BEFORE authentic Core
HTTPS/MCP starts. Each operates through immutable/query_only first-party
read models. FileStore is the ONLY exposed signed read-only MCP route; other
services stay host-private. No mail sender, plugin activation, production
auth ownership migration, host v9 writer cutover or Portainer operation.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any

from postmaster.core_v10_live_broker_readiness import CoreV10LiveBrokerReadiness
from postmaster.core_v10_live_operational_readiness import CoreV10LiveOperationalReadiness
from postmaster.file_store import FileStore
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from postmaster.plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway
from v10_original_stage_sqlite_core_mount import OriginalV10MountedEightSQLiteSource
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
    create_original_migrated_file_signed_core_app,
)
from v10_original_migrated_knowledge_core_binding import (
    OriginalV10RealMigratedKnowledgeBinding,
    bind_real_original_migrated_knowledge_to_core,
)
from v10_original_migrated_mailbox_analytics_core_binding import (
    OriginalV10MigratedMailAndTrackingBinding,
    bind_original_migrated_mailbox_and_analytics_to_core,
)
from v10_original_migrated_scheduler_core_binding import (
    OriginalV10MigratedSchedulerReadOnlyBinding,
    bind_original_migrated_scheduler_to_core,
)
from v10_original_migrated_mail_account_core_binding import (
    OriginalV10MigratedMailAccountsMetadataBinding,
    bind_original_migrated_mail_account_metadata_to_core,
)
from v10_original_migrated_contacts_approvals_core_binding import (
    OriginalV10MigratedContactsApprovalBinding,
    bind_original_migrated_contacts_and_approvals_to_core,
)

_NAMES=frozenset((
    "files","knowledge","mailbox_cache","analytics",
    "scheduler","mail_accounts","contacts","tracking_approvals",
))


class V10OriginalEightStoreCoreAssemblyDenied(RuntimeError):
    """Fixed redacted refusal, no operator path, mail/account or JWT details."""


def _deny()->None:
    raise V10OriginalEightStoreCoreAssemblyDenied(
        "original v10 full staged eight-service Core assembly denied"
    )


@dataclass(frozen=True)
class OriginalV10EightStoreStagedCoreAssembly:
    """One-use signed, nondeployable assembly of ALL eight stage read models."""

    app:Any
    mount:OriginalV10MountedEightSQLiteSource
    file_store:OriginalV10MigratedCoreReadOnlyFileStore
    knowledge:OriginalV10RealMigratedKnowledgeBinding
    mail:OriginalV10MigratedMailAndTrackingBinding
    scheduler:OriginalV10MigratedSchedulerReadOnlyBinding
    accounts:OriginalV10MigratedMailAccountsMetadataBinding
    contacts_approvals:OriginalV10MigratedContactsApprovalBinding
    owner_pid:int
    production_ready:bool=False
    live_cutover_authorized:bool=False
    sender_or_worker_enabled:bool=False
    external_mail_contacts_approval_tools_enabled:bool=False

    def verify_by_host(self)->dict[str,Any]:
        try:
            if (
                os.getpid()!=self.owner_pid or not self.mount.open
                or self.mount._owner_pid!=self.owner_pid
                or frozenset(self.mount._stores)!=_NAMES
                or self.file_store._mount is not self.mount
                or self.mail._mount is not self.mount
                or self.scheduler._mount is not self.mount
                or self.accounts._mount is not self.mount
                or self.contacts_approvals._mount is not self.mount
                or self.knowledge.store._source._mount is not self.mount
                or self.knowledge.scopes._source._mount is not self.mount
                or self.app.state.v10_migrated_original_file_store_source is not self.file_store
                or self.app.state.v10_migrated_original_mail_read_model is not self.mail
                or self.app.state.v10_migrated_original_scheduler is not self.scheduler
                or self.app.state.v10_migrated_original_mail_accounts is not self.accounts
                or self.app.state.v10_migrated_original_contacts_approvals is not self.contacts_approvals
            ):
                _deny()
            readiness=self.app.state.v10_live_readiness_policy
            if (
                readiness._original_source_store is not self.file_store
                or readiness._original_mail_read_model is not self.mail
                or readiness._original_scheduler is not self.scheduler
                or readiness._original_mail_accounts is not self.accounts
                or readiness._original_contacts_approvals is not self.contacts_approvals
                or readiness._knowledge is not self.knowledge.readiness
            ):
                _deny()
            files=self.file_store.prove_migrated_original_source()
            memory=self.knowledge.readiness.verify_by_host()
            inbox=self.mail.verify_by_host()
            jobs=self.scheduler.verify_by_host()
            accounts=self.accounts.verify_by_host()
            other=self.contacts_approvals.verify_by_host()
            if (
                files["actual_first_party_file_store_bound_to_migrated_database"] is not True
                or memory!=self.knowledge.baseline
                or any(x.get("production_ready") is not False for x in (
                    inbox,jobs,accounts,other
                ))
                or accounts["credential_decryption_or_key_load_enabled"] is not False
                or other["old_approvals_reusable_to_send_mail"] is not False
                or jobs["smtp_delivery_or_schedule_claim_allowed"] is not False
                or inbox["smtp_or_imap_network_enabled"] is not False
            ):
                _deny()
            return {
                "kind":"postmaster.v10.preproduction.all-original-eight-services-staged-core.v1",
                "actual_staged_original_sqlite_store_classes_bound":8,
                "same_original_source_mount_for_all_services":True,
                "original_file_store_bound_to_signed_core_mcp":True,
                "original_knowledge_and_scopes_bound_to_readiness":True,
                "all_other_original_services_host_only":True,
                "secret_decryption_or_migration_enabled":False,
                "historical_contacts_or_approvals_can_authorize_send":False,
                "smtp_or_imap_network_started":False,
                "scheduler_worker_or_mail_sender_started":False,
                "new_external_mail_or_contacts_mcp_tools":False,
                "real_v9_writer_restart_fence_proven":False,
                "full_v10_daemon_operational":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            _deny()


def assemble_original_eight_service_readonly_core(
    *,mount:OriginalV10MountedEightSQLiteSource,
    mounted_file_store:OriginalV10MigratedCoreReadOnlyFileStore,
    access_bridge:CoreAccessSessionBridge,
    signed_gateway:CoreSignedWitAccessGateway,
    public_host:str,
    signed_access_assertion_by_host:str,
    verified_broker_by_host:CoreV10LiveBrokerReadiness,
    verified_operational_by_host:CoreV10LiveOperationalReadiness,
    explicit_development_opt_in:bool=False,
)->OriginalV10EightStoreStagedCoreAssembly:
    """Only trusted host can compose a complete original staged read model."""
    if (
        explicit_development_opt_in is not True
        or os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not isinstance(mount,OriginalV10MountedEightSQLiteSource)
        or not mount.open or mount._owner_pid!=os.getpid()
        or frozenset(mount._stores)!=_NAMES
        or not isinstance(mounted_file_store,OriginalV10MigratedCoreReadOnlyFileStore)
        or mounted_file_store._mount is not mount
        or not isinstance(access_bridge,CoreAccessSessionBridge)
        or not isinstance(signed_gateway,CoreSignedWitAccessGateway)
        or signed_gateway._bridge is not access_bridge
        or not isinstance(verified_broker_by_host,CoreV10LiveBrokerReadiness)
        or not isinstance(verified_operational_by_host,CoreV10LiveOperationalReadiness)
        or signed_gateway._files is None
        or signed_gateway._files._store is not mounted_file_store
    ):
        _deny()
    try:
        # FIRST bind every original service, so there is no partially
        # advertised HTTPS/MCP listener if a single source is invalid.
        knowledge=bind_real_original_migrated_knowledge_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        mail=bind_original_migrated_mailbox_and_analytics_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        scheduler=bind_original_migrated_scheduler_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        accounts=bind_original_migrated_mail_account_metadata_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        other=bind_original_migrated_contacts_and_approvals_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        app=create_original_migrated_file_signed_core_app(
            mounted_file_store=mounted_file_store,
            access_bridge=access_bridge,signed_gateway=signed_gateway,
            public_host=public_host,
            signed_access_assertion_by_host=signed_access_assertion_by_host,
            verified_broker_by_host=verified_broker_by_host,
            verified_knowledge_by_host=knowledge.readiness,
            verified_operational_by_host=verified_operational_by_host,
            verified_mail_read_model_by_host=mail,
            verified_scheduler_by_host=scheduler,
            verified_mail_accounts_by_host=accounts,
            verified_contacts_approvals_by_host=other,
            explicit_development_opt_in=True,
        )
        result=OriginalV10EightStoreStagedCoreAssembly(
            app=app,mount=mount,file_store=mounted_file_store,
            knowledge=knowledge,mail=mail,scheduler=scheduler,
            accounts=accounts,contacts_approvals=other,
            owner_pid=os.getpid(),
        )
        result.verify_by_host()
        return result
    except BaseException:
        _deny()

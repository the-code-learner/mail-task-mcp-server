"""Independent Postmaster OSS v10 Core MCP process — staged, stdio-only.

Unlike the earlier OCI v9 packaging prototype, this entrypoint does not
import or start the old Postmaster v9 mail/runtime/WebGUI. It actually
instantiates v10's original Permission Broker, CoreAuthorityLedger and
progressive multi-tenant ToolCatalog AFTER a real v10 fresh/upgrade source
admission. Four stable MCP tools operate through the official MCP SDK.

This opt-in developmental Core intentionally cannot run community plugins,
send email, auto-publish releases, grant itself capabilities, or expose an
unauthenticated HTTP MCP server. The stdio channel must be owned by the
trusted local invoking MCP client. The configured host actor/tenant are
process-launch values, NOT fields accepted from an MCP caller.

Only after external Portainer/OCI kernel isolation #136, verified durable
identity + bearer/auth transport, migrations of all business services and
idempotent scheduler support can this become a production v10 entrypoint.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import threading
from typing import Any

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_origin_gate_v10 import (
    CoreV10OriginDenied,CoreV10OriginGate,CoreV10CandidateEvidence,
)
from .plugin_permissions_v10 import PermissionBroker
from .plugin_scoped_permissions_v10 import ScopedPermissionBroker
from .v10_core_signed_plugin_recovery import NativeV10SignedPluginRecovery
from .v10_core_signed_candidate_review import NativeV10SignedCandidateReview
from .v10_core_signed_package_staging import NativeV10SignedPackageStaging
from .plugin_signed_wasm_package_v10 import CoreSignedWasmPackageVerifier
from .plugin_tool_catalog_v10 import (
    CatalogDenied,ToolCatalog,ToolEntry,TrustedCaller,TENANT_RE,
)
from .v10_core_migrated_read import NativeV10MigratedReader
from .v10_core_mail_drafts import NativeV10MailDrafts
from .v10_core_legacy_mail_quarantine import NativeV10LegacyMailQuarantine
from .v10_core_mail_send_review import NativeV10MailSendReview
from .v10_core_recipient_policy import NativeV10RecipientPolicy
from .v10_core_suppression_registry import NativeV10SuppressionRegistry
from .v10_core_https_source_journal import NativeV10HttpsSourceJournal
from .v10_core_imap_headers import NativeV10ImapHeaderRead
from .v10_core_host_policy_import import load_private_policy
from .v10_core_host_optout_import import load_private_optouts
from .v10_core_host_provider_optout_import import load_private_provider_export
from .v10_core_host_signed_provider_import import load_signed_provider_batch
from .v10_core_signed_provider_ledger import NativeV10SignedProviderLedger
from .v10_core_signed_provider_witness import (
    _read_pinned as _read_signed_provider_checkpoint,
    _host_export as _export_signed_provider_checkpoint,
    _host_verify as _verify_signed_provider_checkpoint,
)
from .v10_core_legacy_suppression_import import NativeV10LegacySuppressionImport
from .v10_core_legacy_contacts_archive import NativeV10LegacyContactsArchive
from .v10_core_original_suppression_pages import NativeV10OriginalSuppressionPageArchive
from .v10_core_sender_coverage_audit import NativeV10SenderCoverageAudit

_ACTOR = re.compile(r"[A-Za-z][A-Za-z0-9_.:@-]{0,127}\Z")


class NativeV10CoreDenied(PermissionError):
    """No unaudited state or plugin action is admitted during v10 boot."""


@dataclass(frozen=True)
class NativeV10CoreSettings:
    mode: str
    staged: Path
    candidate_environment: Path
    broker_db: Path
    runtime_uid: int
    tenant_id: str
    principal_id: str
    original_backup: Path | None = None
    original_environment: Path | None = None
    rollback_rehearsal: Path | None = None
    pinned_manifest_sha256: str | None = None
    operator_mail_metadata_allowed: bool = False
    operator_imap_exact_host: str | None = None
    mcp_tool_exposure: str = "full"

    def validate(self)->None:
        if (
            self.mode not in ("fresh","upgrade")
            or type(self.runtime_uid) is not int
            or self.runtime_uid <= 0
            or not isinstance(self.tenant_id,str)
            or not TENANT_RE.fullmatch(self.tenant_id)
            or not isinstance(self.principal_id,str)
            or not _ACTOR.fullmatch(self.principal_id)
            or self.principal_id.startswith("plugin:")
            or type(self.operator_mail_metadata_allowed) is not bool
            or self.mcp_tool_exposure not in ("full","compact")
            or type(self.mcp_tool_exposure) is not str
            or (
                self.operator_imap_exact_host is not None
                and (
                    not self.operator_mail_metadata_allowed
                    or not isinstance(self.operator_imap_exact_host,str)
                    or not self.operator_imap_exact_host
                    or len(self.operator_imap_exact_host)>253
                    or self.operator_imap_exact_host!=self.operator_imap_exact_host.lower()
                    or ":" in self.operator_imap_exact_host
                )
            )
            or not all(isinstance(x,Path) and x.is_absolute()
                       for x in (self.staged,self.candidate_environment,
                                 self.broker_db))
        ):
            raise NativeV10CoreDenied("invalid trusted v10 Core boot settings")
        old=(self.original_backup,self.original_environment,
             self.rollback_rehearsal,self.pinned_manifest_sha256)
        if self.mode=="fresh" and any(v is not None for v in old):
            raise NativeV10CoreDenied(
                "new v10 installation must not reuse legacy settings"
            )
        if self.mode=="upgrade" and (
            any(not isinstance(v,Path) or not v.is_absolute()
                for v in old[:3])
            or not isinstance(old[3],str)
            or len(old[3])!=64
        ):
            raise NativeV10CoreDenied(
                "previous v9 installation requires exact backup, env and rollback"
            )


def _safe_broker_db(path:Path, *, forbidden:tuple[Path,...])->None:
    """Never allow Broker DDL to target a copied account/FileStore/v9 DB."""
    if not isinstance(path,Path) or not path.is_absolute():
        raise NativeV10CoreDenied("absolute independent Core broker DB required")
    if not path.name.endswith(".sqlite") or len(path.name)>120:
        raise NativeV10CoreDenied("dedicated .sqlite Core broker filename required")
    resolved=path.resolve(strict=False)
    for other in forbidden:
        protected=other.resolve(strict=False)
        if (resolved==protected or protected in resolved.parents
            or resolved in protected.parents):
            raise NativeV10CoreDenied("Core security state overlaps user/backup data")
    node=path
    while True:
        if node.is_symlink():
            raise NativeV10CoreDenied("Core broker path contains symlink")
        if node==node.parent:
            break
        node=node.parent
    parent=path.parent
    if not parent.is_dir():
        raise NativeV10CoreDenied(
            "dedicated Core broker directory must already exist"
        )
    s=parent.stat()
    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode)&0o077
    ):
        raise NativeV10CoreDenied(
            "dedicated original Core broker directory must be owner-private"
        )
    if path.exists():
        s=path.stat()
        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)&0o077
            or not(stat.S_IMODE(s.st_mode)&0o200)
            or s.st_nlink!=1
        ):
            raise NativeV10CoreDenied("existing Core broker identity/mode unsafe")
        # Fail before any DDL if a persistent Core security store is corrupt.
        try:
            uri="file:"+str(path).replace("?","%3F").replace("#","%23")+"?mode=ro"
            with sqlite3.connect(uri,uri=True,timeout=5) as db:
                if db.execute("PRAGMA quick_check").fetchone()[0]!="ok":
                    raise NativeV10CoreDenied("existing Core broker SQLite is damaged")
        except sqlite3.Error as exc:
            raise NativeV10CoreDenied(
                "existing Core broker state must be recovered explicitly"
            ) from exc


class NativeV10Core:
    """Real source-gated original v10 Core Broker + MCP catalog, no v9 mail."""

    def __init__(
        self, *,settings:NativeV10CoreSettings,
        gate:CoreV10OriginGate|None=None,
    )->None:
        if not isinstance(settings,NativeV10CoreSettings):
            raise NativeV10CoreDenied("host-issued Core startup settings required")
        settings.validate()
        if os.name!="posix" or os.geteuid()!=settings.runtime_uid:
            raise NativeV10CoreDenied(
                "v10 Core must run as its exact configured nonroot UID"
            )
        gate=gate or CoreV10OriginGate()
        if not isinstance(gate,CoreV10OriginGate):
            raise NativeV10CoreDenied("original v10 migration gate required")
        # Nonroot, detached from original v9 code/data; no v9 account or
        # outgoing SMTP client constructors are ever imported here.
        if settings.mode=="fresh":
            evidence=gate.assess_fresh_by_host(
                staged=settings.staged,
                candidate_environment=settings.candidate_environment,
                runtime_uid=settings.runtime_uid,
            )
        else:
            evidence=gate.assess_upgrade_by_host(
                staged=settings.staged,
                candidate_environment=settings.candidate_environment,
                runtime_uid=settings.runtime_uid,
                original_backup=settings.original_backup,
                original_environment=settings.original_environment,
                rollback_rehearsal=settings.rollback_rehearsal,
                pinned_manifest_sha256=settings.pinned_manifest_sha256,
            )
        gate.assert_current_candidate_by_host(evidence)
        # Reject unrecognized/unsafe configured state paths and private
        # environment BEFORE creating any v10 security Broker tables.
        # This reader never opens a live v9 store or writes old data.
        caller=TrustedCaller(
            settings.principal_id,settings.tenant_id,
        )
        reader=NativeV10MigratedReader(
            gate=gate,evidence=evidence,caller=caller,
            candidate_environment=settings.candidate_environment,
            operator_mail_metadata_allowed=settings.operator_mail_metadata_allowed,
        )
        _safe_broker_db(settings.broker_db,forbidden=tuple(
            p for p in (
                settings.staged,settings.original_backup,
                settings.rollback_rehearsal,
                settings.candidate_environment,settings.original_environment,
            ) if p is not None
        ))
        # Create PRIVATE SQLite, not the historical v9 /data/files.db etc.
        # The temporary process umask is restored even if SQLite fails.
        original_mask=os.umask(0o077)
        try:
            broker=PermissionBroker(settings.broker_db)
            authority=CoreAuthorityLedger(broker)
            scoped=ScopedPermissionBroker(broker)
        finally:
            os.umask(original_mask)
        if not settings.broker_db.is_file():
            raise NativeV10CoreDenied("v10 Core security database not created")
        if stat.S_IMODE(settings.broker_db.stat().st_mode)&0o077:
            raise NativeV10CoreDenied("Core broker file not owner-private")
        # A previous v10 Core may have recorded approved signed plugins.
        # Those rows and grants must survive restart, but NONE may be
        # confused with a *newly verified* live Rust Runner/PID, cgroup,
        # publisher signature, WIT contract or resource-owner consent.
        # Before exposing MCP, verify the internal Core lifecycle journal;
        # never modify historical state or auto-replay a plugin.
        signed_plugin_recovery=NativeV10SignedPluginRecovery(
            authority=authority,caller=caller,
        )
        signed_plugin_recovery.snapshot_by_host()
        self.signed_plugin_recovery=signed_plugin_recovery
        # The real native Core can now verify the exact Ed25519 public
        # publisher provenance and typed WIT declaration of a HOST-approved
        # candidate. This is inspection ONLY: it cannot start the Rust
        # process, activate an installation or issue any owner consent.
        self.signed_candidate_review=NativeV10SignedCandidateReview(
            authority=authority,caller=caller,
        )
        # Host-only persistence of the already verified original Ed25519
        # component into the EXISTING private Core broker SQLite. The
        # journal records a "staged" candidate, not an installed plugin:
        # no new publisher trust, Rust Runner process, WIT service pin,
        # owner grants, permission inheritance or implicit SMTP.
        self.signed_package_staging=NativeV10SignedPackageStaging(
            authority=authority,caller=caller,
            reviewer=self.signed_candidate_review,
        )
        self.settings=settings
        self.gate=gate
        self.evidence=evidence
        self.broker=broker
        self.authority=authority
        self.scoped=scoped
        # The trusted stdio process is the identity boundary. The guest
        # cannot choose or mutate tenant/principal via tool arguments.
        self._caller=caller
        self._lock=threading.RLock()
        self.migrated=reader
        # IMAP network I/O is opt-in AND pinned to one trusted original
        # hostname. Nothing connects during Core boot. No SMTP client.
        self.imap_headers=(
            NativeV10ImapHeaderRead(
                reader=reader,caller=caller,
                operator_exact_host=settings.operator_imap_exact_host,
            ) if settings.operator_imap_exact_host is not None else None
        )
        # A local instance-global mail operator may prepare draft-only
        # mail in original private Core security storage. This never
        # opens a v9 mail constructor, SMTP socket, or automatic scheduler.
        self.mail_drafts=(
            NativeV10MailDrafts(broker=broker,reader=reader,caller=caller)
            if settings.operator_mail_metadata_allowed else None
        )
        # Original v9 scheduled sends are preserved EXACTLY as inert
        # historical fingerprints, NEVER automatically imported into
        # a new SMTP worker, regardless of old explicit authorization.
        self.original_smtp_quarantine=NativeV10LegacyMailQuarantine(
            broker=broker,reader=reader,caller=caller,
            expected_original_manifest_sha256=settings.pinned_manifest_sha256,
        )
        self.recipient_policy=(
            NativeV10RecipientPolicy(
                broker=broker,drafts=self.mail_drafts,caller=caller,
            ) if self.mail_drafts is not None else None
        )
        self.suppression_registry=(
            NativeV10SuppressionRegistry(
                broker=broker,drafts=self.mail_drafts,caller=caller,
            ) if self.mail_drafts is not None else None
        )
        # Original instance-global contact preference snapshots are NOT
        # recipient opt-outs, sending authority or a new MCP tool.
        self.original_contacts=(
            NativeV10LegacyContactsArchive(
                broker=broker,drafts=self.mail_drafts,
                reader=reader,caller=caller,
            ) if self.mail_drafts is not None else None
        )
        # Complete original-v9 global history pages are ARCHIVE ONLY.
        # They are not projected into per-sender opt-outs or approvals.
        self.original_history_pages=(
            NativeV10OriginalSuppressionPageArchive(
                broker=broker,drafts=self.mail_drafts,reader=reader,
                caller=caller,registry=self.suppression_registry,
            ) if self.mail_drafts is not None else None
        )
        if self.original_history_pages is not None:
            self.suppression_registry.attach_original_history(
                self.original_history_pages,
            )
        # Operator-only complete original GLOBAL sender/source reconciliation:
        # never a guest MCP tool or send-approval operation.
        self.original_sender_coverage=(
            NativeV10SenderCoverageAudit(
                broker=broker,reader=reader,caller=caller,
                drafts=self.mail_drafts,
                registry=self.suppression_registry,
                archive=self.original_history_pages,
            ) if self.original_history_pages is not None else None
        )
        # Ed25519-verified, exact locally pinned adapter source keys.
        # Append atomic source batches and deny evidence without any
        # external provider API/SMTP socket or MCP guest mutation.
        self.signed_provider_ledger=(
            NativeV10SignedProviderLedger(
                broker=broker,drafts=self.mail_drafts,
                registry=self.suppression_registry,caller=caller,
            ) if self.mail_drafts is not None else None
        )
        if self.signed_provider_ledger is not None:
            self.suppression_registry.attach_signed_provider(
                self.signed_provider_ledger,
            )
        # Verify EVERY retained HTTPS adapter page and its original Core
        # recipient proof at native startup, before MCP tools are exposed.
        # Prior versions only initialized this journal inside the temporary
        # HTTPS bridge: a restarted Core could otherwise skip source checks.
        # No network fetch, guest API, grant or mail send is enabled here.
        self.https_source_journal=(
            NativeV10HttpsSourceJournal(registry=self.suppression_registry)
            if self.suppression_registry is not None else None
        )
        self.mail_send_review=(
            NativeV10MailSendReview(
                broker=broker,drafts=self.mail_drafts,
                quarantine=self.original_smtp_quarantine,
                caller=caller,recipient_policy=self.recipient_policy,
                suppression_registry=self.suppression_registry,
            ) if self.mail_drafts is not None else None
        )
        self.catalog=ToolCatalog(
            multi_tenant=True,
            can_discover=self._can_discover,
            can_invoke=self._can_invoke,
            execute=self._deny_execution,
        )

    def inspect_signed_candidate_by_host(
        self, *,package:bytes,installation_id:str,
        expected_package_sha256:str,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,
        host_authenticated:bool,
        host_is_administrator:bool,
        user_confirmed:bool,
    )->dict[str,Any]:
        """Actual signed Ed25519 host-only provenance, NEVER a guest/MCP tool."""
        with self._lock:
            self.gate.assert_current_candidate_by_host(self.evidence)
            return self.signed_candidate_review.inspect_by_host(
                package=package,installation_id=installation_id,
                expected_package_sha256=expected_package_sha256,
                verifier=verifier,actor=actor,
                host_authenticated=host_authenticated,
                host_is_administrator=host_is_administrator,
                user_confirmed=user_confirmed,
            )

    def stage_signed_candidate_by_host(
        self, *,package:bytes,installation_id:str,
        expected_package_sha256:str,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,
        host_authenticated:bool,
        host_is_administrator:bool,
        user_confirmed:bool,
    )->dict[str,Any]:
        """Original host administrator ONLY; persist inert ZIP + audit, no run."""
        with self._lock:
            self.gate.assert_current_candidate_by_host(self.evidence)
            self.signed_plugin_recovery.snapshot_by_host()
            return self.signed_package_staging.stage_by_host(
                package=package,installation_id=installation_id,
                expected_package_sha256=expected_package_sha256,
                verifier=verifier,actor=actor,
                host_authenticated=host_authenticated,
                host_is_administrator=host_is_administrator,
                user_confirmed=user_confirmed,
            )

    def reinspect_staged_signed_candidate_by_host(
        self, *,installation_id:str,expected_package_sha256:str,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->dict[str,Any]:
        """Reread real private Core ZIP and reverify original publisher root."""
        with self._lock:
            self.gate.assert_current_candidate_by_host(self.evidence)
            self.signed_plugin_recovery.snapshot_by_host()
            return self.signed_package_staging.reinspect_staged_by_host(
                installation_id=installation_id,
                expected_package_sha256=expected_package_sha256,
                verifier=verifier,actor=actor,
                host_authenticated=host_authenticated,
                host_is_administrator=host_is_administrator,
                user_confirmed=user_confirmed,
            )

    def abandon_staged_signed_candidate_by_host(
        self, *,installation_id:str,
        expected_package_sha256:str,expected_journal_revision:int,
        verifier:CoreSignedWasmPackageVerifier,
        actor:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->dict[str,Any]:
        """Host-only CAS to fail an inert candidate, preserve all audits."""
        with self._lock:
            self.gate.assert_current_candidate_by_host(self.evidence)
            self.signed_plugin_recovery.snapshot_by_host()
            return self.signed_package_staging.abandon_staged_by_host(
                installation_id=installation_id,
                expected_package_sha256=expected_package_sha256,
                expected_journal_revision=expected_journal_revision,
                verifier=verifier,actor=actor,
                host_authenticated=host_authenticated,
                host_is_administrator=host_is_administrator,
                user_confirmed=user_confirmed,
            )

    def _can_discover(self,caller:TrustedCaller,entry:ToolEntry)->bool:
        return (
            isinstance(caller,TrustedCaller)
            and caller==self._caller
            and entry.tenant_id==caller.tenant_id
            and self.authority.is_active_installation(
                entry.identity,tenant_id=caller.tenant_id,
                generation=entry.generation,
            )
        )

    @staticmethod
    def _can_invoke(caller:TrustedCaller,entry:ToolEntry)->bool:
        # Absolutely no arbitrary action until an exact, real Runner
        # privilege boundary and owner grants are established.
        return False

    @staticmethod
    def _deny_execution(*args:object,**kwargs:object)->None:
        raise NativeV10CoreDenied(
            "v10 signed Runner and owner grants not activated in stdio preview"
        )

    def status(self)->dict[str,Any]:
        with self._lock:
            self.gate.assert_current_candidate_by_host(self.evidence)
            return {
                "ok":True,
                **self.signed_plugin_recovery.snapshot_by_host().summary(),
                "core_version":"10-development",
                "installation_origin":self.evidence.installation_origin,
                "candidate_test_only":True,
                "original_v9_rollback_verified":
                    self.evidence.original_v9_restore_verified,
                "preserved_email_jobs":self.evidence.preserved_email_jobs,
                "original_data_store_read_only":True,
                "mcp_transport":"stdio",
                "mcp_tool_exposure":self.settings.mcp_tool_exposure,
                "mcp_network_listener":False,
                "remote_identity_configured":False,
                "mail_send_enabled":False,
                "operator_mail_metadata_enabled":
                    self.settings.operator_mail_metadata_allowed,
                "native_encrypted_drafts_enabled":self.mail_drafts is not None,
                "native_drafts_never_send":True,
                "original_smtp_handoff_quarantined":True,
                "outbound_send_review_is_not_approval":True,
                "new_smtp_transport_disabled":True,
                "explicit_host_recipient_policy_supported":
                    self.recipient_policy is not None,
                "implicit_old_sent_contact_recipient_approval":False,
                "append_only_local_optout_evidence_supported":
                    self.suppression_registry is not None,
                "authoritative_optout_ingestion_complete":False,
                "original_contact_preference_archive_available":
                    self.original_contacts is not None,
                "ignored_contact_is_not_a_recipient_optout":True,
                "original_global_large_history_archiver_available":
                    self.original_history_pages is not None,
                "archived_only_history_is_not_recipient_suppression":True,
                "original_history_explicit_sender_deny_overlay_supported":
                    self.original_history_pages is not None,
                "global_history_account_binding_never_grants_smtp":True,
                "operator_all_sender_coverage_audit_available":
                    self.original_sender_coverage is not None,
                "sender_coverage_never_grants_smtp":True,
                "operator_private_provider_deny_only_import_available":
                    self.suppression_registry is not None,
                "operator_provider_export_not_a_verified_live_sync":True,
                "operator_pinned_signed_adapter_denials_available":
                    self.signed_provider_ledger is not None,
                "signed_adapter_does_not_verify_external_api":True,
                "independently_pinned_signed_source_head_supported":
                    self.signed_provider_ledger is not None,
                "no_automatic_external_source_head_witness":True,
                "original_https_source_journal_verified_at_boot":
                    self.https_source_journal is not None,
                "original_https_source_external_head_verified_at_boot":False,
                "external_provider_optouts_reconciled":False,
                "explicit_imap_header_read_enabled":self.imap_headers is not None,
                "imap_mail_body_download_enabled":False,
                "host_only_signed_candidate_inspection_available":True,
                "signed_candidate_inspection_never_activates_plugins":True,
                "host_only_durable_signed_package_staging_available":True,
                "signed_candidate_staging_cannot_admit_runner":True,
                "untrusted_plugin_execution_enabled":False,
                "live_cutover_authorized":False,
            }

    def build_mcp(self):
        """Actual MCP SDK process with stable *progressive* Core host tools."""
        # Official MCP Python SDK 2.x renamed the v1 FastMCP class:
        # importing mcp.server.fastmcp now RAISES ModuleNotFoundError.
        # Pin this native v10 entrypoint to the existing SDK 2.x API.
        from mcp.server.mcpserver import MCPServer

        app=MCPServer(
            "postmaster-v10-oss-core-staging",
            instructions=(
                "This independent Postmaster OSS v10 Core is an offline "
                "installation/migration verification preview. It never "
                "sends email or executes plugins. Original migrated "
                "data is accessible only through native read-only Core "
                "tools with exact trusted actor and project-group checks. "
                "Plugin grants and privileged mail send remain disabled."
            ),
        )

        @app.tool()
        def postmaster_core_status()->dict[str,Any]:
            """Get redacted v10 Core origin, migration and safety status."""
            return self.status()

        @app.tool()
        def postmaster_legacy_mail_handoff(
            limit:int=20,offset:int=0,
        )->dict[str,Any]:
            """View own-project original scheduled emails; replay/sending always denied."""
            return self.original_smtp_quarantine.scoped_review(
                limit=limit,offset=offset,
            )

        @app.tool()
        def postmaster_files_list(limit:int=20,offset:int=0)->dict[str,Any]:
            """List exactly this host actor's original project-group Stored Files."""
            return self.migrated.files_list(limit=limit,offset=offset)

        @app.tool()
        def postmaster_file_read_text(file_id:str)->dict[str,Any]:
            """Read only one own-project original UTF-8 text file with SHA proof."""
            return self.migrated.file_read_text(file_id=file_id)

        @app.tool()
        def postmaster_scheduler_list(limit:int=20,offset:int=0)->dict[str,Any]:
            """List retained own-project scheduled jobs without payload or sending."""
            return self.migrated.scheduler_list(limit=limit,offset=offset)

        @app.tool()
        def postmaster_knowledge_list(
            kind:str|None=None,limit:int=20,offset:int=0,
        )->dict[str,Any]:
            """List own-project original saved memories and skills (metadata only)."""
            return self.migrated.knowledge_list(kind=kind,limit=limit,offset=offset)

        @app.tool()
        def postmaster_knowledge_get(item_id:str)->dict[str,Any]:
            """Read one own-project original memory/skill with bounded content."""
            return self.migrated.knowledge_get(item_id=item_id)

        if self.imap_headers is not None:
            @app.tool()
            def postmaster_imap_recent_headers(
                account_id:str,limit:int=10,
            )->dict[str,Any]:
                """Only EXAMINE + BODY.PEEK original inbox headers; no links or body."""
                return self.imap_headers.recent_headers(
                    account_id=account_id,limit=limit,
                )

        if self.settings.operator_mail_metadata_allowed:
            @app.tool()
            def postmaster_mail_accounts_list(
                limit:int=20,offset:int=0,
            )->dict[str,Any]:
                """List sanitized original instance-global accounts, only with host opt-in."""
                return self.migrated.mail_accounts_list(
                    limit=limit,offset=offset,
                )

            @app.tool()
            def postmaster_tracking_summary(
                account_id:str,
            )->dict[str,Any]:
                """Read raw historical campaign counts, not human-recipient opens."""
                return self.migrated.tracking_summary(account_id=account_id)

        if self.mail_drafts is not None:
            @app.tool()
            def postmaster_mail_recipient_policy_check(
                draft_id:str,
            )->dict[str,Any]:
                """Check full To/Cc/Bcc against explicit private host policy; NEVER send."""
                return self.recipient_policy.check_draft(draft_id=draft_id)

            @app.tool()
            def postmaster_mail_suppression_check(draft_id:str)->dict[str,Any]:
                """Check sealed local opt-outs for own draft; no list/write, never send."""
                return self.suppression_registry.check_draft(draft_id=draft_id)

            @app.tool()
            def postmaster_mail_send_review_prepare(
                draft_id:str,expected_draft_revision:int,
                idempotency_key:str,
            )->dict[str,Any]:
                """Prepare an exact encrypted draft for HUMAN review only; never send."""
                return self.mail_send_review.prepare(
                    draft_id=draft_id,
                    expected_draft_revision=expected_draft_revision,
                    idempotency_key=idempotency_key,
                )

            @app.tool()
            def postmaster_mail_send_review_list(
                limit:int=20,offset:int=0,
            )->dict[str,Any]:
                """List this host actor/project's NON-SENDABLE review requests."""
                return self.mail_send_review.list(limit=limit,offset=offset)

            @app.tool()
            def postmaster_mail_send_review_cancel(
                request_id:str,
            )->dict[str,Any]:
                """Permanently cancel one review; no SMTP action exists."""
                return self.mail_send_review.cancel(request_id=request_id)

            @app.tool()
            def postmaster_mail_draft_create(
                account_id:str,to:list[str],subject:str,text_body:str,
                idempotency_key:str,html_body:str="",
                cc:list[str]|None=None,bcc:list[str]|None=None,
            )->dict[str,Any]:
                """Save a NEW encrypted owner/project draft. No SMTP or send consent."""
                return self.mail_drafts.create(
                    account_id=account_id,to=to,subject=subject,
                    text_body=text_body,idempotency_key=idempotency_key,
                    html_body=html_body,cc=cc,bcc=bcc,
                )

            @app.tool()
            def postmaster_mail_draft_list(
                limit:int=20,offset:int=0,
            )->dict[str,Any]:
                """List this host actor's native Core encrypted drafts only."""
                return self.mail_drafts.list(limit=limit,offset=offset)

            @app.tool()
            def postmaster_mail_draft_get(draft_id:str)->dict[str,Any]:
                """Read one encrypted local draft owned by the Core host actor."""
                return self.mail_drafts.get(draft_id=draft_id)

            @app.tool()
            def postmaster_mail_draft_preview_mime(
                draft_id:str,
            )->dict[str,Any]:
                """Render deterministic draft MIME headers/body excerpt locally; no sending."""
                return self.mail_drafts.preview_mime(draft_id=draft_id)

            @app.tool()
            def postmaster_mail_draft_revise(
                draft_id:str,expected_revision:int,
                account_id:str,to:list[str],subject:str,
                text_body:str,html_body:str="",
                cc:list[str]|None=None,bcc:list[str]|None=None,
            )->dict[str,Any]:
                """Atomically edit a local Core draft with exact old revision."""
                return self.mail_drafts.revise(
                    draft_id=draft_id,expected_revision=expected_revision,
                    account_id=account_id,to=to,subject=subject,
                    text_body=text_body,html_body=html_body,cc=cc,bcc=bcc,
                )

            @app.tool()
            def postmaster_mail_draft_discard(
                draft_id:str,expected_revision:int,
            )->dict[str,Any]:
                """Discard draft; replace encrypted body by tombstone, never send."""
                return self.mail_drafts.discard(
                    draft_id=draft_id,expected_revision=expected_revision,
                )

        @app.tool()
        def postmaster_tool_search(
            query:str="",category:str|None=None,
            plugin_id:str|None=None,limit:int=8,cursor:str|None=None,
        )->dict[str,Any]:
            """Search the host-authenticated, tenant-isolated progressive tool catalog."""
            self.gate.assert_current_candidate_by_host(self.evidence)
            return self.catalog.search(
                self._caller,query,category=category,
                plugin_id=plugin_id,limit=limit,cursor=cursor,
            )

        @app.tool()
        def postmaster_tool_describe(tool_id:str)->dict[str,Any]:
            """Describe a verified plugin tool; empty until sandbox admission."""
            self.gate.assert_current_candidate_by_host(self.evidence)
            return self.catalog.describe(self._caller,tool_id)

        @app.tool()
        async def postmaster_tool_invoke(
            tool_id:str,arguments:dict[str,Any],
            expected_schema_digest:str,
        )->Any:
            """Invoke only a separately admitted signed tool (currently always denied)."""
            self.gate.assert_current_candidate_by_host(self.evidence)
            return await self.catalog.invoke(
                self._caller,tool_id,arguments,expected_schema_digest,
            )
        if self.settings.mcp_tool_exposure=="compact":
            from .plugin_v9_compact_tools_v10 import (
                install_v9_compact_tool_mode,
            )
            # Reuse the same host-only metadata gateway for native and
            # original v9 definitions. The original Core and plugin
            # permission gates remain the ONLY authorities at call time.
            install_v9_compact_tool_mode(app,mode="compact")
        return app


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fresh",action="store_true")
    mode.add_argument("--upgrade",action="store_true")
    parser.add_argument("--stage",type=Path,required=True)
    parser.add_argument("--candidate-env",type=Path,required=True)
    parser.add_argument("--broker-db",type=Path,required=True)
    parser.add_argument("--runtime-uid",type=int,required=True)
    parser.add_argument("--tenant",required=True)
    parser.add_argument("--principal",required=True)
    parser.add_argument(
        "--compact-tools",action="store_true",
        help="opt-in 3 tool catalog plus original Core status over local MCP stdio only",
    )
    parser.add_argument(
        "--operator-mail-metadata",action="store_true",
        help="trusted local process owner explicitly allows GLOBAL mail metadata",
    )
    parser.add_argument(
        "--operator-imap-exact-host",
        help="HOST-ONLY opt-in to a single original IMAP hostname for TLS read-only header lookup",
    )
    parser.add_argument("--backup",type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--old-private-env",type=Path)
    parser.add_argument("--rollback-rehearsal",type=Path)
    proto=parser.add_mutually_exclusive_group(required=True)
    proto.add_argument("--stdio",action="store_true")
    proto.add_argument("--verify-only",action="store_true")
    proto.add_argument(
        "--host-import-recipient-policy",action="store_true",
        help="trusted local owner ONLY: atomically import private explicit per-project allow/deny rules",
    )
    proto.add_argument(
        "--host-import-local-optouts",action="store_true",
        help="trusted local owner ONLY: append original explicit opt-out evidence, never SMTP",
    )
    proto.add_argument(
        "--host-import-provider-optouts",action="store_true",
        help="trusted local owner ONLY: provider export unsubscribe/complaint/hard-bounce DENY evidence, not live sync",
    )
    proto.add_argument(
        "--host-import-signed-provider-batch",action="store_true",
        help="trusted original owner ONLY: pinned Ed25519 signed adapter batch + contiguous cursor, no live API/SMTP",
    )
    proto.add_argument(
        "--host-export-signed-provider-head",action="store_true",
        help="trusted host owner ONLY: create non-overwriteable signed feed head witness OUTSIDE old v9/new Core; retain SHA separately",
    )
    proto.add_argument(
        "--host-verify-signed-provider-head",action="store_true",
        help="trusted original owner ONLY: verify independent SHA-pinned signed source floor; no DB writes",
    )
    proto.add_argument(
        "--host-audit-legacy-suppressions",action="store_true",
        help="trusted local operator ONLY: counts-only pinned v9 global suppression history audit",
    )
    proto.add_argument(
        "--host-import-legacy-suppressions",action="store_true",
        help="trusted local operator ONLY: conservatively archive original v9 global suppression history",
    )
    proto.add_argument(
        "--host-audit-legacy-contacts",action="store_true",
        help="original nonroot operator ONLY: count original global saved and ignored contact preferences",
    )
    proto.add_argument(
        "--host-archive-legacy-contacts",action="store_true",
        help="original nonroot operator ONLY: preserve full global ContactBook state sealed; never change consent",
    )
    proto.add_argument(
        "--host-audit-legacy-suppression-pages",action="store_true",
        help="original nonroot operator ONLY: count all source rows beyond old 2000 cap (archive-only)",
    )
    proto.add_argument(
        "--host-archive-legacy-suppression-pages",action="store_true",
        help="original nonroot operator ONLY: sealed complete global source pages, NOT local blocks",
    )
    proto.add_argument(
        "--host-bind-legacy-suppression-source",action="store_true",
        help="original nonroot operator ONLY: bind all verified original global history pages to sender deny guard, NO SMTP",
    )
    proto.add_argument(
        "--host-audit-all-sender-suppression-coverage",
        action="store_true",
        help="original local operator ONLY: full original-account and HMAC source/mapping counts; no addresses, consent or SMTP",
    )
    parser.add_argument("--private-policy-file",type=Path)
    parser.add_argument("--expected-policy-generation",type=int)
    parser.add_argument("--private-optouts-file",type=Path)
    parser.add_argument("--private-provider-export-file",type=Path)
    parser.add_argument("--private-signed-provider-batch-file",type=Path)
    parser.add_argument("--private-provider-signer-key-file",type=Path)
    parser.add_argument("--expected-signed-feed-sequence",type=int)
    parser.add_argument("--provider-head-checkpoint-file",type=Path)
    parser.add_argument("--pinned-provider-head-sha256")
    parser.add_argument("--expected-suppression-generation",type=int)
    parser.add_argument("--legacy-suppressions-account-id")
    parser.add_argument("--expected-contact-generation",type=int)
    parser.add_argument("--expected-history-generation",type=int)
    parser.add_argument("--legacy-history-source-sha256")
    parser.add_argument("--expected-history-binding-generation",type=int)
    parser.add_argument("--operator-confirmed",action="store_true")
    args=parser.parse_args(argv)
    try:
        if args.compact_tools and not args.stdio:
            raise NativeV10CoreDenied(
                "compact tool presentation only available in local stdio MCP mode"
            )
        if (
            (
                args.provider_head_checkpoint_file is not None
                or args.pinned_provider_head_sha256 is not None
            )
            and not (
                args.host_import_signed_provider_batch
                or args.host_export_signed_provider_head
                or args.host_verify_signed_provider_head
            )
        ):
            raise NativeV10CoreDenied(
                "independent signed feed head file/pin unavailable to other Core host or MCP modes"
            )
        if (
            (
                args.private_signed_provider_batch_file is not None
                or args.private_provider_signer_key_file is not None
                or args.expected_signed_feed_sequence is not None
            )
            and not args.host_import_signed_provider_batch
        ):
            raise NativeV10CoreDenied(
                "signed provider key, source and cursor only allowed in exact host owner import"
            )
        if (
            args.private_provider_export_file is not None
            and not args.host_import_provider_optouts
        ):
            raise NativeV10CoreDenied(
                "private provider export only permitted in exact host owner import mode"
            )
        if args.host_import_recipient_policy:
            if (
                not args.operator_mail_metadata
                or not args.operator_confirmed
                or args.operator_imap_exact_host is not None
                or args.private_policy_file is None
                or args.expected_policy_generation is None
                or args.private_optouts_file is not None
                or args.expected_suppression_generation is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
            ):
                raise NativeV10CoreDenied(
                    "host import requires local operator confirmation and offline mail metadata"
                )
            # Fail BEFORE even starting Core DDL when operator-supplied
            # private file has unsafe owner/path/format. Never pass
            # recipient lists in process arguments.
            # A plaintext administrator rule file must NEVER become
            # part of a protected Core snapshot or the old v9 stage.
            # The Core snapshot utility saves ALL private Core files;
            # keep the policy source in a separate private local folder.
            import_path=args.private_policy_file.resolve(strict=True)
            protected_paths=(
                args.broker_db.parent,args.stage,args.backup,
                args.rollback_rehearsal,
            )
            for protected in protected_paths:
                if protected is None:
                    continue
                parent=protected.resolve(strict=False)
                if import_path==parent or parent in import_path.parents:
                    raise NativeV10CoreDenied(
                        "host policy source must remain OUTSIDE saved Core and old v9 state"
                    )
            host_policy=load_private_policy(
                args.private_policy_file,expected_uid=args.runtime_uid,
            )
        elif args.host_import_local_optouts:
            if (
                not args.operator_mail_metadata
                or not args.operator_confirmed
                or args.operator_imap_exact_host is not None
                or args.private_optouts_file is None
                or args.expected_suppression_generation is None
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
            ):
                raise NativeV10CoreDenied(
                    "local opt-out append requires original owner confirmation and exact revision"
                )
            # Never keep a plaintext opt-out/evidence import in a
            # Core-private full snapshot or any original v9 tree.
            # Validate the file BEFORE constructing any native Broker.
            import_path=args.private_optouts_file.resolve(strict=True)
            protected_paths=(
                args.broker_db.parent,args.stage,args.backup,
                args.rollback_rehearsal,
            )
            for protected in protected_paths:
                if protected is None:
                    continue
                parent=protected.resolve(strict=False)
                if import_path==parent or parent in import_path.parents:
                    raise NativeV10CoreDenied(
                        "host opt-out source must remain OUTSIDE saved Core and old v9 state"
                    )
            host_optouts=load_private_optouts(
                args.private_optouts_file,expected_uid=args.runtime_uid,
            )
        elif (
            args.host_export_signed_provider_head
            or args.host_verify_signed_provider_head
        ):
            if (
                not args.upgrade
                or not args.operator_mail_metadata
                or args.operator_imap_exact_host is not None
                or args.provider_head_checkpoint_file is None
                or args.private_signed_provider_batch_file is not None
                or args.private_provider_signer_key_file is not None
                or args.expected_signed_feed_sequence is not None
                or args.private_provider_export_file is not None
                or args.private_policy_file is not None
                or args.private_optouts_file is not None
                or args.expected_policy_generation is not None
                or args.expected_suppression_generation is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
                or (
                    args.host_export_signed_provider_head
                    and (
                        not args.operator_confirmed
                        or args.pinned_provider_head_sha256 is not None
                    )
                )
                or (
                    args.host_verify_signed_provider_head
                    and (
                        args.operator_confirmed
                        or args.pinned_provider_head_sha256 is None
                    )
                )
            ):
                raise NativeV10CoreDenied(
                    "external source checkpoint requires exact owner-only isolated export/verify mode"
                )
            # Never store external pins IN an old v9/rollback
            # or new Core backup; avoid pretending to have independent
            # evidence after full rollback of both the DB and its
            # alleged witness.
            witness_path=args.provider_head_checkpoint_file.resolve(strict=False)
            for protected in (
                args.broker_db.parent,args.stage,args.backup,
                args.rollback_rehearsal,
            ):
                if protected is not None:
                    scope=protected.resolve(strict=False)
                    if witness_path==scope or scope in witness_path.parents:
                        raise NativeV10CoreDenied(
                            "external signed source head cannot live in old v9 or new Core private snapshots"
                        )
            if args.host_verify_signed_provider_head:
                _read_signed_provider_checkpoint(
                    args.provider_head_checkpoint_file,
                    expected_uid=args.runtime_uid,
                    pinned_sha256=args.pinned_provider_head_sha256,
                )
        elif args.host_import_signed_provider_batch:
            if (
                not args.upgrade
                or not args.operator_mail_metadata
                or not args.operator_confirmed
                or args.operator_imap_exact_host is not None
                or args.private_signed_provider_batch_file is None
                or args.private_provider_signer_key_file is None
                or args.expected_signed_feed_sequence is None
                or args.expected_suppression_generation is None
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.private_provider_export_file is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
            ):
                raise NativeV10CoreDenied(
                    "signed adapter source requires trusted host owner, pinned public key, immutable batch and both CAS"
                )
            protected_paths=(
                args.broker_db.parent,args.stage,args.backup,
                args.rollback_rehearsal,
            )
            for source_path in (
                args.private_signed_provider_batch_file,
                args.private_provider_signer_key_file,
            ):
                original_path=source_path.resolve(strict=True)
                for protected in protected_paths:
                    if protected is not None:
                        directory=protected.resolve(strict=False)
                        if (
                            original_path==directory
                            or directory in original_path.parents
                        ):
                            raise NativeV10CoreDenied(
                                "signed source and public key must remain OUTSIDE saved old v9 and new Core private state"
                            )
            if (
                (args.provider_head_checkpoint_file is None)!=(args.pinned_provider_head_sha256 is None)
            ):
                raise NativeV10CoreDenied(
                    "external head file and independently retained SHA required together"
                )
            prior_signed_head=None
            if args.provider_head_checkpoint_file is not None:
                witness_path=args.provider_head_checkpoint_file.resolve(strict=False)
                for protected in (
                    args.broker_db.parent,args.stage,args.backup,
                    args.rollback_rehearsal,
                ):
                    if protected is not None:
                        scope=protected.resolve(strict=False)
                        if witness_path==scope or scope in witness_path.parents:
                            raise NativeV10CoreDenied(
                                "signed source head must live outside old v9/new Core backup"
                            )
                prior_signed_head=_read_signed_provider_checkpoint(
                    args.provider_head_checkpoint_file,
                    expected_uid=args.runtime_uid,
                    pinned_sha256=args.pinned_provider_head_sha256,
                )
            signed_batch=load_signed_provider_batch(
                source_file=args.private_signed_provider_batch_file,
                public_key_file=args.private_provider_signer_key_file,
                expected_uid=args.runtime_uid,
                actor_id=args.principal,project_id=args.tenant,
            )
        elif args.host_import_provider_optouts:
            if (
                not args.upgrade
                or not args.operator_mail_metadata
                or not args.operator_confirmed
                or args.operator_imap_exact_host is not None
                or args.private_provider_export_file is None
                or args.expected_suppression_generation is None
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
            ):
                raise NativeV10CoreDenied(
                    "external export suppression requires explicit trusted local original owner, private file and CAS"
                )
            import_path=args.private_provider_export_file.resolve(strict=True)
            for path in (
                args.broker_db.parent,args.stage,args.backup,
                args.rollback_rehearsal,
            ):
                if path is not None:
                    protected=path.resolve(strict=False)
                    if import_path==protected or protected in import_path.parents:
                        raise NativeV10CoreDenied(
                            "plaintext provider export must remain outside original backup and private Core snapshot"
                        )
            provider_claim=load_private_provider_export(
                args.private_provider_export_file,
                expected_uid=args.runtime_uid,
                actor_id=args.principal,project_id=args.tenant,
            )
        elif args.host_audit_legacy_suppressions or args.host_import_legacy_suppressions:
            if (
                not args.operator_mail_metadata
                or args.operator_imap_exact_host is not None
                or not isinstance(args.legacy_suppressions_account_id,str)
                or not args.legacy_suppressions_account_id
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
                or (
                    args.host_audit_legacy_suppressions
                    and (
                        args.operator_confirmed
                        or args.expected_suppression_generation is not None
                    )
                )
                or (
                    args.host_import_legacy_suppressions
                    and (
                        not args.operator_confirmed
                        or args.expected_suppression_generation is None
                    )
                )
            ):
                raise NativeV10CoreDenied(
                    "original-v9 history requires exact host operator mode and account mapping"
                )
        elif args.host_audit_legacy_contacts or args.host_archive_legacy_contacts:
            if (
                not args.operator_mail_metadata
                or args.operator_imap_exact_host is not None
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.expected_suppression_generation is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
                or (
                    args.host_audit_legacy_contacts
                    and (
                        args.operator_confirmed
                        or args.expected_contact_generation is not None
                    )
                )
                or (
                    args.host_archive_legacy_contacts
                    and (
                        not args.operator_confirmed
                        or args.expected_contact_generation is None
                    )
                )
            ):
                raise NativeV10CoreDenied(
                    "original-v9 ContactBook audit/archive requires exact trusted local operator"
                )
        elif (
            args.host_audit_legacy_suppression_pages
            or args.host_archive_legacy_suppression_pages
        ):
            if (
                not args.operator_mail_metadata
                or args.operator_imap_exact_host is not None
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.expected_suppression_generation is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
                or (
                    args.host_audit_legacy_suppression_pages
                    and (
                        args.operator_confirmed
                        or args.expected_history_generation is not None
                    )
                )
                or (
                    args.host_archive_legacy_suppression_pages
                    and (
                        not args.operator_confirmed
                        or args.expected_history_generation is None
                    )
                )
            ):
                raise NativeV10CoreDenied(
                    "global source pages require host operator, exact CAS and no IMAP/MCP"
                )
        elif args.host_audit_all_sender_suppression_coverage:
            if (
                not args.upgrade
                or not args.operator_mail_metadata
                or args.operator_imap_exact_host is not None
                or args.operator_confirmed
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.expected_suppression_generation is not None
                or args.legacy_suppressions_account_id is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
                or args.legacy_history_source_sha256 is not None
                or args.expected_history_binding_generation is not None
            ):
                raise NativeV10CoreDenied(
                    "all-sender original v9 coverage inventory is read-only host upgrade mode"
                )
        elif args.host_bind_legacy_suppression_source:
            if (
                not args.operator_mail_metadata
                or not args.operator_confirmed
                or args.operator_imap_exact_host is not None
                or not isinstance(args.legacy_suppressions_account_id,str)
                or not args.legacy_suppressions_account_id
                or not isinstance(args.legacy_history_source_sha256,str)
                or not re.fullmatch(
                    r"[a-f0-9]{64}",args.legacy_history_source_sha256,
                )
                or args.expected_history_binding_generation is None
                or args.private_policy_file is not None
                or args.expected_policy_generation is not None
                or args.private_optouts_file is not None
                or args.expected_suppression_generation is not None
                or args.expected_contact_generation is not None
                or args.expected_history_generation is not None
            ):
                raise NativeV10CoreDenied(
                    "verified original historical sender binding requires exact host source and CAS"
                )
        elif (
            args.private_policy_file is not None
            or args.expected_policy_generation is not None
            or args.private_optouts_file is not None
            or args.expected_suppression_generation is not None
            or args.legacy_suppressions_account_id is not None
            or args.expected_contact_generation is not None
            or args.expected_history_generation is not None
            or args.legacy_history_source_sha256 is not None
            or args.expected_history_binding_generation is not None
            or args.operator_confirmed
        ):
            raise NativeV10CoreDenied(
                "private host policy arguments unavailable to SDK MCP process"
            )
        boot=NativeV10Core(settings=NativeV10CoreSettings(
            mode="fresh" if args.fresh else "upgrade",
            staged=args.stage,candidate_environment=args.candidate_env,
            broker_db=args.broker_db,runtime_uid=args.runtime_uid,
            tenant_id=args.tenant,principal_id=args.principal,
            original_backup=args.backup,
            original_environment=args.old_private_env,
            rollback_rehearsal=args.rollback_rehearsal,
            pinned_manifest_sha256=args.manifest_sha256,
            operator_mail_metadata_allowed=args.operator_mail_metadata,
            operator_imap_exact_host=args.operator_imap_exact_host,
            mcp_tool_exposure="compact" if args.compact_tools else "full",
        ))
        if args.verify_only:
            print(json.dumps(boot.status(),sort_keys=True))
            return 0
        if args.host_import_recipient_policy:
            if boot.recipient_policy is None:
                raise NativeV10CoreDenied(
                    "no private Core policy owner admission possible"
                )
            result=boot.recipient_policy.replace_by_host(
                **host_policy,
                expected_generation=args.expected_policy_generation,
                authorized_operator=args.principal,
                operator_confirmed=True,
            )
            # Only count/revision; never print rule strings, ciphertext,
            # account credentials or the private source JSON.
            print(json.dumps(result,sort_keys=True))
            return 0
        if (
            args.host_export_signed_provider_head
            or args.host_verify_signed_provider_head
        ):
            if boot.signed_provider_ledger is None:
                raise NativeV10CoreDenied(
                    "full signed source ledger unavailable for external checkpoint"
                )
            if args.host_export_signed_provider_head:
                result=_export_signed_provider_checkpoint(
                    boot.signed_provider_ledger,
                    destination=args.provider_head_checkpoint_file,
                    expected_uid=args.runtime_uid,
                    authorized_operator=args.principal,
                    operator_confirmed=True,
                )
            else:
                result=_verify_signed_provider_checkpoint(
                    boot.signed_provider_ledger,
                    file=args.provider_head_checkpoint_file,
                    pinned_sha256=args.pinned_provider_head_sha256,
                    expected_uid=args.runtime_uid,
                )
            # Only counts / external manifest digest. Never leak
            # account, provider, feed IDs, raw cursor or event addresses.
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_import_signed_provider_batch:
            if boot.signed_provider_ledger is None:
                raise NativeV10CoreDenied(
                    "signed adapter ledger unavailable under trusted original host"
                )
            result=boot.signed_provider_ledger.append_by_host(
                verified=signed_batch,
                expected_feed_sequence=args.expected_signed_feed_sequence,
                expected_suppression_generation=args.expected_suppression_generation,
                authorized_operator=args.principal,operator_confirmed=True,
                external_witness_doc=prior_signed_head,
            )
            # Counts-only, never print the signed source's original
            # recipient, sender, event, provider IDs or cursor text.
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_import_provider_optouts:
            if boot.suppression_registry is None:
                raise NativeV10CoreDenied(
                    "original Core operator-private provider suppression register unavailable"
                )
            result=boot.suppression_registry.append_provider_export_by_host(
                **provider_claim,
                expected_generation=args.expected_suppression_generation,
                authorized_operator=args.principal,operator_confirmed=True,
            )
            # Counts-only, never print provider event IDs, recipients,
            # email content, private filenames or claimed auth tokens.
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_import_local_optouts:
            if boot.suppression_registry is None:
                raise NativeV10CoreDenied(
                    "no private Core opt-out owner admission possible"
                )
            result=boot.suppression_registry.append_by_host(
                **host_optouts,
                expected_generation=args.expected_suppression_generation,
                authorized_operator=args.principal,
                operator_confirmed=True,
            )
            # Counts and monotonic generation only. No addresses, blind
            # copies, event reference, credentials or plaintext JSON.
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_audit_legacy_suppressions or args.host_import_legacy_suppressions:
            if boot.suppression_registry is None:
                raise NativeV10CoreDenied(
                    "original v9 global suppression source requires trusted host owner"
                )
            historical=NativeV10LegacySuppressionImport(
                reader=boot.migrated,
                registry=boot.suppression_registry,
                caller=boot._caller,
            )
            if args.host_audit_legacy_suppressions:
                result=historical.audit(
                    account_id=args.legacy_suppressions_account_id,
                )
            else:
                result=historical.import_by_host(
                    account_id=args.legacy_suppressions_account_id,
                    expected_generation=args.expected_suppression_generation,
                    authorized_operator=args.principal,operator_confirmed=True,
                )
            # Original global recipient rows and evidence are never
            # emitted to stdout, MCP, logs or plaintext private files.
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_audit_legacy_contacts or args.host_archive_legacy_contacts:
            if boot.original_contacts is None:
                raise NativeV10CoreDenied(
                    "original global ContactBook requires explicit host mail operator"
                )
            if args.host_audit_legacy_contacts:
                result=boot.original_contacts.audit()
            else:
                result=boot.original_contacts.archive_by_host(
                    expected_generation=args.expected_contact_generation,
                    authorized_operator=args.principal,
                    operator_confirmed=True,
                )
            print(json.dumps(result,sort_keys=True))
            return 0
        if (
            args.host_audit_legacy_suppression_pages
            or args.host_archive_legacy_suppression_pages
        ):
            if boot.original_history_pages is None:
                raise NativeV10CoreDenied(
                    "original global history requires trusted local owner"
                )
            if args.host_audit_legacy_suppression_pages:
                result=boot.original_history_pages.audit()
            else:
                result=boot.original_history_pages.archive_by_host(
                    expected_generation=args.expected_history_generation,
                    authorized_operator=args.principal,
                    operator_confirmed=True,
                )
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_audit_all_sender_suppression_coverage:
            if boot.original_sender_coverage is None:
                raise NativeV10CoreDenied(
                    "all-account historical source coverage requires trusted original operator"
                )
            result=boot.original_sender_coverage.audit_by_host()
            # Strictly counts, verified staged source SHA and boolean
            # limitations; no original sender IDs or addresses, secrets,
            # historic recipients, tracking IDs or link tokens.
            print(json.dumps(result,sort_keys=True))
            return 0
        if args.host_bind_legacy_suppression_source:
            if boot.original_history_pages is None:
                raise NativeV10CoreDenied(
                    "original-v9 history sender guard requires exact local owner"
                )
            result=boot.original_history_pages.bind_for_sender_by_host(
                account_id=args.legacy_suppressions_account_id,
                source_sha256=args.legacy_history_source_sha256,
                expected_generation=args.expected_history_binding_generation,
                authorized_operator=args.principal,
                operator_confirmed=True,
            )
            # Counts-only result; no source rows, addresses or Bcc list.
            print(json.dumps(result,sort_keys=True))
            return 0
        # stdio is a local trusted IPC. There is deliberately NO 0.0.0.0
        # HTTP listener, bearer shortcut, WebGUI, SMTP or Docker socket.
        boot.build_mcp().run(transport="stdio")
        return 0
    except Exception as exc:
        # No file paths or passwords are logged; avoid stdout because it
        # carries MCP JSON-RPC messages for the stdio transport.
        print(json.dumps({
            "ok":False,
            "error_type":type(exc).__name__,
            "detail":"v10 Core origin/security startup denied",
            "live_cutover_authorized":False,
        }),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())


__all__=[
    "NativeV10Core","NativeV10CoreSettings","NativeV10CoreDenied","main",
]

"""True FIRST INSTALL: source-free signed JWT/FastMCP three-domain Core.

Never mounts, creates, reads or fabricates a v9 source. Reuses ORIGINAL
first-party FileStore, KnowledgeStore, SchedulerEngine and the SAME signed
Core ASGI, JWT session broker, strict MCP argument guard and progressive
metadata attachment as the original-migration Core.

PREPRODUCTION-only: fresh original 9-service offline install + signed
developer OCI archive verified BEFORE any private database creation.
This is the FIRST source-free native live Core; compiled Rust Runner,
independent signed clean HEAD, automatic mail, plugin execution, released
OCI launcher and production operator cutover are NOT YET attached.
"""
from __future__ import annotations

from contextlib import contextmanager,closing
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import hmac
import fcntl
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any,Callable

from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from postmaster.file_store import FileStore
from postmaster.knowledge_store import KnowledgeStore
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.structured_data_v980 import StructuredDataService
from postmaster.core_mcp_structured_data_v10 import (
    PrivateStructuredData,attach_native_structured_data_catalog,READ,
)
from postmaster.core_mcp_file_dispatch_v10 import CORE_FILE_TOOL_NAME
from v10_original_structured_data_backup import _schema as _native_structured_schema
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge,CoreRequestIdentity
from postmaster.plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway
from postmaster.plugin_tool_catalog_v10 import ToolCatalog
from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)
from v10_offline_transactional_candidate_controller import _verify_workspace
from v10_fresh_native_atomic_event_journal import FreshNativeAtomicEventJournal
from v10_fresh_native_mail_analytics import (
    FreshNativeMailAnalytics,
    assemble_fresh_first_party_mail_analytics_by_host,
)
from v10_fresh_dormant_mail_account_owner_web import (
    install_fresh_original_owner_account_web_by_host,
)
from v10_fresh_owner_accounts_mcp import (
    install_fresh_native_mail_accounts_mcp_by_host,
)
from v10_fresh_generation_witness import (
    FreshCleanHostHead,
    verify_fresh_clean_host_head_before_any_sql_by_host,
)
from v10_original_three_domain_signed_core_runtime import (
    _PrivateSignedThreeDomainIngress,
    _bind_authenticated_multi_domain_tools,
)

_NAME="fresh-first-party-native-core"
_REJECTED_ENV=(
    "SMTP_HOST","IMAP_HOST","MAIL_EMAIL","MAIL_PASSWORD",
    "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
    "MAIL_ACCOUNTS_DB_PATH","MAIL_ACCOUNTS_KEY_PATH",
    "EMAIL_ANALYTICS_DB_PATH","EMAIL_ANALYTICS_KEY_PATH",
    "PUBLIC_EMAIL_BASE_URL","MAILBOX_CACHE_DB_PATH",
    "POSTMASTER_MCP_PENDING_APPROVAL_DB_PATH","POSTMASTER_STRUCTURED_DATA_DB",
)
_MANDATORY_PRIVATE=(
    "files.db","knowledge.db","scheduler.db",
    "mail_accounts.db","email_analytics.db","mailbox_cache.db",
    "contacts.db","tracking_approvals.db","structured-data.db",
)
_MANDATORY_PRIVATE_KEYS=("mail_accounts.key","email_analytics.key")
# The current signed scope is a whole legacy-compatible namespace, not
# the final shared-table policy. Destructive, migration, import and memory
# linkage effects remain unavailable until the real consent policy lands.
_STRUCTURED_FRESH_OPS=READ|frozenset({"db_create_table","db_alter_table",
    "db_insert","db_upsert","db_update","db_create_index","db_create_view","db_set_override"})


class V10FirstFreshNativeCoreDenied(PermissionError):
    """Fixed refusal; no paths, accounts, JWT, message or archive bytes."""


def _deny()->None:
    raise V10FirstFreshNativeCoreDenied(
        "original first-install v10 signed Core admission denied"
    )


def _owner_dir(path:Path)->None:
    try:
        s=path.lstat()
        if (
            path.is_symlink() or not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o700
            or path.resolve(strict=True)!=path
        ):
            _deny()
    except (OSError,ValueError):
        _deny()


def _owner_db(path:Path)->None:
    try:
        s=path.lstat()
        if (
            path.is_symlink() or not stat.S_ISREG(s.st_mode)
            or s.st_uid!=os.geteuid() or s.st_nlink!=1
            or stat.S_IMODE(s.st_mode)!=0o600
            or not 512<=s.st_size<=512*1024*1024
        ):
            _deny()
    except (OSError,ValueError):
        _deny()


class _FreshKnowledge(KnowledgeStore):
    """Native KnowledgeStore writes permitted only in signed Core context."""

    def __init__(self,db_path:str,*,event_host_key:bytes):
        self._v10_signed_context=ContextVar(
            "fresh_core_signed_knowledge_context",default=None,
        )
        self._v10_owner_pid=os.getpid()
        super().__init__(db_path=db_path)
        self.event_journal=FreshNativeAtomicEventJournal(
            store=self,domain="knowledge",host_key=event_host_key,
            expected_db=Path(db_path),
        )

    @contextmanager
    def _v10_signed_event_guard(self,identity:CoreRequestIdentity,scope:tuple[str,str]):
        if (
            not isinstance(identity,CoreRequestIdentity)
            or type(scope) is not tuple or len(scope)!=2
            or scope!=(identity.caller.principal_id,identity.caller.tenant_id)
            or self._v10_signed_context.get() is not None
            or os.getpid()!=self._v10_owner_pid
        ):
            _deny()
        token=self._v10_signed_context.set((identity,scope))
        try:
            yield
        finally:
            self._v10_signed_context.reset(token)

    def _writer_scope(self)->tuple[str,str]:
        current=self._v10_signed_context.get()
        if current is None or os.getpid()!=self._v10_owner_pid:
            _deny()
        return current[1]

    def _audit(self,conn:sqlite3.Connection,*,item_id:str|None,
               owner_id:str|None,project_id:str|None,
               action:str,actor:str,details:dict|None=None)->None:
        current=self._v10_signed_context.get()
        if (
            current is None or actor!="signed-core-mcp"
            or item_id is None or action not in ("create","update","delete")
            or (owner_id,project_id)!=current[1]
        ):
            _deny()
        # Original KnowledgeStore records the source audit row inside its
        # own transaction. Append the HMAC before that SAME WAL COMMIT:
        # failure atomically rolls back source, FTS5, revision and event.
        super()._audit(
            conn,item_id=item_id,owner_id=owner_id,
            project_id=project_id,action=action,actor=actor,details=details,
        )
        source_id=conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        self.event_journal.append_under_first_party_sql_transaction(
            db=conn,identity=current[0],scope=current[1],
            original_row_id=source_id,
            event_name="knowledge."+action,resource_id=item_id,
        )

    def create_item(self,**kwargs):
        if (kwargs.get("owner_id"),kwargs.get("project_id"))!=self._writer_scope():
            _deny()
        return super().create_item(**kwargs)

    def update_item(self,item_id:str,**kwargs):
        scope=self._writer_scope()
        old=self.get_item(item_id)
        if (
            (old["owner_id"],old["project_id"])!=scope
            or kwargs.get("owner_id") not in (None,scope[0])
            or kwargs.get("project_id") not in (None,scope[1])
        ):
            _deny()
        return super().update_item(item_id,**kwargs)

    def delete_item(self,item_id:str,**kwargs):
        scope=self._writer_scope()
        old=self.get_item(item_id)
        if (old["owner_id"],old["project_id"])!=scope:
            _deny()
        return super().delete_item(item_id,**kwargs)


class _FreshScheduler(SchedulerEngine):
    """True empty SchedulerEngine; no seed, provider, worker or mail."""

    def __init__(self,settings:SchedulerSettings,*,event_host_key:bytes):
        self._v10_signed_context=ContextVar(
            "fresh_core_signed_scheduler_context",default=None,
        )
        self._v10_owner_pid=os.getpid()
        super().__init__(settings,mail_client=None)
        self.event_journal=FreshNativeAtomicEventJournal(
            store=self,domain="scheduler",host_key=event_host_key,
            expected_db=Path(settings.db_path),
        )

    def _seed_defaults(self)->None:
        # A first-install has NO imported v9 accounts/default owner. Owners
        # are created ONLY on first authenticated Core JWT project write.
        return None

    @contextmanager
    def _v10_signed_event_guard(self,identity:CoreRequestIdentity,scope:tuple[str,str]):
        if (
            not isinstance(identity,CoreRequestIdentity)
            or type(scope) is not tuple or len(scope)!=2
            or scope!=(identity.caller.principal_id,identity.caller.tenant_id)
            or self._v10_signed_context.get() is not None
            or os.getpid()!=self._v10_owner_pid
        ):
            _deny()
        token=self._v10_signed_context.set((identity,scope))
        try:
            yield
        finally:
            self._v10_signed_context.reset(token)

    def _writer_scope(self)->tuple[str,str]:
        current=self._v10_signed_context.get()
        if current is None or os.getpid()!=self._v10_owner_pid:
            _deny()
        return current[1]

    def create_project(self,*,owner_id:str,project_id:str,name:str,description:str=""):
        if (owner_id,project_id)!=self._writer_scope():
            _deny()
        # The real native owner is initialized after successful JWT
        # authentication, never from a guest-supplied owner or project.
        with self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO owners(id,display_name,created_at) "
                "VALUES(?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                (owner_id,"Signed v10 Core identity"),
            )
        return super().create_project(
            owner_id=owner_id,project_id=project_id,
            name=name,description=description,
        )

    def create_job(self,**kwargs):
        if (
            (kwargs.get("owner_id"),kwargs.get("project_id"))!=self._writer_scope()
            or kwargs.get("action_type")!="reminder"
            or kwargs.get("approval_mode")!="manual_only"
            or kwargs.get("schedule_type")!="once"
            or kwargs.get("execution_profile_id") is not None
            or kwargs.get("payload")!={}
            or self.mail_client is not None
        ):
            _deny()
        return super().create_job(**kwargs)

    def _record(self,conn:sqlite3.Connection,job_id:str,event_type:str,result)->None:
        if (
            self._v10_signed_context.get() is None
            or event_type!="created"
            or self.mail_client is not None
        ):
            _deny()
        super()._record(conn,job_id,event_type,result)
        current=self._v10_signed_context.get()
        source_id=conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        self.event_journal.append_under_first_party_sql_transaction(
            db=conn,identity=current[0],scope=current[1],
            original_row_id=source_id,
            event_name="scheduler.reminder.created",resource_id=job_id,
        )

    def start(self)->None:
        _deny()

    def _worker(self)->None:
        _deny()


@dataclass
class _KnowledgeDomain:
    knowledge:_FreshKnowledge
    event_journal:FreshNativeAtomicEventJournal


@dataclass
class _SchedulerDomain:
    scheduler:_FreshScheduler
    event_journal:FreshNativeAtomicEventJournal


@dataclass
class _FileDomain:
    store:FileStore


@dataclass
class FreshFirstPartyCore:
    """ONE real initial FileStore/Knowledge/Scheduler with signed MCP SDK."""

    files:_FileDomain
    knowledge:_KnowledgeDomain
    projects:_SchedulerDomain
    mail_native:FreshNativeMailAnalytics
    structured_data:PrivateStructuredData
    signed_gateway:CoreSignedWitAccessGateway
    access_bridge:CoreAccessSessionBridge
    original_app:Any
    app:Any
    private_root:Path
    owner_pid:int
    lock_fd:int
    root_identity:tuple[int,int]
    witness_root:Path
    witness_host_key:bytes
    recovered_head:FreshCleanHostHead|None
    source_commit:str
    signed_archive_sha256:str
    # Saved process mask belongs to this single nonroot, kernel-locked
    # preproduction Core host. Keep it restrictive until the final SQLite,
    # WAL/SHM and StoredFile writes have drained and HEAD is sealed.
    previous_process_umask:int|None=None
    catalog:ToolCatalog|None=None
    mailbox:None=None
    mailbox_approval:None=None
    _closed:bool=False

    def _active(self)->None:
        if self._closed or self.owner_pid!=os.getpid() or self.lock_fd<0:
            _deny()
        try:
            s=os.fstat(self.lock_fd)
            t=self.private_root.lstat()
            if (
                (s.st_dev,s.st_ino)!=self.root_identity
                or (t.st_dev,t.st_ino)!=self.root_identity
            ):
                _deny()
            _owner_dir(self.private_root)
            _owner_dir(self.private_root/"files")
            _owner_dir(self.private_root/"files"/"blobs")
            for name in _MANDATORY_PRIVATE:
                _owner_db(self.private_root/name)
            if (
                not isinstance(self.mail_native,FreshNativeMailAnalytics)
                or self.mail_native.private_root!=self.private_root
                or self.mail_native.owner_pid!=self.owner_pid
                or self.mail_native.production_ready is not False
                or self.mail_native.smtp_imap_transport_allowed is not False
                or self.mail_native.public_tracking_allowed is not False
            ):
                _deny()
            if (
                self.original_app.state.v10_core_files._store is not self.files.store
                or self.signed_gateway._files._store is not self.files.store
                or self.signed_gateway._bridge is not self.access_bridge
                or self.app is None or self.app._owner is not self
                or self.app._app is not self.original_app
                or self.app._fresh_mail_account_enabled is not True
                or self.app._native_event_enabled is not True
                or self.app._native_structured_data_enabled is not True
                or type(self.structured_data) is not PrivateStructuredData
                or self.structured_data.path!=self.private_root/"structured-data.db"
                or self.projects.scheduler.mail_client is not None
            ):
                _deny()
        except BaseException:
            _deny()

    def structured_data_audit_by_host(self)->dict[str,Any]:
        self._active()
        try:
            if self.structured_data._pin()!=self.structured_data._inode:_deny()
            with closing(sqlite3.connect(self.structured_data.path.as_uri()+"?mode=ro",uri=True)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN")
                return _native_structured_schema(db)
        except BaseException:
            _deny()

    def recheck_by_host(self)->dict[str,Any]:
        self._active()
        try:
            with self.knowledge.knowledge._conn(read_only=True) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
            with self.projects.scheduler._connect(read_only=True) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
            with self.files.store._conn(read_only=True) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
            structured=self.structured_data_audit_by_host()
            mail=self.mail_native.audit_empty_source_free_by_host()
            if (
                mail["actual_first_party_encrypted_MailAccountStore_bound"] is not True
                or mail["actual_first_party_EmailAnalyticsStore_bound"] is not True
                or mail["real_IMAP_SMTP_provider_or_public_tracking_started"] is not False
                or mail["original_first_party_eight_native_store_schemas_bound"] is not True
                or mail[
                    "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite"
                ] is not True
                or mail["native_legacy_SMTP_retry_or_transport_authorized"] is not False
                or any(mail[key]!=0 for key in (
                    "native_delivery_reliability_attempts",
                    "native_recipient_suppressions",
                    "native_bounce_and_conversation_events",
                ))
                or mail["actual_first_party_MailboxCacheStore_bound"] is not True
                or mail["actual_first_party_ContactBook_bound"] is not True
                or mail["actual_first_party_TrackingApprovalStore_bound"] is not True
                or any(mail[k]!=0 for k in (
                    "native_email_cached_mailboxes",
                    "native_email_cached_messages",
                    "native_contacts",
                    "native_tracking_approvals",
                ))
            ):
                _deny()
            if (
                self.catalog is not None and (
                    not isinstance(self.catalog,ToolCatalog)
                    or not self.catalog.multi_tenant
                )
            ):
                _deny()
        except BaseException:
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.first-source-free-fresh-native-core.v1",
            "installed_v9_source_required":False,
            "fresh_original_offline_install_and_signed_archive_verified":True,
            "original_first_party_FileStore_Knowledge_Scheduler_bound":True,
            "original_first_party_MailAccountStore_EmailAnalyticsStore_bound":True,
            "original_first_party_eight_native_store_schemas_bound":True,
            "original_first_party_nine_native_databases_bound":True,
            "fresh_native_structured_data_tables":structured["native_tables"],
            "fresh_native_structured_data_rows":structured["native_rows"],
            "fresh_native_structured_data_catalog_operations":len(_STRUCTURED_FRESH_OPS),
            "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite":True,
            "fresh_native_SMTP_attempts_suppression_and_DSN_events":0,
            "fresh_native_reliability_send_retry_egress_enabled":False,
            "fresh_native_mailbox_cache_messages":0,
            "fresh_native_contacts":0,
            "fresh_native_tracking_approvals":0,
            "fresh_encrypted_mail_accounts":mail["native_email_accounts"],
            "fresh_signed_dormant_owner_accounts_HMAC_bound":True,
            "fresh_owner_account_web_enrollment_no_provider_enabled":True,
            "fresh_native_signed_tenant_scoped_MCP_mail_metadata":True,
            "fresh_native_signed_first_party_Knowledge_Scheduler_event_inventory":True,
            "fresh_tracking_campaigns_or_events":0,
            "native_email_account_owner_provisioning_enabled":False,
            "real_signed_JWT_ASGI_FastMCP_access_enabled":True,
            "original_v9_data_and_code_mounted":False,
            "legacy_scheduler_owner_seeded":False,
            "legacy_SMTP_IMAP_or_mail_worker_enabled":False,
            "plugin_guest_invoke_or_install_enabled":False,
            "fresh_native_knowledge_signed_atomic_event_count":
                self.knowledge.event_journal.audit_all()[
                    "original_first_party_atomic_signed_event_count"
                ],
            "fresh_native_scheduler_signed_atomic_event_count":
                self.projects.event_journal.audit_all()[
                    "actual_signed_manual_only_job_events"
                ],
            "native_Knowledge_Scheduler_same_SQLite_WAL_HMAC":True,
            "generic_WIT_event_subscriptions_still_required":True,
            "real_Rust_Runner_attached_to_fresh_Core":False,
            "fresh_independent_HMAC_generation_head_enforced":True,
            "fresh_signed_prior_clean_generation":(
                self.recovered_head.generation if self.recovered_head else 0
            ),
            "fresh_external_head_anchor_was_supplied_on_recovery":(
                self.recovered_head is not None
            ),
            "production_monotonic_anchor_provider_not_yet_integrated":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    def recheck_thread_safe_by_host(self)->None:
        self.recheck_by_host()

    def effective_scope_by_host(self,identity:CoreRequestIdentity)->tuple[str,str]:
        self._active()
        if (
            not isinstance(identity,CoreRequestIdentity)
            or not identity.host_session_id
            or not identity.caller.principal_id
            or not identity.caller.tenant_id
            or identity.caller.principal_id.startswith("plugin:")
            or len(identity.caller.principal_id)>64
            or len(identity.caller.tenant_id)>64
        ):
            _deny()
        return identity.caller.principal_id,identity.caller.tenant_id

    def close(self)->None:
        if self._closed:
            return
        if os.getpid()!=self.owner_pid:
            _deny()
        self._closed=True
        if self.lock_fd>=0:
            os.close(self.lock_fd)
            self.lock_fd=-1
        if self.previous_process_umask is not None:
            os.umask(self.previous_process_umask)
            self.previous_process_umask=None


def assemble_original_v10_first_fresh_signed_core_by_host(
    *,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    expected_source_commit:str,
    settings:SystemSettingsV10,
    access_bridge:CoreAccessSessionBridge,
    original_signed_gateway_factory:Callable[[FileStore],CoreSignedWitAccessGateway],
    public_host:str,
    approved_plugin_catalog_by_host:ToolCatalog|None=None,
    fresh_witness_host_key:bytes|None=None,
    fresh_knowledge_event_host_key:bytes|None=None,
    fresh_scheduler_event_host_key:bytes|None=None,
    externally_pinned_fresh_head_sha256:str|None=None,
    expected_prior_clean_fresh_generation:int|None=None,
    explicit_development_opt_in:bool=False,
)->FreshFirstPartyCore:
    """First native v10 Core for zero-v9 install. Single private owner lock.

    Reopens actual offline fresh receipt and Ed25519 archive before creating
    any SQLite. Never imports a historical v9 source or auto-creates a mail
    sender, provider identity, legacy user or source-derived privilege.
    """
    fd=-1
    previous_process_umask=None
    try:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
            or any(os.getenv(k) for k in _REJECTED_ENV)
            or not isinstance(preview_parameters,dict)
            or not isinstance(offline_install_parameters,dict)
            or preview_parameters.get("mode")!="fresh"
            or offline_install_parameters.get("mode")!="fresh"
            or not isinstance(settings,SystemSettingsV10)
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not callable(original_signed_gateway_factory)
            or not isinstance(public_host,str)
            or type(fresh_witness_host_key) is not bytes
            or not 32<=len(fresh_witness_host_key)<=128
            or type(fresh_knowledge_event_host_key) is not bytes
            or not 32<=len(fresh_knowledge_event_host_key)<=128
            or type(fresh_scheduler_event_host_key) is not bytes
            or not 32<=len(fresh_scheduler_event_host_key)<=128
            or len({
                fresh_witness_host_key,fresh_knowledge_event_host_key,
                fresh_scheduler_event_host_key,
            })!=3
            or ((externally_pinned_fresh_head_sha256 is None)
                !=(expected_prior_clean_fresh_generation is None))
            or (
                approved_plugin_catalog_by_host is not None and (
                    not isinstance(approved_plugin_catalog_by_host,ToolCatalog)
                    or not approved_plugin_catalog_by_host.multi_tenant
                )
            )
        ):
            _deny()
        signed=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
        )
        if (
            signed.get("install_mode")!="fresh"
            or signed.get("pinned_source_commit")!=expected_source_commit
            or signed.get("fresh_has_zero_phantom_v9_mail") is not True
            or signed.get("original_v9_data_code_rollback_verified") is not False
            or signed.get("original_smtp_core_wal_jobs_held")!=0
            or signed.get("signed_oci_archive_and_compose_verified") is not True
            or signed.get("production_ready") is not False
            or signed.get("live_cutover_authorized") is not False
        ):
            _deny()
        workspace=offline_install_parameters["workspace"]
        job=offline_install_parameters["job_id"]
        workspace=_verify_workspace(workspace)
        if (
            type(job) is not str
            or not 1<=len(job)<=40
            or not all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in job)
            or not job[0].isalpha()
        ):
            _deny()
        root=workspace/(_NAME+"-"+job)
        witness_root=workspace/("candidate-fresh-independent-head-"+job)
        existing=root.exists() or root.is_symlink()
        if existing:
            # NEVER create or open first-party SQLite until this exact
            # generation was HMAC-verified against an independently pinned
            # witness SHA supplied by the trusted HOST, not MCP/HTTP.
            if (
                root.is_symlink()
                or externally_pinned_fresh_head_sha256 is None
                or expected_prior_clean_fresh_generation is None
            ):
                _deny()
            _owner_dir(root)
        else:
            if (
                externally_pinned_fresh_head_sha256 is not None
                or expected_prior_clean_fresh_generation is not None
                or witness_root.exists() or witness_root.is_symlink()
            ):
                _deny()
            root.mkdir(mode=0o700)
        _owner_dir(root)
        fd=os.open(str(root),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        ident=os.fstat(fd)
        # SQLite creates new -wal/-shm files after DB initialization, and
        # StoredFile creates blobs after startup. Merely chmod-ing the three
        # original .db files cannot protect these later writes (CI exposed
        # 0644 sidecars). Hold the process-wide 0077 mask for the ENTIRE
        # single-host lifetime, not just during constructors. This host is
        # strictly nonroot, one-process, kernel-locked and no-provider.
        # Restore the caller mask in close() or on failed construction.
        previous_process_umask=os.umask(0o077)
        recovered=None
        if existing:
            recovered=verify_fresh_clean_host_head_before_any_sql_by_host(
                root=root,witness_root=witness_root,
                host_key=fresh_witness_host_key,
                externally_pinned_head_sha256=
                    externally_pinned_fresh_head_sha256,
                expected_source_commit=expected_source_commit,
                expected_archive_sha256=signed["signed_archive_sha256"],
                expected_generation=expected_prior_clean_fresh_generation,
                verified_exclusive_root_fd=fd,
            )
        # Native v10 standalone first-party services; never synthesize an
        # original v9 DATA source to fool migration-only constructors.
        filestore=FileStore(
            db_path=str(root/"files.db"),root=str(root/"files"),
            settings=settings,
        )
        knowledge=_FreshKnowledge(
            str(root/"knowledge.db"),
            event_host_key=fresh_knowledge_event_host_key,
        )
        scheduler=_FreshScheduler(
            SchedulerSettings(
                db_path=str(root/"scheduler.db"),
                seed_tinkerer_project=False,seed_tinkerer_profile=False,
                allow_automatic_email_jobs=False,
            ),event_host_key=fresh_scheduler_event_host_key,
        )
        mail_native=assemble_fresh_first_party_mail_analytics_by_host(
            private_root=root,exclusive_host_root_fd=fd,
            access_bridge=access_bridge,
            original_mail_owner_hmac_key=hmac.new(
                fresh_witness_host_key,
                b"postmaster.v10.first-party.fresh.account-owner-event.v1",
                hashlib.sha256,
            ).digest(),
            explicit_development_opt_in=True,
        )
        structured_path=root/"structured-data.db"
        if not existing:
            # Source-free first boot creates the actual original native
            # schema. Recovery never repairs or creates this database.
            StructuredDataService(structured_path)
        _owner_db(structured_path)
        host=None
        owner_pid=os.getpid()
        def structured_lease():
            try:
                current=os.fstat(fd)
                current_root=root.lstat()
                return (os.getpid()==owner_pid and
                    (current.st_dev,current.st_ino)==(ident.st_dev,ident.st_ino)
                    and (current_root.st_dev,current_root.st_ino)==(ident.st_dev,ident.st_ino)
                    and (host is None or (not host._closed and host.lock_fd==fd)))
            except OSError:
                return False
        structured_data=PrivateStructuredData(structured_path,lease_by_host=structured_lease,
            explicit_private_development=True)
        for folder in (root/"files",root/"files"/"blobs",
                       root/"files"/"blobs"/".incoming"):
            if folder.exists():
                folder.chmod(0o700)
        for name in _MANDATORY_PRIVATE:
            path=root/name
            path.chmod(0o600)
            _owner_db(path)
        gateway=original_signed_gateway_factory(filestore)
        if (
            not isinstance(gateway,CoreSignedWitAccessGateway)
            or gateway._bridge is not access_bridge
            or gateway._files is None
            or gateway._files._store is not filestore
        ):
            _deny()
        app=create_v10_core_files_app(
            signed_gateway=gateway,access_bridge=access_bridge,
            file_store=filestore,public_host=public_host,
            explicit_development_opt_in=True,
        )
        host=FreshFirstPartyCore(
            files=_FileDomain(filestore),
            knowledge=_KnowledgeDomain(knowledge,knowledge.event_journal),
            projects=_SchedulerDomain(scheduler,scheduler.event_journal),
            mail_native=mail_native,structured_data=structured_data,
            signed_gateway=gateway,access_bridge=access_bridge,
            original_app=app,app=None,private_root=root,
            owner_pid=os.getpid(),lock_fd=fd,
            root_identity=(ident.st_dev,ident.st_ino),
            witness_root=witness_root,witness_host_key=fresh_witness_host_key,
            recovered_head=recovered,source_commit=expected_source_commit,
            signed_archive_sha256=signed["signed_archive_sha256"],
            previous_process_umask=previous_process_umask,
            catalog=approved_plugin_catalog_by_host,
        )
        _bind_authenticated_multi_domain_tools(host)
        host.app=_PrivateSignedThreeDomainIngress(
            app,host,fresh_mail_account_enabled=True,
            native_event_enabled=True,native_structured_data_enabled=True,
        )
        install_fresh_native_mail_accounts_mcp_by_host(host=host)
        def structured_visible(identity,operation):
            if operation not in _STRUCTURED_FRESH_OPS:return False
            owner,project=host.effective_scope_by_host(identity)
            # Do not expose a namespace merely because JWT tenant exists:
            # the already authenticated native project must exist first.
            return any(row.get("id")==project for row in scheduler.list_projects(owner))
        def structured_scope(identity,project_id,operation,request):
            scope=host.effective_scope_by_host(identity)
            if (project_id!=scope[1] or not structured_visible(identity,operation)
                or request["kwargs"].get("memory_id") is not None):
                return None
            return scope
        previous=tuple(t.name for t in app.state.v10_core_mcp._tool_manager.list_tools()
                       if t.name!=CORE_FILE_TOOL_NAME)
        attach_native_structured_data_catalog(app,service=structured_data,
            resolve_scope_by_host=structured_scope,visible_by_host=structured_visible,
            existing_core_tools_by_host=previous,include_existing_native_catalog_by_host=True,
            explicit_development_opt_in=True,workspace_gateway_by_host=gateway)
        install_fresh_original_owner_account_web_by_host(
            host=host,public_host=public_host,
        )
        host.recheck_by_host()
        # Validate signed fresh receipt again AFTER first-party SQLite
        # initialization. The fresh stage remains separate and pristine.
        check=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
        )
        if check!=signed:
            _deny()
        return host
    except BaseException:
        if fd>=0:
            os.close(fd)
        if previous_process_umask is not None:
            os.umask(previous_process_umask)
        # A partially initialized private fresh root is NEVER reused,
        # removed or auto-promoted. It remains quarantined for host review.
        _deny()


__all__=(
    "V10FirstFreshNativeCoreDenied",
    "FreshFirstPartyCore",
    "assemble_original_v10_first_fresh_signed_core_by_host",
)

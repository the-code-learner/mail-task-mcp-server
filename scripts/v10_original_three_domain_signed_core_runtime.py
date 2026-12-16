"""ONE signed Core ASGI/MCP app over THREE genuine original writable domains.

Host-only, nondeployable, networkless preproduction assembler. A SINGLE
source-pinned v9 DATA+CODE, signed offline v10 archive and eight original
SQLite+StoredFile clones backs the real first-party:
* FileStore (+ original authenticated upload/browser/MCP SDK)
* KnowledgeStore/KnowledgeScopeStore (real FTS5/revisions/multi-project)
* SchedulerEngine (original owner/project/reminder task registry; NO workers)

The same nonroot Core process owns BOTH private derivative kernel directory
flocks for the entire ASGI lifespan. The signed JWT session and original
Core broker lock gate every new domain tool, and model inputs NEVER select
an owner, project group, JWT, source path or pre-existing mail job.
Original v9 owner/project mapping is NOT automatic; previously installed
records remain preserved but inaccessible until trusted host maps them.
No SMTP/IMAP/network, plugin runtime, production installer, Portainer or
automatic restart/rollback is enabled by this source candidate.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime,timezone as utc_timezone
from zoneinfo import ZoneInfo
from postmaster.scheduler_engine import VALID_JOB_STATUSES,VALID_SCHEDULE_TYPES
import asyncio
import hashlib
import json
import os
import re
from typing import Any,Callable,Literal,Mapping

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from starlette.applications import Starlette

from postmaster.core_mcp_file_dispatch_v10 import CORE_FILE_TOOL_NAME
from postmaster.file_store import FileStore
from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.plugin_tool_catalog_v10 import (
    ToolCatalog,CatalogError,CatalogDenied,
)
from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,AccessAuthenticationDenied,
)
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from v10_original_first_working_file_runtime import (
    OriginalV10FirstWorkingFileRuntime,
    open_first_working_original_v10_file_service,
)
from v10_original_first_working_knowledge_runtime import (
    OriginalV10FirstWorkingKnowledgeRuntime,
    attach_original_v10_private_working_knowledge,
)
from v10_original_first_working_scheduler_registry import (
    OriginalV10WorkingSchedulerRegistry,
    attach_original_v10_private_scheduler_registry,
)
from v10_original_mutable_generation_recovery import (
    OriginalV10CleanGeneration,
)
from v10_original_signed_mailbox_read_core import (
    OriginalV10ReadOnlyMailboxCore,
    OriginalV10ApprovedMailboxAccounts,
    attach_original_v10_readonly_mailbox_core,
)
from v10_original_signed_native_event_inventory import (
    read_native_signed_core_events_by_host,NativeSignedEventInventoryDenied,
)
from v10_original_signed_project_owner_adoption import (
    OriginalV10ApprovedOwnerAdoption,
)
from v10_original_stage_sqlite_core_mount import (
    OriginalV10MountedEightSQLiteSource,OriginalV10MountedNineSQLiteSource,
    _identity,
)
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)

_ORIGINAL_KNOWLEDGE_TOOL="v10_core_knowledge"
_ORIGINAL_SCHEDULER_TOOL="v10_core_projects_tasks"
_ORIGINAL_MAILBOX_TOOL="v10_core_mailbox"
_ORIGINAL_PLUGIN_SEARCH_TOOL="v10_core_plugins_search"
_ORIGINAL_PLUGIN_DESCRIBE_TOOL="v10_core_plugins_describe"
_FRESH_MAIL_ACCOUNT_TOOL="v10_core_mail_accounts"
_ORIGINAL_NATIVE_EVENTS_TOOL="v10_core_events"
_ID=re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_MAX_CONTENT=16384


class OriginalV10ThreeDomainCoreDenied(PermissionError):
    """Constant diagnostic, no source path, title, payload, tenant or key."""


def _deny()->None:
    raise OriginalV10ThreeDomainCoreDenied(
        "one-instance signed v10 first-party Core runtime denied"
    )


_STRICT_KNOWLEDGE_FIELDS=frozenset({
    "action","item_id","kind","query","title","content","expected_revision",
    "revision","limit","offset",
})
_STRICT_PLUGIN_SEARCH_FIELDS=frozenset({
    "query","category","plugin_id","limit","cursor",
})
_STRICT_PLUGIN_DESCRIBE_FIELDS=frozenset({"tool_id"})
_STRICT_FRESH_MAIL_ACCOUNT_FIELDS=frozenset({"action","account_id"})
_STRICT_NATIVE_EVENTS_FIELDS=frozenset({"domain","cursor","limit"})
_STRICT_MAILBOX_FIELDS=frozenset({
    "action","mailbox","uid","subject","text","page","unread_only","account_id","folder_role",
})
_STRICT_TASK_FIELDS=frozenset({
    "action","name","title","when_utc","job_id","status","limit","offset",
    "start_utc","end_utc","schedule_type","schedule_value","timezone","count",
})
_STRICT_FILE_FIELDS=frozenset({
    "action","file_id","native_file_id","filename","description",
    "tag","limit","offset","expected_sha256","confirm",
})


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def _check_exact_original_mcp_jsonrpc(
    raw:bytes,*,catalog_enabled:bool=False,
    fresh_mail_account_enabled:bool=False,
    native_event_enabled:bool=False,
    native_structured_data_enabled:bool=False,
    native_progressive_catalog_enabled:bool=False,
)->None:
    """Deny unrecognized agent JSON arguments BEFORE official SDK drops them."""
    try:
        rpc=json.loads(raw,object_pairs_hook=_unique_pairs,
                       parse_constant=lambda value:_deny())
        if (
            type(rpc) is not dict
            or rpc.get("jsonrpc")!="2.0"
            or type(rpc.get("method")) is not str
            or set(rpc)-{"jsonrpc","id","method","params"}
        ):
            _deny()
        method=rpc["method"]
        if method in {"initialize","notifications/initialized",
                      "tools/list","ping"}:
            return
        if (
            method!="tools/call"
            or type(rpc.get("params")) is not dict
            or set(rpc["params"])!={"name","arguments"}
            or type(rpc["params"]["name"]) is not str
            or type(rpc["params"]["arguments"]) is not dict
        ):
            _deny()
        name=rpc["params"]["name"]
        progressive_fields={
            "postmaster_search":({"query","domain","limit","cursor"},set()),
            "postmaster_describe":({"operation_id"},{"operation_id"}),
            "postmaster_execute":({"operation_id","arguments","expected_schema_digest"},
                                  {"operation_id","arguments","expected_schema_digest"}),
            "postmaster_catalog":({"include_schemas"},set()),
        }
        if name in progressive_fields:
            if (native_structured_data_enabled is not True
                and native_progressive_catalog_enabled is not True):_deny()
            args=rpc["params"]["arguments"]
            permitted,required=progressive_fields[name]
            if set(args)-permitted or required-set(args):_deny()
            for key,value in args.items():
                if key=="include_schemas":
                    if type(value) is not bool:_deny()
                elif key=="limit":
                    if type(value) is not int or not 1<=value<=30:_deny()
                elif key=="arguments":
                    if type(value) is not dict:_deny()
                elif key in ("domain","cursor"):
                    if value is not None and type(value) is not str:_deny()
                elif type(value) is not str:
                    _deny()
            # Nested native arguments get the exact registered JSON Schema
            # and current scope/effect checks in the progressive dispatcher.
            return
        allowed={
            CORE_FILE_TOOL_NAME:_STRICT_FILE_FIELDS,
            _ORIGINAL_KNOWLEDGE_TOOL:_STRICT_KNOWLEDGE_FIELDS,
            _ORIGINAL_SCHEDULER_TOOL:_STRICT_TASK_FIELDS,
            _ORIGINAL_MAILBOX_TOOL:_STRICT_MAILBOX_FIELDS,
            _ORIGINAL_PLUGIN_SEARCH_TOOL:_STRICT_PLUGIN_SEARCH_FIELDS,
            _ORIGINAL_PLUGIN_DESCRIBE_TOOL:_STRICT_PLUGIN_DESCRIBE_FIELDS,
            _FRESH_MAIL_ACCOUNT_TOOL:_STRICT_FRESH_MAIL_ACCOUNT_FIELDS,
            _ORIGINAL_NATIVE_EVENTS_TOOL:_STRICT_NATIVE_EVENTS_FIELDS,
        }.get(name)
        if (
            allowed is None
            or set(rpc["params"]["arguments"])-allowed
            or name in {
                _ORIGINAL_PLUGIN_SEARCH_TOOL,_ORIGINAL_PLUGIN_DESCRIBE_TOOL,
            } and not catalog_enabled
            or name==_FRESH_MAIL_ACCOUNT_TOOL
               and not fresh_mail_account_enabled
            or name==_ORIGINAL_NATIVE_EVENTS_TOOL
               and not native_event_enabled
        ):
            _deny()
        if name==_ORIGINAL_NATIVE_EVENTS_TOOL:
            fields=rpc["params"]["arguments"]
            if (
                type(fields.get("domain")) is not str
                or fields["domain"] not in ("knowledge","scheduler")
                or ("cursor" in fields and fields["cursor"] is not None
                    and (
                        type(fields["cursor"]) is not str
                        or re.fullmatch(
                            r"v1\.[1-9][0-9]{0,5}\.[a-f0-9]{64}",
                            fields["cursor"],
                        ) is None
                    ))
                or ("limit" in fields and (
                    type(fields["limit"]) is not int
                    or not 1<=fields["limit"]<=30
                ))
            ):
                _deny()
        if name==_FRESH_MAIL_ACCOUNT_TOOL:
            fields=rpc["params"]["arguments"]
            action=fields.get("action")
            if (
                action not in ("list","inspect")
                or (action=="list" and set(fields)!={"action"})
                or (action=="inspect" and (
                    set(fields)!={"action","account_id"}
                    or type(fields.get("account_id")) is not str
                    or re.fullmatch(
                        r"fresh_[0-9a-f]{32}",fields["account_id"],
                    ) is None
                ))
            ):
                _deny()
        if name in {
            _ORIGINAL_PLUGIN_SEARCH_TOOL,_ORIGINAL_PLUGIN_DESCRIBE_TOOL,
        }:
            if (
                name==_ORIGINAL_PLUGIN_DESCRIBE_TOOL
                and "tool_id" not in rpc["params"]["arguments"]
            ):
                _deny()
        elif name!=_ORIGINAL_NATIVE_EVENTS_TOOL and (
            "action" not in rpc["params"]["arguments"]
        ):
            _deny()
    except Exception:
        _deny()


class _PrivateSignedThreeDomainIngress:
    """Fail-closed host fence BEFORE original JWT/browser/MCP ASGI handlers."""

    def __init__(
        self,original:Starlette,owner:"OriginalV10ThreeDomainCore",
        *,fresh_mail_account_enabled:bool=False,
        native_event_enabled:bool=False,
        native_structured_data_enabled:bool=False,
        native_progressive_catalog_enabled:bool=False,
    ):
        self._app=original
        self._owner=owner
        self._fresh_mail_account_enabled=fresh_mail_account_enabled
        self._native_event_enabled=native_event_enabled
        self._native_structured_data_enabled=native_structured_data_enabled
        self._native_progressive_catalog_enabled=native_progressive_catalog_enabled
        self.router=original.router

    async def __call__(self,scope,receive,send):
        if scope.get("type")=="lifespan":
            await self._app(scope,receive,send)
            return
        try:
            # Verify outside event loop, including 8 immutable source DB
            # hashes, original file blob evidence, and all 3 active private
            # writable DBs. A client cannot supply or skip this host proof.
            # Original frozen SQLite connections are strictly thread-owned.
            # Keep source/readiness verification on the same owning Core
            # event-loop thread; offloading audit_by_core to a worker would
            # falsely fail sqlite3.check_same_thread (and might reopen WAL).
            self._owner.recheck_by_host()
        except BaseException:
            if scope.get("type")=="http":
                from postmaster.core_v10_asgi_assembly import _reject
                await _reject(send,503)
            elif scope.get("type")=="websocket":
                await send({"type":"websocket.close","code":1013})
            return
        if scope.get("type")=="http" and (
            scope.get("method")=="POST" and scope.get("path")=="/mcp"
        ):
            # MCP SDK can ignore caller-supplied unknown tool fields.
            # Do NOT let a JSON owner, tenant, action_type, origin URL or
            # transport token silently disappear before source/ACL review.
            try:
                lengths=[
                    v for k,v in scope.get("headers",[])
                    if k.lower()==b"content-length"
                ]
                if (
                    len(lengths)!=1 or not lengths[0].isdigit()
                    or not 1<=int(lengths[0])<=16384
                ):
                    _deny()
                total=0
                chunks=[]
                while True:
                    event=await asyncio.wait_for(receive(),timeout=5)
                    if event.get("type")!="http.request":
                        _deny()
                    chunk=event.get("body",b"")
                    if type(chunk) is not bytes:
                        _deny()
                    total+=len(chunk)
                    if total>int(lengths[0]):
                        _deny()
                    chunks.append(chunk)
                    if not event.get("more_body",False):
                        break
                if total!=int(lengths[0]):
                    _deny()
                wire=b"".join(chunks)
                _check_exact_original_mcp_jsonrpc(
                    wire,catalog_enabled=self._owner.catalog is not None,
                    fresh_mail_account_enabled=self._fresh_mail_account_enabled,
                    native_event_enabled=self._native_event_enabled,
                    native_structured_data_enabled=self._native_structured_data_enabled,
                    native_progressive_catalog_enabled=self._native_progressive_catalog_enabled,
                )
                # Preserve the original HTTP refusal for forged direct
                # mailbox selectors. The strict parser above already
                # rejected duplicate fields and unrecognized wire shapes.
                # This is an admission check, not an authorization grant:
                # the SDK handler still revalidates the signed identity,
                # session and account under the same runtime lease.
                rpc=json.loads(wire,object_pairs_hook=_unique_pairs)
                if (rpc.get("method")=="tools/call"
                    and rpc["params"]["name"]==_ORIGINAL_MAILBOX_TOOL
                    and "account_id" in rpc["params"]["arguments"]):
                    account=rpc["params"]["arguments"]["account_id"]
                    if account is not None:
                        from postmaster.core_v10_asgi_assembly import _admit_asgi_headers
                        approval=self._owner.mailbox_approval
                        if approval is None or type(account) is not str:_deny()
                        headers=_admit_asgi_headers(scope,self._owner.signed_gateway._host)
                        identity=self._owner.access_bridge.authenticate_headers({
                            "Cf-Access-Jwt-Assertion":headers["cf-access-jwt-assertion"],
                        })
                        router=self._owner.original_app.state.v10_core_files
                        with router._original_session_guard(identity):
                            approval.resolve(identity.caller.principal_id,
                                             identity.caller.tenant_id,account)
            except BaseException:
                from postmaster.core_v10_asgi_assembly import _reject
                await _reject(send,403)
                return
            done=False
            async def replay():
                nonlocal done
                if done:
                    return {"type":"http.disconnect"}
                done=True
                return {"type":"http.request","body":wire,"more_body":False}
            await self._app(scope,replay,send)
            return
        await self._app(scope,receive,send)


@dataclass
class OriginalV10ThreeDomainCore:
    """ONE real live first-party Core assembly, same kernel+JWT provenance."""

    files:OriginalV10FirstWorkingFileRuntime
    knowledge:OriginalV10FirstWorkingKnowledgeRuntime
    projects:OriginalV10WorkingSchedulerRegistry
    mailbox:OriginalV10ReadOnlyMailboxCore|None
    mailbox_approval:OriginalV10ApprovedMailboxAccounts|None
    signed_gateway:CoreSignedWitAccessGateway
    access_bridge:CoreAccessSessionBridge
    source:OriginalV10MigratedCoreReadOnlyFileStore
    original_app:Starlette
    app:_PrivateSignedThreeDomainIngress|None
    owner_pid:int
    owner_adoption:OriginalV10ApprovedOwnerAdoption|None
    historical_owner_ids:frozenset[str]
    catalog:ToolCatalog|None=None
    structured_data:Any|None=None
    _closed:bool=False

    def recheck_by_host(self)->dict[str,Any]:
        if (
            self._closed or self.owner_pid!=os.getpid()
            or self.knowledge.file_runtime is not self.files
            or self.projects.knowledge_runtime is not self.knowledge
            or self.signed_gateway._files is None
            or self.signed_gateway._files._store is not self.files.store
            or self.signed_gateway._bridge is not self.access_bridge
            or self.source is not self.files.source
            or not self.source._mount.open
            or self.app is None
            or self.app._owner is not self
            or self.app._app is not self.original_app
            or self.original_app.state.v10_signed_browser.store is not self.files.store
            or self.original_app.state.v10_core_files._store is not self.files.store
            or getattr(
                getattr(self.original_app.state.v10_core_files,
                        "_trusted_scope_resolver",None),"__self__",None
            ) is not self
        ):
            _deny()
        self.files._active()
        if self.catalog is not None and (
            not isinstance(self.catalog,ToolCatalog)
            or not self.catalog.multi_tenant
        ):
            _deny()
        if self.owner_adoption is not None:
            self.owner_adoption.assert_active()
        if self.mailbox_approval is not None:
            self.mailbox_approval.assert_active()
            if self.mailbox is None or self.mailbox.file_runtime is not self.files:
                _deny()
            self.mailbox.host_status()
        elif self.mailbox is not None:
            _deny()
        if self.files.recovered_clean_generation is not None:
            self.files.recovered_clean_generation.prove_chain_unchanged_while_mutating()
        # Original frozen source remains a physically distinct kernel FD,
        # never a mutable private candidate. The original source itself
        # and ALL legacy file blobs must remain unchanged after v10 writes.
        mount=self.source._mount
        receipt=mount.audit_by_core()
        ninth=self.source._native_ninth_by_host
        if receipt.get("actual_migrated_sqlite_connections_open")!=(9 if ninth else 8):
            _deny()
        if (self.structured_data is not None) is not ninth:_deny()
        if ninth and self.structured_data._pin()!=self.structured_data._inode:_deny()
        self.source.prove_migrated_original_source()
        knowledge=self.knowledge.host_status()
        scheduler=self.projects.host_status()
        files=self.files.host_status()
        if (
            not knowledge["actual_first_party_knowledge_writable_on_v10_private_clone"]
            or not scheduler["actual_original_scheduler_sqlite_writable_on_private_clone"]
            or not files["original_first_party_file_store_writable_on_private_copy"]
            or files["production_ready"] is not False
            or scheduler["autonomous_scheduler_or_mail_worker_started"] is not False
            or knowledge["signed_mcp_knowledge_mutation_routes_active"] is not False
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.one-actual-three-domain-core.v1",
            "source_original_sqlite_stores_unchanged":9 if ninth else 8,
            "actual_first_party_writable_core_domains":4 if ninth else 3,
            "original_readonly_cached_mailbox_core_enabled":
                self.mailbox is not None,
            "signed_source_pinned_account_mapping_required":True,
            "original_live_IMAP_or_mail_send_enabled":False,
            "writable_original_file_store_sqlite_and_blobs":True,
            "writable_original_knowledge_and_scopes_fts5":True,
            "original_knowledge_same_SQLite_signed_after_commit_events":
                self.knowledge.event_journal is not None,
            "writable_original_scheduler_owner_project_registry":True,
            "original_scheduler_same_SQLite_signed_manual_job_events":
                self.projects.event_journal is not None,
            "actual_one_mcp_sdk_and_jwt_browser_app":True,
            "original_signed_progressive_catalog_metadata_only_enabled":
                self.catalog is not None,
            "original_catalog_guest_invoke_or_install_enabled":False,
            "original_native_progressive_catalog_enabled":
                self.app._native_progressive_catalog_enabled,
            "original_native_structured_data_attached":ninth,
            "original_signed_owner_session_reverified_each_domain_call":True,
            "kernel_directory_lock_generation_shared_across_three_domains":True,
            "legacy_smtp_and_automatic_worker_allowed":False,
            "signed_rust_runner_supervision_enabled":False,
            "original_v9_data_and_rollback_unchanged":True,
            "reboot_safe_generation_journal_completed":False,
            "original_source_migrated_clean_generation_reopened":
                self.files.recovered_clean_generation is not None,
            "original_account_credential_adoption_enabled":False,
            "original_host_approved_project_owner_adoption_active":
                self.owner_adoption is not None,
            "original_historical_owner_scope_fenced":True,
            "host_approved_original_scope_pairs":
                len(self.owner_adoption.bindings) if self.owner_adoption else 0,
            "legacy_browser_owner_adoption_routes_enabled":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    def recheck_thread_safe_by_host(self)->None:
        """Actual SDK sync handlers may run in another OS THREAD.

        sqlite3 original immutable connections belong to original Core's
        ASGI owner thread and MUST NEVER be used from FastMCP worker pools.
        ASGI already performed full immutable SQLite schema/auth/domain
        audit before forwarding the HTTP request. This additional per-tool
        evidence uses ONLY kernel fstat/pread of original pinned FDs, the
        same private OS lease and fresh per-call working SQLite connections;
        it never borrows a SQLite connection from another thread.
        """
        try:
            if (
                self._closed or self.owner_pid!=os.getpid()
                or self.source is not self.files.source
                or self.projects.knowledge_runtime is not self.knowledge
                or self.knowledge.file_runtime is not self.files
                or self.original_app.state.v10_core_files._store is
                   not self.files.store
            ):
                _deny()
            self.files._active()
            if self.owner_adoption is not None:
                self.owner_adoption.assert_active()
            if self.mailbox_approval is not None:
                self.mailbox_approval.assert_active()
                if self.mailbox is None or self.mailbox.file_runtime is not self.files:
                    _deny()
                self.mailbox.host_status()
            elif self.mailbox is not None:
                _deny()
            if self.files.recovered_clean_generation is not None:
                self.files.recovered_clean_generation.prove_chain_unchanged_while_mutating()
            mount=self.source._mount
            if (
                not mount.open or mount._owner_pid!=os.getpid()
                or len(mount._stores)!=(9 if self.source._native_ninth_by_host else 8)
            ):
                _deny()
            for item in mount._stores.values():
                if (
                    _identity(item.path)!=item.identity
                    or os.fstat(item.fd).st_dev!=item.identity[0]
                    or os.fstat(item.fd).st_ino!=item.identity[1]
                    or os.fstat(item.fd).st_nlink!=1
                    or any(
                        item.path.with_name(item.path.name+s).exists()
                        or item.path.with_name(item.path.name+s).is_symlink()
                        for s in ("-wal","-shm","-journal")
                    )
                ):
                    _deny()
                digest=hashlib.sha256()
                pos=0
                expected=item.identity[5]
                while pos<expected:
                    chunk=os.pread(item.fd,min(1024*1024,expected-pos),pos)
                    if not chunk:
                        _deny()
                    digest.update(chunk)
                    pos+=len(chunk)
                if (
                    os.pread(item.fd,1,pos)
                    or digest.hexdigest()!=item.physical_sha256
                    or _identity(item.path)!=item.identity
                ):
                    _deny()
            if self.source._native_ninth_by_host:
                mount._native.prove_physical_unchanged()
                if self.structured_data is None or self.structured_data._pin()!=self.structured_data._inode:_deny()
            self.files.host_status()
            self.knowledge.host_status()
            self.projects.host_status()
        except BaseException:
            _deny()

    def effective_scope_by_host(
        self,identity:CoreRequestIdentity,
    )->tuple[str,str]:
        """Resolve only a signed session; never a model-provided owner/group.

        Existing historical owner IDs remain reserved unless a separate
        source-bound host HMAC has explicitly adopted the exact pair.
        """
        if not isinstance(identity,CoreRequestIdentity):
            _deny()
        self.files._active()
        principal=identity.caller.principal_id
        tenant=identity.caller.tenant_id
        if self.owner_adoption is not None:
            approved=self.owner_adoption.resolve(principal,tenant)
            if approved is not None:
                return approved
        if principal in self.historical_owner_ids:
            _deny()
        return principal,tenant

    def close(self)->None:
        if not self._closed:
            self._closed=True
            try:
                self.files.close()
            finally:
                if self.owner_adoption is not None:
                    self.owner_adoption.close()
                if self.mailbox_approval is not None:
                    self.mailbox_approval.close()

    def __enter__(self):
        self.recheck_by_host()
        return self

    def __exit__(self,typ,value,traceback):
        self.close()


def _bind_authenticated_multi_domain_tools(
    host:OriginalV10ThreeDomainCore,
)->None:
    """TWO grouped Core tools with SDK request-local JWT; no principal args."""
    mcp=host.original_app.state.v10_core_mcp
    if (
        not isinstance(mcp,MCPServer)
        or not isinstance(host.access_bridge,CoreAccessSessionBridge)
        or [tool.name for tool in mcp._tool_manager.list_tools()]!=[
            CORE_FILE_TOOL_NAME
        ]
        or host.original_app.state.v10_core_files._bridge is not host.access_bridge
    ):
        _deny()
    router=host.original_app.state.v10_core_files
    # The original native FileStore tool must use the SAME signed legacy
    # owner/project scope as Knowledge and Scheduler, not the raw JWT ID.
    # This resolver is installed exclusively by the trusted Core assembler.
    router._trusted_scope_resolver=host.effective_scope_by_host

    def require_signed(ctx:Context)->CoreRequestIdentity:
        host.recheck_thread_safe_by_host()
        if not isinstance(ctx,Context) or not isinstance(ctx.headers,Mapping):
            _deny()
        try:
            identity=host.access_bridge.authenticate_headers(ctx.headers)
            with router._original_session_guard(identity):
                pass
            return identity
        except (AccessAuthenticationDenied,Exception):
            # Never include an untrusted JWT or protected tenant in errors.
            _deny()

    def _owned(item:dict,scope:tuple[str,str])->None:
        if (
            item.get("owner_id")!=scope[0]
            or item.get("project_id")!=scope[1]
        ):
            _deny()

    def _knowledge_request(
        identity:CoreRequestIdentity,
        action:Literal["list","search","inspect","create","update","delete",
                       "status","history","audit","restore","export"],
        item_id:str|None=None,
        kind:Literal["memory","skill"]|None=None,
        query:str|None=None,
        title:str|None=None,
        content:str|None=None,
        expected_revision:int|None=None,
        revision:int|None=None,
        limit:int|None=None,
        offset:int|None=None,
    )->dict[str,Any]:
        """Manage only YOUR verified v10 memories and skills, with original signed JWT.

        Owner, project group, Access JWT, provider secrets and source paths
        are derived ONLY from trusted original MCP transport context, never
        from model-supplied JSON. Updates need exact revision precondition.
        """
        host.recheck_thread_safe_by_host()
        if not isinstance(identity,CoreRequestIdentity):_deny()
        if (
            type(action) is not str
            or (item_id is not None
                and (type(item_id) is not str or _ID.fullmatch(item_id) is None))
            or (title is not None
                and (type(title) is not str or not 1<=len(title)<=300))
            or (content is not None
                and (type(content) is not str or not 1<=len(content)<=_MAX_CONTENT))
            or (query is not None
                and (type(query) is not str or len(query)>256))
            or (expected_revision is not None
                and (type(expected_revision) is not int
                     or not 1<=expected_revision<=1000000000))
        ):
            _deny()
        if (
            (revision is not None and (action!="restore" or type(revision) is not int
                                       or not 1<=revision<=1000000000))
            or (limit is not None and (action not in ("history","audit","export","list")
                                      or type(limit) is not int or not 1<=limit<=50))
            or (offset is not None and (action not in ("export","list")
                                       or type(offset) is not int or not 0<=offset<=10000000))
        ):
            _deny()
        owner,project=host.effective_scope_by_host(identity)
        knowledge=host.knowledge.knowledge
        with (
            router._original_session_guard(identity),
            knowledge._lock,
            knowledge._v10_signed_event_guard(identity,(owner,project)),
        ):
            host.recheck_thread_safe_by_host()
            signed_event_before=(
                host.knowledge.event_journal.audit_all()[
                    "original_first_party_atomic_signed_event_count"
                ] if host.knowledge.event_journal is not None
                and action in ("create","update","delete","restore") else None
            )
            def verify_committed_knowledge_event()->None:
                if signed_event_before is not None and (
                    host.knowledge.event_journal.audit_all()[
                        "original_first_party_atomic_signed_event_count"
                    ] != signed_event_before+1
                ):
                    _deny()
            if action in ("status","export"):
                if any(x is not None for x in (item_id,query,title,content,expected_revision,kind)):
                    _deny()
                if action=="status":
                    # The v9 status() counts every owner/project and
                    # returns its DB path. Use the same native tables but
                    # exact authorized scope, not the global result.
                    with knowledge._conn(read_only=True) as db:
                        counts={r[0]:r[1] for r in db.execute(
                            "SELECT kind,COUNT(*) FROM knowledge_items WHERE owner_id=? AND project_id=? GROUP BY kind",
                            (owner,project))}
                    return {"ok":True,"memories":counts.get("memory",0),
                            "skills":counts.get("skill",0),"fts5":True,
                            "scope":"current_signed_project"}
                size=limit or 20
                start=offset or 0
                rows=knowledge.list_items(owner_id=owner,project_id=project,
                    include_global=False,limit=size+1,offset=start)
                for row in rows:_owned(row,(owner,project))
                # Explicit live paginated export; never claim an atomic
                # full-project snapshot across multiple requests.
                result={"format":"postmaster-knowledge-v1","items":rows[:size],
                        "offset":start,"next_offset":start+size if len(rows)>size else None,
                        "complete":start==0 and len(rows)<=size,
                        "snapshot_across_pages":False}
                if len(json.dumps(result,ensure_ascii=True).encode("ascii"))>1024*1024:_deny()
                return result
            if action=="list":
                if any(x is not None for x in (item_id,query,title,content,expected_revision)):
                    _deny()
                return {"items":knowledge.list_items(
                    kind=kind,owner_id=owner,project_id=project,
                    include_global=False,limit=limit or 50,offset=offset or 0,
                )}
            if action=="search":
                if query is None or any(x is not None for x in (
                    item_id,kind,title,content,expected_revision
                )):
                    _deny()
                return {"items":knowledge.lexical_search(
                    query,owner_id=owner,project_id=project,
                    include_global=False,limit=30,
                )}
            if action=="create":
                if (
                    item_id is not None or query is not None
                    or expected_revision is not None
                    or kind not in {"memory","skill"}
                    or not title or not content
                ):
                    _deny()
                created=knowledge.create_item(
                    kind=kind,owner_id=owner,project_id=project,
                    title=title,content=content,actor="signed-core-mcp",
                )
                _owned(created,(owner,project))
                verify_committed_knowledge_event()
                return {"item":created}
            if kind is not None or query is not None or not item_id:
                _deny()
            current=knowledge.get_item(item_id)
            _owned(current,(owner,project))
            if action in ("history","audit"):
                if any(x is not None for x in (title,content,expected_revision)):_deny()
                if action=="history":
                    rows=knowledge.revisions(item_id,limit=limit or 30)
                    # A currently visible item may once have belonged to
                    # another scope. Never disclose those snapshots.
                    entries=[r for r in rows if isinstance(r.get("snapshot"),dict)
                        and (r["snapshot"].get("owner_id"),r["snapshot"].get("project_id"))==(owner,project)]
                    result={"item_id":item_id,"revisions":entries,"limit":limit or 30}
                else:
                    rows=knowledge.audit(item_id,limit=limit or 30)
                    result={"item_id":item_id,"events":[r for r in rows
                        if (r.get("owner_id"),r.get("project_id"))==(owner,project)],"limit":limit or 30}
                if len(json.dumps(result,ensure_ascii=True).encode("ascii"))>1024*1024:_deny()
                return result
            if action=="inspect":
                if any(x is not None for x in (title,content,expected_revision)):
                    _deny()
                return {"item":current}
            if (
                type(expected_revision) is not int
                or current["revision"]!=expected_revision
            ):
                _deny()
            if action=="restore":
                if title is not None or content is not None or revision is None:_deny()
                # Original restore_revision restores owner/project as
                # well as content. Pin and authorize the exact historical
                # snapshot first, under the same native lock and signed
                # event/session guard. Never move an item across scopes.
                with knowledge._conn(read_only=True) as db:
                    row=db.execute("SELECT snapshot_json FROM knowledge_revisions WHERE item_id=? AND revision=?",
                        (item_id,revision)).fetchone()
                if row is None:_deny()
                snapshot=json.loads(row[0])
                if type(snapshot) is not dict or snapshot.get("id")!=item_id:_deny()
                _owned(snapshot,(owner,project))
                restored=knowledge.restore_revision(item_id,revision,actor="signed-core-mcp")
                _owned(restored,(owner,project))
                verify_committed_knowledge_event()
                return {"item":restored,"restored_from_revision":revision}
            if action=="update":
                if title is None and content is None:
                    _deny()
                updated=knowledge.update_item(
                    item_id,title=title,content=content,actor="signed-core-mcp",
                )
                _owned(updated,(owner,project))
                verify_committed_knowledge_event()
                return {"item":updated}
            if action=="delete":
                if title is not None or content is not None:
                    _deny()
                deleted=knowledge.delete_item(
                    item_id,actor="signed-core-mcp",
                )
                verify_committed_knowledge_event()
                return deleted
            _deny()

    def v10_core_knowledge(
        action:Literal["list","search","inspect","create","update","delete",
                       "status","history","audit","restore","export"],
        ctx:Context,
        item_id:str|None=None,kind:Literal["memory","skill"]|None=None,
        query:str|None=None,title:str|None=None,content:str|None=None,
        expected_revision:int|None=None,revision:int|None=None,
        limit:int|None=None,offset:int|None=None,
    )->dict[str,Any]:
        """Manage signed native memories and skills with exact revision guards."""
        return _knowledge_request(require_signed(ctx),action,item_id=item_id,kind=kind,
            query=query,title=title,content=content,expected_revision=expected_revision,
            revision=revision,limit=limit,offset=offset)

    def workspace_knowledge_read(identity,*,action,**args):
        if action not in ("list","search","inspect","history","audit","status"):_deny()
        return _knowledge_request(identity,action,**args)

    def workspace_files_read(identity,*,action,**args):
        host.recheck_thread_safe_by_host()
        if action not in ("list","inspect"):_deny()
        return router.read_by_host_identity(identity=identity,arguments={"action":action,**args})

    host.signed_gateway.bind_workspace_resources_read_by_host(
        workspace_knowledge_read,workspace_files_read)

    def _projects_tasks(
        identity:CoreRequestIdentity,
        action:Literal["projects","jobs","create_project","create_reminder",
                       "inspect_job","due_jobs","job_history","calendar","preview_schedule","status"],
        name:str|None=None,
        title:str|None=None,
        when_utc:str|None=None,
        job_id:str|None=None,
        status:str|None=None,
        limit:int|None=None,
        offset:int|None=None,
        start_utc:str|None=None,
        end_utc:str|None=None,
        schedule_type:str|None=None,
        schedule_value:str|None=None,
        timezone:str|None=None,
        count:int|None=None,
    )->dict[str,Any]:
        """Manage YOUR signed project and manual task registry; never send mail.

        Owner, tenant/project and approvals are verified at the signed
        Core host edge. There is NO guest-supplied SMTP, schedule worker,
        owner_id, project_id, provider identity or historical job mutation.
        """
        host.recheck_thread_safe_by_host()
        if not isinstance(identity,CoreRequestIdentity):_deny()
        owner,project=host.effective_scope_by_host(identity)
        if (
            type(action) is not str
            or len(owner)>64 or len(project)>64
            or (name is not None
                and (type(name) is not str or not 1<=len(name)<=120))
            or (title is not None
                and (type(title) is not str or not 1<=len(title)<=200))
            or (when_utc is not None
                and (type(when_utc) is not str or not 10<=len(when_utc)<=64))
        ):
            _deny()
        # Strict action-specific field admission also protects direct
        # grouped calls retained during the catalog transition.
        values={"name":name,"title":title,"when_utc":when_utc,"job_id":job_id,
                "status":status,"limit":limit,"offset":offset,"start_utc":start_utc,
                "end_utc":end_utc,"schedule_type":schedule_type,
                "schedule_value":schedule_value,"timezone":timezone,"count":count}
        fields={
            "projects":set(),"create_project":{"name"},
            "create_reminder":{"title","when_utc"},"jobs":{"status","limit"},
            "inspect_job":{"job_id"},"due_jobs":{"limit"},
            "job_history":{"job_id","limit"},"calendar":{"start_utc","end_utc","limit","offset"},
            "preview_schedule":{"schedule_type","schedule_value","timezone","count"},
            "status":set(),
        }.get(action)
        if fields is None or any(v is not None and k not in fields for k,v in values.items()):_deny()
        if (
            (job_id is not None and (type(job_id) is not str or _ID.fullmatch(job_id) is None))
            or (status is not None and status not in VALID_JOB_STATUSES)
            or (limit is not None and (type(limit) is not int or not 1<=limit<=100))
            or (offset is not None and (type(offset) is not int or not 0<=offset<=100000))
            or (count is not None and (type(count) is not int or not 1<=count<=20))
        ):_deny()
        scheduler=host.projects.scheduler
        # Historical mail and provider payloads, result_json, execution
        # identities and last_error never leave this read projection.
        safe_fields=("id","title","action_type","status","next_run_utc",
                     "scheduled_for_utc","completed_at_utc","approval_mode",
                     "created_at","updated_at","schedule_type","timezone")
        def safe_job(job):
            _owned(job,(owner,project))
            return {k:job[k] for k in safe_fields if k in job}
        def instant(value):
            if type(value) is not str or not 10<=len(value)<=64:_deny()
            try:
                dt=datetime.fromisoformat(value)
                if dt.tzinfo is None or dt.utcoffset() is None:_deny()
                return dt.astimezone(utc_timezone.utc)
            except (ValueError,OverflowError,TypeError):
                _deny()
        with (
            router._original_session_guard(identity),
            scheduler._lock,
            scheduler._v10_signed_event_guard(identity,(owner,project)),
        ):
            host.recheck_thread_safe_by_host()
            signed_job_before=(
                host.projects.event_journal.audit_all()[
                    "actual_signed_manual_only_job_events"
                ] if host.projects.event_journal is not None
                and action=="create_reminder" else None
            )
            if action=="projects":
                if any(x is not None for x in (name,title,when_utc)):
                    _deny()
                # An approved tenant owns exactly one project group, NOT
                # every project belonging to the historical v9 owner.
                return {"projects":[row for row in scheduler.list_projects(owner)
                                    if row.get("id")==project]}
            if action in ("jobs","due_jobs"):
                size=limit or 50
                if action=="jobs":
                    jobs=scheduler.list_jobs(owner_id=owner,project_id=project,status=status,limit=size+1)
                else:
                    jobs=scheduler.list_due_jobs(owner_id=owner,project_id=project,limit=size+1)
                return {"jobs":[safe_job(job) for job in jobs[:size]],
                        "truncated":len(jobs)>size,"execution_enabled":False}
            if action=="status":
                with scheduler._connect(read_only=True) as db:
                    counts={r[0]:r[1] for r in db.execute(
                        "SELECT status,COUNT(*) FROM jobs WHERE owner_id=? AND project_id=? GROUP BY status",
                        (owner,project))}
                return {"counts":counts,"total":sum(counts.values()),"execution_enabled":False}
            if action in ("inspect_job","job_history"):
                if job_id is None:_deny()
                # Missing and foreign IDs have the same fixed refusal.
                # Select only the authorized row, never return an original
                # exception containing the caller's guessed identifier.
                with scheduler._connect(read_only=True) as db:
                    job=db.execute("SELECT * FROM jobs WHERE id=? AND owner_id=? AND project_id=?",
                                   (job_id,owner,project)).fetchone()
                if job is None:_deny()
                safe=safe_job(dict(job))
                if action=="inspect_job":return {"job":safe}
                size=limit or 30
                history=scheduler.get_job_history(job_id,limit=size+1)
                # History metadata only; opaque original result can
                # include SMTP recipients or another historical identity.
                return {"job_id":job_id,"events":[
                    {k:r[k] for k in ("id","job_id","occurred_at_utc","event_type") if k in r}
                    for r in history[:size]],"truncated":len(history)>size}
            if action=="calendar":
                start,end=instant(start_utc),instant(end_utc)
                if end<=start or (end-start).total_seconds()>93*86400:_deny()
                size=limit or 50
                skip=offset or 0
                # Native scheduled/completed occurrence, not a projection
                # of future recurring executions. Same job ID, one row.
                # julianday normalizes old ISO representations and offsets.
                with scheduler._connect(read_only=True) as db:
                    rows=db.execute(
                        """SELECT * FROM jobs WHERE owner_id=? AND project_id=?
                           AND julianday(CASE WHEN status='completed' THEN completed_at_utc
                               ELSE next_run_utc END)>=julianday(?)
                           AND julianday(CASE WHEN status='completed' THEN completed_at_utc
                               ELSE next_run_utc END)<julianday(?)
                           ORDER BY julianday(CASE WHEN status='completed' THEN completed_at_utc
                               ELSE next_run_utc END),id LIMIT ? OFFSET ?""",
                        (owner,project,start.isoformat(),end.isoformat(),size+1,skip)).fetchall()
                return {"jobs":[safe_job(dict(r)) for r in rows[:size]],
                        "start_utc":start.isoformat(),"end_utc":end.isoformat(),
                        "next_offset":skip+size if len(rows)>size else None,
                        "snapshot_across_pages":False,"recurrences_expanded":False}
            if action=="preview_schedule":
                if (schedule_type not in VALID_SCHEDULE_TYPES
                    or type(schedule_value) is not str or not 1<=len(schedule_value)<=120
                    or (timezone is not None and (type(timezone) is not str or not 1<=len(timezone)<=64))):_deny()
                tz=timezone or "UTC"
                try:
                    ZoneInfo(tz)
                    if schedule_type=="interval" and not 60<=int(schedule_value)<=366*86400:_deny()
                    # This preview does not accept extended cron syntax
                    # with year/seconds or unbounded provider expressions.
                    if schedule_type=="cron" and (len(schedule_value.split())!=5
                        or re.fullmatch(r"[0-9*/,\- \t]+",schedule_value) is None):_deny()
                    return scheduler.preview_schedule(schedule_type=schedule_type,
                        schedule_value=schedule_value,timezone=tz,count=count or 5)
                except Exception:
                    _deny()
            if action=="create_project":
                if name is None or title is not None or when_utc is not None:
                    _deny()
                # Original owner MUST have been approved in trusted Core
                # host before this request. Do not invent remappings.
                return scheduler.create_project(
                    owner_id=owner,project_id=project,name=name,
                )
            if action=="create_reminder":
                if name is not None or not title or not when_utc:
                    _deny()
                result=scheduler.create_job(
                    owner_id=owner,project_id=project,
                    title=title,description="",
                    action_type="reminder",execution_profile_id=None,
                    payload={},schedule_type="once",schedule_value=when_utc,
                    timezone="UTC",approval_mode="manual_only",
                )
                if signed_job_before is not None and (
                    host.projects.event_journal.audit_all()[
                        "actual_signed_manual_only_job_events"
                    ] != signed_job_before+1
                ):
                    _deny()
                return {"job":{"id":result["id"],"title":result["title"],
                               "status":result["status"],"action_type":result["action_type"],
                               "next_run_utc":result["next_run_utc"]}}
            _deny()

    def v10_core_projects_tasks(
        action:Literal["projects","jobs","create_project","create_reminder",
                       "inspect_job","due_jobs","job_history","calendar","preview_schedule","status"],
        ctx:Context,
        name:str|None=None,title:str|None=None,when_utc:str|None=None,
        job_id:str|None=None,status:str|None=None,limit:int|None=None,
        offset:int|None=None,start_utc:str|None=None,end_utc:str|None=None,
        schedule_type:str|None=None,schedule_value:str|None=None,
        timezone:str|None=None,count:int|None=None,
    )->dict[str,Any]:
        """Manage your signed project and manual task registry; never send mail."""
        return _projects_tasks(require_signed(ctx),action,name=name,title=title,
            when_utc=when_utc,job_id=job_id,status=status,limit=limit,
            offset=offset,start_utc=start_utc,end_utc=end_utc,schedule_type=schedule_type,
            schedule_value=schedule_value,timezone=timezone,count=count)

    def workspace_tasks_read(identity,*,action,**args):
        # The browser binding has no mutation or execution surface.
        if action not in ("projects","jobs","due_jobs","status","calendar","inspect_job","job_history"):_deny()
        return _projects_tasks(identity,action,**args)

    host.signed_gateway.bind_workspace_tasks_read_by_host(workspace_tasks_read)

    def _mailbox_read(
        identity:CoreRequestIdentity,
        action:Literal["accounts","folders","messages","message","aggregate"],
        account_id:str|None=None,
        folder_role:Literal["received","sent","spam","drafts","trash","archive","other"]|None=None,
        mailbox:str|None=None,
        uid:str|None=None,
        subject:str|None=None,
        text:str|None=None,
        page:int=1,
        unread_only:bool=False,
    )->dict[str,Any]:
        """Read ONLY a HOST-approved account's original v9 cached email.

        List approved account IDs, select one account, or explicitly
        aggregate a logical folder role across authorized accounts.
        No network, IMAP sync, credentials, raw MIME or active HTML.
        """
        host.recheck_thread_safe_by_host()
        if (
            not isinstance(identity,CoreRequestIdentity)
            or host.mailbox is None or host.mailbox_approval is None
            or type(action) is not str
            or type(page) is not int or not 1<=page<=100
            or type(unread_only) is not bool
            or any(
                type(value) is not str or len(value)>200
                or any(c in value for c in ("\x00","\r","\n"))
                for value in (account_id,mailbox,subject,text) if value is not None
            )
            or (uid is not None and (
                type(uid) is not str
                or re.fullmatch(r"[0-9]{1,20}",uid) is None
            ))
        ):
            _deny()
        reader=host.mailbox.reader
        with router._original_session_guard(identity),reader._lock:
            host.recheck_thread_safe_by_host()
            principal=identity.caller.principal_id
            tenant=identity.caller.tenant_id
            if action=="accounts":
                if (any(v is not None for v in (account_id,folder_role,mailbox,uid,subject,text))
                    or page!=1 or unread_only):_deny()
                return {"accounts":[{"account_id":a} for a in
                                    host.mailbox_approval.accounts(principal,tenant)]}
            if action=="aggregate":
                # Never accept arbitrary account/mailbox pairs. Resolve
                # each provider folder from its actual cached role and
                # from the signed account grant while holding both guards.
                if (folder_role not in ("received","sent","spam","drafts","trash","archive","other")
                    or mailbox is not None or uid is not None or page>50):_deny()
                granted=host.mailbox_approval.accounts(principal,tenant)
                selected=(host.mailbox_approval.resolve(principal,tenant,account_id),) if account_id is not None else granted
                pairs=[]
                for account in selected:
                    for folder in reader.list_mailboxes(account):
                        if folder["role"]==folder_role:
                            name=folder["name"]
                            if not name or len(name)>1024 or any(c in name for c in ("\x00","\r","\n")):_deny()
                            pairs.append((account,name))
                            if len(pairs)>256:_deny()
                result=reader.query_messages_across_accounts(
                    account_mailboxes=pairs,page=page,page_size=20,
                    subject=subject or "",text=text or "",unread_only=unread_only,since_days=-1)
                safe=("account_id","mailbox","uid","message_id","date","from","to",
                      "subject","seen","size_bytes","body_cached")
                allowed=set(pairs)
                if any((row.get("account_id"),row.get("mailbox")) not in allowed
                       for row in result["messages"]):_deny()
                # Revalidate signed account grant before releasing data.
                if host.mailbox_approval.accounts(principal,tenant)!=granted:_deny()
                return {"folder_role":folder_role,"account_id":account_id,
                        "messages":[{k:row[k] for k in safe if k in row}
                                    for row in result["messages"]],
                        "total":result["total"],"page":page,"page_size":20}
            if folder_role is not None:_deny()
            account=host.mailbox_approval.resolve(principal,tenant,account_id)
            if action=="folders":
                if (
                    any(v is not None for v in (mailbox,uid,subject,text))
                    or page!=1 or unread_only
                ):
                    _deny()
                folders=reader.list_mailboxes(account)
                return {"account_id":account,"folders":folders[:100],"truncated":len(folders)>100}
            if action=="messages":
                if (
                    not mailbox or uid is not None
                    or page>50
                ):
                    _deny()
                result=reader.query_messages(
                    account_id=account,mailbox=mailbox,
                    page=page,page_size=20,
                    subject=subject or "",text=text or "",
                    unread_only=unread_only,since_days=-1,
                )
                # The original MailboxCacheStore's "snippet" is derived
                # directly from full body_text. A lightweight folder
                # listing must not leak cached message-body bytes; the
                # separately authorized "message" action returns body.
                safe=("mailbox","uid","message_id","date","from","to",
                      "subject","seen","size_bytes","body_cached")
                return {
                    "account_id":account,
                    "messages":[
                        {k:value[k] for k in safe if k in value}
                        for value in result["messages"]
                    ],
                    "total":result["total"],"page":page,
                    "page_size":20,
                }
            if action=="message":
                if (
                    not mailbox or uid is None
                    or any(v is not None for v in (subject,text))
                    or page!=1 or unread_only
                ):
                    _deny()
                value=reader.get_message(
                    account,mailbox,uid,include_body=True,
                )
                if value is None:
                    return {"account_id":account,"message":None}
                safe=("mailbox","uid","message_id","date","from","to",
                      "cc","subject","snippet","seen","size_bytes",
                      "body_cached","content_truncated")
                message={k:value[k] for k in safe if k in value}
                body=value.get("body","")
                if type(body) is not str:
                    _deny()
                message["body"]=body[:16384]
                message["body_response_truncated"]=len(body)>16384
                return {"account_id":account,"message":message}
            _deny()

    def v10_core_mailbox(
        action:Literal["accounts","folders","messages","message","aggregate"],
        ctx:Context,
        account_id:str|None=None,
        folder_role:Literal["received","sent","spam","drafts","trash","archive","other"]|None=None,
        mailbox:str|None=None,uid:str|None=None,subject:str|None=None,
        text:str|None=None,page:int=1,unread_only:bool=False,
    )->dict[str,Any]:
        """Read approved cached accounts, folders, aggregate pages or one message."""
        return _mailbox_read(require_signed(ctx),action,account_id=account_id,
            folder_role=folder_role,mailbox=mailbox,uid=uid,subject=subject,
            text=text,page=page,unread_only=unread_only)

    mcp.add_tool(v10_core_knowledge,name=_ORIGINAL_KNOWLEDGE_TOOL)
    mcp.add_tool(v10_core_projects_tasks,name=_ORIGINAL_SCHEDULER_TOOL)
    expected={CORE_FILE_TOOL_NAME,_ORIGINAL_KNOWLEDGE_TOOL,_ORIGINAL_SCHEDULER_TOOL}
    if (
        host.knowledge.event_journal is not None
        and host.projects.event_journal is not None
    ):
        def read_events(identity,*,domain,cursor=None,limit=20):
            host.recheck_thread_safe_by_host()
            try:
                with router._original_session_guard(identity):
                    result=read_native_signed_core_events_by_host(
                        host=host,identity=identity,
                        domain=domain,cursor=cursor,limit=limit,
                    )
                host.recheck_thread_safe_by_host()
                return result
            except NativeSignedEventInventoryDenied:
                _deny()

        def v10_core_events(
            domain:Literal["knowledge","scheduler"],ctx:Context,
            cursor:str|None=None,limit:int=20,
        )->dict[str,Any]:
            """Read only YOUR source-HMAC first-party events, never dispatch.

            Knowledge and manual Scheduler events originate from actual
            same-WAL first-party transactions. The Core's signed JWT and
            legacy owner adoption, not model inputs, select owner/scope.
            """
            return read_events(require_signed(ctx),domain=domain,cursor=cursor,limit=limit)

        host.signed_gateway.bind_workspace_events_read_by_host(read_events)
        mcp.add_tool(v10_core_events,name=_ORIGINAL_NATIVE_EVENTS_TOOL)
        expected.add(_ORIGINAL_NATIVE_EVENTS_TOOL)
    if host.catalog is not None:
        # Fixed small progressive metadata interface. The ORIGINAL
        # Core JWT and persisted session are required for EVERY lookup.
        # This exposes only host-reviewed tool IDs, descriptions and
        # schemas; NEVER a plugin invoke function, WIT callback, install,
        # grant mutation or anonymous tool advertisement.
        def v10_core_plugins_search(
            ctx:Context,query:str="",category:str|None=None,
            plugin_id:str|None=None,limit:int=8,cursor:str|None=None,
        )->dict[str,Any]:
            """Find reviewed plugin tool metadata without enabling execution.

            Discover by purpose under YOUR authenticated Core Access
            session and tenant; use describe to inspect exact schema.
            Only Core-admin-installed reviewed metadata can be visible.
            """
            identity=require_signed(ctx)
            try:
                with router._original_session_guard(identity):
                    result=host.catalog.search(
                        identity.caller,query,category=category,
                        plugin_id=plugin_id,limit=limit,cursor=cursor,
                    )
                    host.recheck_thread_safe_by_host()
                    return result
            except (CatalogError,CatalogDenied,ValueError,TypeError):
                _deny()

        def v10_core_plugins_describe(
            tool_id:str,ctx:Context,
        )->dict[str,Any]:
            """Describe one reviewed plugin schema; never invoke or grant."""
            identity=require_signed(ctx)
            try:
                with router._original_session_guard(identity):
                    result=host.catalog.describe(identity.caller,tool_id)
                    host.recheck_thread_safe_by_host()
                    return result
            except (CatalogError,CatalogDenied,ValueError,TypeError):
                _deny()

        mcp.add_tool(
            v10_core_plugins_search,name=_ORIGINAL_PLUGIN_SEARCH_TOOL,
        )
        mcp.add_tool(
            v10_core_plugins_describe,name=_ORIGINAL_PLUGIN_DESCRIBE_TOOL,
        )
        expected.update({
            _ORIGINAL_PLUGIN_SEARCH_TOOL,_ORIGINAL_PLUGIN_DESCRIBE_TOOL,
        })
    if host.mailbox is not None:
        if host.mailbox_approval is None:
            _deny()
        host.signed_gateway.bind_workspace_mail_read_by_host(_mailbox_read)
        mcp.add_tool(v10_core_mailbox,name=_ORIGINAL_MAILBOX_TOOL)
        expected.add(_ORIGINAL_MAILBOX_TOOL)
    if {tool.name for tool in mcp._tool_manager.list_tools()}!=expected:
        _deny()


def assemble_first_original_three_domain_signed_core(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    blob_derivative_parameters:dict[str,Any],
    settings:SystemSettingsV10,
    access_bridge:CoreAccessSessionBridge,
    original_signed_gateway_factory:Callable[[FileStore],CoreSignedWitAccessGateway],
    public_host:str,
    approved_owner_adoption_by_host:OriginalV10ApprovedOwnerAdoption|None=None,
    approved_mailbox_accounts_by_host:OriginalV10ApprovedMailboxAccounts|None=None,
    approved_original_knowledge_event_host_key:bytes|None=None,
    approved_original_scheduler_event_host_key:bytes|None=None,
    approved_plugin_catalog_by_host:ToolCatalog|None=None,
    recovered_clean_generation_by_host:OriginalV10CleanGeneration|None=None,
    approved_native_catalog_by_host:bool=False,
    explicit_development_opt_in:bool=False,
)->OriginalV10ThreeDomainCore:
    """ONE original v9 DATA+CODE→3 writable services→signed MCP/ASGI boot."""
    files=None
    try:
        if (
            explicit_development_opt_in is not True
            or type(approved_native_catalog_by_host) is not bool
            or os.name!="posix" or os.geteuid()==0
            or not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
            or not isinstance(settings,SystemSettingsV10)
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not callable(original_signed_gateway_factory)
            or (approved_original_knowledge_event_host_key is not None
                and (type(approved_original_knowledge_event_host_key) is not bytes
                     or not 32<=len(approved_original_knowledge_event_host_key)<=64))
            or (approved_original_scheduler_event_host_key is not None
                and (type(approved_original_scheduler_event_host_key) is not bytes
                     or not 32<=len(approved_original_scheduler_event_host_key)<=64))
            or (approved_original_knowledge_event_host_key is not None
                and approved_original_scheduler_event_host_key is not None
                and approved_original_knowledge_event_host_key==
                    approved_original_scheduler_event_host_key)
            or (approved_plugin_catalog_by_host is not None
                and (not isinstance(approved_plugin_catalog_by_host,ToolCatalog)
                     or not approved_plugin_catalog_by_host.multi_tenant))
            or type(public_host) is not str or not 3<=len(public_host)<=250
            or source._owner_pid!=os.getpid()
            or not isinstance(source._mount,OriginalV10MountedNineSQLiteSource if source._native_ninth_by_host
                              else OriginalV10MountedEightSQLiteSource)
            or (source._native_ninth_by_host and (
                approved_native_catalog_by_host is not True
            ))
            or (
                approved_owner_adoption_by_host is not None and (
                    not isinstance(approved_owner_adoption_by_host,
                                   OriginalV10ApprovedOwnerAdoption)
                    or approved_owner_adoption_by_host.source is not source
                )
            )
            or (
                approved_mailbox_accounts_by_host is not None and (
                    not isinstance(approved_mailbox_accounts_by_host,
                                   OriginalV10ApprovedMailboxAccounts)
                    or approved_mailbox_accounts_by_host.source is not source
                )
            )
            or (
                recovered_clean_generation_by_host is not None and (
                    not isinstance(recovered_clean_generation_by_host,
                                   OriginalV10CleanGeneration)
                    or recovered_clean_generation_by_host.source is not source
                    or recovered_clean_generation_by_host.spent
                )
            )
        ):
            _deny()
        if approved_owner_adoption_by_host is not None:
            approved_owner_adoption_by_host.assert_active()
        if approved_mailbox_accounts_by_host is not None:
            approved_mailbox_accounts_by_host.assert_active()
        source._mount.audit_by_core()
        # Reserve ALL historical original v9 owners across FIRST-PARTY
        # SQLite domains, including global FileStore/Knowledge records.
        # A coincidentally identical Access JWT subject is NOT approval.
        old_owners=set()
        owner_queries=[
            ("files","SELECT DISTINCT owner_id FROM stored_files"),
            ("knowledge","SELECT DISTINCT owner_id FROM knowledge_items"),
            ("scheduler","SELECT id FROM owners"),
            ("scheduler","SELECT DISTINCT owner_id FROM projects"),
        ]
        if source._native_ninth_by_host:
            owner_queries.append(("structured_data","SELECT DISTINCT owner_id FROM sd_tables"))
        for domain,statement in owner_queries:
            for row in source._mount._stores[domain].connection.execute(statement):
                if type(row[0]) is not str or not row[0]:
                    _deny()
                old_owners.add(row[0])
        files=open_first_working_original_v10_file_service(
            source=source,
            blob_derivative_parameters=blob_derivative_parameters,
            settings=settings,
            recovered_clean_generation_by_host=recovered_clean_generation_by_host,
            explicit_development_opt_in=True,
        )
        knowledge=attach_original_v10_private_working_knowledge(
            file_runtime=files,
            approved_original_knowledge_event_host_key=
                approved_original_knowledge_event_host_key,
            explicit_development_opt_in=True,
        )
        scheduler=attach_original_v10_private_scheduler_registry(
            knowledge_runtime=knowledge,
            approved_original_scheduler_event_host_key=
                approved_original_scheduler_event_host_key,
            explicit_development_opt_in=True,
        )
        mailbox=(
            attach_original_v10_readonly_mailbox_core(
                file_runtime=files,explicit_development_opt_in=True,
            ) if approved_mailbox_accounts_by_host is not None else None
        )
        gateway=original_signed_gateway_factory(files.store)
        if (
            not isinstance(gateway,CoreSignedWitAccessGateway)
            or gateway._bridge is not access_bridge
            or gateway._files is None
            or gateway._files._store is not files.store
        ):
            _deny()
        app=files.assemble_signed_files_core_app(
            signed_gateway=gateway,access_bridge=access_bridge,
            public_host=public_host,explicit_development_opt_in=True,
        )
        if (
            app.state.v10_live_readiness_policy is not None
            or app.state.v10_reviewed_plugin_tools is not None
            or [tool.name for tool in app.state.v10_core_mcp._tool_manager.list_tools()]
               !=[CORE_FILE_TOOL_NAME]
        ):
            _deny()
        runtime=OriginalV10ThreeDomainCore(
            files=files,knowledge=knowledge,projects=scheduler,
            mailbox=mailbox,mailbox_approval=approved_mailbox_accounts_by_host,
            signed_gateway=gateway,access_bridge=access_bridge,
            source=source,original_app=app,app=None,owner_pid=os.getpid(),
            owner_adoption=approved_owner_adoption_by_host,
            historical_owner_ids=frozenset(old_owners),
            catalog=approved_plugin_catalog_by_host,
        )
        _bind_authenticated_multi_domain_tools(runtime)
        if source._native_ninth_by_host:
            from postmaster.core_mcp_structured_data_v10 import (
                PrivateStructuredData,attach_native_structured_data_catalog,READ,
            )
            # One private generation lease: no second root or standalone writer.
            db_params=blob_derivative_parameters["database_derivative_parameters"]
            path=db_params["root"]/db_params["candidate_name"]/"data"/source._mount._stores["structured_data"].relative
            def native_lease():
                try:
                    files._active()
                    source._mount._native.prove_physical_unchanged()
                    return not runtime._closed
                except Exception:
                    return False
            runtime.structured_data=PrivateStructuredData(path,lease_by_host=native_lease,
                explicit_private_development=True)
            operations=READ|frozenset({"db_create_table","db_alter_table","db_insert","db_upsert",
                "db_update","db_create_index","db_create_view","db_set_override"})
            def visible(identity,operation):
                if operation not in operations:return False
                owner,project=runtime.effective_scope_by_host(identity)
                return any(row.get("id")==project and row.get("owner_id")==owner
                           and row.get("active")==1
                           for row in scheduler.scheduler.list_projects(owner))
            def scope(identity,project_id,operation,request):
                resolved=runtime.effective_scope_by_host(identity)
                if (project_id!=resolved[1] or not visible(identity,operation)
                    or request["kwargs"].get("memory_id") is not None):return None
                return resolved
            registered=tuple(sorted(t.name for t in app.state.v10_core_mcp._tool_manager.list_tools()
                                    if t.name!=CORE_FILE_TOOL_NAME))
            attach_native_structured_data_catalog(app,service=runtime.structured_data,
                resolve_scope_by_host=scope,visible_by_host=visible,existing_core_tools_by_host=registered,
                include_existing_native_catalog_by_host=True,explicit_development_opt_in=True,
                workspace_gateway_by_host=gateway)
        elif approved_native_catalog_by_host:
            from postmaster.core_mcp_structured_data_v10 import attach_existing_native_operation_catalog
            registered=tuple(sorted(t.name for t in app.state.v10_core_mcp._tool_manager.list_tools()
                                    if t.name!=CORE_FILE_TOOL_NAME))
            attach_existing_native_operation_catalog(app,existing_core_tools_by_host=registered,
                                                     explicit_development_opt_in=True)
        runtime.app=_PrivateSignedThreeDomainIngress(
            app,runtime,native_event_enabled=(
                runtime.knowledge.event_journal is not None
                and runtime.projects.event_journal is not None
            ),
            native_progressive_catalog_enabled=approved_native_catalog_by_host,
            native_structured_data_enabled=source._native_ninth_by_host,
        )
        runtime.recheck_by_host()
        return runtime
    except BaseException:
        if files is not None:
            files.close()
        _deny()

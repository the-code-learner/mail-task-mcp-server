"""Native v9 Structured Data operations, reused in a v10 signed SDK integration.

An explicitly private, host-leased database with full-namespace or exact
shared-table authorization. Not a production activation or a plugin grant. A trusted host resolves
the visible project to its original storage namespace and checks all effects
(including memory references and destructive approval). The old owner is
only an internal storage locator, never an identity supplied over MCP.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import inspect
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time
from typing import Any

from jsonschema import Draft202012Validator
from mcp.server.mcpserver import Context,MCPServer

from .core_mcp_file_dispatch_v10 import CORE_FILE_TOOL_NAME,CoreMcpFileStoreV10
from .core_mcp_progressive_v10 import GATEWAY,OperationBinding,ProgressiveCatalog
from .structured_data_v980 import StructuredDataService,_ClosingConnection
from .core_v10_project_organization import ProjectOrganization
from .core_mcp_native_operation_projection_v10 import NativeOperationProjection

READ=frozenset(["db_status","db_describe_project","db_describe_table","db_query","db_query_sql_readonly","db_list_migrations","db_audit_log","db_export"])
DESTRUCTIVE=frozenset(["db_delete","db_rollback_migration"])
NATIVE_NAMES=tuple(["db_status","db_describe_project","db_describe_table","db_create_table","db_alter_table","db_query","db_query_sql_readonly","db_insert","db_import","db_upsert","db_update","db_delete","db_create_index","db_create_view","db_create_migration","db_list_migrations","db_rollback_migration","db_audit_log","db_export","db_set_override","db_link_memory"])


class NativeStructuredDataDenied(PermissionError):
    """Fixed diagnostic; do not disclose the original scope or SQL errors."""


def _deny():
    raise NativeStructuredDataDenied("native structured data operation refused") from None


# Only operations proven to address one existing native table. Project-wide
# metadata, raw SQL, joins, creation, and migration stay namespace-only.
_TABLE_METHODS={
    "db_describe_table":"describe_table","db_alter_table":"alter_table",
    "db_query":"query","db_insert":"insert","db_import":"import_rows",
    "db_upsert":"upsert","db_update":"update","db_delete":"delete",
    "db_create_index":"create_index","db_export":"export",
    "db_set_override":"set_override","db_link_memory":"link_memory",
}


@dataclass(frozen=True)
class SharedTableGrant:
    table_id:str
    logical_name:str
    scope:tuple[str,str]


def _table_selector(operation,request):
    if _TABLE_METHODS.get(operation)!=request["method"]:return None
    if operation=="db_export":return request["kwargs"].get("table")
    return request["args"][0] if request["args"] else None


class OrganizationSharedTableResolver:
    """Resolve an exact stable table ID in the real organization metadata.

    An association is never an authorization. The host supplies a separate
    current resource/effect/consent policy (including linked memory access).
    Host must serialize association and resource-grant mutation with the
    native request fence. No cross-store atomicity or production claim.
    """
    def __init__(self,*,organization,service,authorize_resource_by_host):
        if (type(organization) is not ProjectOrganization or
            type(service) is not PrivateStructuredData or
            not callable(authorize_resource_by_host)):_deny()
        self.organization=organization
        self.service=service
        self.authorize=authorize_resource_by_host

    def __call__(self,identity,project_id,operation,request):
        table_id=_table_selector(operation,request)
        if type(table_id) is not str or not table_id or len(table_id)>200:return None
        if self.authorize(identity,project_id,table_id,operation,request) is not True:return None
        ids=self.organization.list_resources(kind="database",project_id=project_id)["resource_ids"]
        if table_id not in ids:return None
        grant=self.service.table_locator_by_host(table_id)
        if grant is None:return None
        if self.authorize(identity,project_id,table_id,operation,request) is not True:return None
        return grant


class PrivateStructuredData(StructuredDataService):
    """Original methods with a host-only request and pre-commit fence.

    Opens a pre-existing, private copy only. No constructors on source
    backup/stage, no implicit schema repair, no creation of empty databases.
    Host must supply a verified derivative lease and serialize its lifecycle.
    """
    def __init__(self,path,*,lease_by_host,explicit_private_development=False):
        if explicit_private_development is not True or not callable(lease_by_host):_deny()
        self.path=Path(path)
        self._lease=lease_by_host
        self._lock=threading.RLock()
        self._project_resolver=None
        self._request=ContextVar("native_structured_data_request",default=None)
        self._lookup=ContextVar("native_structured_data_metadata_lookup",default=False)
        self._inode=self._pin()

    def _pin(self):
        try:
            if self._lease() is not True or not self.path.is_absolute() or self.path.resolve(strict=True)!=self.path:_deny()
            st=self.path.stat(); parent=self.path.parent.stat()
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)&0o077
                or parent.st_uid!=os.geteuid() or stat.S_IMODE(parent.st_mode)&0o077):_deny()
            for suffix in ("-wal","-shm","-journal"):
                side=self.path.with_name(self.path.name+suffix)
                if side.is_symlink():_deny()
            return st.st_dev,st.st_ino
        except (OSError,ValueError):
            _deny()

    def _current(self):
        req=self._request.get()
        if req is None or self._pin()!=self._inode or time.monotonic()>req["deadline"]:_deny()
        if req["recheck"]() is not True:_deny()
        return req

    @contextmanager
    def request(self,*,scope,operation,recheck,table_id=None):
        if self._request.get() is not None:_deny()
        token=self._request.set({"scope":scope,"operation":operation,"recheck":recheck,"table_id":table_id,
                                 "deadline":time.monotonic()+15})
        try:
            self._current()
            yield
        finally:
            self._request.reset(token)

    def table_locator_by_host(self,table_id):
        """Read only the stable native locator; no content or owner exposure."""
        if type(table_id) is not str or not table_id or len(table_id)>200:_deny()
        if self._pin()!=self._inode:_deny()
        from contextlib import closing
        with closing(sqlite3.connect(self.path.as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            row=db.execute("SELECT id,logical_name,owner_id,project_id FROM sd_tables WHERE id=?",(table_id,)).fetchone()
            if self._pin()!=self._inode:_deny()
            return SharedTableGrant(row[0],row[1],(row[2],row[3])) if row else None

    def _scope(self,owner_id,project_id):
        if (owner_id,project_id)!=self._current()["scope"]:_deny()
        return super()._scope(owner_id,project_id)

    def _table(self,conn,owner,project,logical):
        if (owner,project)!=self._current()["scope"]:_deny()
        token=self._lookup.set(True)
        try:
            row=super()._table(conn,owner,project,logical)
            granted=self._current()["table_id"]
            if granted is not None and row["id"]!=granted:_deny()
            return row
        finally:
            self._lookup.reset(token)

    def _connect(self):
        req=self._current()
        read=req["operation"] in READ
        db=sqlite3.connect(self.path.as_uri()+("?mode=ro" if read else "?mode=rw"),
                           uri=True,timeout=5,cached_statements=0,factory=_ClosingConnection)
        try:
            if self._pin()!=self._inode:_deny()
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA busy_timeout=5000")
            if read:db.execute("PRAGMA query_only=ON")
            else:db.execute("PRAGMA synchronous=FULL")
            db.set_progress_handler(lambda: int(time.monotonic()>req["deadline"]),1000)
            if req["operation"]=="db_query_sql_readonly":
                # Original logical-SQL rewrite is not a security boundary:
                # quoted/comma/nested table references can evade a regex.
                # SQLite itself denies every read outside the granted native
                # namespace, including system metadata and table functions.
                physical={r[0] for r in db.execute(
                    "SELECT physical_name FROM sd_tables WHERE owner_id=? AND project_id=?",req["scope"])}
                def authorizer(action,arg1,arg2,database,trigger):
                    if trigger is not None:return sqlite3.SQLITE_DENY
                    if action in (sqlite3.SQLITE_SELECT,sqlite3.SQLITE_RECURSIVE):
                        return sqlite3.SQLITE_OK
                    if action==sqlite3.SQLITE_READ:
                        # SQLite reports database=None for COUNT(*) on a
                        # table when no named column is actually read.
                        if arg1 in physical and (database=="main" or (database is None and arg2=="")):
                            return sqlite3.SQLITE_OK
                        if database=="main" and arg1=="sd_tables" and self._lookup.get():
                            return sqlite3.SQLITE_OK
                    if action==sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() not in (
                        "load_extension","readfile","writefile","eval","fts3_tokenizer"):
                        return sqlite3.SQLITE_OK
                    return sqlite3.SQLITE_DENY
                db.set_authorizer(authorizer)
            return db
        except BaseException:
            db.close()
            raise

    @contextmanager
    def _tx(self):
        with self._lock,self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                self._current()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise


def _register_native(private,invoke):
    """Original 21 typed signatures, with only project_id + real SDK Context.

    v9 runtime globals are never imported. All implementation calls go
    directly to the original StructuredDataService methods.
    """
    def db_status(ctx: Context, project_id: str):
        """Read-only. Return structured-data capability and inventory for one exact project."""
        return invoke(ctx, project_id, "db_status", "status", )

    def db_describe_project(ctx: Context, project_id: str):
        """Read-only. List structured tables and metadata for one exact project scope."""
        return invoke(ctx, project_id, "db_describe_project", "describe_project", )

    def db_describe_table(ctx: Context, project_id: str, table: str):
        """Read-only. Describe one logical project table; physical storage names are never exposed."""
        return invoke(ctx, project_id, "db_describe_table", "describe_table",  table)

    def db_create_table(
        ctx: Context, project_id: str,
        table: str,
        columns: list[dict[str, Any]],
        description: str = "",
        source_of_truth: str = "operational",
        agent_instructions: str = "",
        reason: str = "",
        idempotency_key: str | None = None,
    ):
        """WRITE ACTION. Create one project-scoped table from a validated declarative schema."""
        return invoke(ctx, project_id, "db_create_table", "create_table", 
            table,
            columns,
            description=description,
            source_of_truth=source_of_truth,
            agent_instructions=agent_instructions,
            reason=reason,
            idempotency_key=idempotency_key,
        )

    def db_alter_table(
        ctx: Context, project_id: str,
        table: str,
        action: str,
        column: dict[str, Any] | None = None,
        description: str | None = None,
        source_of_truth: str | None = None,
        agent_instructions: str | None = None,
        reason: str = "",
        idempotency_key: str | None = None,
    ):
        """WRITE ACTION. Safe additive ALTER (add_column/metadata); destructive DDL is refused."""
        return invoke(ctx, project_id, "db_alter_table", "alter_table", 
            table,
            action=action,
            column=column,
            description=description,
            source_of_truth=source_of_truth,
            agent_instructions=agent_instructions,
            reason=reason,
            idempotency_key=idempotency_key,
        )

    def db_query(
        ctx: Context, project_id: str,
        table: str,
        columns: list[str] | None = None,
        filters: dict[str, Any] | None = None,
        sort: list[dict[str, Any] | str] | None = None,
        joins: list[dict[str, Any]] | None = None,
        limit: int = 100,
        offset: int = 0,
        effective: bool = True,
    ):
        """Read-only. Structured project query with filters/sort/pagination and optional joins."""
        if joins:
            if not columns:
                return {"ok": False, "error": "joins require explicit qualified columns"}
            return invoke(ctx, project_id, "db_query", "query_join", 
                table,
                joins=joins,
                columns=columns,
                filters=filters,
                limit=limit,
                offset=offset,
            )
        return invoke(ctx, project_id, "db_query", "query", 
            table,
            columns=columns,
            filters=filters,
            sort=sort,
            limit=limit,
            offset=offset,
            effective=effective,
        )

    def db_query_sql_readonly(
        ctx: Context, project_id: str,
        sql: str,
        params: list[Any] | None = None,
        limit: int = 1000,
    ):
        """Read-only. Validated SELECT/WITH SQL restricted to logical tables in one project."""
        return invoke(ctx, project_id, "db_query_sql_readonly", "query_sql_readonly", 
            sql,
            params=params,
            limit=limit,
        )

    def db_insert(
        ctx: Context, project_id: str,
        table: str,
        values: dict[str, Any],
        reason: str = "",
        memory_id: str | None = None,
        idempotency_key: str | None = None,
    ):
        """WRITE ACTION. Insert one validated row and append project audit/provenance."""
        return invoke(ctx, project_id, "db_insert", "insert", 
            table,
            values,
            reason=reason,
            memory_id=memory_id,
            idempotency_key=idempotency_key,
        )

    def db_import(
        ctx: Context, project_id: str,
        table: str,
        content: str,
        format: str = "json",
        conflict_columns: list[str] | None = None,
        reason: str = "import",
        idempotency_key: str | None = None,
    ):
        """WRITE ACTION. Import CSV/JSON/JSONL into one project table."""
        return invoke(ctx, project_id, "db_import", "import_rows", 
            table,
            content,
            format=format,
            conflict_columns=conflict_columns,
            reason=reason,
            idempotency_key=idempotency_key,
        )

    def db_upsert(
        ctx: Context, project_id: str,
        table: str,
        rows: list[dict[str, Any]],
        conflict_columns: list[str],
        reason: str = "",
        memory_id: str | None = None,
        idempotency_key: str | None = None,
    ):
        """WRITE ACTION. Atomic bulk upsert with explicit conflict columns and audit."""
        return invoke(ctx, project_id, "db_upsert", "upsert", 
            table,
            rows,
            conflict_columns=conflict_columns,
            reason=reason,
            memory_id=memory_id,
            idempotency_key=idempotency_key,
        )

    def db_update(
        ctx: Context, project_id: str,
        table: str,
        filters: dict[str, Any],
        values: dict[str, Any],
        reason: str = "",
        memory_id: str | None = None,
        idempotency_key: str | None = None,
    ):
        """WRITE ACTION. Update only rows matching explicit structured filters."""
        return invoke(ctx, project_id, "db_update", "update", 
            table,
            filters,
            values,
            reason=reason,
            memory_id=memory_id,
            idempotency_key=idempotency_key,
        )

    def db_delete(
        ctx: Context, project_id: str,
        table: str,
        filters: dict[str, Any],
        confirm: bool = False,
        reason: str = "",
        memory_id: str | None = None,
        idempotency_key: str | None = None,
    ):
        """DESTRUCTIVE WRITE. Delete filtered rows only after fresh explicit confirm=true."""
        return invoke(ctx, project_id, "db_delete", "delete", 
            table,
            filters,
            confirm=confirm,
            reason=reason,
            memory_id=memory_id,
            idempotency_key=idempotency_key,
        )

    def db_create_index(
        ctx: Context, project_id: str,
        table: str,
        index_name: str,
        columns: list[str],
        unique: bool = False,
        reason: str = "",
    ):
        """WRITE ACTION. Create a validated project-table index."""
        return invoke(ctx, project_id, "db_create_index", "create_index", 
            table,
            index_name,
            columns,
            unique=unique,
            reason=reason,
        )

    def db_create_view(
        ctx: Context, project_id: str,
        name: str,
        query: dict[str, Any],
        description: str = "",
    ):
        """WRITE ACTION. Save a project-scoped structured query view."""
        return invoke(ctx, project_id, "db_create_view", "create_view", 
            name,
            query,
            description=description,
        )

    def db_create_migration(
        ctx: Context, project_id: str,
        title: str,
        operations: list[dict[str, Any]],
        description: str = "",
        apply: bool = True,
        confirm_destructive: bool = False,
    ):
        """WRITE ACTION. Record/apply safe additive migrations; destructive plans require review."""
        return invoke(ctx, project_id, "db_create_migration", "create_migration", 
            title,
            operations,
            description=description,
            apply=apply,
            confirm_destructive=confirm_destructive,
        )

    def db_list_migrations(ctx: Context, project_id: str, limit: int = 100):
        """Read-only. List project migration history and rollback plans."""
        return invoke(ctx, project_id, "db_list_migrations", "list_migrations",  limit=limit)

    def db_rollback_migration(
        ctx: Context, project_id: str,
        migration_id: str,
        confirm: bool = False,
    ):
        """DESTRUCTIVE WRITE. Preview first; rollback only after explicit confirm=true."""
        return invoke(ctx, project_id, "db_rollback_migration", "rollback_migration", 
            migration_id,
            confirm=confirm,
        )

    def db_audit_log(
        ctx: Context, project_id: str,
        table: str | None = None,
        row_key: str | None = None,
        operation: str | None = None,
        limit: int = 200,
    ):
        """Read-only. Return project-scoped structured-data provenance/audit events."""
        return invoke(ctx, project_id, "db_audit_log", "audit_log", 
            table=table,
            row_key=row_key,
            operation=operation,
            limit=limit,
        )

    def db_export(
        ctx: Context, project_id: str,
        table: str,
        format: str = "json",
        effective: bool = True,
        limit: int = 10000,
    ):
        """Read-only. Export one project table as JSON, JSONL or CSV."""
        return invoke(ctx, project_id, "db_export", "export", 
            table=table,
            format=format,
            effective=effective,
            limit=limit,
        )

    def db_set_override(
        ctx: Context, project_id: str,
        table: str,
        row_key: str,
        field_name: str,
        value: Any,
        priority: int = 100,
        reason: str = "",
        effective_from: str | None = None,
        expires_at: str | None = None,
        enabled: bool = True,
    ):
        """WRITE ACTION. Add an auditable precedence override without erasing raw values."""
        return invoke(ctx, project_id, "db_set_override", "set_override", 
            table,
            row_key,
            field_name,
            value,
            priority=priority,
            reason=reason,
            effective_from=effective_from,
            expires_at=expires_at,
            enabled=enabled,
        )

    def db_link_memory(
        ctx: Context, project_id: str,
        table: str,
        memory_id: str,
        row_key: str | None = None,
        relation: str = "rationale",
    ):
        """WRITE ACTION. Link project structured facts to persistent memory/rationale."""
        return invoke(ctx, project_id, "db_link_memory", "link_memory", 
            table,
            memory_id,
            row_key=row_key,
            relation=relation,
        )


    handlers=(
        db_status,
        db_describe_project,
        db_describe_table,
        db_create_table,
        db_alter_table,
        db_query,
        db_query_sql_readonly,
        db_insert,
        db_import,
        db_upsert,
        db_update,
        db_delete,
        db_create_index,
        db_create_view,
        db_create_migration,
        db_list_migrations,
        db_rollback_migration,
        db_audit_log,
        db_export,
        db_set_override,
        db_link_memory,
    )
    for handler in handlers:
        private.add_tool(handler,name=handler.__name__)


def attach_native_structured_data_catalog(app,*,service,resolve_scope_by_host,
                visible_by_host,existing_core_tools_by_host=(),
                include_existing_native_catalog_by_host=False,explicit_development_opt_in=False,
                workspace_gateway_by_host=None):
    """Attach the real private Structured Data service, optionally with native projections."""
    if type(service) is not PrivateStructuredData:_deny()
    return _attach_native_catalog(app,service=service,resolve_scope_by_host=resolve_scope_by_host,
        visible_by_host=visible_by_host,existing_core_tools_by_host=existing_core_tools_by_host,
        include_existing_native_catalog_by_host=include_existing_native_catalog_by_host,
        explicit_development_opt_in=explicit_development_opt_in,
        workspace_gateway_by_host=workspace_gateway_by_host)


def attach_existing_native_operation_catalog(app,*,existing_core_tools_by_host,
                                             explicit_development_opt_in=False):
    """Project only already registered handlers; never imply a ninth-store lease."""
    return _attach_native_catalog(app,service=None,resolve_scope_by_host=None,
        visible_by_host=None,existing_core_tools_by_host=existing_core_tools_by_host,
        include_existing_native_catalog_by_host=True,
        explicit_development_opt_in=explicit_development_opt_in)


def _attach_native_catalog(app,*,service,resolve_scope_by_host,
                visible_by_host,existing_core_tools_by_host,
                include_existing_native_catalog_by_host,explicit_development_opt_in,
                workspace_gateway_by_host=None):
    """Attach to the existing signed FileStore ASGI integration app before startup.

    Four public gateway tools plus the native file tool and, during the
    native Core transition, explicitly pinned existing grouped tools. The original
    SDK handlers live in an unmounted private registry, so a direct wire
    tools/call to a hidden native name cannot bypass catalog validation.
    Resolve callback grants either an ENTIRE original namespace or an
    exact SharedTableGrant for a supported single-table method. It must check effects, memory refs,
    consent and lease without reacquiring the already-held session broker.
    The host must provide the signed generation and lease; the adapter
    itself never opens a source or admits a generation.
    """
    if (explicit_development_opt_in is not True
        or type(include_existing_native_catalog_by_host) is not bool):_deny()
    if service is None:
        if (include_existing_native_catalog_by_host is not True
            or resolve_scope_by_host is not None or visible_by_host is not None):_deny()
    elif (type(service) is not PrivateStructuredData
        or not callable(resolve_scope_by_host) or not callable(visible_by_host)):_deny()
    public=app.state.v10_core_mcp
    router=app.state.v10_core_files
    known_grouped={"v10_core_knowledge","v10_core_projects_tasks","v10_core_events",
        "v10_core_mail_accounts","v10_core_mailbox","v10_core_plugins_search","v10_core_plugins_describe"}
    if (type(existing_core_tools_by_host) is not tuple
        or any(type(n) is not str or n not in known_grouped for n in existing_core_tools_by_host)
        or len(set(existing_core_tools_by_host))!=len(existing_core_tools_by_host)):_deny()
    previous={CORE_FILE_TOOL_NAME}|set(existing_core_tools_by_host)
    if (not isinstance(public,MCPServer) or not isinstance(router,CoreMcpFileStoreV10)
        or app.state.v10_live_readiness_policy is not None
        or {t.name for t in public._tool_manager.list_tools()}!=previous):_deny()
    if workspace_gateway_by_host is not None:
        from .plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway
        if (service is None or not isinstance(workspace_gateway_by_host,CoreSignedWitAccessGateway)
            or workspace_gateway_by_host._bridge is not router._bridge
            or workspace_gateway_by_host._files is None
            or workspace_gateway_by_host._files._store is not router._store):_deny()
    private=MCPServer("Postmaster private native structured data")

    def identity(ctx):
        if not isinstance(ctx,Context):_deny()
        return router._identity(ctx.headers)

    def invoke_current(current,project_id,operation_name,method,*args,**kwargs):
        try:
            if (operation_name not in NATIVE_NAMES or type(project_id) is not str
                or not project_id or len(project_id)>200):_deny()
            # Original session writer fence serializes revocation with
            # original native DB effects; no network calls inside it.
            with router._original_session_guard(current):
                if visible_by_host(current,operation_name) is not True:_deny()
                request={"method":method,"args":args,"kwargs":kwargs.copy()}
                grant=resolve_scope_by_host(current,project_id,operation_name,request)
                table_id=None
                if type(grant) is SharedTableGrant:
                    if _table_selector(operation_name,request)!=grant.table_id:_deny()
                    # Resolve from stable ID, never trust caller-provided
                    # storage namespace or the logical-name translation.
                    if service.table_locator_by_host(grant.table_id)!=grant:_deny()
                    scope=grant.scope
                    table_id=grant.table_id
                    if operation_name=="db_export":
                        kwargs["table"]=grant.logical_name
                    else:
                        args=(grant.logical_name,*args[1:])
                else:
                    scope=grant
                if (type(scope) is not tuple or len(scope)!=2
                    or any(type(v) is not str or not v for v in scope)):_deny()
                def recheck():
                    return (current.expires_at>int(time.time())
                        and visible_by_host(current,operation_name) is True
                        and resolve_scope_by_host(current,project_id,operation_name,request)==grant)
                fn=getattr(service,method)
                if "actor" in inspect.signature(fn).parameters:
                    kwargs["actor"]=current.caller.principal_id
                with service.request(scope=scope,operation=operation_name,recheck=recheck,table_id=table_id):
                    result=fn(*scope,*args,**kwargs)
                    service._current()
                if not isinstance(result,dict):_deny()
                result=dict(result)
                result.pop("owner_id",None)
                if "project_id" in result:result["project_id"]=project_id
                if table_id is not None:result["table_id"]=table_id
                return result
        except Exception:
            _deny()

    def invoke(ctx,project_id,operation_name,method,*args,**kwargs):
        try:
            return invoke_current(identity(ctx),project_id,operation_name,method,*args,**kwargs)
        except Exception:
            _deny()

    def workspace_database_read(current,*,action,table=None,columns=None,offset=0):
        # No client project or owner selection, SQL, write action or
        # shared-table inference. Use the same native effect boundary.
        project=router._effective_scope(current)[1]
        if action=="tables" and table is None and columns is None and offset==0:
            return invoke_current(current,project,"db_describe_project","describe_project")
        if (type(table) is not str or not 1<=len(table)<=63
            or type(offset) is not int or not 0<=offset<=100000):_deny()
        if action=="describe" and columns is None and offset==0:
            return invoke_current(current,project,"db_describe_table","describe_table",table)
        if (action=="rows" and type(columns) is list and 1<=len(columns)<=12
            and all(type(c) is str and 1<=len(c)<=63 for c in columns)
            and len(set(columns))==len(columns)):
            return invoke_current(current,project,"db_query","query",table,
                                  columns=columns,sort=["_row_id"],limit=21,offset=offset)
        _deny()

    bindings=()
    if service is not None:
        _register_native(private,invoke)
        if {t.name for t in private._tool_manager.list_tools()}!=set(NATIVE_NAMES):_deny()
        bindings=tuple(OperationBinding("database."+n,n,"database",
                         aliases=("dati strutturati","database",n.removeprefix("db_")),
                         risk="read" if n in READ else "destructive" if n in DESTRUCTIVE else "write",
                         approval_required=n in DESTRUCTIVE or n=="db_create_migration")
                       for n in NATIVE_NAMES)
    projection=None
    if include_existing_native_catalog_by_host:
        projection=NativeOperationProjection(list_original=public.list_tools,
            call_original=public.call_tool,registered_names=frozenset(previous),
            file_delete_available=router._approve_delete is not None)
        bindings+=projection.bindings

    async def list_native():
        rows=await private.list_tools()
        if projection is not None:rows+=await projection.list_tools()
        return rows

    async def call_native(name,args,ctx):
        if projection is not None and projection.has(name):
            return await projection.call_tool(name,args,ctx)
        if service is None:_deny()
        return await private.call_tool(name,args,ctx)

    def visible(ctx,b):
        current=identity(ctx)
        if projection is not None and projection.has(b.sdk_name):
            # Existing native handlers already enforce signed scope and
            # independent resource/effect policies. Discovery adds no grant.
            return True
        return service is not None and visible_by_host(current,b.sdk_name) is True

    def validate(ctx,b,args):
        if projection is not None and projection.has(b.sdk_name):
            # Revalidated against the exact projected SDK schema inside
            # call_native before the original handler can run.
            return type(args) is dict
        try:
            schema=next(t.parameters for t in private._tool_manager.list_tools() if t.name==b.sdk_name)
            if set(args)-set(schema.get("properties",{})):return False
            if len(json.dumps(args,allow_nan=False).encode("utf-8"))>1024*1024:return False
            return Draft202012Validator(schema).is_valid(args)
        except Exception:
            return False
    facade=ProgressiveCatalog(list_original=list_native,call_original=call_native,
        bindings_by_host=lambda:bindings,
        authenticate_by_host=lambda ctx:bool(identity(ctx)),
        visible_by_host=visible,
        validate_arguments_by_host=validate)

    async def postmaster_search(ctx:Context,query:str="",domain:str|None=None,
                                limit:int=8,cursor:str|None=None)->dict:
        """Find registered native operations by intent, name or domain."""
        return await facade.search(ctx=ctx,query=query,domain=domain,limit=limit,cursor=cursor)

    async def postmaster_describe(ctx:Context,operation_id:str)->dict:
        """Get the exact current operation schema and digest."""
        return await facade.describe(ctx=ctx,operation_id=operation_id)

    async def postmaster_execute(ctx:Context,operation_id:str,arguments:dict[str,Any],
                                 expected_schema_digest:str)->Any:
        """Execute an authorized native database operation with its schema digest."""
        return await facade.execute(ctx=ctx,operation_id=operation_id,arguments=arguments,
                                    expected_schema_digest=expected_schema_digest)

    async def postmaster_catalog(ctx:Context,include_schemas:bool=True)->dict:
        """Get the complete discoverable registered native catalog on demand."""
        result=await facade.catalog(ctx=ctx,include_schemas=include_schemas)
        if projection is not None:
            result["scope"]="registered_native_operations_and_reviewed_plugin_metadata"
            result["full_v9_product_parity_verified"]=False
            result["native_structured_data_attached"]=service is not None
            result["native_attachment_import_direct_tool"]=CORE_FILE_TOOL_NAME
        return result

    for fn in (postmaster_search,postmaster_describe,postmaster_execute,postmaster_catalog):
        public.add_tool(fn,name=fn.__name__)
    if {t.name for t in public._tool_manager.list_tools()}!=GATEWAY|previous:_deny()
    if workspace_gateway_by_host is not None:
        workspace_gateway_by_host.bind_workspace_database_read_by_host(workspace_database_read)
    return facade

"""First-party v10 Core MCP File Store dispatch, authenticated at the host edge.

Unlike an extension/Runner ToolCatalog entry, these are built-in Core
operations. The native MCP host MUST pass original Cloudflare Access JWT
request headers; no guest/tool argument contains a caller, tenant, session,
project, download_url, OAuth credential or plugin permission grant.

Native ChatGPT file IDs are resolved ONLY via a trusted MCP transport callback
which verifies an actual original attached file in the same authenticated
request. The agent cannot select the download URL or impersonate a source
by filling a JSON object. The first-party tools cannot access other actors'
files even within the same tenant.

Unmounted v10-only assembly adapter. The v9 server, MCP catalog and production
Portainer routes are neither imported nor altered by this module.
"""
from __future__ import annotations

from contextlib import contextmanager
from mcp.server.mcpserver import Context
import re
import time
from typing import Any, Callable, Mapping, Literal

from .file_store import FileStore, FileStoreError, _safe_filename
from .plugin_access_jwt_v10 import (
    AccessAuthenticationDenied, CoreAccessSessionBridge,
    CoreRequestIdentity,
)
from .plugin_tool_catalog_v10 import TrustedCaller
from .remote_file import OpenAIFile, RemoteFileError
from .remote_file_stream_v10 import import_openai_file_v10

_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ACTIONS = frozenset({"list", "inspect", "import_attached", "delete"})
_MAX_ARGUMENTS = 8192
_MAX_RESULT_ENTRIES = 100

# Precisely one advertised MCP tool contains bounded first-party operations.
# Names are intentionally not v9 "save_uploaded_file", preventing accidental
# overriding of existing routed commands during future gradual upgrade.
CORE_FILE_TOOL_NAME = "v10_core_files"

# This callback is registered in the *authenticated transport host*, not in
# a plugin, WIT import or agent-visible method. Its implementation can accept
# a file only if it was delivered by the native ChatGPT attachment channel
# for this exact actor/request; the source URL is never a tool parameter.
NativeFileResolver = Callable[[CoreRequestIdentity, str], OpenAIFile]
DeleteApproval = Callable[[CoreRequestIdentity, str, str], bool]


class CoreMcpFileDispatchDenied(PermissionError):
    """No file source, actor, scope, or Core authority could be verified."""


def _check_exact_args(arguments: dict, allowed: set[str], required: set[str]):
    if type(arguments) is not dict:
        raise CoreMcpFileDispatchDenied("Core file tool arguments must be an object")
    if len(repr(arguments)) > _MAX_ARGUMENTS:
        # Reject before any logging or error formatting: signed URL secrets
        # and large/malformed Base64 sources never belong in an MCP tool call.
        raise CoreMcpFileDispatchDenied("Core file tool arguments too large")
    if set(arguments) - allowed or not required.issubset(arguments):
        raise CoreMcpFileDispatchDenied("unknown or missing Core file arguments")


class CoreMcpFileStoreV10:
    """One compact authenticated MCP tool, backed by verified native Core.

    The host must mount this explicitly within the v10 authenticated MCP
    transport after the original JWT is made available, and must supply a
    request-local native attachment resolver. No global mutable caller state.
    """

    def __init__(
        self, *, bridge: CoreAccessSessionBridge, store: FileStore,
        resolve_native_attachment: NativeFileResolver,
        deletion_authorized_by_host: DeleteApproval | None = None,
        explicit_development_opt_in: bool = False,
    ) -> None:
        if (
            not isinstance(bridge, CoreAccessSessionBridge)
            or not isinstance(store, FileStore)
            or not callable(resolve_native_attachment)
            or (deletion_authorized_by_host is not None
                and not callable(deletion_authorized_by_host))
            or explicit_development_opt_in is not True
        ):
            raise TypeError("explicit verified Core MCP File Store assembly required")
        self._bridge = bridge
        self._store = store
        self._resolve = resolve_native_attachment
        # A model's "confirm":true is NOT human approval. Explicit host
        # authorization and revalidation are mandatory for destructive tools.
        self._approve_delete = deletion_authorized_by_host

    @staticmethod
    def tool_definition() -> dict[str, Any]:
        """One short, static MCP tool description instead of many tool schemas."""
        return {
            "name": CORE_FILE_TOOL_NAME,
            "description": (
                "Authenticated first-party Postmaster v10 File Store: list, "
                "inspect, import an attached native ChatGPT file, or delete "
                "your own file by exact SHA-256 confirmation. Files are "
                "always scoped to your verified Core account and group."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "inspect", "import_attached", "delete"],
                    },
                    "file_id": {"type": "string", "maxLength": 128},
                    "native_file_id": {"type": "string", "maxLength": 512},
                    "filename": {"type": "string", "maxLength": 255},
                    "description": {"type": "string", "maxLength": 4000},
                    "tag": {"type": "string", "maxLength": 64},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "offset": {"type": "integer", "minimum": 0, "maximum": 10000000},
                    "expected_sha256": {
                        "type": "string", "minLength": 64, "maxLength": 64,
                    },
                    "confirm": {"type": "boolean"},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
        }

    @contextmanager
    def _original_session_guard(self, identity: CoreRequestIdentity):
        """One short SQLite writer fence serializes all Core session revokes.

        Must be acquired before FileStore writer lock, never while transferring
        large HTTP request/response bodies or running an external DNS lookup.
        """
        if (
            not isinstance(identity, CoreRequestIdentity)
            or not isinstance(identity.caller, TrustedCaller)
            or type(identity.host_session_id) is not str
            or type(identity.expires_at) is not int
            or identity.expires_at <= int(time.time())
        ):
            raise CoreMcpFileDispatchDenied("original authenticated Core session required")
        broker = self._bridge._authority._broker
        with broker._lock, broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT principal_id,tenant_id,expires_at,revoked_at "
                "FROM v10_core_sessions WHERE session_id=?",
                (identity.host_session_id,),
            ).fetchone()
            if (
                row is None or row["principal_id"] != identity.caller.principal_id
                or row["tenant_id"] != identity.caller.tenant_id
                or row["revoked_at"] is not None
                or row["expires_at"] <= int(time.time())
            ):
                raise CoreMcpFileDispatchDenied("original Core session expired or revoked")
            yield

    def _identity(self, headers: Mapping[str, str]) -> CoreRequestIdentity:
        # NEVER accept identity through agent-controlled args or guessed
        # Cloudflare email headers; bridge requires a valid RS256 Access token.
        try:
            ctx = self._bridge.authenticate_headers(headers)
        except AccessAuthenticationDenied as exc:
            raise CoreMcpFileDispatchDenied(
                "verified original Core Access JWT required"
            ) from exc
        with self._original_session_guard(ctx):
            pass
        return ctx

    def _assert_same_current_identity(
        self, headers: Mapping[str, str], original: CoreRequestIdentity,
    ) -> None:
        # A long native stream may outlive the original Access token or be
        # revoked while bytes are received. Re-verify original signed token,
        # exact Core mapping and original *unchanged* session ID.
        current = self._identity(headers)
        if current != original:
            raise CoreMcpFileDispatchDenied("Core request identity changed during import")

    @staticmethod
    def _owned(info: dict[str, Any], ctx: CoreRequestIdentity) -> None:
        if (
            info.get("owner_id") != ctx.caller.principal_id
            or info.get("project_id") != ctx.caller.tenant_id
        ):
            # Do not distinguish foreign IDs from deleted/nonexistent IDs.
            raise CoreMcpFileDispatchDenied("Core private file unavailable")

    def _effective_scope(self, ctx: CoreRequestIdentity) -> tuple[str, str]:
        """Only the trusted Core host may install an original owner resolver.

        Session revocation remains bound to the REAL signed identity; an
        adoption NEVER forges a JWT or rewrites the host Core session.
        """
        resolver = getattr(self, "_trusted_scope_resolver", None)
        scope = (
            resolver(ctx) if resolver is not None
            else (ctx.caller.principal_id, ctx.caller.tenant_id)
        )
        if (
            not isinstance(scope, tuple) or len(scope) != 2
            or any(type(v) is not str or not 1 <= len(v) <= 128 for v in scope)
        ):
            raise CoreMcpFileDispatchDenied("original signed Core scope unavailable")
        return scope

    @staticmethod
    def _owned_scoped(info: dict[str, Any], scope: tuple[str, str]) -> None:
        if (info.get("owner_id"), info.get("project_id")) != scope:
            raise CoreMcpFileDispatchDenied("Core private file unavailable")

    def read_by_host_identity(self, *, identity: CoreRequestIdentity,
                              arguments: dict[str, Any]) -> dict[str, Any]:
        """Trusted host browser/SDK read path, never a transport endpoint."""
        if (not isinstance(identity, CoreRequestIdentity)
            or type(arguments) is not dict or len(repr(arguments)) > _MAX_ARGUMENTS
            or arguments.get("action") not in ("list", "inspect")):
            raise CoreMcpFileDispatchDenied("invalid Core file read")
        ctx=identity
        action=arguments["action"]
        scope=self._effective_scope(ctx)
        if action == "list":
            _check_exact_args(
                arguments, {"action", "limit", "offset", "tag"}, {"action"},
            )
            limit = arguments.get("limit", 25)
            offset = arguments.get("offset", 0)
            tag = arguments.get("tag")
            if (
                type(limit) is not int or not 1 <= limit <= _MAX_RESULT_ENTRIES
                or type(offset) is not int or not 0 <= offset <= 10000000
                or (tag is not None and (
                    type(tag) is not str or not 1 <= len(tag) <= 64
                ))
            ):
                raise CoreMcpFileDispatchDenied("invalid bounded file listing")
            with self._original_session_guard(ctx):
                files = self._store.list_files(
                    owner_id=scope[0],
                    project_id=scope[1],
                    include_global=False, limit=limit, offset=offset, tag=tag,
                )
                for info in files:
                    self._owned_scoped(info, scope)
            return {"ok": True, "files": files, "limit": limit, "offset": offset}
        if action == "inspect":
            _check_exact_args(arguments, {"action", "file_id"},
                              {"action", "file_id"})
            fid = arguments["file_id"]
            if type(fid) is not str or not _ID.fullmatch(fid):
                raise CoreMcpFileDispatchDenied("invalid private file ID")
            with self._original_session_guard(ctx):
                try:
                    info = self._store.get_info(fid)
                except FileStoreError as exc:
                    raise CoreMcpFileDispatchDenied(
                        "Core private file unavailable"
                    ) from exc
                self._owned_scoped(info, scope)
            return {"ok": True, "file": info}
        raise CoreMcpFileDispatchDenied("invalid Core file read")

    def invoke(
        self, *, headers: Mapping[str, str], arguments: dict[str, Any],
    ) -> dict[str, Any]:
        """Authorized tool result; host does not forward arbitrary plugin data."""
        if type(arguments) is not dict:
            raise CoreMcpFileDispatchDenied("invalid Core file arguments")
        if len(repr(arguments)) > _MAX_ARGUMENTS:
            raise CoreMcpFileDispatchDenied("oversized Core file arguments")
        action = arguments.get("action")
        if type(action) is not str or action not in _ACTIONS:
            raise CoreMcpFileDispatchDenied("unsupported Core file action")
        ctx = self._identity(headers)
        scope = self._effective_scope(ctx)
        if action in ("list", "inspect"):
            return self.read_by_host_identity(identity=ctx, arguments=arguments)
        if action == "delete":
            _check_exact_args(
                arguments,
                {"action", "file_id", "expected_sha256", "confirm"},
                {"action", "file_id", "expected_sha256", "confirm"},
            )
            fid = arguments["file_id"]
            sha = arguments["expected_sha256"]
            if (
                type(fid) is not str or not _ID.fullmatch(fid)
                or type(sha) is not str or not _SHA.fullmatch(sha)
                or arguments["confirm"] is not True
            ):
                raise CoreMcpFileDispatchDenied(
                    "delete requires an exact SHA-256 and explicit confirmation"
                )
            if self._approve_delete is None:
                raise CoreMcpFileDispatchDenied(
                    "Core file deletion requires separate trusted host approval"
                )
            def authorized_delete_guard():
                self._assert_same_current_identity(headers, ctx)
                if self._effective_scope(ctx) != scope:
                    raise CoreMcpFileDispatchDenied("Core adoption scope changed")
                if self._approve_delete(ctx, fid, sha) is not True:
                    raise CoreMcpFileDispatchDenied(
                        "trusted Core file deletion approval unavailable"
                    )
                return self._original_session_guard(ctx)
            with self._original_session_guard(ctx):
                try:
                    info = self._store.get_info(fid)
                except FileStoreError as exc:
                    raise CoreMcpFileDispatchDenied(
                        "Core private file unavailable"
                    ) from exc
                self._owned_scoped(info, scope)
                if info["sha256"] != sha:
                    raise CoreMcpFileDispatchDenied("stale private file digest")
            # After the preflight transaction closes, the store rechecks the
            # original sha and authority *inside* the actual DELETE commit.
            return self._store.delete(
                fid, expected_sha256=sha,
                before_commit=authorized_delete_guard,
            )

        _check_exact_args(
            arguments, {"action", "native_file_id", "filename", "description"},
            {"action", "native_file_id"},
        )
        native_id = arguments["native_file_id"]
        filename = arguments.get("filename")
        description = arguments.get("description", "")
        if (
            type(native_id) is not str or not 1 <= len(native_id) <= 512
            or (filename is not None and (
                type(filename) is not str or not 1 <= len(filename) <= 255
            ))
            or type(description) is not str or len(description) > 4000
        ):
            raise CoreMcpFileDispatchDenied("invalid native attachment arguments")
        if filename is not None:
            # Reject path traversal BEFORE host source resolver or network.
            filename = _safe_filename(filename)
        # Host resolver MUST obtain its source from the original authenticated
        # MCP request's native-file channel, never model-provided download_url.
        with self._original_session_guard(ctx):
            source = self._resolve(ctx, native_id)
            if (
                type(source) is not dict or source.get("file_id") != native_id
                or type(source.get("download_url")) is not str
            ):
                raise CoreMcpFileDispatchDenied(
                    "original native file not present in authenticated MCP request"
                )
        def before_commit():
            self._assert_same_current_identity(headers, ctx)
            if self._effective_scope(ctx) != scope:
                raise CoreMcpFileDispatchDenied("Core adoption scope changed")
            return self._original_session_guard(ctx)
        return import_openai_file_v10(
            store=self._store, source=source,
            owner_id=scope[0],
            project_id=scope[1],
            reauthorize=before_commit,
            filename=filename, description=description,
        )


def attach_core_file_tool_to_mcp_v10(
    mcp: Any, *, router: CoreMcpFileStoreV10,
    original_request_headers_by_host: Callable[[], Mapping[str, str]],
    sdk_transport_context_required: bool = False,
) -> None:
    """Register ONE Core-owned tool on a newly assembled v10 MCP server.

    This is the actual FastMCP add_tool boundary, but intentionally not
    called by legacy runtime.py/server.py. A v10 authenticated transport MUST
    implement original_request_headers_by_host using the CURRENT request's
    verified proxy/Access context, and register its own request-bound native
    attachment resolver before enabling this tool. No fallback to environment,
    global mutable caller, email headers or request argument identity exists.
    """
    if (
        not isinstance(router, CoreMcpFileStoreV10)
        or not callable(original_request_headers_by_host)
        or not callable(getattr(mcp, "add_tool", None))
        or type(sdk_transport_context_required) is not bool
    ):
        raise TypeError("paired v10 authenticated MCP host and Core file tools required")

    def v10_core_files(
        action: Literal["list", "inspect", "import_attached", "delete"],
        file_id: str | None = None,
        native_file_id: str | None = None,
        filename: str | None = None,
        description: str | None = None,
        tag: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
        expected_sha256: str | None = None,
        confirm: bool | None = None,
    ) -> dict[str, Any]:
        """Manage your own Core v10 files with original Access authorization.

        Import accepts a native ChatGPT attachment ID that the TRUSTED MCP
        host resolves from the original authenticated request. Signed URLs,
        owner IDs, tenant IDs and JWTs are never tool arguments. Deletion
        additionally requires an independent Core host approval policy.
        """
        supplied = {
            "action": action,
            "file_id": file_id,
            "native_file_id": native_file_id,
            "filename": filename,
            "description": description,
            "tag": tag,
            "limit": limit,
            "offset": offset,
            "expected_sha256": expected_sha256,
            "confirm": confirm,
        }
        args = {
            name: value for name, value in supplied.items()
            if value is not None
        }
        # The provider must be invoked once per MCP call, not bound when
        # tools are registered or cached across concurrent caller sessions.
        headers = original_request_headers_by_host()
        return router.invoke(headers=headers, arguments=args)

    if sdk_transport_context_required:
        # Official MCP v2 SDK injects Context from the CURRENT tool request.
        # It may schedule the handler on a separate task/thread from the
        # ASGI scope. A ContextVar from outer ASGI middleware CANNOT safely
        # be assumed to survive that hop. Read the actual SDK's per-call
        # HTTP headers and independently verify RS256 + Core session anew.
        # The ctx parameter is excluded from agent-visible tool JSON schema.
        def v10_core_files_sdk(
            action: Literal["list", "inspect", "import_attached", "delete"],
            ctx: Context,
            file_id: str | None = None,
            native_file_id: str | None = None,
            filename: str | None = None,
            description: str | None = None,
            tag: str | None = None,
            limit: int | None = None,
            offset: int | None = None,
            expected_sha256: str | None = None,
            confirm: bool | None = None,
        ) -> dict[str, Any]:
            """Built-in v10 File Store on the current signed MCP HTTP session."""
            headers = ctx.headers
            if not isinstance(headers, Mapping):
                raise CoreMcpFileDispatchDenied(
                    "original SDK per-request HTTP headers unavailable"
                )
            supplied = {
                "action": action,
                "file_id": file_id,
                "native_file_id": native_file_id,
                "filename": filename,
                "description": description,
                "tag": tag,
                "limit": limit,
                "offset": offset,
                "expected_sha256": expected_sha256,
                "confirm": confirm,
            }
            return router.invoke(
                headers=headers,
                arguments={
                    key:value for key,value in supplied.items()
                    if value is not None
                },
            )
        mcp.add_tool(v10_core_files_sdk, name=CORE_FILE_TOOL_NAME)
    else:
        # Host-only direct API retained for isolated unit tests and trusted
        # Core invocations; NEVER mount this variant on an external HTTP
        # transport because ContextVar may not survive SDK scheduling.
        mcp.add_tool(v10_core_files, name=CORE_FILE_TOOL_NAME)


__all__ = [
    "CoreMcpFileStoreV10", "CoreMcpFileDispatchDenied",
    "CORE_FILE_TOOL_NAME", "attach_core_file_tool_to_mcp_v10",
]

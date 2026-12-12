"""Original v10 signed-WIT progressive tool catalog on the REAL MCP v2 SDK.

The earlier reviewed WIT module's generic attach_to_mcp() takes a trusted
caller PROVIDER() with no SDK Context. That is suitable for a private Core
host API, not an externally mounted streamable-HTTP MCP SDK: work can move
across asyncio tasks/threads and lose outer ASGI ContextVars.

This adapter binds the three stable catalog tools using the MCP SDK's
injected, request-local Context.headers on EVERY operation. It verifies
original Cloudflare Access JWT -> Core principal+tenant+revocable session,
then delegates *only* to an original CoreReviewedWitProgressiveTools catalog
whose existing host-signed policy is still authoritative. A revocation or
changed JWT identity after an awaited guest WIT invocation blocks its result.

This is developer-only when explicitly attached to a new standalone
v10 MCPServer BEFORE startup. It does NOT attach to v9, auto-install plugins,
grant capabilities or authorize unreviewed WASM artifacts.
"""
from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any,Callable

from mcp.server import MCPServer
from mcp.server.mcpserver import Context

from .plugin_access_jwt_v10 import (
    AccessAuthenticationDenied,CoreAccessSessionBridge,
    CoreRequestIdentity,
)
from .plugin_reviewed_wit_progressive_tools_v10 import CoreReviewedWitProgressiveTools
from .plugin_tool_catalog_v10 import ToolCatalog,TrustedCaller


class CoreSignedMcpSDKDenied(PermissionError):
    """No original signed Access/Core owner or review for this MCP tool call."""


SDK_SIGNED_CATALOG_TOOLS=(
    "postmaster_tool_search",
    "postmaster_tool_describe",
    "postmaster_tool_invoke",
)


def attach_original_signed_wit_to_sdk_v10(
    mcp:MCPServer,*,
    reviewed:CoreReviewedWitProgressiveTools,
    bridge:CoreAccessSessionBridge,
    source_live_by_host:Callable[[],bool]|None=None,
    explicit_development_opt_in:bool=False,
)->None:
    """Register three *stable* tools with only original JWT/owner authority.

    Source-verified host construction required; the MCP agent NEVER supplies
    a caller, tenant, ResourceOwner consent or plugin installation ID.
    No plaintext bearer/JWT or source resource ID is logged or returned.
    """
    if (
        explicit_development_opt_in is not True
        or not isinstance(mcp,MCPServer)
        or not isinstance(reviewed,CoreReviewedWitProgressiveTools)
        or not isinstance(bridge,CoreAccessSessionBridge)
        or reviewed._wit._authority is not bridge._authority
        or reviewed._wit._services._authority is not bridge._authority
        or (source_live_by_host is not None
            and not callable(source_live_by_host))
        or not hasattr(mcp,"_tool_manager")
        or not isinstance(mcp._tool_manager.list_tools(),list)
    ):
        raise CoreSignedMcpSDKDenied(
            "original v10 Core JWT/MCP reviewed WIT host opt-in required"
        )
    existing={tool.name for tool in mcp._tool_manager.list_tools()}
    if any(tool in existing for tool in SDK_SIGNED_CATALOG_TOOLS):
        raise CoreSignedMcpSDKDenied("source signed catalog name collision")
    if len(existing)!=1 or "v10_core_files" not in existing:
        raise CoreSignedMcpSDKDenied(
            "original first-party v10 FileStore SDK must be the sole existing tool"
        )
    # The canonical original reviewed WIT catalog is source/instance pinned.
    # User-supplied catalog, guest callback or fake ToolCatalog cannot attach.
    catalog=reviewed.catalog
    if not isinstance(catalog,ToolCatalog) or not catalog.multi_tenant:
        raise CoreSignedMcpSDKDenied("untrusted external tenant catalog")

    def require_current(ctx:Context)->CoreRequestIdentity:
        if source_live_by_host is not None and source_live_by_host() is not True:
            raise CoreSignedMcpSDKDenied("original Core runtime no longer ready")
        if not isinstance(ctx,Context):
            raise CoreSignedMcpSDKDenied("official request-local MCP SDK Context required")
        headers=ctx.headers
        if not isinstance(headers,Mapping):
            raise CoreSignedMcpSDKDenied("original signed HTTP headers absent")
        try:
            identity=bridge.authenticate_headers(headers)
        except AccessAuthenticationDenied as exc:
            raise CoreSignedMcpSDKDenied("original signed Core Access session refused") from exc
        if (
            not isinstance(identity,CoreRequestIdentity)
            or not isinstance(identity.caller,TrustedCaller)
            or not identity.host_session_id
            or identity.expires_at<=__import__("time").time()
        ):
            raise CoreSignedMcpSDKDenied("original signed owner/tenant session unavailable")
        return identity

    def recheck_same(ctx:Context,original:CoreRequestIdentity)->None:
        current=require_current(ctx)
        if current!=original:
            raise CoreSignedMcpSDKDenied(
                "original signed Core session changed during reviewed WIT request"
            )

    def postmaster_tool_search(
        ctx:Context,
        query:str="",category:str|None=None,plugin_id:str|None=None,
        limit:int=8,cursor:str|None=None,
    )->dict[str,Any]:
        """Find only authorized signed reviewed plugin tools, by purpose."""
        original=require_current(ctx)
        result=catalog.search(
            original.caller,query,category=category,
            plugin_id=plugin_id,limit=limit,cursor=cursor,
        )
        recheck_same(ctx,original)
        return result

    def postmaster_tool_describe(
        tool_id:str,ctx:Context,
    )->dict[str,Any]:
        """Describe only a live Core-approved plugin export's exact schema."""
        original=require_current(ctx)
        result=catalog.describe(original.caller,tool_id)
        recheck_same(ctx,original)
        return result

    async def postmaster_tool_invoke(
        tool_id:str,arguments:dict[str,Any],
        expected_schema_digest:str,ctx:Context,
    )->dict[str,Any]:
        """Invoke reviewed WIT under original actor/owner rights, never self-grant."""
        original=require_current(ctx)
        # Guest and result are independently controlled by original source
        # CoreReviewedSignedWitServiceAdapter and ToolCatalog. The caller
        # is NOT supplied by the agent, tool ID, WIT or HTTP JSON body.
        result=await catalog.invoke(
            original.caller,tool_id,arguments,expected_schema_digest,
        )
        # The reviewed four-WIT source adapter produces one bounded,
        # explicit result schema. MCP SDK v2 emits structuredContent ONLY
        # for annotated dict-shaped outputs, not the original generic Any.
        # Reject any unexpected guest output before returning public data.
        if (
            type(result) is not dict
            or set(result)!={"contact_id","score","contact_revision",
                              "signed_contract_sha256","plugin_generation","note"}
            or type(result["contact_id"]) is not str
            or not 1<=len(result["contact_id"])<=80
            or type(result["score"]) is not int
            or not 0<=result["score"]<=2_147_483_647
            or type(result["contact_revision"]) is not int
            or not 1<=result["contact_revision"]<=2_000_000_000
            or type(result["plugin_generation"]) is not int
            or result["plugin_generation"]<1
            or type(result["signed_contract_sha256"]) is not str
            or len(result["signed_contract_sha256"])!=64
            or any(c not in "0123456789abcdef"
                   for c in result["signed_contract_sha256"])
            or result["note"]!="Core grants were checked at WIT execution and finalization"
        ):
            raise CoreSignedMcpSDKDenied(
                "original reviewed signed WIT result schema unavailable"
            )
        # Crucially, a signed JWT/session can be revoked while await runs.
        # Rechecking after the guest completes blocks the stale result.
        recheck_same(ctx,original)
        return result

    for func in (
        postmaster_tool_search,
        postmaster_tool_describe,
        postmaster_tool_invoke,
    ):
        mcp.add_tool(func,name=func.__name__)


# The official MCP SDK can IGNORE unknown supplied function arguments when
# decoding JSON-RPC tools/call. In a sensitive permission broker that must
# NEVER silently accept an attempted actor/tenant/session override, even
# though trusted Context.headers would prevent it from being authoritative.
# This strict, bounded input guard sits directly BEFORE the SDK ASGI app.
_MAX_SDK_JSON=65_536
_MAX_FRAMES=64
_SDK_CATALOG_ALLOWED={
    "postmaster_tool_search":frozenset({
        "query","category","plugin_id","limit","cursor",
    }),
    "postmaster_tool_describe":frozenset({"tool_id"}),
    "postmaster_tool_invoke":frozenset({
        "tool_id","arguments","expected_schema_digest",
    }),
}
_SDK_CATALOG_REQUIRED={
    "postmaster_tool_search":frozenset(),
    "postmaster_tool_describe":frozenset({"tool_id"}),
    "postmaster_tool_invoke":frozenset({
        "tool_id","arguments","expected_schema_digest",
    }),
}


def _unique_rpc_pairs(pairs:list[tuple[str,Any]])->dict[str,Any]:
    value={}
    for key,item in pairs:
        if key in value:
            raise CoreSignedMcpSDKDenied("duplicate external MCP JSON key")
        value[key]=item
    return value


def _check_exact_original_catalog_rpc(body:bytes)->None:
    """Only ORIGINAL three plugin SDK host tools get strict argument schema.

    No raw JWT, arbitrary untrusted principal or plugin data is copied into
    validation errors. The downstream official SDK still performs its own
    JSON-RPC and Pydantic type checks on all accepted requests.
    """
    if not body or len(body)>_MAX_SDK_JSON:
        raise CoreSignedMcpSDKDenied("invalid bounded original SDK JSON")
    try:
        rpc=json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_unique_rpc_pairs,
            parse_constant=lambda value:(_ for _ in ()).throw(
                CoreSignedMcpSDKDenied("nonfinite original MCP JSON rejected")
            ),
        )
    except (UnicodeError,TypeError,ValueError,RecursionError) as exc:
        raise CoreSignedMcpSDKDenied(
            "malformed or duplicate original MCP JSON"
        ) from exc
    if type(rpc) is not dict:
        raise CoreSignedMcpSDKDenied("original MCP JSON must be a single object")
    if rpc.get("method")!="tools/call":
        return
    params=rpc.get("params")
    if type(params) is not dict:
        raise CoreSignedMcpSDKDenied("original MCP call params missing")
    tool=params.get("name")
    if type(tool) is not str:
        raise CoreSignedMcpSDKDenied("original MCP tool name unavailable")
    if tool not in _SDK_CATALOG_ALLOWED:
        return
    if set(params)!={"name","arguments"}:
        raise CoreSignedMcpSDKDenied(
            "only exact signed catalog tool name and arguments are allowed"
        )
    args=params["arguments"]
    if (
        type(args) is not dict
        or set(args)-_SDK_CATALOG_ALLOWED[tool]
        or not _SDK_CATALOG_REQUIRED[tool].issubset(args)
    ):
        raise CoreSignedMcpSDKDenied(
            "unknown/missing original signed catalog arguments; caller/tenant fields forbidden"
        )


class CoreSignedCatalogSDKArgsGuard:
    """Bounded external ASGI envelope before official SDK tool decoding.

    The original CoreV10ASGIAssembly performs HTTPS Host, Access JWT and
    original native request provenance checks before invoking this wrapper.
    The extra guard is ONLY installed when reviewed WIT tools are explicitly
    attached; default FileStore/Core readiness remains unchanged.
    """

    def __init__(
        self,app:Callable,*,
        explicit_development_opt_in:bool=False,
    )->None:
        if not callable(app) or explicit_development_opt_in is not True:
            raise CoreSignedMcpSDKDenied(
                "explicit original signed catalog SDK ASGI wrapper required"
            )
        self._app=app

    async def __call__(self,scope,receive,send):
        if (
            scope.get("type")!="http"
            or scope.get("method")!="POST"
            or scope.get("path") not in {"/mcp","/mcp/"}
        ):
            await self._app(scope,receive,send)
            return
        chunks=[]
        total=0
        try:
            for index in range(_MAX_FRAMES):
                msg=await receive()
                if not isinstance(msg,dict) or msg.get("type")!="http.request":
                    raise CoreSignedMcpSDKDenied(
                        "partial or disconnected SDK tool input refused"
                    )
                frame=msg.get("body",b"")
                if type(frame) is not bytes:
                    raise CoreSignedMcpSDKDenied("invalid SDK request body frame")
                total+=len(frame)
                if total>_MAX_SDK_JSON:
                    raise CoreSignedMcpSDKDenied("oversized original SDK tool RPC")
                chunks.append(frame)
                if msg.get("more_body",False) is False:
                    break
            else:
                raise CoreSignedMcpSDKDenied("excessive fragmented MCP tool frames")
            body=b"".join(chunks)
            # Mismatched or duplicated Content-Length is rejected before
            # SDK parsing to prevent a proxy/ASGI framing ambiguity.
            sizes=[
                value for key,value in scope.get("headers",())
                if type(key) is bytes and key.lower()==b"content-length"
            ]
            if len(sizes)>1 or (sizes and (
                type(sizes[0]) is not bytes
                or not sizes[0].isascii() or not sizes[0].isdigit()
                or str(total).encode("ascii")!=sizes[0]
            )):
                raise CoreSignedMcpSDKDenied("noncanonical MCP HTTP request length")
            _check_exact_original_catalog_rpc(body)
        except (CoreSignedMcpSDKDenied,ValueError,TypeError):
            data=b"Forbidden"
            await send({
                "type":"http.response.start","status":403,
                "headers":[
                    (b"content-type",b"text/plain; charset=utf-8"),
                    (b"content-length",b"9"),
                    (b"cache-control",b"no-store"),
                    (b"x-content-type-options",b"nosniff"),
                ],
            })
            await send({
                "type":"http.response.body","body":data,"more_body":False,
            })
            return
        delivered=False

        async def original_sdk_receive():
            nonlocal delivered
            if not delivered:
                delivered=True
                return {
                    "type":"http.request","body":body,"more_body":False,
                }
            return await receive()

        await self._app(scope,original_sdk_receive,send)


__all__=[
    "CoreSignedMcpSDKDenied","SDK_SIGNED_CATALOG_TOOLS",
    "attach_original_signed_wit_to_sdk_v10",
    "CoreSignedCatalogSDKArgsGuard",
]

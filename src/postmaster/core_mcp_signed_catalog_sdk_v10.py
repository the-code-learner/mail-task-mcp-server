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
    )->Any:
        """Invoke reviewed WIT under original actor/owner rights, never self-grant."""
        original=require_current(ctx)
        # Guest and result are independently controlled by original source
        # CoreReviewedSignedWitServiceAdapter and ToolCatalog. The caller
        # is NOT supplied by the agent, tool ID, WIT or HTTP JSON body.
        result=await catalog.invoke(
            original.caller,tool_id,arguments,expected_schema_digest,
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


__all__=[
    "CoreSignedMcpSDKDenied","SDK_SIGNED_CATALOG_TOOLS",
    "attach_original_signed_wit_to_sdk_v10",
]

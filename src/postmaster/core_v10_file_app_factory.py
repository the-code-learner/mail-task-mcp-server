"""Standalone first-party v10 Core File Store FastMCP + ASGI app factory.

Builds a NEW MCP server, NOT the historical v9 global MCPServer imported from
postmaster.server/runtime. The verified Core browser WSGI runs through the
bounded streaming ASGI bridge, and the first-party v10 MCP file tool is
registered on this new SDK instance with original signed Access request scope.

All runtime dependencies, principal/tenant/JWKS policy, FileStore metadata
and host approvals must already have been constructed by the trusted Core
startup procedure; no model/HTTP/Runner caller supplies them.

This factory is an isolated assembly candidate, not an installer or a
complete Postmaster v10 server: original mail/scheduler/plugin routing and
MCP native attachment provenance remain separate explicit release gates.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Callable

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.routing import Mount

from .core_mcp_attachment_scope_v10 import CoreNativeAttachmentScopeV10
from .core_mcp_file_dispatch_v10 import (
    CoreMcpFileStoreV10, DeleteApproval,
    attach_core_file_tool_to_mcp_v10,
)
from .core_v10_asgi_assembly import (
    CoreV10ASGIAssembly, CoreV10SignedBrowserASGI,
)
from .file_store import FileStore
from .core_v10_live_readiness import (
    CoreV10LiveFileMcpReadiness,CoreV10ReadOnlyIngress,
)
from .plugin_access_jwt_v10 import CoreAccessSessionBridge
from .plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway
from .plugin_reviewed_wit_progressive_tools_v10 import CoreReviewedWitProgressiveTools
from .core_mcp_signed_catalog_sdk_v10 import (
    attach_original_signed_wit_to_sdk_v10,CoreSignedCatalogSDKArgsGuard,
)


def create_v10_core_files_app(
    *, signed_gateway:CoreSignedWitAccessGateway,
    access_bridge:CoreAccessSessionBridge,
    file_store:FileStore,
    public_host:str,
    deletion_authorized_by_host:DeleteApproval|None=None,
    verified_readiness_by_host:CoreV10LiveFileMcpReadiness|None=None,
    reviewed_plugin_tools:CoreReviewedWitProgressiveTools|None=None,
    explicit_development_opt_in:bool=False,
) -> Starlette:
    """Trusted Core startup assembly, one process-local instance per host.

    The caller MUST establish original JWT verifier/JWKS refresh, Core
    authority broker, stable storage mounts, host deletion policy and
    upstream HTTPS/proxy security before choosing the explicit opt-in.
    A single immutable public_host controls Access WSGI and SDK origin
    validation. Stateless JSON response disables SDK session sticky routing.
    """
    if (
        explicit_development_opt_in is not True
        or not isinstance(signed_gateway,CoreSignedWitAccessGateway)
        or not isinstance(access_bridge,CoreAccessSessionBridge)
        or signed_gateway._bridge is not access_bridge
        or not isinstance(file_store,FileStore)
        or signed_gateway._files is None
        or signed_gateway._files._store is not file_store
        or type(public_host) is not str
        or signed_gateway._host!=public_host
        or (
            reviewed_plugin_tools is not None
            and (
                not isinstance(reviewed_plugin_tools,CoreReviewedWitProgressiveTools)
                or reviewed_plugin_tools._wit._authority is not access_bridge._authority
                or verified_readiness_by_host is not None
            )
        )
        or (
            verified_readiness_by_host is not None
            and (
                not isinstance(
                    verified_readiness_by_host,CoreV10LiveFileMcpReadiness
                )
                or verified_readiness_by_host._bridge is not access_bridge
                or verified_readiness_by_host._gateway is not signed_gateway
                or verified_readiness_by_host._store is not file_store
                or verified_readiness_by_host._host!=public_host
            )
        )
    ):
        raise TypeError("paired signed original Core JWT, browser and FileStore required")
    native=CoreNativeAttachmentScopeV10(bridge=access_bridge)
    core_files=CoreMcpFileStoreV10(
        bridge=access_bridge,store=file_store,
        resolve_native_attachment=native.resolve_native_attachment,
        deletion_authorized_by_host=deletion_authorized_by_host,
        explicit_development_opt_in=True,
    )
    mcp=MCPServer(
        "Postmaster v10 first-party Core File Store (integration candidate)",
        instructions=(
            "Verified original Core Access session required. "
            "One first-party File Store tool operates only on the current "
            "authenticated principal and project group. "
            "ChatGPT native attachment import needs host-verified provenance; "
            "MCP JSON arguments never authorize a remote URL. "
            "Deletion needs independent Core host approval."
        ),
    )
    attach_core_file_tool_to_mcp_v10(
        mcp,router=core_files,
        original_request_headers_by_host=native.original_headers_from_current_request,
        sdk_transport_context_required=True,
    )
    if reviewed_plugin_tools is not None:
        # Only an unpromoted, explicit developer assembly may advertise
        # 3 additional original signed WIT tools. The existing verified
        # read-only Core deliberately pins EXACTLY one file tool and is
        # never silently widened by this integration slice.
        attach_original_signed_wit_to_sdk_v10(
            mcp,reviewed=reviewed_plugin_tools,
            bridge=access_bridge,explicit_development_opt_in=True,
        )
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[public_host],
        allowed_origins=["https://"+public_host],
    )
    mcp_subapp=mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=transport_security,
    )
    if reviewed_plugin_tools is not None:
        # The official MCP SDK may silently ignore unknown JSON arguments.
        # This bounded ASGI guard rejects forged caller/tenant/session fields
        # before SDK decoding; verified strict one-tool mode remains unchanged.
        mcp_subapp=CoreSignedCatalogSDKArgsGuard(
            mcp_subapp,explicit_development_opt_in=True,
        )
    browser=CoreV10SignedBrowserASGI(
        gateway=signed_gateway,bridge=access_bridge,store=file_store,
        public_host=public_host,explicit_development_opt_in=True,
    )
    assembly=CoreV10ASGIAssembly(
        browser=browser,native_scope=native,
        mcp_asgi=mcp_subapp,explicit_development_opt_in=True,
    )

    guarded_ingress = (
        CoreV10ReadOnlyIngress(assembly,verified_readiness_by_host)
        if verified_readiness_by_host is not None else assembly
    )

    @asynccontextmanager
    async def startup(app:Starlette):
        # The production SDK runs its Streamable HTTP session-manager in
        # an ASGI lifespan. The parent Starlette app owns that lifespan,
        # never the unrelated legacy v9 app/session-manager singleton.
        if verified_readiness_by_host is not None:
            receipt=verified_readiness_by_host.start_by_host(app)
            app.state.v10_core_live_readiness_receipt=receipt
        try:
            async with mcp.session_manager.run():
                yield
        finally:
            if verified_readiness_by_host is not None:
                verified_readiness_by_host.stop_by_host()
                app.state.v10_core_live_readiness_receipt=None

    app=Starlette(routes=[Mount("/",app=guarded_ingress)],lifespan=startup)
    if verified_readiness_by_host is not None:
        guarded_ingress.bind_by_host(app)
    # Private in-process host diagnostics only; not exposed as MCP or
    # ASGI routes and never directly serialized to a client response.
    app.state.v10_core_mcp=mcp
    app.state.v10_core_files=core_files
    app.state.v10_reviewed_plugin_tools=reviewed_plugin_tools
    app.state.v10_native_scope=native
    app.state.v10_signed_browser=browser
    # Core files-only staging: no fake claims about the other seven
    # Core/Runner services or a signed production runtime.
    app.state.v10_live_readiness_policy=verified_readiness_by_host
    app.state.v10_core_live_readiness_receipt=None
    return app


__all__=["create_v10_core_files_app"]

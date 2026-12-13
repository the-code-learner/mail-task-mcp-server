"""Actual first-party fresh native dormant mail-account metadata over signed MCP.

No guest account selection, plaintext credentials, host egress, live account
activation, original v9 global MailAccountStore list or privilege delegation.
The request-local signed JWT is inherited from the real Core SDK Context,
never a JSON or plugin-supplied actor / tenant / bearer parameter.
"""
from __future__ import annotations

import os
import re
from typing import Any,Literal,Mapping

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from v10_fresh_signed_owner_dormant_accounts import (
    SignedFreshDormantAccountEnrollment,
)

_NAME="v10_core_mail_accounts"
_ID=re.compile(r"fresh_[0-9a-f]{32}\Z")


class FreshNativeMailAccountMCPDenied(PermissionError):
    """Fixed refusal; no account, token or encryption key in errors."""


def _deny()->None:
    raise FreshNativeMailAccountMCPDenied(
        "signed fresh native mail-account metadata MCP denied"
    )


def install_fresh_native_mail_accounts_mcp_by_host(*,host:Any)->None:
    """Bind one bounded metadata-only SDK tool to actual original fresh Core."""
    try:
        if (
            host is None or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(host.access_bridge,CoreAccessSessionBridge)
            or not isinstance(
                host.mail_native.enrollment,
                SignedFreshDormantAccountEnrollment,
            )
            or host.mail_native.enrollment._bridge is not host.access_bridge
            or host.mail_native.smtp_imap_transport_allowed is not False
            or host.mail_native.public_tracking_allowed is not False
            or host.mailbox is not None
        ):
            _deny()
        mcp=host.original_app.state.v10_core_mcp
        if not isinstance(mcp,MCPServer):
            _deny()
        before={tool.name for tool in mcp._tool_manager.list_tools()}
        if _NAME in before or not {
            "v10_core_files","v10_core_knowledge","v10_core_projects_tasks",
        }<=before:
            _deny()
        router=host.original_app.state.v10_core_files
        host.recheck_by_host()

        def v10_core_mail_accounts(
            action:Literal["list","inspect"],
            ctx:Context,
            account_id:str|None=None,
        )->dict[str,Any]:
            """List or inspect your own disabled encrypted mail configurations.

            Signed Core JWT scope comes exclusively from authenticated MCP
            transport; plaintext passwords, IMAP/SMTP, mail send and global
            account mutation are unavailable.
            """
            try:
                host.recheck_thread_safe_by_host()
                if (
                    not isinstance(ctx,Context)
                    or not isinstance(ctx.headers,Mapping)
                    or action not in ("list","inspect")
                    or (account_id is not None and (
                        type(account_id) is not str
                        or _ID.fullmatch(account_id) is None
                    ))
                    or (action=="list" and account_id is not None)
                    or (action=="inspect" and account_id is None)
                ):
                    _deny()
                signed=host.access_bridge.authenticate_headers(ctx.headers)
                if host.effective_scope_by_host(signed)!=(
                    signed.caller.principal_id,signed.caller.tenant_id,
                ):
                    _deny()
                # Repeat original signed session+grant fence used by all
                # native Core tools; no fallback to global v9 account list.
                with router._original_session_guard(signed):
                    matches=[
                        value for key,value in ctx.headers.items()
                        if type(key) is str
                        and key.lower()=="cf-access-jwt-assertion"
                    ]
                    if (
                        len(matches)!=1 or type(matches[0]) is not str
                        or not 1<=len(matches[0])<=8192
                    ):
                        _deny()
                    jwt=matches[0]
                    own=host.mail_native.enrollment.list_own(headers={
                        "Cf-Access-Jwt-Assertion":jwt,
                    })
                    if action=="list":
                        result={
                            "accounts":list(own),
                            "count":len(own),
                            "credential_secret_returned":False,
                            "transport_authorized":False,
                        }
                    else:
                        selected=next(
                            (a for a in own if a["id"]==account_id),None,
                        )
                        if selected is None:
                            _deny()
                        result={
                            "account":selected,
                            "credential_secret_returned":False,
                            "transport_authorized":False,
                        }
                    host.recheck_thread_safe_by_host()
                    return result
            except BaseException:
                _deny()

        mcp.add_tool(v10_core_mail_accounts,name=_NAME)
        if {tool.name for tool in mcp._tool_manager.list_tools()}!=before|{_NAME}:
            _deny()
    except BaseException:
        _deny()


__all__=("install_fresh_native_mail_accounts_mcp_by_host",
         "FreshNativeMailAccountMCPDenied")

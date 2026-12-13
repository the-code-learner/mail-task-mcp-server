"""Original signed fresh Core HTTPS owner-only dormant mail enrollment page.

The endpoint is installed ONLY by the real source-free native Core factory.
No MCP tool/guest callback/public sender/IMAP process is registered. An
authenticated owner may store encrypted DISABLED account configuration via a
TLS browser form and a one-use session-bound CSRF challenge. Nothing leaves
the Core except that owner's safe account metadata; no plaintext credential
is logged, copied to URL, returned, or exposed to plugin tools.
"""
from __future__ import annotations

import html
import os
import re
from typing import Any
from urllib.parse import parse_qsl

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from v10_fresh_signed_owner_dormant_accounts import (
    FreshDormantAccountDenied,SignedFreshDormantAccountEnrollment,
)

_PATH="/owner/v10/accounts"
_ROTATE_PATH="/owner/v10/accounts/rotate"
_MAX_POST=8192
_CONTROL=re.compile(r"%(?![a-fA-F0-9]{2})")
_FIXED_HEADERS={
    "Cache-Control":"no-store, no-cache, max-age=0, must-revalidate",
    "Pragma":"no-cache",
    "X-Content-Type-Options":"nosniff",
    "Referrer-Policy":"no-referrer",
    "X-Frame-Options":"DENY",
    "Content-Security-Policy":
        "default-src 'none'; script-src 'none'; style-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
}


class FreshOwnerWebDenied(PermissionError):
    """Fixed refusal, never reflect account form values or JWT."""


def _deny()->None:
    raise FreshOwnerWebDenied("original signed owner dormant mail page denied")


def _respond(body:str,status:int=200)->Response:
    return Response(
        body,status_code=status,
        media_type="text/html; charset=utf-8",
        headers=_FIXED_HEADERS,
    )


def _owner_headers(request:Request,public_host:str)->dict[str,str]:
    try:
        # The real Core ASGI ingress already performs its physical witness
        # and validated JWT/session check before FastMCP. Authenticate
        # AGAIN here because this is a distinct first-party browser route.
        header_values=[
            v for k,v in request.scope.get("headers",[])
            if k.lower()==b"cf-access-jwt-assertion"
        ]
        if (
            request.scope.get("type")!="http"
            or request.url.scheme!="https"
            or request.headers.get("host")!=public_host
            or len(header_values)!=1
            or len(header_values[0])>8192
        ):
            _deny()
        jwt=header_values[0].decode("ascii")
        if not jwt or any(c.isspace() for c in jwt):
            _deny()
        return {"Cf-Access-Jwt-Assertion":jwt}
    except BaseException:
        _deny()


def _fields_from_post(request:Request,raw:bytes)->tuple[str,dict[str,str]]:
    try:
        if (
            not 1<=len(raw)<=_MAX_POST
            or request.headers.get("content-type","").split(";",1)[0].strip().lower()
              !="application/x-www-form-urlencoded"
            or not request.headers.get("content-length","").isdigit()
            or int(request.headers["content-length"])!=len(raw)
            or request.headers.get("origin")!=(
                "https://"+request.headers["host"]
            )
        ):
            _deny()
        wire=raw.decode("ascii")
        if _CONTROL.search(wire):
            _deny()
        pairs=parse_qsl(
            wire,strict_parsing=True,keep_blank_values=True,
            encoding="utf-8",errors="strict",max_num_fields=16,
        )
        if len(pairs)!=13 or len({k for k,_ in pairs})!=13:
            _deny()
        fields=dict(pairs)
        csrf=fields.pop("csrf",None)
        if type(csrf) is not str:
            _deny()
        return csrf,fields
    except BaseException:
        _deny()


def _rotation_from_post(request:Request,raw:bytes)->tuple[str,str,str,str]:
    """Strict independent form, never accepts enabled/default/egress flags."""
    try:
        if (
            not 1<=len(raw)<=_MAX_POST
            or request.headers.get("content-type","").split(";",1)[0].strip().lower()
              !="application/x-www-form-urlencoded"
            or not request.headers.get("content-length","").isdigit()
            or int(request.headers["content-length"])!=len(raw)
            or request.headers.get("origin")!=(
                "https://"+request.headers["host"]
            )
        ):
            _deny()
        wire=raw.decode("ascii")
        if _CONTROL.search(wire):
            _deny()
        pairs=parse_qsl(
            wire,strict_parsing=True,keep_blank_values=True,
            encoding="utf-8",errors="strict",max_num_fields=4,
        )
        if len(pairs)!=4 or set(k for k,_ in pairs)!={
            "csrf","account_id","imap_password","smtp_password",
        }:
            _deny()
        fields=dict(pairs)
        if len(fields)!=4:
            _deny()
        return (
            fields["csrf"],fields["account_id"],
            fields["imap_password"],fields["smtp_password"],
        )
    except BaseException:
        _deny()


def _owner_page(
    *,csrf:str,
    owned:tuple[dict[str,str],...],
    created:bool=False,rotated:bool=False,
)->str:
    if (
        type(csrf) is not str or len(csrf)!=43
        or not isinstance(owned,tuple) or len(owned)>128
    ):
        _deny()
    inputs=(
        ("label","Account label","text","Mail account"),
        ("email_address","Email address","email",""),
        ("imap_host","IMAP host","text",""),
        ("imap_port","IMAP port","number","993"),
        ("imap_username","IMAP login","text",""),
        ("imap_password","IMAP app password","password",""),
        ("smtp_host","SMTP host","text",""),
        ("smtp_port","SMTP port","number","465"),
        ("smtp_username","SMTP login","text",""),
        ("smtp_password","SMTP app password","password",""),
    )
    fields=[]
    for name,title,kind,default in inputs:
        fields.append(
            '<label>'+html.escape(title)+
            '<input required autocomplete="off" type="'+kind+
            '" name="'+name+'" value="'+html.escape(default,quote=True)+
            '"></label>'
        )
    fields.extend([
        '<label>IMAP encryption<select name="imap_security">'
        '<option value="ssl">Implicit TLS</option>'
        '<option value="starttls">STARTTLS</option></select></label>',
        '<label>SMTP encryption<select name="smtp_security">'
        '<option value="ssl">Implicit TLS</option>'
        '<option value="starttls">STARTTLS</option></select></label>',
    ])
    table="".join(
        "<li>"+html.escape(item["label"])+" — "+
        html.escape(item["email_address"])+" (disabled, no SMTP/IMAP)"
        '<form method="post" action="'+_ROTATE_PATH+'" autocomplete="off">'
        '<input type="hidden" name="csrf" value="'+html.escape(csrf,quote=True)+'">'
        '<input type="hidden" name="account_id" value="'+
        html.escape(item["id"],quote=True)+'">'
        '<label>New IMAP password<input type="password" name="imap_password" '
        'autocomplete="new-password" minlength="8" required></label>'
        '<label>New SMTP password<input type="password" name="smtp_password" '
        'autocomplete="new-password" minlength="8" required></label>'
        "<button type='submit'>Rotate credentials; keep disabled</button></form></li>"
        for item in owned
    )
    message=(
        "<p>Encrypted dormant account saved. No email was sent.</p>"
        if created else (
            "<p>Dormant encrypted credentials rotated. No mail connection opened.</p>"
            if rotated else ""
        )
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>v10 Owner — dormant email setup</title></head><body>"
        "<h1>Signed v10 owner: encrypted dormant email accounts</h1>"
        "<p>This is configuration storage only. SMTP, IMAP, tracking, "
        "AMP, scheduled delivery and plugin access are disabled.</p>"
        +message+"<h2>Your dormant accounts</h2><ul>"+table+"</ul>"
        "<h2>Save an account without activating it</h2>"
        '<form method="post" action="'+_PATH+'" autocomplete="off">'
        '<input type="hidden" name="csrf" value="'+html.escape(csrf,quote=True)+'">'
        +"".join(fields)+
        "<button type='submit'>Save encrypted, disabled account</button></form>"
        "</body></html>"
    )


def install_fresh_original_owner_account_web_by_host(
    *,host:Any,public_host:str,
)->None:
    """Host-only binding to the same genuine JWT/ASGI native fresh Core."""
    try:
        if (
            host is None or os.geteuid()!=65532
            or type(public_host) is not str
            or not 1<=len(public_host)<=253
            or not isinstance(host.access_bridge,CoreAccessSessionBridge)
            or not isinstance(
                host.mail_native.enrollment,
                SignedFreshDormantAccountEnrollment,
            )
            or host.mail_native.enrollment._bridge is not host.access_bridge
            or any(getattr(route,"path",None) in (_PATH,_ROTATE_PATH)
                   for route in host.original_app.router.routes)
        ):
            _deny()
        host._active()

        async def route(request:Request)->Response:
            headers=None
            try:
                host.recheck_by_host()
                headers=_owner_headers(request,public_host)
                signed=host.mail_native.enrollment.signed_owner(headers)
                if host.effective_scope_by_host(signed)!=(
                    signed.caller.principal_id,signed.caller.tenant_id,
                ):
                    _deny()
            except BaseException:
                # The outer Core returns 503 for physical tampering before
                # this route. Invalid JWT/host/scheme is not an implicit
                # new session, and no secret-bearing page can be shown.
                return _respond("Forbidden",403)
            try:
                if request.method=="GET":
                    owned=host.mail_native.enrollment.list_own(headers=headers)
                    csrf=host.mail_native.enrollment.issue_one_use_csrf(
                        headers=headers,
                    )
                    host.recheck_by_host()
                    return _respond(_owner_page(csrf=csrf,owned=owned))
                if request.method!="POST":
                    _deny()
                content_length=request.headers.get("content-length","")
                if (
                    not content_length.isascii() or not content_length.isdecimal()
                    or not 1<=int(content_length)<=_MAX_POST
                ):
                    _deny()
                raw=await request.body()
                rotated=request.url.path==_ROTATE_PATH
                if rotated:
                    csrf,account_id,imap_password,smtp_password=(
                        _rotation_from_post(request,raw)
                    )
                    host.mail_native.enrollment.rotate_dormant_credentials(
                        headers=headers,csrf=csrf,account_id=account_id,
                        imap_password=imap_password,
                        smtp_password=smtp_password,
                    )
                elif request.url.path==_PATH:
                    csrf,fields=_fields_from_post(request,raw)
                    host.mail_native.enrollment.create_dormant(
                        headers=headers,csrf=csrf,fields=fields,
                    )
                else:
                    _deny()
                owned=host.mail_native.enrollment.list_own(headers=headers)
                new_csrf=host.mail_native.enrollment.issue_one_use_csrf(
                    headers=headers,
                )
                host.recheck_by_host()
                return _respond(_owner_page(
                    csrf=new_csrf,owned=owned,
                    created=not rotated,rotated=rotated,
                ))
            except (FreshOwnerWebDenied,FreshDormantAccountDenied):
                return _respond("Forbidden",403)
            except BaseException:
                return _respond("Unavailable",503)

        # The original signed Core factory mounts the MCP guarded SDK
        # at "/" as a CATCH-ALL first route. Append would silently send
        # this new page into the unrelated SDK, never to the signed
        # owner handler. Insert the exact narrowly scoped owner route
        # BEFORE that mount, still inside the outer physical ASGI fence.
        host.original_app.router.routes.insert(
            0,Route(_PATH,endpoint=route,methods=["GET","POST"]),
        )
        host.original_app.router.routes.insert(
            0,Route(_ROTATE_PATH,endpoint=route,methods=["POST"]),
        )
    except BaseException:
        _deny()


__all__=("install_fresh_original_owner_account_web_by_host",)

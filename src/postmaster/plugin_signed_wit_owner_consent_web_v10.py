"""Opt-in real per-resource owner consent HTML/WSGI for signed v10 plugins.

Distinct from publisher administrator page: this frontend lists ONLY resources
which the authenticated actor was independently authorized to approve by the
Core host. The owner must confirm EACH selected grant, with the original
session-bound HMAC review and separate host CSRF, then may revoke their own
old consent even after signer revocation. No account/user ID or resource
selection is accepted from untrusted HTTP headers or arbitrary form data.

The host must explicitly mount behind trusted HTTPS authentication. This
module is not imported by the deployed Postmaster v9 WebGUI/MCP.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from html import escape
import json
import re
import secrets
from typing import Callable,Mapping
from urllib.parse import parse_qs

from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,CoreOwnerGrantDenied,
)
from .plugin_tool_catalog_v10 import TrustedCaller
from .plugin_wit_permission_review_v10 import SignedWitPermissionReview
from .plugin_signed_wit_admin_console_v10 import _CSS,_e,_hidden

_PATH="/owner/v10/wit"
_FORMS={
    "/stage":frozenset({
        "csrf","installation_id","artifact_sha256",
        "generation","signed_review_digest","requirement_index",
    }),
    "/approve":frozenset({
        "csrf","request_id","review_digest","confirm",
    }),
    "/revoke":frozenset({
        "csrf","grant_id","signed_review_digest","confirm",
    }),
}
_MAX_POST=8192


class CoreOwnerConsentPageDenied(SurfaceDenied):
    """Authenticated owner consent browser action unavailable or unsafe."""


@dataclass(frozen=True,repr=False)
class AuthenticatedCoreResourceOwner:
    """Trusted Core middleware return value; never parsed from HTTP headers."""
    caller:TrustedCaller
    session_id:str


class CoreSignedWitOwnerConsentWSGI:
    """Standalone owner-facing WSGI UI; no route auto-registration."""

    def __init__(
        self,*,flow:CoreSignedWitOwnerGrantFlow,
        trusted_identity:Callable[[Mapping],AuthenticatedCoreResourceOwner|None],
        trusted_signed_plans:Callable[
            [TrustedCaller],tuple[SignedWitPermissionReview,...],
        ],allowed_origin:str,csrf_host_key:bytes,
    )->None:
        if (
            not isinstance(flow,CoreSignedWitOwnerGrantFlow)
            or not callable(trusted_identity)
            or not callable(trusted_signed_plans)
            or type(allowed_origin) is not str
            or re.fullmatch(
                r"https://[a-zA-Z0-9.-]+(?::[1-9][0-9]{0,4})?",
                allowed_origin,
            ) is None
            or type(csrf_host_key) is not bytes
            or len(csrf_host_key)!=32
        ):
            raise TypeError(
                "Core owner consent, trusted independent login/plans and HTTPS CSRF key required"
            )
        self._flow=flow
        self._identity=trusted_identity
        self._plans=trusted_signed_plans
        self._origin=allowed_origin
        self._csrf_key=csrf_host_key

    def _owner(self,environ:Mapping)->AuthenticatedCoreResourceOwner:
        try:
            auth=self._identity(environ)
        except Exception as exc:
            raise CoreOwnerConsentPageDenied("host owner authentication unavailable") from exc
        if (
            not isinstance(auth,AuthenticatedCoreResourceOwner)
            or not isinstance(auth.caller,TrustedCaller)
            or not auth.caller.principal_id
            or auth.caller.principal_id.startswith("plugin:")
            or type(auth.session_id) is not str
        ):
            raise CoreOwnerConsentPageDenied("trusted Core owner session required")
        return auth

    def _csrf(self,auth:AuthenticatedCoreResourceOwner)->str:
        obj={
            "v":1,"tenant":auth.caller.tenant_id,
            "owner":auth.caller.principal_id,
            "session":auth.session_id,
            "origin":self._origin,
        }
        wire=json.dumps(
            obj,sort_keys=True,separators=(",",":"),
        ).encode("ascii")
        return hmac.new(
            self._csrf_key,b"postmaster.v10.owner-consent.csrf.v1\0"+wire,
            hashlib.sha256,
        ).hexdigest()

    def _trusted_plans(
        self,auth:AuthenticatedCoreResourceOwner,
    )->tuple[SignedWitPermissionReview,...]:
        try:
            plans=self._plans(auth.caller)
        except Exception as exc:
            raise CoreOwnerConsentPageDenied(
                "signed Core owner resource inventory unavailable"
            ) from exc
        if (
            type(plans) is not tuple
            or len(plans)>128
            or any(
                not isinstance(p,SignedWitPermissionReview)
                or p.tenant_id!=auth.caller.tenant_id
                for p in plans
            )
            or len({
                (p.installation_id,p.generation,p.review_digest)
                for p in plans
            })!=len(plans)
        ):
            raise CoreOwnerConsentPageDenied(
                "ambiguous or cross-tenant original signed host plans"
            )
        return plans

    def _resolve(self,auth:AuthenticatedCoreResourceOwner,form:dict):
        try:
            generation=int(form["generation"])
        except (ValueError,TypeError) as exc:
            raise CoreOwnerConsentPageDenied(
                "invalid signed installation generation"
            ) from exc
        plans=tuple(
            p for p in self._trusted_plans(auth)
            if p.installation_id==form.get("installation_id")
            and p.artifact_sha256==form.get("artifact_sha256")
            and p.generation==generation
            and p.review_digest==form.get("signed_review_digest")
        )
        if len(plans)!=1:
            raise CoreOwnerConsentPageDenied(
                "signed owner plan no longer in trusted Core host inventory"
            )
        return plans[0]

    def _form(self,environ:Mapping,auth:AuthenticatedCoreResourceOwner,suffix:str)->dict:
        if (
            environ.get("wsgi.url_scheme")!="https"
            or environ.get("HTTP_ORIGIN")!=self._origin
            or environ.get("CONTENT_TYPE")!="application/x-www-form-urlencoded"
            or suffix not in _FORMS
        ):
            raise CoreOwnerConsentPageDenied(
                "untrusted Core resource consent origin or request format"
            )
        size=environ.get("CONTENT_LENGTH")
        if type(size) is not str or not size.isdecimal() or not 1<=int(size)<=_MAX_POST:
            raise CoreOwnerConsentPageDenied("resource consent body size denied")
        stream=environ.get("wsgi.input")
        if stream is None or not hasattr(stream,"read"):
            raise CoreOwnerConsentPageDenied("resource consent form missing")
        raw=stream.read(int(size))
        if type(raw) is not bytes or len(raw)!=int(size) or b"\x00" in raw:
            raise CoreOwnerConsentPageDenied("untrusted owner consent form body")
        try:
            parsed=parse_qs(
                raw.decode("utf-8","strict"),
                strict_parsing=True,keep_blank_values=False,
                max_num_fields=12,encoding="utf-8",errors="strict",
            )
        except (UnicodeError,ValueError) as exc:
            raise CoreOwnerConsentPageDenied(
                "invalid resource owner form encoding"
            ) from exc
        if (
            set(parsed)!=_FORMS[suffix]
            or any(len(values)!=1 or len(values[0])>256 for values in parsed.values())
        ):
            raise CoreOwnerConsentPageDenied(
                "unexpected selected resource field or duplicate form input"
            )
        form={name:values[0] for name,values in parsed.items()}
        if not hmac.compare_digest(form["csrf"],self._csrf(auth)):
            raise CoreOwnerConsentPageDenied(
                "stale or different original resource owner CSRF"
            )
        if suffix in ("/approve","/revoke") and form.get("confirm")!="yes":
            raise CoreOwnerConsentPageDenied(
                "explicit exact resource owner consent checkbox required"
            )
        return form

    def _action(self,*,suffix:str,csrf:str,fields:dict,
                text:str,danger:bool=False,confirm:bool=False)->str:
        hidden=_hidden("csrf",csrf)+"".join(
            _hidden(k,v) for k,v in fields.items()
        )
        checkbox=(
            '<label><input type="checkbox" name="confirm" value="yes" required>'
            ' I confirm this exact selected-resource permission action</label>'
            if confirm else ""
        )
        return (
            '<form method="post" action="'+_PATH+suffix+'" autocomplete="off">'
            +hidden+checkbox
            +'<button type="submit" class="'+("danger" if danger else "")
            +'">'+_e(text)+'</button></form>'
        )

    def _list(self,auth:AuthenticatedCoreResourceOwner)->str:
        csrf=self._csrf(auth)
        cards=[
            '<section><h2>Permissions requiring your decision</h2>'
            '<p class="note">Only resources which the Core has authorized '
            'you to manage are shown. Each capability needs a separate confirmation.</p>'
        ]
        for plan in self._trusted_plans(auth):
            try:
                allowed=self._flow.eligible_requirements_by_host(
                    owner=auth.caller,session_id=auth.session_id,plan=plan,
                )
            except SurfaceDenied:
                # A retired, cross-tenant or otherwise inaccessible signed
                # package must not leak its selected resource IDs.
                continue
            for row in allowed:
                fields={
                    "installation_id":row["installation_id"],
                    "artifact_sha256":row["artifact_sha256"],
                    "generation":str(row["generation"]),
                    "signed_review_digest":row["signed_review_digest"],
                    "requirement_index":str(row["index"]),
                }
                cards.append(
                    '<article class="card"><span class="tag">Host-selected resource</span>'
                    '<h3>'+_e(plan.plugin_id)+'</h3>'
                    '<p>Capability: <code>'+_e(row["capability"])+'</code></p>'
                    '<p>Selected resource: <code>'+_e(row["resource_id"])+'</code></p>'
                    '<p>Visibility: '+_e(row["visibility"])+'</p>'
                    '<p class="note">Review status: '+_e(row["change"])+'</p>'
                    +self._action(
                        suffix="/stage",csrf=csrf,fields=fields,
                        text="Review this one permission",
                    )+'</article>'
                )
        if len(cards)==1:
            cards.append(
                '<div class="card">No signed resource permissions await your approval.</div>'
            )
        cards.append('</section><section><h2>Previously approved grants</h2>'
                     '<p class="note">You can revoke your original consent even '
                     'after your ownership or publisher trust has changed.</p>')
        consents=self._flow.owner_consents_by_host(
            owner=auth.caller,session_id=auth.session_id,
        )
        for consent in consents:
            resource=(
                '<code>'+_e(consent["resource_id"])+'</code>'
                if consent["resource_id"] is not None
                else '<em>Hidden: original owner authority changed</em>'
            )
            cards.append(
                '<article class="card"><span class="tag warning">'
                +("Expired" if consent["expired"] else (
                    "Owner right changed" if not consent["owner_acl_current"]
                    else "Previously approved"
                ))+'</span>'
                '<h3>'+_e(consent["plugin_id"])+'</h3>'
                '<p>Capability: <code>'+_e(consent["capability"])+'</code></p>'
                '<p>Resource: '+resource+'</p>'
                '<p class="note">Grant ID: '+str(consent["grant_id"])+'</p>'
                +self._action(
                    suffix="/revoke",csrf=csrf,
                    fields={
                        "grant_id":str(consent["grant_id"]),
                        "signed_review_digest":consent["signed_review_digest"],
                    },text="Revoke my permission",danger=True,confirm=True,
                )+'</article>'
            )
        if not consents:
            cards.append('<div class="card">No previous active grant consents.</div>')
        cards.append('</section>')
        return "".join(cards)

    def _stage(self,auth:AuthenticatedCoreResourceOwner,form:dict)->str:
        plan=self._resolve(auth,form)
        try:
            index=int(form["requirement_index"])
        except (TypeError,ValueError) as exc:
            raise CoreOwnerConsentPageDenied(
                "invalid signed WIT resource requirement index"
            ) from exc
        request=self._flow.stage_by_host(
            owner=auth.caller,session_id=auth.session_id,
            plan=plan,requirement_index=index,
        )
        view=self._flow.preview_by_host(
            owner=auth.caller,session_id=auth.session_id,
            request_id=request,
        )
        return (
            '<section><h2>Approve one selected resource</h2>'
            '<div class="warning-panel">'
            '<strong>This grants plugin access to only the listed capability.</strong> '
            'The plugin may request a separate network permission; approving '
            'a provider scalar read does not approve outbound HTTPS.</div>'
            '<article class="card"><h3>'+_e(view["plugin_id"])+'</h3>'
            '<p>Capability: <code>'+_e(view["capability"])+'</code></p>'
            '<p>Selected resource: <code>'+_e(view["selected_resource"])+'</code></p>'
            '<p>Scope: '+_e(view["scope"])+'</p>'
            '<p>Visibility: '+_e(view["visibility"])+'</p>'
            '<p>Grant duration: '+str(view["grant_duration_seconds"])+' seconds</p>'
            '<p class="note">Signed confirmation fingerprint: <code>'
            +_e(view["review_digest"])+'</code></p>'
            '<p class="note">Expires in '
            +str(view["expires_in_seconds"])+' seconds</p>'
            +self._action(
                suffix="/approve",csrf=self._csrf(auth),
                fields={
                    "request_id":view["request_id"],
                    "review_digest":view["review_digest"],
                },
                text="Grant ONLY this permission",confirm=True,
            )+'</article></section>'
        )

    def _chrome(self,auth:AuthenticatedCoreResourceOwner,title:str,
                body:str,nonce:str)->bytes:
        html=(
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>'+_e(title)+' — Postmaster v10 resource permissions</title>'
            '<style nonce="'+_e(nonce)+'">'+_CSS+'</style></head>'
            '<body><main><header><h1>My plugin permissions</h1>'
            '<p class="lead">Review and revoke individual plugin permissions '
            'for resources you are explicitly authorized to manage.</p>'
            '<p class="lead">Project group: '+_e(auth.caller.tenant_id)
            +' · Resource owner: '+_e(auth.caller.principal_id)
            +'</p></header><nav class="actions"><a href="'+_PATH+'">'
            'My permissions</a></nav>'+body
            +'<footer>Development-only resource consent. Publisher review '
            'and runtime actor access are separately verified by Core.</footer>'
            '</main></body></html>'
        )
        return html.encode("utf-8")

    def __call__(self,environ:dict,start_response:Callable)->list[bytes]:
        nonce=secrets.token_urlsafe(18)
        headers=[
            ("Content-Type","text/html; charset=utf-8"),
            ("Cache-Control","no-store, private, max-age=0"),
            ("Pragma","no-cache"),
            ("X-Frame-Options","DENY"),
            ("X-Content-Type-Options","nosniff"),
            ("Referrer-Policy","no-referrer"),
            ("Content-Security-Policy",
             "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
             "form-action 'self'; style-src 'nonce-"+nonce+"'"),
        ]
        status="200 OK"
        try:
            if environ.get("wsgi.url_scheme")!="https":
                raise CoreOwnerConsentPageDenied("resource owner HTTPS required")
            auth=self._owner(environ)
            # Even GET checks the live session against the same broker DB.
            # No outer broker BEGIN IMMEDIATE spans the later grant handler.
            self._flow.owner_consents_by_host(
                owner=auth.caller,session_id=auth.session_id,
            )
            method=environ.get("REQUEST_METHOD")
            path=environ.get("PATH_INFO")
            if method=="GET" and path==_PATH and not environ.get("QUERY_STRING"):
                title="My plugin resource permissions"
                body=self._list(auth)
            elif method=="POST" and type(path) is str and path.startswith(_PATH):
                suffix=path[len(_PATH):]
                fields=self._form(environ,auth,suffix)
                if suffix=="/stage":
                    title="Review selected resource"
                    body=self._stage(auth,fields)
                elif suffix=="/approve":
                    grant_id=self._flow.approve_by_host(
                        owner=auth.caller,session_id=auth.session_id,
                        request_id=fields["request_id"],
                        displayed_review_digest=fields["review_digest"],
                        user_confirmed=True,
                    )
                    title="Permission granted"
                    body=(
                        '<section><article class="card">'
                        '<h2>One selected-resource permission granted</h2>'
                        '<p>Original scoped grant ID: '
                        +str(grant_id)+'</p>'
                        '<p>No other capability or provider destination '
                        'was automatically approved.</p></article></section>'
                    )
                elif suffix=="/revoke":
                    try:
                        grant_id=int(fields["grant_id"])
                    except (ValueError,TypeError) as exc:
                        raise CoreOwnerConsentPageDenied(
                            "invalid scoped grant owner reference"
                        ) from exc
                    self._flow.revoke_stored_consent_by_host(
                        owner=auth.caller,session_id=auth.session_id,
                        grant_id=grant_id,
                        displayed_review_digest=fields["signed_review_digest"],
                        user_confirmed=True,
                    )
                    title="Permission revoked"
                    body=(
                        '<section><article class="card">'
                        '<h2>Original resource permission revoked</h2>'
                        '<p>Scoped grant: '+str(grant_id)+'</p>'
                        '<p>No other permissions were changed.</p>'
                        '</article></section>'
                    )
                else:
                    raise CoreOwnerConsentPageDenied(
                        "unrecognized resource owner action"
                    )
            else:
                status="404 Not Found"
                title="Not found"
                body='<section class="card"><h2>Page not found</h2></section>'
            # Discard sensitive owner/resource HTML if login was revoked
            # while the request was rendered or processed.
            self._flow.owner_consents_by_host(
                owner=auth.caller,session_id=auth.session_id,
            )
            response=self._chrome(auth,title,body,nonce)
        except (SurfaceDenied,ValueError,TypeError):
            status="403 Forbidden"
            response=(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<title>Permission denied</title><h1>Resource action denied</h1>'
                '<p>Reauthenticate and review your current permissions.</p>'
                '</html>'
            ).encode()
        except Exception:
            status="500 Internal Server Error"
            response=(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<title>Unavailable</title><h1>Permission service unavailable</h1>'
                '</html>'
            ).encode()
        headers.append(("Content-Length",str(len(response))))
        start_response(status,headers)
        return [response]


__all__=[
    "CoreSignedWitOwnerConsentWSGI",
    "AuthenticatedCoreResourceOwner","CoreOwnerConsentPageDenied",
]

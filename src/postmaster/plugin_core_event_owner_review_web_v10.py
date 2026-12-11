"""Opt-in local HTTPS WSGI original v10 Core event owner review.

The caller+session come only from trusted Core middleware, never HTTP
headers/forms. The real CoreAuthorityLedger session and HMAC event/attempt
chains are checked on GET, stage and terminal confirmation. A plugin that
was disabled is NEVER relaunched. No default FastMCP/v9/WebGUI routes,
external JS/CSS, link prefetch, SMTP, guest or network client exists.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from html import escape
from io import BytesIO
import json
import re
from typing import Callable,Mapping
from urllib.parse import parse_qs,urlsplit

from .plugin_core_disabled_event_owner_review_v10 import (
    CoreOriginalOwnerEventReviewDenied,
    OriginalCoreDisabledEventOwnerReviewV10,
    OriginalOwnerEventReviewIntentV10,
)
from .plugin_tool_catalog_v10 import TrustedCaller

_PATH="/v10/core-event-review"
_STAGE={"event_id","claim_hash","csrf","confirm"}
_CONFIRM={
    "event_id","claim_hash","session_sha256","nonce",
    "expires_epoch","review_mac","csrf","confirm",
}
_MAX_POST=4096


class CoreOriginalEventOwnerPageDenied(PermissionError):
    """Fixed redacted original owner page refusal."""


def _deny()->None:
    raise CoreOriginalEventOwnerPageDenied(
        "original Core v10 event owner browser request refused"
    )


@dataclass(frozen=True,repr=False)
class AuthenticatedCoreEventReviewOwner:
    """Trusted Core middleware return; never populated from HTTP headers."""
    caller:TrustedCaller
    session_id:str


def _html(value:object)->str:
    return escape(str(value),quote=True)


class OriginalCoreEventOwnerReviewWSGI:
    """Standalone two-confirmation, no-guest owner review page."""

    def __init__(
        self,*,review:OriginalCoreDisabledEventOwnerReviewV10,
        trusted_owner_identity:Callable[
            [Mapping],AuthenticatedCoreEventReviewOwner|None,
        ],
        allowed_local_https_origin:str,
        independent_csrf_host_key:bytes,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(review,OriginalCoreDisabledEventOwnerReviewV10)
            or not callable(trusted_owner_identity)
            or type(allowed_local_https_origin) is not str
            or re.fullmatch(
                r"https://(?:127\.0\.0\.1|localhost|\[::1\])"
                r"(?::[1-9][0-9]{0,4})?\Z",
                allowed_local_https_origin,
            ) is None
            or type(independent_csrf_host_key) is not bytes
            or len(independent_csrf_host_key)!=32
            or hmac.compare_digest(independent_csrf_host_key,review._key)
            or hmac.compare_digest(
                independent_csrf_host_key,review._handoff._key,
            )
        ):
            _deny()
        self._review=review
        self._owner=trusted_owner_identity
        self._origin=allowed_local_https_origin
        self._host=urlsplit(allowed_local_https_origin).netloc
        self._csrf_key=independent_csrf_host_key

    def _auth(self,environ:Mapping)->AuthenticatedCoreEventReviewOwner:
        try:
            auth=self._owner(environ)
        except Exception:
            _deny()
        if (
            not isinstance(auth,AuthenticatedCoreEventReviewOwner)
            or not isinstance(auth.caller,TrustedCaller)
            or type(auth.session_id) is not str
            or not auth.caller.principal_id
            or auth.caller.principal_id.startswith("plugin:")
        ):
            _deny()
        self._review._session(auth.caller,auth.session_id)
        return auth

    def _csrf(self,auth:AuthenticatedCoreEventReviewOwner)->str:
        wire=json.dumps(
            ["postmaster.v10.original-event-owner-web-csrf.v1",
             auth.caller.tenant_id,auth.caller.principal_id,
             auth.session_id,self._origin],
            separators=(",",":"),ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(
            self._csrf_key,wire,hashlib.sha256,
        ).hexdigest()

    def _form(
        self,environ:Mapping,auth:AuthenticatedCoreEventReviewOwner,
        fields:set[str],
    )->dict[str,str]:
        if (
            environ.get("REQUEST_METHOD")!="POST"
            or environ.get("wsgi.url_scheme")!="https"
            or environ.get("HTTP_HOST")!=self._host
            or environ.get("HTTP_ORIGIN")!=self._origin
            or environ.get("HTTP_SEC_FETCH_SITE") not in (
                None,"same-origin",
            )
            or environ.get("CONTENT_TYPE")!="application/x-www-form-urlencoded"
        ):
            _deny()
        size=environ.get("CONTENT_LENGTH")
        if (
            type(size) is not str or not size.isascii()
            or not size.isdecimal()
            or not 1<=int(size)<=_MAX_POST
        ):
            _deny()
        source=environ.get("wsgi.input")
        if source is None or not hasattr(source,"read"):
            _deny()
        raw=source.read(int(size))
        if type(raw) is not bytes or len(raw)!=int(size) or b"\0" in raw:
            _deny()
        try:
            form=parse_qs(
                raw.decode("utf-8","strict"),
                strict_parsing=True,keep_blank_values=False,
                max_num_fields=12,encoding="utf-8",errors="strict",
            )
        except (UnicodeError,ValueError):
            _deny()
        if (
            set(form)!=fields
            or any(
                len(values)!=1 or not 1<=len(values[0])<=256
                for values in form.values()
            )
        ):
            _deny()
        parsed={name:values[0] for name,values in form.items()}
        if not hmac.compare_digest(parsed["csrf"],self._csrf(auth)):
            _deny()
        return parsed

    def _hidden(self,key:str,value:object)->str:
        return (
            '<input type="hidden" name="'+_html(key)+'" value="'
            +_html(value)+'">'
        )

    def _inventory(self,auth:AuthenticatedCoreEventReviewOwner)->str:
        items=self._review.reviewable_attempts_by_authenticated_host(
            caller=auth.caller,host_session_id=auth.session_id,
            max_results=20,
        )
        csrf=self._csrf(auth)
        if not items:
            return (
                "<h2>No uncertain events assigned to this original owner</h2>"
                "<p>No plugin was started or automatically retried.</p>"
            )
        sections=["<h2>Uncertain original events — owner action required</h2>"]
        for item in items:
            sections.append(
                '<section><h3>'+_html(item.event_name)+'</h3>'
                '<p>Plugin: '+_html(item.plugin_id)+'</p>'
                '<p>Delivery is uncertain. Quarantine stops retries; '
                'it is NOT proof that an external effect did or did not happen.</p>'
                '<form method="post" action="'+_PATH+'/stage">'
                +self._hidden("csrf",csrf)
                +self._hidden("event_id",item.source_event_id)
                +self._hidden("claim_hash",item.claim_hash)
                +'<button type="submit" name="confirm" value="stage">'
                'Review uncertain event</button></form></section>'
            )
        return "".join(sections)

    def _stage(
        self,auth:AuthenticatedCoreEventReviewOwner,form:dict[str,str],
    )->str:
        if form.get("confirm")!="stage":
            _deny()
        intent=self._review.issue_short_lived_review_intent_by_host(
            caller=auth.caller,host_session_id=auth.session_id,
            event_id=form["event_id"],claim_hash=form["claim_hash"],
            explicit_owner_review_click=True,
        )
        fields={
            "csrf":self._csrf(auth),
            "event_id":intent.source_event_id,
            "claim_hash":intent.claim_hash,
            "session_sha256":intent.session_sha256,
            "nonce":intent.nonce,
            "expires_epoch":str(intent.expires_epoch),
            "review_mac":intent.review_mac,
        }
        hidden="".join(self._hidden(key,value) for key,value in fields.items())
        return (
            "<h2>Second confirmation required</h2>"
            "<p>The result of this event is uncertain. Confirming marks "
            "the original attempt permanently for operator review. It "
            "does not retry, cancel a completed external effect, or "
            "re-enable its plugin.</p>"
            '<form method="post" action="'+_PATH+'/confirm">'
            +hidden+
            '<button type="submit" name="confirm" value="quarantine">'
            "Quarantine without retry</button></form>"
        )

    def _confirm(
        self,auth:AuthenticatedCoreEventReviewOwner,form:dict[str,str],
    )->str:
        if form.get("confirm")!="quarantine":
            _deny()
        raw_expiry=form["expires_epoch"]
        if (
            not raw_expiry.isascii()
            or not raw_expiry.isdecimal()
            or str(int(raw_expiry))!=raw_expiry
        ):
            _deny()
        intent=OriginalOwnerEventReviewIntentV10(
            tenant_id=auth.caller.tenant_id,
            principal_id=auth.caller.principal_id,
            source_event_id=form["event_id"],
            claim_hash=form["claim_hash"],
            session_sha256=form["session_sha256"],
            nonce=form["nonce"],
            expires_epoch=int(raw_expiry),
            review_mac=form["review_mac"],
        )
        result=self._review.quarantine_original_ambiguous_after_disable_by_host(
            caller=auth.caller,host_session_id=auth.session_id,
            intent=intent,explicit_second_owner_confirmation=True,
        )
        if (
            result.terminal_state!="operator_review"
            or result.auto_replay_allowed
            or result.plugin_installed_or_reactivated
        ):
            _deny()
        return (
            "<h2>Event quarantined</h2>"
            "<p>The original Core recorded a permanent operator review. "
            "No guest, mail sender, external provider or replay started.</p>"
        )

    def __call__(self,environ:dict,start_response:Callable)->list[bytes]:
        headers=[
            ("Content-Type","text/html; charset=utf-8"),
            ("Cache-Control","no-store, private, max-age=0"),
            ("Pragma","no-cache"),
            ("X-Frame-Options","DENY"),
            ("X-Content-Type-Options","nosniff"),
            ("Referrer-Policy","no-referrer"),
            ("Cross-Origin-Opener-Policy","same-origin"),
            ("Strict-Transport-Security","max-age=31536000"),
            ("Content-Security-Policy",
             "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
             "form-action 'self'"),
        ]
        status="200 OK"
        try:
            if (
                environ.get("wsgi.url_scheme")!="https"
                or environ.get("HTTP_HOST")!=self._host
                or environ.get("HTTP_SEC_FETCH_SITE") not in (
                    None,"same-origin","none",
                )
            ):
                _deny()
            auth=self._auth(environ)
            method=environ.get("REQUEST_METHOD")
            path=environ.get("PATH_INFO")
            if (
                method=="GET" and path==_PATH
                and not environ.get("QUERY_STRING")
            ):
                title="Original event review"
                body=self._inventory(auth)
            elif method=="POST" and path==_PATH+"/stage":
                title="Confirm uncertain event"
                body=self._stage(auth,self._form(environ,auth,_STAGE))
            elif method=="POST" and path==_PATH+"/confirm":
                title="Quarantine complete"
                body=self._confirm(auth,self._form(environ,auth,_CONFIRM))
            else:
                status="404 Not Found"
                title="Not found"
                body="<h2>Not found</h2>"
            # The Core host may revoke the real original session while
            # this page is rendered; discard any sensitive output then.
            self._review._session(auth.caller,auth.session_id)
            response=(
                '<!doctype html><html lang="en"><head>'
                '<meta charset="utf-8"><title>'+_html(title)+'</title>'
                '</head><body><main><h1>Postmaster v10 event review</h1>'
                '<p>Only original Core events owned by this verified login.'
                ' No automatic retries.</p>'+body+'</main></body></html>'
            ).encode("utf-8")
        except (
            CoreOriginalEventOwnerPageDenied,
            CoreOriginalOwnerEventReviewDenied,
            TypeError,ValueError,KeyError,
        ):
            status="403 Forbidden"
            response=(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<title>Review denied</title><h1>Review denied</h1>'
                '<p>Reauthenticate to review current original events.</p>'
                '</html>'
            ).encode("utf-8")
        except Exception:
            status="500 Internal Server Error"
            response=(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                '<title>Review unavailable</title><h1>Review unavailable</h1>'
                '</html>'
            ).encode("utf-8")
        headers.append(("Content-Length",str(len(response))))
        start_response(status,headers)
        return [response]


__all__=(
    "CoreOriginalEventOwnerPageDenied",
    "AuthenticatedCoreEventReviewOwner",
    "OriginalCoreEventOwnerReviewWSGI",
)

"""Opt-in JWT-authenticated ASGI owner-review adapter for v10 Core events.

This exposes only the existing original Core owner WSGI, never arbitrary
Core/WIT/MCP/guest routes. It verifies *real RS256 Access JWT* locally
against the host-provisioned issuer/JWKS/audience, binds its exact subject
to a revocable SQLite Core session and supplies only that trusted
identity to WSGI. Recheck exact JWT -> Core session after WSGI execution.
No network client, token fetch, server/socket, mail, provider, plugin
execution or production route is started by importing this module.

The ASGI HTTPS scheme is a trusted-server assertion, NOT cryptographic
proof of on-wire TLS. Deployment needs independently verified private
TLS ingress, headers and loopback constraints before binding any port.
"""
from __future__ import annotations

import asyncio
from io import BytesIO
import os
from typing import Any,Callable,Mapping

from .plugin_access_jwt_v10 import (
    AccessAuthenticationDenied,CoreAccessSessionBridge,CoreRequestIdentity,
)
from .plugin_core_event_owner_review_web_v10 import (
    AuthenticatedCoreEventReviewOwner,OriginalCoreEventOwnerReviewWSGI,
)

_PATH="/v10/core-event-review"
_ALLOWED=frozenset({_PATH,_PATH+"/stage",_PATH+"/confirm"})
_MAX_POST=4096
_MAX_RESPONSE=65536
_MAX_HEADERS=28
_BANNED_HEADERS=frozenset({
    "forwarded","x-forwarded-host","x-forwarded-proto","x-real-ip",
    "proxy-authorization","transfer-encoding","content-encoding",
    "te","trailer","upgrade","connection","expect",
})


class CoreOriginalEventReviewASGIDenied(PermissionError):
    """Fixed redacted refusal for any identity, header or route mismatch."""


def _deny()->None:
    raise CoreOriginalEventReviewASGIDenied(
        "original Core v10 JWT event-review ingress denied"
    )


async def _reject(send:Callable,status:int)->None:
    await send({
        "type":"http.response.start","status":status,
        "headers":[
            (b"content-length",b"0"),
            (b"cache-control",b"no-store"),
            (b"content-security-policy",b"default-src 'none'"),
            (b"x-content-type-options",b"nosniff"),
        ],
    })
    await send({
        "type":"http.response.body","body":b"","more_body":False,
    })


def _verified_headers(scope:Mapping,expected_host:str)->dict[str,str]:
    if (
        scope.get("type")!="http"
        or scope.get("scheme")!="https"
        or scope.get("http_version") not in ("1.1","2")
        or scope.get("root_path","")!=""
        or scope.get("query_string",b"")!=b""
        or scope.get("path") not in _ALLOWED
        or scope.get("raw_path") not in (None,scope.get("path","").encode("ascii"))
        or type(scope.get("headers")) not in (list,tuple)
        or len(scope["headers"])>_MAX_HEADERS
    ):
        _deny()
    result={}
    for pair in scope["headers"]:
        if type(pair) not in (tuple,list) or len(pair)!=2:
            _deny()
        key,value=pair
        if (
            type(key) is not bytes or type(value) is not bytes
            or not 1<=len(key)<=128 or len(value)>8192
            or not key.isascii() or not value.isascii()
        ):
            _deny()
        name=key.decode("ascii").lower()
        value_text=value.decode("ascii")
        if (
            name in result or name in _BANNED_HEADERS
            or not all(c.islower() or c.isdigit() or c=="-" for c in name)
            or any(ord(c)<32 or ord(c)==127 for c in value_text)
        ):
            _deny()
        result[name]=value_text
    if (
        result.get("host")!=expected_host
        or result.get("cf-access-jwt-assertion","")==""
        or "," in result["cf-access-jwt-assertion"]
    ):
        _deny()
    return result


async def _read_body(receive:Callable,method:str,headers:Mapping)->bytes:
    length=headers.get("content-length")
    if method=="GET":
        if length not in (None,"0"):
            _deny()
        return b""
    if (
        length is None or not length.isascii() or not length.isdecimal()
        or not 1<=int(length)<=_MAX_POST
        or headers.get("content-type")!="application/x-www-form-urlencoded"
    ):
        _deny()
    total=bytearray()
    while True:
        event=await receive()
        if type(event) is not dict or event.get("type")!="http.request":
            _deny()
        chunk=event.get("body",b"")
        if (
            type(chunk) is not bytes
            or len(total)+len(chunk)>int(length)
        ):
            _deny()
        total.extend(chunk)
        if not event.get("more_body",False):
            break
    if len(total)!=int(length):
        _deny()
    return bytes(total)


class OriginalCoreEventReviewJWTASGIV10:
    """Only original event owner page; signed JWT, real revocable Core session."""

    def __init__(
        self,*,wsgi:OriginalCoreEventOwnerReviewWSGI,
        access:CoreAccessSessionBridge,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or explicit_development_opt_in is not True
            or not isinstance(wsgi,OriginalCoreEventOwnerReviewWSGI)
            or not isinstance(access,CoreAccessSessionBridge)
            or wsgi._review._authority is not access._authority
            or not wsgi._origin.startswith("https://127.0.0.1:")
        ):
            _deny()
        self._wsgi=wsgi
        self._access=access
        self._host=wsgi._host

    def _render(
        self,*,method:str,path:str,
        headers:Mapping[str,str],body:bytes,
        identity:CoreRequestIdentity,
    )->tuple[int,list[tuple[bytes,bytes]],bytes]:
        captures=[]
        def start_response(status,output_headers,exc_info=None):
            if captures or exc_info is not None:
                _deny()
            captures.append((status,output_headers))
        env={
            "REQUEST_METHOD":method,
            "PATH_INFO":path,
            "SCRIPT_NAME":"",
            "QUERY_STRING":"",
            "wsgi.url_scheme":"https",
            "wsgi.version":(1,0),
            "wsgi.input":BytesIO(body),
            "wsgi.multithread":True,
            "wsgi.multiprocess":False,
            "wsgi.run_once":False,
            "SERVER_NAME":"127.0.0.1",
            "SERVER_PORT":self._host.split(":")[-1],
            "SERVER_PROTOCOL":"HTTP/1.1",
            "CONTENT_LENGTH":headers.get("content-length",""),
            "CONTENT_TYPE":headers.get("content-type",""),
            "HTTP_HOST":self._host,
            "HTTP_ORIGIN":headers.get("origin",""),
            "HTTP_SEC_FETCH_SITE":headers.get("sec-fetch-site"),
            # Not a user-supplied header or form field: trusted typed host
            # identity only after REAL CoreAccessSessionBridge verification.
            "postmaster.authenticated_original_owner":
                AuthenticatedCoreEventReviewOwner(
                    caller=identity.caller,session_id=identity.host_session_id,
                ),
        }
        chunks=self._wsgi(env,start_response)
        try:
            parts=list(chunks)
        finally:
            close=getattr(chunks,"close",None)
            if callable(close):
                close()
        if (
            len(captures)!=1 or len(parts)!=1
            or type(parts[0]) is not bytes
            or len(parts[0])>_MAX_RESPONSE
        ):
            _deny()
        status,original_headers=captures[0]
        if (
            type(status) is not str
            or status[:3] not in ("200","403","404","500")
            or len(status)>64
            or type(original_headers) is not list
            or len(original_headers)>24
        ):
            _deny()
        output=[]
        seen=set()
        for key,value in original_headers:
            if (
                type(key) is not str or type(value) is not str
                or len(key)>128 or len(value)>4096
                or not key.isascii() or not value.isascii()
            ):
                _deny()
            name=key.lower()
            if (
                name in seen or name in ("set-cookie","location")
                or not all(c.islower() or c.isdigit() or c=="-" for c in name)
                or any(ord(c)<32 or ord(c)==127 for c in value)
            ):
                _deny()
            seen.add(name)
            output.append((name.encode("ascii"),value.encode("ascii")))
        lengths=[int(v.decode()) for k,v in output if k==b"content-length"]
        if len(lengths)!=1 or lengths[0]!=len(parts[0]):
            _deny()
        return int(status[:3]),output,parts[0]

    async def __call__(self,scope,receive,send)->None:
        if scope.get("type")!="http":
            await _reject(send,404)
            return
        method=scope.get("method")
        path=scope.get("path")
        if not (
            method=="GET" and path==_PATH
            or method=="POST" and path in (_PATH+"/stage",_PATH+"/confirm")
        ):
            await _reject(send,404)
            return
        try:
            headers=_verified_headers(scope,self._host)
            jwt=headers["cf-access-jwt-assertion"]
            before=self._access.authenticate_headers({
                "Cf-Access-Jwt-Assertion":jwt,
            })
            if not isinstance(before,CoreRequestIdentity):
                _deny()
            body=await _read_body(receive,method,headers)
            code,reply,rendered=await asyncio.to_thread(
                self._render,method=method,path=path,
                headers=headers,body=body,identity=before,
            )
            after=self._access.authenticate_headers({
                "Cf-Access-Jwt-Assertion":jwt,
            })
            if (
                not isinstance(after,CoreRequestIdentity)
                or after!=before
            ):
                _deny()
            await send({
                "type":"http.response.start","status":code,
                "headers":reply,
            })
            await send({
                "type":"http.response.body","body":rendered,
                "more_body":False,
            })
        except (CoreOriginalEventReviewASGIDenied,AccessAuthenticationDenied):
            await _reject(send,403)
        except Exception:
            # Unknown source-audit failures are no route or body leak,
            # even if original identity verification already succeeded.
            await _reject(send,503)


__all__=(
    "CoreOriginalEventReviewASGIDenied",
    "OriginalCoreEventReviewJWTASGIV10",
)

"""Actual loopback TLS host for original v9 mail owner *review only*.

Preproduction original v10 Core. This serves exactly one original
authenticated owner WSGI surface after the host has verified migrated
v9 DATA+CODE, immutable rollback, source JWT, and SMTP WAL readback.
No FileStore, admin settings, MCP, plugin, SMTP, scheduler or worker
handler is mounted. No real network egress or public/Portainer bind.
"""
from __future__ import annotations

import asyncio
from io import BytesIO
import os
from pathlib import Path
import socket
import time
from typing import Any,Callable

from postmaster.core_v10_scheduled_mail_consent_web import (
    CoreOriginalScheduledMailOwnerWSGI,
)
from postmaster.core_v10_supervised_https_host import _private_tls_file
from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,
)
from v10_original_migrated_mail_review_only_reopen import (
    OriginalMailReviewOnlyReopenV10,
)

_MAIL="/owner/v10/mail"
_ALLOWED_GET=frozenset((_MAIL,))
_ALLOWED_POST=frozenset((_MAIL+"/preview",_MAIL+"/review"))
_MAX_BODY=4096
_MAX_RESPONSE=256*1024


class V10OriginalOwnerReviewTLSHostDenied(RuntimeError):
    """Fixed redacted refusal, never echo mail/token/TLS/path details."""


def _deny()->None:
    raise V10OriginalOwnerReviewTLSHostDenied(
        "original owner crash review-only HTTPS host denied"
    )


async def _reject(send,status:int)->None:
    await send({
        "type":"http.response.start","status":status,
        "headers":[
            (b"content-length",b"0"),
            (b"cache-control",b"no-store"),
            (b"content-security-policy",b"default-src 'none'"),
        ],
    })
    await send({"type":"http.response.body","body":b"","more_body":False})


def _headers(scope:dict,host:str)->dict[str,str]:
    if (
        scope.get("scheme")!="https"
        or scope.get("http_version") not in ("1.1","2")
        or scope.get("query_string",b"")!=b""
    ):
        _deny()
    result={}
    for key,value in scope.get("headers",()):
        if (
            type(key) is not bytes or type(value) is not bytes
            or len(key)>128 or len(value)>8192
            or not key.isascii() or not value.isascii()
        ):
            _deny()
        name=key.decode("ascii").lower()
        if (
            name in result
            or any(ord(char)<33 or ord(char)>126 for char in name)
            or name in (
                "forwarded","x-forwarded-host","x-forwarded-proto",
                "x-real-ip","proxy-authorization","transfer-encoding",
            )
            or any(ord(char)<32 or ord(char)==127 for char in value.decode("ascii"))
        ):
            _deny()
        result[name]=value.decode("ascii")
    if result.get("host")!=host:
        _deny()
    return result


async def _body(receive,method:str,headers:dict[str,str])->bytes:
    length=headers.get("content-length")
    if method=="GET":
        if length not in (None,"0"):
            _deny()
        return b""
    if (
        length is None or not length.isdecimal()
        or not 1<=int(length)<=_MAX_BODY
        or headers.get("content-type")!="application/x-www-form-urlencoded"
    ):
        _deny()
    gathered=bytearray()
    while True:
        item=await receive()
        if item.get("type")!="http.request":
            _deny()
        block=item.get("body",b"")
        if type(block) is not bytes or len(gathered)+len(block)>int(length):
            _deny()
        gathered.extend(block)
        if not item.get("more_body",False):
            break
    if len(gathered)!=int(length):
        _deny()
    return bytes(gathered)


class OriginalV10OwnerReviewOnlyASGI:
    """Source-pinned original signed WSGI, *no* alternate Core routes."""

    def __init__(
        self,*,review:OriginalMailReviewOnlyReopenV10,
        access_bridge:CoreAccessSessionBridge,
        original_public_host:str,
        csrf_host_key:bytes,
        host_revalidate:Callable[[],bool],
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(review,OriginalMailReviewOnlyReopenV10)
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or review.consent._bridge is not access_bridge
            or review.inventory.authority is not review.consent
            or review.verification.get("automatic_restart_or_smtp_replay_allowed") is not False
            or review.verification.get("live_cutover_authorized") is not False
            or type(original_public_host) is not str
            or not 1<=len(original_public_host)<=253
            or ":" in original_public_host
            or original_public_host.lower()!=original_public_host
            or not all(c.isascii() and (c.isalnum() or c in ".-")
                       for c in original_public_host)
            or type(csrf_host_key) is not bytes
            or len(csrf_host_key)!=32
            or not callable(host_revalidate)
        ):
            _deny()
        self._review=review
        self._bridge=access_bridge
        self._host=original_public_host
        self._revalidate=host_revalidate
        self._wsgi=CoreOriginalScheduledMailOwnerWSGI(
            authority=review.consent,
            trusted_identity=lambda env: access_bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":
                    env.get("HTTP_CF_ACCESS_JWT_ASSERTION",""),
            }),
            trusted_source_grants=review.inventory,
            trusted_source_inventory=review.inventory,
            allowed_origin="https://"+original_public_host,
            csrf_host_key=csrf_host_key,
            review_only_mode=True,
            trusted_signed_cross_wal_recovery=(
                review.signed_original_cross_wal_recovery_counts
            ),
            explicit_development_opt_in=True,
        )

    def _invoke(self,env:dict)->tuple[int,list[tuple[bytes,bytes]],bytes]:
        captures=[]
        def start_response(status,headers,exc_info=None):
            if captures:
                _deny()
            captures.append((status,headers))
        iterator=self._wsgi(env,start_response)
        try:
            parts=list(iterator)
        finally:
            close=getattr(iterator,"close",None)
            if callable(close):
                close()
        if (
            len(captures)!=1 or len(parts)!=1
            or type(parts[0]) is not bytes
            or len(parts[0])>_MAX_RESPONSE
        ):
            _deny()
        status,headers=captures[0]
        if (
            type(status) is not str
            or not len(status)>=3
            or status[:3] not in ("200","403","404","503")
        ):
            _deny()
        result=[]
        for key,val in headers:
            if type(key) is not str or type(val) is not str:
                _deny()
            a=key.lower().encode("ascii")
            b=val.encode("ascii")
            if (
                len(a)>64 or len(b)>4096
                or a in (b"set-cookie",b"location")
            ):
                _deny()
            result.append((a,b))
        lengths=[int(v.decode()) for k,v in result if k==b"content-length"]
        if len(lengths)!=1 or lengths[0]!=len(parts[0]):
            _deny()
        return int(status[:3]),result,parts[0]

    async def __call__(self,scope,receive,send)->None:
        if scope.get("type")=="lifespan":
            await receive()
            await send({"type":"lifespan.startup.complete"})
            await receive()
            await send({"type":"lifespan.shutdown.complete"})
            return
        if scope.get("type")!="http":
            await _reject(send,404)
            return
        method=scope.get("method")
        path=scope.get("path")
        if not (
            method=="GET" and path in _ALLOWED_GET
            or method=="POST" and path in _ALLOWED_POST
        ):
            await _reject(send,404)
            return
        try:
            # Host source/HMAC/rollback revalidation is a SERVICE-readiness
            # decision. A tampered original source must emit 503, not be
            # misreported as an ordinary unsigned-owner 403 response.
            try:
                admitted=self._revalidate() is True
            except Exception:
                admitted=False
            if not admitted:
                await _reject(send,503)
                return
            headers=_headers(scope,self._host)
            # Original Core verifies the signed owner again BEFORE AND AFTER
            # the WSGI call. Session/tenant are never derived from request JSON.
            self._bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":
                    headers.get("cf-access-jwt-assertion",""),
            })
            body=await _body(receive,method,headers)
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
                "SERVER_NAME":self._host,
                "SERVER_PORT":"443",
                "SERVER_PROTOCOL":"HTTP/1.1",
                "CONTENT_LENGTH":headers.get("content-length",""),
                "CONTENT_TYPE":headers.get("content-type",""),
            }
            for key,val in headers.items():
                env["HTTP_"+key.upper().replace("-","_")]=val
            code,reply,rendered=await asyncio.to_thread(self._invoke,env)
            try:
                admitted=self._revalidate() is True
            except Exception:
                admitted=False
            if not admitted:
                await _reject(send,503)
                return
            await send({
                "type":"http.response.start","status":code,
                "headers":reply,
            })
            await send({
                "type":"http.response.body","body":rendered,
                "more_body":False,
            })
        except Exception:
            await _reject(send,403)


class OriginalV10OwnerReviewOnlyLoopbackHTTPSHost:
    """Real finite Uvicorn HTTPS socket, no public, MCP or SMTP route."""

    def __init__(
        self,*,app:OriginalV10OwnerReviewOnlyASGI,
        tls_cert_file:Path,tls_key_file:Path,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(app,OriginalV10OwnerReviewOnlyASGI)
        ):
            _deny()
        self.app=app
        self.cert=tls_cert_file
        self.key=tls_key_file
        self.server=None
        self.task=None
        self.sock=None
        self._port=None

    def _preflight(self)->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {name for _,name in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists()
            or Path("/var/run/docker.sock").exists()
            or any(os.getenv(k) for k in (
                "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
        ):
            _deny()
        _private_tls_file(self.cert)
        _private_tls_file(self.key)
        if self.cert==self.key or self.app._revalidate() is not True:
            _deny()

    async def start(self)->dict[str,Any]:
        if self.task is not None or self.server is not None:
            _deny()
        self._preflight()
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.sock=sock
        try:
            sock.bind(("127.0.0.1",0))
            sock.listen(16)
            sock.setblocking(False)
            bound=sock.getsockname()
            if bound[0]!="127.0.0.1" or not 1<=bound[1]<=65535:
                _deny()
            import uvicorn
            config=uvicorn.Config(
                self.app,host="127.0.0.1",port=bound[1],
                ssl_certfile=str(self.cert),ssl_keyfile=str(self.key),
                proxy_headers=False,forwarded_allow_ips="",
                log_level="error",access_log=False,server_header=False,
                date_header=False,lifespan="on",workers=1,reload=False,
                timeout_keep_alive=2,timeout_graceful_shutdown=5,
            )
            server=uvicorn.Server(config)
            self.server=server
            self.task=asyncio.create_task(server.serve(sockets=[sock]))
            deadline=time.monotonic()+30
            while not server.started and not self.task.done():
                if time.monotonic()>deadline:
                    _deny()
                await asyncio.sleep(.035)
            if self.task.done() or not server.started:
                _deny()
            self._port=bound[1]
            return {
                "kind":"postmaster.v10.preproduction.original-owner-review-only-local-https.v1",
                "real_tls_loopback_port":self._port,
                "real_owner_rs256_access_required":True,
                "original_source_wal_revalidation_required":True,
                "owner_browser_review_only":True,
                "mcp_or_admin_or_file_routes_exposed":False,
                "smtp_sender_or_scheduler_instantiated":False,
                "public_or_external_network_bound":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            await self.stop()
            _deny()

    async def stop(self)->None:
        if self.server is not None:
            self.server.should_exit=True
        if self.task is not None:
            try:
                await asyncio.wait_for(self.task,timeout=10)
            except Exception:
                self.task.cancel()
                await asyncio.gather(self.task,return_exceptions=True)
        self.task=None
        self.server=None
        if self.sock is not None:
            self.sock.close()
            self.sock=None
        self._port=None

    @property
    def port(self)->int|None:
        return self._port


__all__=[
    "V10OriginalOwnerReviewTLSHostDenied",
    "OriginalV10OwnerReviewOnlyASGI",
    "OriginalV10OwnerReviewOnlyLoopbackHTTPSHost",
]

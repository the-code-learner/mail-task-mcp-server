"""Opt-in v10 Core ASGI composition for secure, bounded WSGI browser streaming.

DO NOT import the legacy v9 runtime.py/server.py or mount this module there.
This is the host assembly boundary for v10 signed-Access Core browser pages,
original binary file ingestion and private streaming file retrieval.

Why not Starlette's WSGIMiddleware? Its WSGI adapter buffers the complete
incoming HTTP request body before dispatch. For 36-50MiB ZIP attachments that
would regress the new bounded-memory v10 FileStore. Instead this adapter
uses one fixed-size async queue and a synchronous limited reader in a worker
thread. The LAST byte is never handed to FileStore until the ASGI request
stream has ended and its exact Content-Length has been verified.

The MCP subapp is optional and its entry is protected with the same original
locally verified Access JWT. The request-local native attachment binder is
entered with NO wire attachments: a separate original-native transport
attestation is still required to authorize the import_attached operation.
No model-provided signed URL, forwarded email or proxy header can create it.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import suppress
from io import BytesIO, StringIO
import re
import sys
import time
from typing import Any, Awaitable, Callable, Mapping

from .core_mcp_attachment_scope_v10 import CoreNativeAttachmentScopeV10
from .file_store import FileStore
from .plugin_access_jwt_v10 import AccessAuthenticationDenied, CoreAccessSessionBridge
from .plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway

_UPLOAD="/admin/v10/files/upload"
_MAX_UPLOAD_FRAME=1024*1024
_MAX_FORM_BYTES=256*1024
_MAX_HEADERS=48
_MAX_HEADERS_BYTES=16*1024
_MAX_QUERY_BYTES=2048
_MAX_RESPONSE_HEADERS=48
_MAX_RESPONSE_HEADERS_BYTES=8192
_MAX_INLINE_RESPONSE=1024*1024
_QUEUE_CHUNKS=2
_IDLE_SECONDS=45
_TOTAL_UPLOAD_SECONDS=60*60
_END=object()
_HTTP_TOKEN=re.compile(r"[A-Za-z0-9!#$%&'*+.^_\x60|~-]+\Z")


class CoreV10AsgiDenied(PermissionError):
    """External HTTP ingress denied; never expose tokens or requested source."""


def _simple_response(code:int) -> tuple[bytes,list[tuple[bytes,bytes]]]:
    wire={
        400:b"Bad request",
        403:b"Forbidden",
        404:b"Not found",
        405:b"Method not allowed",
        413:b"Request exceeds configured limit",
        503:b"Service unavailable",
    }.get(code,b"Service unavailable")
    return wire,[
        (b"content-type",b"text/plain; charset=utf-8"),
        (b"content-length",str(len(wire)).encode("ascii")),
        (b"cache-control",b"no-store, private, max-age=0"),
        (b"x-content-type-options",b"nosniff"),
        (b"referrer-policy",b"no-referrer"),
        (b"content-security-policy",b"default-src 'none'; frame-ancestors 'none'"),
    ]


async def _reject(send:Callable,code:int) -> None:
    wire,headers=_simple_response(code)
    await send({"type":"http.response.start","status":code,"headers":headers})
    await send({"type":"http.response.body","body":wire,"more_body":False})


def _admit_asgi_headers(scope:Mapping,expected_host:str) -> dict[str,str]:
    if scope.get("type")!="http" or scope.get("scheme")!="https":
        raise CoreV10AsgiDenied("original HTTPS ingress required")
    if type(scope.get("path")) is not str:
        raise CoreV10AsgiDenied("invalid HTTP request path")
    path=scope["path"]
    if (
        len(path)>180 or not path.startswith("/")
        or "%" in path or "\\" in path or "//" in path
        or any(ord(c)<32 or ord(c)>126 for c in path)
    ):
        raise CoreV10AsgiDenied("untrusted HTTP request path")
    raw=scope.get("headers")
    if not isinstance(raw,(list,tuple)) or len(raw)>_MAX_HEADERS:
        raise CoreV10AsgiDenied("untrusted HTTP headers")
    normalized:dict[str,str]={}
    size=0
    for pair in raw:
        if (
            not isinstance(pair,(list,tuple)) or len(pair)!=2
            or type(pair[0]) is not bytes or type(pair[1]) is not bytes
        ):
            raise CoreV10AsgiDenied("invalid original HTTP header")
        key,value=pair
        size+=len(key)+len(value)
        if (
            size>_MAX_HEADERS_BYTES or not key or not key.isascii()
            or re.fullmatch(rb"[A-Za-z0-9!#$%&'*+.^_\x60|~-]+",key) is None
            or any(c in value for c in (0,10,13))
        ):
            raise CoreV10AsgiDenied("untrusted original HTTP header bytes")
        name=key.decode("ascii").lower()
        if name in normalized:
            # Even duplicate Accept/Origin or forwarded headers are denied:
            # different ASGI and WSGI layers must never disagree on values.
            raise CoreV10AsgiDenied("duplicate HTTP headers denied")
        normalized[name]=value.decode("latin-1")
    if (
        normalized.get("host")!=expected_host
        or "transfer-encoding" in normalized
        or "content-encoding" in normalized
        or "forwarded" in normalized
        or "x-forwarded-host" in normalized
        or "x-forwarded-proto" in normalized
        or "x-original-url" in normalized
        or "x-rewrite-url" in normalized
    ):
        # The ASGI server must be provisioned with the trusted scheme.
        # NEVER infer TLS from an arbitrary HTTP forwarding header.
        raise CoreV10AsgiDenied("configured HTTPS origin or framing unavailable")
    assertion=normalized.get("cf-access-jwt-assertion")
    if (
        assertion is None or not 1<=len(assertion)<=8192
        or any(c in assertion for c in " \r\n\t,")
    ):
        raise CoreV10AsgiDenied("one original signed Access assertion required")
    return normalized


def _content_length(headers:Mapping[str,str],*,max_bytes:int)->int:
    raw=headers.get("content-length")
    if (
        type(raw) is not str or not 1<=len(raw)<=20
        or not raw.isascii() or not raw.isdecimal()
    ):
        raise CoreV10AsgiDenied("exact Content-Length required")
    length=int(raw)
    if not 0<=length<=max_bytes:
        raise CoreV10AsgiDenied("configured request length exceeded")
    return length


async def _read_small_body(receive:Callable,length:int) -> bytes:
    """Only for <256KiB admin/owner forms, NEVER for native file ingress."""
    chunks=[]
    total=0
    end=time.monotonic()+_IDLE_SECONDS
    while True:
        timeout=end-time.monotonic()
        if timeout<=0:
            raise CoreV10AsgiDenied("original request body deadline expired")
        event=await asyncio.wait_for(receive(),timeout)
        if event.get("type")!="http.request":
            raise CoreV10AsgiDenied("original request body interrupted")
        part=event.get("body",b"")
        if type(part) is not bytes or total+len(part)>length:
            raise CoreV10AsgiDenied("invalid original request length")
        chunks.append(part)
        total+=len(part)
        if not event.get("more_body",False):
            if total!=length:
                raise CoreV10AsgiDenied("truncated original request body")
            return b"".join(chunks)


class _BoundedAsgiInput:
    """Synchronous WSGI input, with ASGI producer and exact-body completion.

    Consumes at most one mebibyte per read. An async input producer has a
    queue with TWO 1MiB items. The last reader chunk waits until the producer
    has seen the ASGI final http.request frame and verified Content-Length.
    """
    def __init__(self,loop:asyncio.AbstractEventLoop,length:int):
        self._loop=loop
        self._queue:asyncio.Queue[Any]=asyncio.Queue(maxsize=_QUEUE_CHUNKS)
        self._done=asyncio.Event()
        self._error:Exception|None=None
        self._rest=b""
        self.remaining=length

    def _block(self,awaitable:Awaitable[Any]) -> Any:
        future=asyncio.run_coroutine_threadsafe(awaitable,self._loop)
        try:
            return future.result(timeout=_IDLE_SECONDS+5)
        except FutureTimeoutError as exc:
            future.cancel()
            raise CoreV10AsgiDenied("bounded Core upload stalled") from exc

    async def _next_or_end(self):
        # Wait for either one queued chunk or terminal producer state.
        # This cannot lose its EOF wakeup even if the bounded queue fills
        # while an attacker disconnects. No unbounded sentinel feeder tasks.
        while True:
            try:
                return self._queue.get_nowait()
            except asyncio.QueueEmpty:
                if self._done.is_set():
                    return _END
            chunk_waiter=asyncio.create_task(self._queue.get())
            done_waiter=asyncio.create_task(self._done.wait())
            try:
                ready,pending=await asyncio.wait(
                    {chunk_waiter,done_waiter},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if chunk_waiter in ready:
                    return chunk_waiter.result()
            finally:
                for waiter in (chunk_waiter,done_waiter):
                    if not waiter.done():
                        waiter.cancel()
                await asyncio.gather(
                    chunk_waiter,done_waiter,return_exceptions=True,
                )

    async def pump(self,receive:Callable,length:int) -> None:
        count=0
        stop=time.monotonic()+_TOTAL_UPLOAD_SECONDS
        try:
            while True:
                timeout=min(_IDLE_SECONDS,stop-time.monotonic())
                if timeout<=0:
                    raise CoreV10AsgiDenied("bounded Core upload deadline expired")
                event=await asyncio.wait_for(receive(),timeout)
                if event.get("type")!="http.request":
                    raise CoreV10AsgiDenied("original Core upload disconnected")
                data=event.get("body",b"")
                if type(data) is not bytes or count+len(data)>length:
                    raise CoreV10AsgiDenied("original Core upload length mismatch")
                count+=len(data)
                for start in range(0,len(data),_MAX_UPLOAD_FRAME):
                    await self._queue.put(data[start:start+_MAX_UPLOAD_FRAME])
                if not event.get("more_body",False):
                    if count!=length:
                        raise CoreV10AsgiDenied("original Core upload truncated")
                    return
        except BaseException:
            self._error=CoreV10AsgiDenied("bounded Core upload incomplete")
            raise
        finally:
            # Notify the WSGI thread EVEN WHEN 2MiB of chunks remain in
            # the full queue. The reader watches _done concurrently with
            # queue.get; no EOF can be dropped, and failed uploads stay
            # bounded without a dangling pump/reader task.
            self._done.set()

    def read(self,n:int=-1) -> bytes:
        if type(n) is not int or not 1<=n<=_MAX_UPLOAD_FRAME:
            raise CoreV10AsgiDenied("Core WSGI input may read bounded bytes only")
        if self.remaining==0:
            return b""
        if not self._rest:
            chunk=self._block(self._next_or_end())
            if chunk is _END:
                raise CoreV10AsgiDenied("original Core upload ended early")
            self._rest=chunk
        result=self._rest[:min(n,self.remaining)]
        self._rest=self._rest[len(result):]
        self.remaining-=len(result)
        if self.remaining==0:
            # No FileStore metadata commit until the real ASGI stream ends,
            # even if a malicious peer lied in its Content-Length.
            self._block(self._done.wait())
            if self._error is not None:
                raise self._error
        return result


def _response_headers(status:str,headers:list[tuple[str,str]]):
    if (
        type(status) is not str
        or re.fullmatch(r"[1-5][0-9][0-9] [\x20-\x7e]{1,80}",status) is None
        or type(headers) is not list
        or not 1<=len(headers)<=_MAX_RESPONSE_HEADERS
    ):
        raise CoreV10AsgiDenied("invalid Core WSGI response metadata")
    raw=[]
    size=0
    for key,value in headers:
        if (
            type(key) is not str or type(value) is not str
            or not _HTTP_TOKEN.fullmatch(key)
            or any(c in value for c in "\r\n\0")
        ):
            raise CoreV10AsgiDenied("invalid Core WSGI response headers")
        if key.lower() in {"set-cookie","location","transfer-encoding"}:
            raise CoreV10AsgiDenied("untrusted Core response header")
        encoded=value.encode("latin-1")
        size+=len(key)+len(encoded)
        if size>_MAX_RESPONSE_HEADERS_BYTES:
            raise CoreV10AsgiDenied("Core response headers exceeded bound")
        raw.append((key.lower().encode("ascii"),encoded))
    return int(status[:3]),raw


def _next_or_end(iterator:Any) -> bytes|object:
    try:
        return next(iterator)
    except StopIteration:
        return _END


class CoreV10SignedBrowserASGI:
    """Native streaming ASGI wrapper around the original signed Core WSGI."""

    def __init__(
        self,*,gateway:CoreSignedWitAccessGateway,
        bridge:CoreAccessSessionBridge,store:FileStore,
        public_host:str, explicit_development_opt_in:bool=False,
    ) -> None:
        if (
            not isinstance(gateway,CoreSignedWitAccessGateway)
            or not isinstance(bridge,CoreAccessSessionBridge)
            or gateway._bridge is not bridge
            or not isinstance(store,FileStore)
            or gateway._files is None or gateway._files._store is not store
            or type(public_host) is not str
            or not 1<=len(public_host)<=253
            or gateway._host!=public_host
            or explicit_development_opt_in is not True
        ):
            raise TypeError("paired original Core signed WSGI, JWT and FileStore required")
        self.gateway=gateway
        self.bridge=bridge
        self.store=store
        self.public_host=public_host

    async def __call__(self,scope,receive,send):
        if scope.get("type")!="http":
            raise CoreV10AsgiDenied("Core browser accepts HTTP scopes only")
        try:
            headers=_admit_asgi_headers(scope,self.public_host)
            self.bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":headers["cf-access-jwt-assertion"],
            })
            if scope.get("method") not in {"GET","HEAD","POST"}:
                await _reject(send,405)
                return
            query=scope.get("query_string",b"")
            if (
                type(query) is not bytes or len(query)>_MAX_QUERY_BYTES
                or not query.isascii()
            ):
                raise CoreV10AsgiDenied("untrusted original query")
            path=scope["path"]
            is_upload=path==_UPLOAD and scope.get("method")=="POST"
            body:Any=BytesIO(b"")
            pump=None
            if is_upload:
                length=_content_length(headers,max_bytes=self.store.max_bytes)
                if length<=0:
                    await _reject(send,400)
                    return
                loop=asyncio.get_running_loop()
                body=_BoundedAsgiInput(loop,length)
                pump=asyncio.create_task(body.pump(receive,length))
            elif scope.get("method")=="POST":
                length=_content_length(headers,max_bytes=_MAX_FORM_BYTES)
                body=BytesIO(await _read_small_body(receive,length))
            else:
                if headers.get("content-length") not in (None,"0"):
                    await _reject(send,400)
                    return
            env={
                "REQUEST_METHOD":scope["method"],
                "PATH_INFO":path,
                "SCRIPT_NAME":"",
                "QUERY_STRING":query.decode("ascii"),
                "wsgi.url_scheme":"https",
                "wsgi.version":(1,0),
                "wsgi.input":body,
                "wsgi.errors":sys.stderr,
                "wsgi.multithread":True,
                "wsgi.multiprocess":False,
                "wsgi.run_once":False,
                "SERVER_NAME":self.public_host,
                "SERVER_PORT":"443",
                "SERVER_PROTOCOL":"HTTP/1.1",
                "CONTENT_LENGTH":headers.get("content-length",""),
                "CONTENT_TYPE":headers.get("content-type",""),
            }
            for key,value in headers.items():
                env["HTTP_"+key.upper().replace("-","_")]=value
            captured=[]
            def start_response(status,headers,exc_info=None):
                if captured:
                    raise CoreV10AsgiDenied("duplicate Core WSGI response start")
                captured.append((status,headers))
            result=None
            started=False
            try:
                result=await asyncio.to_thread(self.gateway,env,start_response)
                if len(captured)!=1:
                    raise CoreV10AsgiDenied("Core WSGI response unavailable")
                status,raw_headers=_response_headers(*captured[0])
                declared_headers=[
                    value for key,value in raw_headers if key==b"content-length"
                ]
                if (
                    len(declared_headers)!=1
                    or not declared_headers[0].isascii()
                    or not declared_headers[0].decode("ascii").isdecimal()
                    or len(declared_headers[0])>20
                ):
                    raise CoreV10AsgiDenied(
                        "original Core HTTP response length unavailable"
                    )
                expected_out=int(declared_headers[0])
                # Header-first means an interrupted file stream is TRUNCATED,
                # never a false completed 200 OK. Do not send an alternative
                # response.start after the streaming body has started.
                started=True
                await send({
                    "type":"http.response.start",
                    "status":status,"headers":raw_headers,
                })
                iterator=iter(result)
                sent=0
                while True:
                    part=await asyncio.to_thread(_next_or_end,iterator)
                    if part is _END:
                        break
                    if type(part) is not bytes or len(part)>_MAX_UPLOAD_FRAME:
                        raise CoreV10AsgiDenied("unbounded original Core WSGI response")
                    sent+=len(part)
                    await send({
                        "type":"http.response.body",
                        "body":part,"more_body":True,
                    })
                if (
                    (scope.get("method")!="HEAD" and sent!=expected_out)
                    or (scope.get("method")=="HEAD" and sent!=0)
                ):
                    raise CoreV10AsgiDenied(
                        "original Core HTTP response bytes did not match Content-Length"
                    )
                await send({
                    "type":"http.response.body","body":b"","more_body":False,
                })
            finally:
                if result is not None:
                    closer=getattr(result,"close",None)
                    if callable(closer):
                        await asyncio.to_thread(closer)
                if pump is not None:
                    if not pump.done():
                        pump.cancel()
                    with suppress(asyncio.CancelledError,CoreV10AsgiDenied):
                        await pump
        except (CoreV10AsgiDenied,AccessAuthenticationDenied,ValueError,TypeError):
            if locals().get("started",False):
                # Any mid-stream revocation aborts the HTTP connection.
                # A second response.start would be an ASGI protocol error.
                raise
            await _reject(send,403)
        except Exception:
            if locals().get("started",False):
                raise
            # Never include private signing tokens or internal host paths.
            await _reject(send,503)


class CoreV10ASGIAssembly:
    """Opt-in Core browser + optional MCP sub-application route boundary.

    The native MCP transport's HTTP handler never sees an unauthenticated
    external call, but the SDK may execute tools in a separate task: tools
    MUST additionally re-check their original authenticated Core session.
    Attachment imports deny by default until the SDK's original native file
    provenance can be reliably bound to the exact tool-invocation context.
    """

    def __init__(
        self,*,browser:CoreV10SignedBrowserASGI,
        native_scope:CoreNativeAttachmentScopeV10,
        mcp_asgi:Callable|None=None,
        explicit_development_opt_in:bool=False,
    ):
        if (
            not isinstance(browser,CoreV10SignedBrowserASGI)
            or not isinstance(native_scope,CoreNativeAttachmentScopeV10)
            or native_scope._bridge is not browser.bridge
            or (mcp_asgi is not None and not callable(mcp_asgi))
            or explicit_development_opt_in is not True
        ):
            raise TypeError("trusted standalone v10 Core ASGI assembly required")
        self.browser=browser
        self.native_scope=native_scope
        self.mcp=mcp_asgi

    async def __call__(self,scope,receive,send):
        kind=scope.get("type")
        if kind=="lifespan":
            if self.mcp is not None:
                await self.mcp(scope,receive,send)
            else:
                await receive()
                await send({"type":"lifespan.startup.complete"})
                await receive()
                await send({"type":"lifespan.shutdown.complete"})
            return
        if kind!="http":
            await _reject(send,404)
            return
        path=scope.get("path","")
        if path=="/mcp" or path.startswith("/mcp/"):
            if self.mcp is None:
                await _reject(send,404)
                return
            try:
                headers=_admit_asgi_headers(scope,self.browser.public_host)
                # Critically, no file source may come from MCP tool JSON or
                # X-Postmaster-Source headers, only a future trusted transport
                # that provides genuinely attached native file provenance.
                with self.native_scope.bind_verified_request_by_host(
                    original_headers={
                        "Cf-Access-Jwt-Assertion":headers["cf-access-jwt-assertion"],
                    },
                    original_native_files=(),
                ):
                    await self.mcp(scope,receive,send)
            except (CoreV10AsgiDenied,AccessAuthenticationDenied):
                await _reject(send,403)
            return
        if path=="/workspace/v10":
            await self.browser(scope,receive,send)
            return
        if path.startswith("/admin/v10/") or path.startswith("/owner/v10/"):
            await self.browser(scope,receive,send)
            return
        await _reject(send,404)


__all__=[
    "CoreV10AsgiDenied","CoreV10SignedBrowserASGI","CoreV10ASGIAssembly",
]

"""Reusable ORIGINAL v10 HTTPS Core host, strict loopback-only admission.

This is genuine Uvicorn/Starlette/FastMCP service lifecycle code, rather
than an in-process ASGI test client. It accepts ONLY an independently
constructed, paired, live-readiness-pinned original eight-service Core app.
The currently available original source factory is unpromoted: this host is
not an installable production daemon and never enables workers, mail egress,
legacy v9 global MCP or public ingress.

The host binds a single pre-opened AF_INET loopback socket, uses TLS with a
private verified key, rejects unsolicited environment and keeps verified
original Core readiness active throughout the real HTTPS lifespan.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import socket
import stat
import time
from typing import Any,Callable

from mcp.server import MCPServer
from starlette.applications import Starlette

from .core_v10_live_readiness import CoreV10LiveFileMcpReadiness
from .core_mcp_file_dispatch_v10 import CoreMcpFileStoreV10


class V10OriginalHTTPSHostDenied(RuntimeError):
    """Fixed refusal: do not leak TLS material or source/private paths."""


def _deny() -> None:
    raise V10OriginalHTTPSHostDenied(
        "original v10 guarded HTTPS Core host unavailable"
    )


def _private_tls_file(path:Path)->Path:
    if type(path) is not type(Path("/tmp")) or not path.is_absolute():
        _deny()
    if path.is_symlink() or path.parent.is_symlink():
        _deny()
    try:
        meta=path.stat()
        parent=path.parent.stat()
    except OSError:
        _deny()
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid!=os.geteuid()
        or stat.S_IMODE(meta.st_mode)!=0o600
        or meta.st_size<64 or meta.st_size>16384
        or not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid!=os.geteuid()
        or stat.S_IMODE(parent.st_mode)!=0o700
        or path.parent.parent!=Path("/tmp")
    ):
        _deny()
    return path


def _admit_original_core_app(app:Starlette)->None:
    if not isinstance(app,Starlette):
        _deny()
    state=app.state
    policy=getattr(state,"v10_live_readiness_policy",None)
    if (
        not isinstance(policy,CoreV10LiveFileMcpReadiness)
        or not isinstance(getattr(state,"v10_core_mcp",None),MCPServer)
        or not isinstance(
            getattr(state,"v10_core_files",None),CoreMcpFileStoreV10
        )
        or getattr(state,"v10_signed_browser",None) is None
        or getattr(state,"v10_core_live_readiness_receipt","invalid") is not None
    ):
        _deny()


class _AdditionalHostOnlyFailClosedIngress:
    """An ADDITIONAL restrictive host predicate, never an auth bypass.

    Crucially the check executes BEFORE the ORIGINAL JWT/owner/MCP ASGI
    application gets the HTTP request. A dead Runner immediately revokes
    the existing eight-service Core policy even before its monitor wakes.
    The original Core gate still does all original authentication.
    """

    def __init__(
        self,app:Starlette,policy:CoreV10LiveFileMcpReadiness,
        admission:Callable[[],bool],
    )->None:
        self._app=app
        self._policy=policy
        self._admission=admission

    async def __call__(self,scope,receive,send)->None:
        if scope.get("type")=="lifespan":
            await self._app(scope,receive,send)
            return
        try:
            permitted=self._admission() is True
        except Exception:
            permitted=False
        if permitted:
            await self._app(scope,receive,send)
            return
        # The Core's original readiness policy is the SINGLE source of
        # admission truth; no stale request can reach file/MCP/browser.
        self._policy.stop_by_host()
        if scope.get("type")=="http":
            from .core_v10_asgi_assembly import _reject
            await _reject(send,503)
        elif scope.get("type")=="websocket":
            await send({"type":"websocket.close","code":1013})


class OriginalV10LoopbackHTTPSHost:
    """One bounded verified HTTPS Core instance with explicit async stop.

    The caller owns an independently constructed signed Core app, immutable
    source and configuration, and TLS certificates. The host cannot perform
    deployment, migration, plugin installation or SMTP transmission.
    """

    def __init__(
        self, *,
        app:Starlette, tls_cert_file:Path, tls_key_file:Path,
        additional_host_only_admission:Callable[[],bool]|None=None,
        explicit_development_opt_in:bool=False,
    )->None:
        if explicit_development_opt_in is not True:
            _deny()
        _admit_original_core_app(app)
        if additional_host_only_admission is not None and not callable(
            additional_host_only_admission
        ):
            _deny()
        self._app=app
        self._additional_admission=additional_host_only_admission
        self._cert=tls_cert_file
        self._key=tls_key_file
        self._server=None
        self._task:asyncio.Task|None=None
        self._sock:socket.socket|None=None
        self._port:int|None=None

    def _preflight(self)->None:
        _admit_original_core_app(self._app)
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or {name for _,name in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists()
            or Path("/var/run/docker.sock").exists()
            or any(os.getenv(k) for k in (
                "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
        ):
            _deny()
        _private_tls_file(self._cert)
        _private_tls_file(self._key)
        if self._cert==self._key:
            _deny()

    async def start(self)->dict[str,Any]:
        if self._task is not None or self._server is not None:
            _deny()
        self._preflight()
        # The trusted host opens exactly ONE socket before Uvicorn starts;
        # neither HTTP clients nor ASGI request headers can change its bind.
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self._sock=sock
        try:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,0)
            sock.bind(("127.0.0.1",0))
            sock.listen(16)
            sock.setblocking(False)
            addr=sock.getsockname()
            if (
                len(addr)!=2 or addr[0]!="127.0.0.1"
                or type(addr[1]) is not int or not 1<=addr[1]<=65535
            ):
                _deny()
            import uvicorn
            # Optional extra Core-owned Runner admission is MORE
            # restrictive than the original signed JWT/MCP app, never a
            # replacement of its existing original eight-service gate.
            guarded=(
                _AdditionalHostOnlyFailClosedIngress(
                    self._app,
                    self._app.state.v10_live_readiness_policy,
                    self._additional_admission,
                )
                if self._additional_admission is not None else self._app
            )
            settings=uvicorn.Config(
                guarded,
                host="127.0.0.1",port=addr[1],
                ssl_certfile=str(self._cert),
                ssl_keyfile=str(self._key),
                proxy_headers=False,forwarded_allow_ips="",
                log_level="error",access_log=False,server_header=False,
                date_header=False,lifespan="on",workers=1,reload=False,
                timeout_keep_alive=2,timeout_graceful_shutdown=5,
            )
            server=uvicorn.Server(settings)
            self._server=server
            self._task=asyncio.create_task(server.serve(sockets=[sock]))
            deadline=time.monotonic()+30
            while not server.started and not self._task.done():
                if time.monotonic()>deadline:
                    _deny()
                await asyncio.sleep(.035)
            if not server.started or self._task.done():
                _deny()
            listeners=server.servers
            if len(listeners)!=1 or len(listeners[0].sockets)!=1:
                _deny()
            actual=listeners[0].sockets[0]
            if (
                actual.family!=socket.AF_INET
                or actual.getsockname()!=addr
            ):
                _deny()
            ready=self._app.state.v10_core_live_readiness_receipt
            if (
                ready is None or ready.service_count!=8
                or ready.production_ready
                or ready.smtp_or_plugin_execution_verified
                or not ready.real_scheduler_mail_tracking_verified
                or not ready.real_knowledge_verified
                or not ready.real_core_broker_verified
            ):
                _deny()
            self._port=addr[1]
        except BaseException:
            await self.stop()
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-verified-https-host.v1",
            "loopback_host":"127.0.0.1",
            "ephemeral_tls_port":self._port,
            "original_eight_service_core_readiness":True,
            "original_mcp_sdk_lifespan_started":True,
            "real_https_socket_prebound":True,
            "external_network_and_public_ingress_enabled":False,
            "smtp_and_scheduler_workers_launched":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    async def stop(self)->None:
        server,task,sock=self._server,self._task,self._sock
        self._server=None
        self._task=None
        self._sock=None
        self._port=None
        if server is not None:
            server.should_exit=True
        try:
            if task is not None:
                await asyncio.wait_for(task,timeout=12)
        except (asyncio.TimeoutError,asyncio.CancelledError):
            if server is not None:
                server.force_exit=True
            if task is not None:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
            _deny()
        finally:
            if sock is not None:
                sock.close()
        if self._app.state.v10_core_live_readiness_receipt is not None:
            _deny()

    @property
    def bound_port(self)->int|None:
        return self._port

"""Real loopback TLS host for original v10 Core event owner review ONLY.

Supervises one deliberately isolated ASGI app. Its only ingress is a
real TLS 1.2+ socket bound to 127.0.0.1 with the exact original Core
RS256 Access JWT→revocable session→owner HMAC two-confirmation WSGI.
It CANNOT expose v9 mail/MCP/admin/file routes or load plugin/guest.
This is PREPRODUCTION: no Portainer, real user volume, live credentials
or production background service may be reachable.

Cryptographic TLS is proven by genuine client/server handshakes in CI;
the pinned certificate is an independent trusted host input, not a
user-authenticated JWT or guest configuration.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import socket
import ssl
import stat
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .plugin_core_event_owner_review_asgi_v10 import (
    OriginalCoreEventReviewJWTASGIV10,
)


class CoreOriginalOwnerTLSHostDenied(RuntimeError):
    """Fixed refusal; certificate path, secret and token never disclosed."""


def _deny()->None:
    raise CoreOriginalOwnerTLSHostDenied(
        "original Core v10 owner-only loopback HTTPS unavailable"
    )


def _read_private_tls_file(path:Path,*,max_bytes:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or not path.parent.is_absolute()
        or path.parent.is_symlink()
    ):
        _deny()
    try:
        parent=path.parent.lstat()
        meta=path.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid!=os.geteuid()
            or stat.S_IMODE(parent.st_mode)!=0o700
            or not stat.S_ISREG(meta.st_mode)
            or meta.st_uid!=os.geteuid()
            or stat.S_IMODE(meta.st_mode)!=0o600
            or meta.st_nlink!=1
            or not 1<=meta.st_size<=max_bytes
        ):
            _deny()
        # Open the exact inode with no symlink traversal; then compare
        # inode and original physical size before/after reading.
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            actual=os.fstat(fd)
            if (
                actual.st_dev!=meta.st_dev
                or actual.st_ino!=meta.st_ino
                or actual.st_size!=meta.st_size
                or actual.st_mtime_ns!=meta.st_mtime_ns
            ):
                _deny()
            with os.fdopen(os.dup(fd),"rb") as source:
                data=source.read(max_bytes+1)
            final=os.fstat(fd)
            if (
                len(data)!=meta.st_size
                or final.st_size!=meta.st_size
                or final.st_mtime_ns!=meta.st_mtime_ns
                or final.st_ctime_ns!=meta.st_ctime_ns
            ):
                _deny()
            return data
        finally:
            os.close(fd)
    except (OSError,ValueError):
        _deny()


@dataclass(frozen=True)
class CoreOriginalEventTLSHostReceipt:
    local_port:int
    certificate_sha256:str
    actual_tls_local_listener_started:bool=True
    signed_rs256_core_session_required:bool=True
    external_guest_or_provider_enabled:bool=False
    public_network_bound:bool=False
    auto_replay_or_smtp_enabled:bool=False
    live_v9_or_portainer_modified:bool=False
    production_ready:bool=False


class OriginalCoreEventOwnerLoopbackTLSV10:
    """Explicit, supervised, single-app Uvicorn TLS server; no other routes."""

    def __init__(
        self,*,app:OriginalCoreEventReviewJWTASGIV10,
        tls_cert_file:Path,tls_key_file:Path,
        expected_cert_sha256:str,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(app,OriginalCoreEventReviewJWTASGIV10)
            or type(expected_cert_sha256) is not str
            or len(expected_cert_sha256)!=64
            or any(c not in "0123456789abcdef" for c in expected_cert_sha256)
            or tls_cert_file==tls_key_file
        ):
            _deny()
        self.app=app
        self.cert=tls_cert_file
        self.key=tls_key_file
        self.expected_sha=expected_cert_sha256
        self._server=None
        self._task=None
        self._socket=None
        self._port=None

    def _certificate_preflight(self)->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or Path("/data").exists()
            # A GitHub-hosted CI machine may expose a Docker daemon path.
            # This server never imports, opens or addresses that socket:
            # it binds only an independently pinned 127.0.0.1 TLS port.
            # Reject deployment credentials and mounted v9 /data instead.
            or any(os.environ.get(key) for key in (
                "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
        ):
            _deny()
        cert_bytes=_read_private_tls_file(
            self.cert,max_bytes=128*1024,
        )
        key_bytes=_read_private_tls_file(
            self.key,max_bytes=64*1024,
        )
        try:
            cert=x509.load_pem_x509_certificate(cert_bytes)
            public_der=cert.public_bytes(serialization.Encoding.DER)
            measured=hashlib.sha256(public_der).hexdigest()
            if not hmac.compare_digest(measured,self.expected_sha):
                _deny()
            # The certificate/key pair must actually form a private
            # TLS server chain. Uvicorn validates it again on startup.
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(
                certfile=str(self.cert),keyfile=str(self.key),
            )
        except (ValueError,TypeError,ssl.SSLError):
            _deny()

    async def start(self)->CoreOriginalEventTLSHostReceipt:
        if self._server is not None or self._task is not None:
            _deny()
        self._certificate_preflight()
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self._socket=sock
        try:
            # WSGI CSRF and Access JWT host identity are both pinned
            # to the EXACT trusted HTTPS origin. Never bind a random port
            # while retaining an unrelated (and spoofable) Host header.
            configured_port=int(self.app._host.rsplit(":",1)[1])
            if not 1024<=configured_port<=65535:
                _deny()
            sock.bind(("127.0.0.1",configured_port))
            sock.listen(16)
            sock.setblocking(False)
            bound=sock.getsockname()
            if (
                bound[0]!="127.0.0.1"
                or bound[1]!=configured_port
            ):
                _deny()
            import uvicorn
            config=uvicorn.Config(
                self.app,host="127.0.0.1",port=bound[1],
                ssl_version=ssl.PROTOCOL_TLS_SERVER,
                ssl_certfile=str(self.cert),ssl_keyfile=str(self.key),
                proxy_headers=False,forwarded_allow_ips="",
                log_level="critical",access_log=False,
                server_header=False,date_header=False,
                workers=1,reload=False,lifespan="off",
                timeout_keep_alive=2,timeout_graceful_shutdown=5,
            )
            server=uvicorn.Server(config)
            self._server=server
            self._task=asyncio.create_task(
                server.serve(sockets=[sock]),
            )
            deadline=time.monotonic()+15
            while not server.started and not self._task.done():
                if time.monotonic()>deadline:
                    _deny()
                await asyncio.sleep(.035)
            if self._task.done() or not server.started:
                _deny()
            self._port=bound[1]
            return CoreOriginalEventTLSHostReceipt(
                local_port=bound[1],
                certificate_sha256=self.expected_sha,
            )
        except BaseException:
            await self.stop()
            _deny()

    async def stop(self)->None:
        if self._server is not None:
            self._server.should_exit=True
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task,timeout=10)
            except Exception:
                self._task.cancel()
                await asyncio.gather(
                    self._task,return_exceptions=True,
                )
        self._task=None
        self._server=None
        if self._socket is not None:
            self._socket.close()
            self._socket=None
        self._port=None

    @property
    def port(self)->int|None:
        return self._port


__all__=(
    "CoreOriginalOwnerTLSHostDenied",
    "CoreOriginalEventTLSHostReceipt",
    "OriginalCoreEventOwnerLoopbackTLSV10",
)

"""Private v10 Core-only IP-pinned HTTPS source transport for native ChatGPT files.

Each HTTPS redirect is a distinct, explicitly verified host destination.
Resolution uses the already-tested isolated Linux Core DNS subprocess and
strict ALL-record public IP validation. The outbound TCP socket dials only
the chosen verified numeric address, while TLS verifies the ORIGINAL host
as SNI and certificate identity. The HTTP Host header also uses that host.

No proxies, DNS re-resolution inside TLS, guest-selected IP, auto redirects,
cookies, authorization headers, compression, automatic retry or fallback IP.
This module is deliberately separate from the deployed v9 remote_file client.
"""
from __future__ import annotations

from contextlib import contextmanager
import http.client
import ipaddress
import re
import ssl
from typing import Iterator
from urllib.parse import urlsplit

from .plugin_core_dns_deadline_v10 import (
    CoreHttpDeadlineExceeded, CoreIsolatedDnsDenied,
    resolve_records_in_subprocess,
)
from .plugin_core_pinned_https_v10 import (
    CoreHttpsTransportDenied, _PinnedHttpsConnection,
    _validate_and_pin_dns_records,
)
from .remote_file import RemoteFileError, remote_timeout_seconds

_MAX_HEADERS = 32
_MAX_HEADER_BYTES = 8192
_MAX_REQUEST_TARGET = 8192
_MAX_DOMAIN = 253
_ALLOWED_HOST = re.compile(r"[A-Za-z0-9.-]+", re.ASCII)


def _file_https_destination(url: str) -> tuple[str, str]:
    """Parse without DNS I/O; reject authority tricks and raw control bytes."""
    if type(url) is not str or not 1 <= len(url) <= 8192:
        raise RemoteFileError("invalid native file HTTPS source")
    if any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise RemoteFileError("unsafe native file URL control character")
    try:
        parts = urlsplit(url)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise RemoteFileError("malformed native file HTTPS address") from exc
    if (
        parts.scheme != "https"
        or port not in (None, 443)
        or parts.username is not None
        or parts.password is not None
        or hostname is None
        or parts.fragment
        or parts.netloc.endswith(":")
        or len(parts.netloc) > _MAX_DOMAIN + 8
    ):
        raise RemoteFileError("native file source must be strict public HTTPS")
    if (
        len(hostname) > _MAX_DOMAIN
        or not _ALLOWED_HOST.fullmatch(hostname)
        or hostname.startswith(".") or hostname.endswith(".")
        or ".." in hostname
    ):
        # IPv6 literals are intentionally not supported for the initial
        # Core file connector. A/AAAA DNS addresses still are.
        raise RemoteFileError("unsafe native file HTTPS hostname")
    try:
        direct = ipaddress.ip_address(hostname)
    except ValueError:
        direct = None
    if direct is not None and not direct.is_global:
        raise RemoteFileError("native file HTTPS literal address is nonpublic")
    path = parts.path or "/"
    target = path + ("?" + parts.query if parts.query else "")
    if (
        not target.startswith("/")
        or len(target) > _MAX_REQUEST_TARGET
        or any(ord(c) < 33 or ord(c) == 127 for c in target)
        or "#" in target or "\\" in target
    ):
        raise RemoteFileError("unsafe native file HTTPS request target")
    return hostname, target


class _PinnedFileResponse:
    """Streaming facade for http.client; no whole-body or decompression cache."""
    def __init__(self, original: http.client.HTTPResponse,
                 headers: dict[str, str]) -> None:
        self._original = original
        self.status_code = original.status
        self.headers = headers

    def iter_raw(self, amount: int = 64 * 1024) -> Iterator[bytes]:
        if type(amount) is not int or not 1 <= amount <= 64 * 1024:
            raise RemoteFileError("unbounded native source read request")
        while True:
            part = self._original.read(amount)
            if not part:
                return
            yield part


def _validated_headers(response: http.client.HTTPResponse) -> dict[str, str]:
    raw = response.getheaders()
    if (
        not 0 <= len(raw) <= _MAX_HEADERS
        or sum(len(k) + len(v) for k, v in raw) > _MAX_HEADER_BYTES
    ):
        raise RemoteFileError("native HTTPS response header limit exceeded")
    headers: dict[str, str] = {}
    for key, value in raw:
        if (
            type(key) is not str or type(value) is not str
            or not key.isascii() or not value.isascii()
            or any(c in "\r\n\0" for c in key + value)
        ):
            raise RemoteFileError("native HTTPS response header invalid")
        key = key.lower()
        if key in headers:
            raise RemoteFileError("native HTTPS duplicate response header")
        headers[key] = value
    length = headers.get("content-length")
    encoding = headers.get("transfer-encoding")
    if length is not None and (
        not length.isascii() or not length.isdecimal()
        or len(length) > 20
    ):
        raise RemoteFileError("native HTTPS Content-Length malformed")
    if encoding is not None:
        if encoding.lower() != "chunked" or length is not None:
            raise RemoteFileError("native HTTPS framing ambiguous or unsupported")
    if headers.get("content-encoding", "identity").lower() != "identity":
        raise RemoteFileError("native HTTPS content encoding is forbidden")
    return headers


@contextmanager
def open_pinned_https_file_v10(url: str) -> Iterator[_PinnedFileResponse]:
    """Open one *real* pinned HTTPS exchange; caller independently controls 3xx.

    TLS is standard verified Python system trust. The trusted DNS subsystem
    produces all A/AAAA records in a throwaway subprocess, with no inherited
    mail/provider credentials and a finite DNS timeout. Every record must
    be public; no kernel dial can re-resolve the hostname.
    """
    host, target = _file_https_destination(url)
    budget = float(remote_timeout_seconds())
    try:
        answers = resolve_records_in_subprocess(host, min(10.0, budget))
        pinned = _validate_and_pin_dns_records(answers)
    except (CoreHttpDeadlineExceeded, CoreIsolatedDnsDenied,
            CoreHttpsTransportDenied) as exc:
        raise RemoteFileError("native HTTPS isolated DNS denied destination") from exc
    context = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.options |= ssl.OP_NO_COMPRESSION
    connection = _PinnedHttpsConnection(
        hostname=host, pinned_ip=pinned,
        timeout=min(15.0, budget),
        context=context,
    )
    try:
        try:
            # HTTPSConnection.connect() itself is prohibited: it would make
            # a second DNS lookup, enabling post-validation rebinding.
            connection.connect()
            connection.putrequest(
                "GET", target, skip_host=True, skip_accept_encoding=True,
            )
            connection.putheader("Host", host)
            connection.putheader("User-Agent", "Postmaster-MCP/v10")
            connection.putheader("Accept", "*/*")
            connection.putheader("Accept-Encoding", "identity")
            connection.putheader("Connection", "close")
            connection.putheader("Cache-Control", "no-store")
            connection.endheaders()
            original = connection.getresponse()
            headers = _validated_headers(original)
        except RemoteFileError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException,
                ValueError, RuntimeError) as exc:
            # Never include the original source URL or signed query tokens.
            raise RemoteFileError(
                "native HTTPS pinned TLS connection or HTTP framing failed"
            ) from exc
        yield _PinnedFileResponse(original, headers)
    finally:
        connection.close()


__all__ = ["open_pinned_https_file_v10"]

"""v10 host-owned ChatGPT native-file ingestion with bounded network memory.

Separate opt-in Core adapter; NEVER modifies the v9.2 MCP tool handler.
Requires an already authenticated host to supply owner/project identity and
an original Core authorization callback for the final commit.
"""
from __future__ import annotations

import httpx
import http.client
import ipaddress
import ssl
from typing import Callable, Iterator

from .file_store import FileStore, FileStoreError
from .remote_file import (
    OpenAIFile, RemoteFileError, filename_for_openai_file,
    remote_max_redirects, remote_timeout_seconds, validate_public_https_url,
)
from urllib.parse import urljoin, urlsplit
from .native_file_https_pinned_v10 import (
    _file_https_destination, open_pinned_https_file_v10,
)


class _HTTPChunkReader:
    """Adapt httpx.iter_bytes to FileStore.save_stream, at most 1 MiB buffered."""

    MAX_CHUNK = 64 * 1024
    def __init__(self, chunks: Iterator[bytes], expected: int | None = None):
        self._source = chunks
        self._pending = bytearray()
        self._finished = False
        self._received = 0
        self._expected = expected

    def read(self, size: int) -> bytes:
        if type(size) is not int or not 1 <= size <= 1024 * 1024:
            raise RemoteFileError("unbounded native-file read")
        while len(self._pending) < size and not self._finished:
            try:
                new = next(self._source)
            except StopIteration:
                self._finished = True
                if self._expected is not None and self._received != self._expected:
                    raise RemoteFileError("truncated remote Content-Length entity")
                break
            if type(new) is not bytes or len(new) > self.MAX_CHUNK:
                raise RemoteFileError("remote file yielded invalid chunk")
            self._received += len(new)
            if self._expected is not None and self._received > self._expected:
                raise RemoteFileError("remote body exceeds declared Content-Length")
            if new:
                self._pending.extend(new)
        data = bytes(self._pending[:size])
        del self._pending[:size]
        return data


def import_openai_file_v10(
    *,
    store: FileStore,
    source: OpenAIFile,
    owner_id: str,
    project_id: str | None,
    reauthorize: Callable[[], None],
    client: httpx.Client | None = None,
    filename: str | None = None,
    description: str = "",
    tags: list[str] | None = None,
) -> dict:
    """Persist native ChatGPT input without a Base64/model/memory relay.

    No endpoint grants authorization here: only the trusted original Core host
    can pass a principal-derived owner/project and a precommit authority fence.
    Production uses the original Core pinned TLS transport primitives: one
    isolated DNS resolution, all-record public-IP validation and a numeric
    TCP dial with original hostname/SNI certificate verification, PER redirect.
    The optional injected httpx client is for isolated, trusted test fixtures
    only; it is never built or accepted from an MCP/HTTP request.
    """
    if not isinstance(store, FileStore) or not callable(reauthorize):
        raise TypeError("trusted File Store and Core precommit authorization required")
    if type(source) is not dict:
        raise RemoteFileError("file must be a ChatGPT-authorized file object")
    file_id = source.get("file_id")
    if type(file_id) is not str or not 1 <= len(file_id) <= 512:
        raise RemoteFileError("valid original ChatGPT file_id required")
    url = source.get("download_url")
    if type(url) is not str or not url.strip():
        raise RemoteFileError("original ChatGPT HTTPS download_url required")
    url = url.strip()
    # No default httpx transport: it would perform a second hostname lookup
    # after URL validation and could connect to a rebound private IP.
    # An injected client is used only by the independent mocked legacy tests.
    try:
        remaining_redirects = remote_max_redirects()
        while True:
            host = urlsplit(url).hostname
            if host:
                try:
                    literal = ipaddress.ip_address(host)
                except ValueError:
                    literal = None
                if literal is not None and not literal.is_global:
                    raise RemoteFileError("remote literal IP address must be public")
            if client is None:
                # The production path pins the verified public IP and
                # independently verifies TLS/SNI for THIS redirect hop.
                source_stream = open_pinned_https_file_v10(url)
            else:
                # Explicit test-only dependency injection; never used by
                # the trusted production Core factory or public MCP tool.
                validate_public_https_url(url)
                source_stream = client.stream(
                    "GET", url,
                    headers={
                        "User-Agent": "Postmaster-MCP/v10",
                        "Accept": "*/*",
                        "Accept-Encoding": "identity",
                    },
                )
            with source_stream as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    if remaining_redirects <= 0:
                        raise RemoteFileError("remote file redirect limit exceeded")
                    location = response.headers.get("location")
                    if not location or len(location) > 8192:
                        raise RemoteFileError("remote file redirect has no safe location")
                    next_url = urljoin(url, location)
                    # Reject dangerous targets without opening them even if the
                    # original 3xx body asks the client to follow automatically.
                    target_host = urlsplit(next_url).hostname
                    if target_host:
                        try:
                            target_literal = ipaddress.ip_address(target_host)
                        except ValueError:
                            target_literal = None
                        if target_literal is not None and not target_literal.is_global:
                            raise RemoteFileError("remote redirect targets nonpublic literal IP")
                    if client is None:
                        _file_https_destination(next_url)
                    else:
                        validate_public_https_url(next_url)
                    remaining_redirects -= 1
                    url = next_url
                    continue
                if response.status_code != 200:
                    raise RemoteFileError(
                        f"remote file download rejected with HTTP {response.status_code}"
                    )
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise RemoteFileError(
                        "encoded remote file HTTP entities cannot be imported as original bytes"
                    )
                content_length = response.headers.get("content-length")
                declared: int | None = None
                if content_length is not None:
                    if (not content_length.isascii() or not content_length.isdecimal()
                            or len(content_length) > 20):
                        raise RemoteFileError("remote file Content-Length invalid")
                    declared = int(content_length)
                    if declared > store.max_bytes:
                        raise RemoteFileError("remote file exceeds configured per-file quota")
                resolved_name = filename or filename_for_openai_file(source)
                media_type = (
                    source.get("mime_type")
                    or response.headers.get("content-type")
                    or "application/octet-stream"
                )
                # Incremental digest and quota reservations live in FileStore;
                # a network or authorization failure aborts all tentative rows.
                saved = store.save_stream(
                    owner_id=owner_id,
                    project_id=project_id,
                    filename=resolved_name,
                    media_type=media_type,
                    description=description,
                    tags=tags,
                    stream=_HTTPChunkReader(
                        response.iter_raw(64 * 1024), expected=declared,
                    ),
                    before_commit=reauthorize,
                )
                return {"ok": True, "file": saved, "source_file_id": file_id}
    except (httpx.HTTPError, http.client.HTTPException,
            ssl.SSLError, ConnectionError, TimeoutError) as exc:
        # No signed query/authorization information in public diagnostics.
        # Distinguish original FileStoreError and Core auth exceptions:
        # revocations must never be treated as a successful partial import.
        raise RemoteFileError(
            f"native ChatGPT file stream transport failed: {type(exc).__name__}"
        ) from exc


__all__ = ["import_openai_file_v10"]

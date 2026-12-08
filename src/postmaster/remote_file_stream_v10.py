"""v10 host-owned ChatGPT native-file ingestion with bounded network memory.

Separate opt-in Core adapter; NEVER modifies the v9.2 MCP tool handler.
Requires an already authenticated host to supply owner/project identity and
an original Core authorization callback for the final commit.
"""
from __future__ import annotations

import httpx
from typing import Callable, Iterator

from .file_store import FileStore, FileStoreError
from .remote_file import (
    OpenAIFile, RemoteFileError, filename_for_openai_file,
    remote_max_redirects, remote_timeout_seconds, validate_public_https_url,
)
from urllib.parse import urljoin


class _HTTPChunkReader:
    """Adapt httpx.iter_bytes to FileStore.save_stream, at most 1 MiB buffered."""

    MAX_CHUNK = 64 * 1024
    def __init__(self, chunks: Iterator[bytes]):
        self._source = chunks
        self._pending = bytearray()
        self._finished = False

    def read(self, size: int) -> bytes:
        if type(size) is not int or not 1 <= size <= 1024 * 1024:
            raise RemoteFileError("unbounded native-file read")
        while len(self._pending) < size and not self._finished:
            try:
                new = next(self._source)
            except StopIteration:
                self._finished = True
                break
            if type(new) is not bytes or len(new) > self.MAX_CHUNK:
                raise RemoteFileError("remote file yielded invalid chunk")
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
    Redirects are checked individually using the existing HTTPS/public-address
    policy. Proxy environment inheritance and automatic redirects are disabled
    for the default network client.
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
    own_client = client is None
    if own_client:
        client = httpx.Client(
            timeout=httpx.Timeout(float(remote_timeout_seconds())),
            follow_redirects=False,
            trust_env=False,
        )
    assert client is not None
    try:
        remaining_redirects = remote_max_redirects()
        while True:
            validate_public_https_url(url)
            with client.stream(
                "GET", url,
                headers={"User-Agent": "Postmaster-MCP/v10", "Accept": "*/*"},
            ) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    if remaining_redirects <= 0:
                        raise RemoteFileError("remote file redirect limit exceeded")
                    location = response.headers.get("location")
                    if not location or len(location) > 8192:
                        raise RemoteFileError("remote file redirect has no safe location")
                    next_url = urljoin(url, location)
                    # Reject dangerous targets without opening them even if the
                    # original 3xx body asks the client to follow automatically.
                    validate_public_https_url(next_url)
                    remaining_redirects -= 1
                    url = next_url
                    continue
                if response.status_code < 200 or response.status_code >= 300:
                    raise RemoteFileError(
                        f"remote file download rejected with HTTP {response.status_code}"
                    )
                content_length = response.headers.get("content-length")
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
                    stream=_HTTPChunkReader(response.iter_bytes(64 * 1024)),
                    before_commit=reauthorize,
                )
                return {"ok": True, "file": saved, "source_file_id": file_id}
    except httpx.HTTPError as exc:
        # Never echo signed URL/query tokens in exception diagnostics.
        raise RemoteFileError(
            f"native ChatGPT file stream transport failed: {type(exc).__name__}"
        ) from exc
    finally:
        if own_client:
            client.close()


__all__ = ["import_openai_file_v10"]

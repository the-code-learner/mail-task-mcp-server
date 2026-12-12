"""V10 Core-native MCP request attachment binder, isolated per Python context.

A trusted MCP transport middleware MUST call bind_verified_request_by_host()
with the original headers and native ChatGPT attachment objects from the
actual incoming request. It MUST NOT populate this API from the agent's tool
arguments, a model-generated file_id/download_url JSON object, a plugin
Runner, or a request-scoped global shared with other users.

The registered MCP file tool reads headers only from the CURRENT context;
its native-file resolver returns ONLY files bound to that exact verified Core
identity and request. ContextVar avoids one mutable global caller/file cache
and restores nested contexts even when an exception interrupts the call.

This module is deliberately NOT wired into the live v9 MCP/ASGI runtime.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import time
from types import MappingProxyType
from typing import Any, Iterator, Mapping, Sequence

from .core_mcp_file_dispatch_v10 import CoreMcpFileDispatchDenied
from .file_store import _safe_filename
from .plugin_access_jwt_v10 import (
    CoreAccessSessionBridge, CoreRequestIdentity,
)
from .remote_file import OpenAIFile, RemoteFileError
from .native_file_https_pinned_v10 import _file_https_destination


@dataclass(frozen=True, repr=False)
class _BoundRequest:
    """No repr of signed remote URLs or original Access assertion."""
    identity: CoreRequestIdentity
    original_headers: Mapping[str, str] = field(repr=False)
    attachments: Mapping[str, OpenAIFile] = field(repr=False)


class CoreNativeAttachmentScopeV10:
    """Trusted Core ASGI/MCP request adapter: no global user or URL cache."""

    def __init__(
        self, *, bridge: CoreAccessSessionBridge,
        max_attached_files: int = 20,
    ) -> None:
        if (
            not isinstance(bridge, CoreAccessSessionBridge)
            or type(max_attached_files) is not int
            or not 1 <= max_attached_files <= 100
        ):
            raise TypeError("paired Core JWT bridge and bounded native attachment scope required")
        self._bridge = bridge
        self._limit = max_attached_files
        self._active: ContextVar[_BoundRequest | None] = ContextVar(
            "postmaster-v10-native-mcp-request",default=None,
        )

    @contextmanager
    def bind_verified_request_by_host(
        self, *, original_headers: Mapping[str, str],
        original_native_files: Sequence[OpenAIFile] = (),
    ) -> Iterator[CoreRequestIdentity]:
        """Only authenticated v10 MCP transport middleware calls this.

        A native attachment is a trusted MCP transport source, NOT an
        arbitrary dict from an agent or browser JSON. The host bears the
        responsibility to pass only files delivered on that native channel.
        """
        identity = self._bridge.authenticate_headers(original_headers)
        if (
            not isinstance(original_native_files, (list, tuple))
            or len(original_native_files) > self._limit
        ):
            raise CoreMcpFileDispatchDenied("native attached file count outside bound")
        owned: dict[str, OpenAIFile] = {}
        for file in original_native_files:
            if type(file) is not dict or set(file) - {
                "file_id", "download_url", "file_name", "mime_type",
            }:
                raise CoreMcpFileDispatchDenied("invalid original native transport attachment")
            fid = file.get("file_id")
            url = file.get("download_url")
            if (
                type(fid) is not str or not 1 <= len(fid) <= 512
                or fid in owned or type(url) is not str
            ):
                raise CoreMcpFileDispatchDenied("ambiguous original native file ID")
            try:
                _file_https_destination(url)  # parse only; no DNS/TLS yet
                filename = file.get("file_name")
                if filename is not None:
                    if type(filename) is not str:
                        raise CoreMcpFileDispatchDenied("invalid native attachment filename")
                    _safe_filename(filename)
            except (RemoteFileError,ValueError) as exc:
                raise CoreMcpFileDispatchDenied(
                    "untrusted native HTTPS source or filename"
                ) from exc
            media = file.get("mime_type")
            if media is not None and (
                type(media) is not str or len(media) > 200
                or any(c in "\r\n\0" for c in media)
            ):
                raise CoreMcpFileDispatchDenied("invalid native media type")
            owned[fid] = dict(file)
        # Copy signed headers to prevent caller mutation after binding; the
        # Core JWT assertion exists only in this request-local opaque scope.
        if not isinstance(original_headers, Mapping):
            raise CoreMcpFileDispatchDenied("missing original verified Access request")
        framed = _BoundRequest(
            identity=identity,
            original_headers=MappingProxyType(dict(original_headers)),
            attachments=MappingProxyType(owned),
        )
        token = self._active.set(framed)
        try:
            yield identity
        finally:
            # Always restore any nested authenticated request scope and
            # discard signed URLs/token assertion after returning to host.
            self._active.reset(token)

    def _frame(self) -> _BoundRequest:
        frame = self._active.get()
        if not isinstance(frame, _BoundRequest):
            raise CoreMcpFileDispatchDenied("no verified active Core MCP request")
        if frame.identity.expires_at <= int(time.time()):
            raise CoreMcpFileDispatchDenied("original Core native request expired")
        return frame

    def original_headers_from_current_request(self) -> Mapping[str, str]:
        """Trusted provider for attach_core_file_tool_to_mcp_v10 only."""
        return self._frame().original_headers

    def resolve_native_attachment(
        self, identity: CoreRequestIdentity, file_id: str,
    ) -> OpenAIFile:
        """Trusted resolver for CoreMcpFileStoreV10 import_attached.

        Explicitly require the exact original CoreRequestIdentity and original
        file ID, not merely a match on a principal/tenant string.
        """
        frame = self._frame()
        if (
            not isinstance(identity, CoreRequestIdentity)
            or identity != frame.identity
            or type(file_id) is not str
            or file_id not in frame.attachments
        ):
            raise CoreMcpFileDispatchDenied(
                "native file unavailable in this authenticated MCP request"
            )
        # Return detached dict, no chance for a plugin/host caller to mutate
        # the bound map for concurrent reads after resolution.
        return dict(frame.attachments[file_id])


__all__ = ["CoreNativeAttachmentScopeV10"]

"""Core-owned streaming verifier shared by local Registry and GHCR HTTPS layers.

One verified immutable OCI descriptor is hashed BOTH as compressed Registry
bytes and as original uncompressed RootFS diffID, without unpacking any TAR.
Origin, signature and authority admission are enforced by calling hosts.
Unsupported zstd fails closed. No Docker, SMTP, Portainer or release write.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from typing import BinaryIO
import zlib

_DENIED = "original v10 source-built signed OCI layer material refused"
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
_CHUNK = 1024 * 1024
_MAX_COMPRESSED = 8 * 1024**3
_MAX_DECOMPRESSED = 16 * 1024**3
_MAX_TOTAL_COMPRESSED = 16 * 1024**3
_MAX_TOTAL_DECOMPRESSED = 32 * 1024**3
_MAX_LAYERS = 256
_GZIP = frozenset((
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
))
_TAR = frozenset(("application/vnd.oci.image.layer.v1.tar",))
_ACCEPTED = _GZIP | _TAR


class V10OriginalLayerMaterialDenied(PermissionError):
    """Fixed redacted rejection; never expose opaque network body or paths."""


def _deny() -> None:
    raise V10OriginalLayerMaterialDenied(_DENIED)


def verify_oci_layer_stream(
    *,
    source: BinaryIO,
    compressed_sha256: str,
    compressed_length: int,
    uncompressed_diffid: str,
    media_type: str,
    max_uncompressed_bytes: int = _MAX_DECOMPRESSED,
) -> dict[str, int | bool]:
    """Bounded sequential verifier, no extraction and no implicit transports.

    Every callback read is bounded and counted against the signed descriptor
    size, independently of whether HTTP Content-Length is present.
    """
    if (
        not callable(getattr(source, "read", None))
        or type(compressed_sha256) is not str
        or _DIGEST.fullmatch(compressed_sha256) is None
        or type(uncompressed_diffid) is not str
        or _DIGEST.fullmatch(uncompressed_diffid) is None
        or type(compressed_length) is not int
        or not 1 <= compressed_length <= _MAX_COMPRESSED
        or media_type not in _ACCEPTED
        or type(max_uncompressed_bytes) is not int
        or not 1 <= max_uncompressed_bytes <= _MAX_DECOMPRESSED
    ):
        _deny()
    compressed_hash = hashlib.sha256()
    raw_hash = hashlib.sha256()
    raw_count = 0
    compressed_count = 0
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if media_type in _GZIP else None

    def add_raw(data: bytes) -> None:
        nonlocal raw_count
        if type(data) is not bytes:
            _deny()
        raw_count += len(data)
        if raw_count > max_uncompressed_bytes:
            _deny()
        raw_hash.update(data)

    while compressed_count < compressed_length:
        remaining = compressed_length - compressed_count
        chunk = source.read(min(remaining, _CHUNK))
        if type(chunk) is not bytes or not 1 <= len(chunk) <= min(remaining, _CHUNK):
            _deny()
        compressed_count += len(chunk)
        compressed_hash.update(chunk)
        if decoder is None:
            add_raw(chunk)
        else:
            pending = chunk
            while pending:
                before = len(pending)
                try:
                    out = decoder.decompress(pending, _CHUNK)
                except zlib.error:
                    _deny()
                add_raw(out)
                pending = decoder.unconsumed_tail
                # A gzip EOF with pending bytes indicates a concatenated
                # member or appended garbage, not one exact OCI TAR stream.
                if decoder.unused_data or (decoder.eof and pending):
                    _deny()
                if pending and len(pending) >= before and not out:
                    _deny()
    # Reading precisely N bytes is not sufficient if the HTTP server sent
    # appended untrusted bytes; read exactly one byte to detect a tail.
    if source.read(1) != b"":
        _deny()
    if decoder is not None:
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            _deny()
        try:
            tail = decoder.flush(_CHUNK)
        except zlib.error:
            _deny()
        add_raw(tail)
        if len(tail) == _CHUNK:
            # Refuse a decoder that could still have buffered unbounded data.
            _deny()
    if not raw_count or (
        not hmac.compare_digest(compressed_hash.hexdigest(), compressed_sha256[7:])
        or not hmac.compare_digest(raw_hash.hexdigest(), uncompressed_diffid[7:])
    ):
        _deny()
    return {
        "compressed_descriptor_SHA256_verified": True,
        "uncompressed_rootfs_diffID_SHA256_verified": True,
        "compressed_bytes": compressed_count,
        "uncompressed_bytes": raw_count,
    }


__all__=("V10OriginalLayerMaterialDenied","verify_oci_layer_stream")

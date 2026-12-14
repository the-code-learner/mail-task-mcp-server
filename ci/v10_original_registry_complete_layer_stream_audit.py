"""FULL material verification for ALL original source-built Registry v2 OCI layers.

Draft GHA localhost-only physical registry source proof: independently original
Docker-save-audited rootfs diff_ids + previously owner-dual-signed OCI runnable
manifest are bound to every real compressed remote Registry v2 layer by
SHA256 AND the uncompressed original OCI rootfs diff_id by SHA256.

All layers are consumed in strict signed order using O(chunk) memory.
No extraction, tar paths, plugin runtime, Docker socket, GHCR, credentials,
Portainer, real user volume, service activation, release or production claims.
zstd fails closed until an independently pinned streaming decoder exists.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import io
import os
from pathlib import Path
import re
from typing import BinaryIO, Any
import zlib

from postmaster.core_v10_signed_release_feed import _json_strict

_DENIED = "original v10 source-built signed OCI layer material refused"
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
_NAMESPACE = "postmaster-v10-local-ci-only"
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


def _registry_local_blob(
    *,
    digest: str,
    expected_size: int,
    media_type: str,
    original_rootfs_diffid: str,
    registry_port: int,
) -> dict[str, int | bool]:
    if (
        type(digest) is not str or _DIGEST.fullmatch(digest) is None
        or type(registry_port) is not int or not 1 <= registry_port <= 65535
    ):
        _deny()
    path = "/v2/" + _NAMESPACE + "/blobs/" + digest
    connection = http.client.HTTPConnection(
        "127.0.0.1", port=registry_port, timeout=90,
    )
    try:
        # HTTP is ONLY the disposable preproduction local Docker Registry;
        # immutable content is still SHA-verified, never trusted by URL alone.
        connection.request("GET", path, headers={
            "Accept": "application/octet-stream",
            "Accept-Encoding": "identity",
            "User-Agent": "postmaster-v10-local-layer-byte-audit",
            "Connection": "close",
        })
        result = connection.getresponse()
        if (
            result.status != 200
            or result.getheader("Location") is not None
            or result.getheader("WWW-Authenticate") is not None
            or result.getheader("Content-Range") is not None
            or result.getheader("Content-Encoding","identity").lower() != "identity"
        ):
            _deny()
        content_type = (
            result.getheader("Content-Type","").split(";",1)[0].strip().lower()
        )
        if content_type not in ("application/octet-stream", media_type):
            _deny()
        header = result.getheader("Docker-Content-Digest")
        if header is not None and header != digest:
            _deny()
        length = result.getheader("Content-Length")
        if (
            type(length) is not str or not length.isascii()
            or not length.isdecimal() or int(length) != expected_size
        ):
            _deny()
        return verify_oci_layer_stream(
            source=result,compressed_sha256=digest,
            compressed_length=expected_size,
            uncompressed_diffid=original_rootfs_diffid,
            media_type=media_type,
        )
    finally:
        connection.close()


def verify_original_source_built_registry_all_layers(
    *,
    registry_runnable_manifest_bytes: bytes,
    independently_pinned_original_rootfs_diffids: list[str],
    previous_dual_signed_registry_readback: dict[str, Any],
    registry_port: int = 50417,
    explicit_ephemeral_ci_only: bool = False,
) -> dict[str, Any]:
    """Original source-rootfs exact full remote layer content proof, not publish."""
    try:
        if (
            explicit_ephemeral_ci_only is not True
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or os.geteuid() == 0
            or Path("/data").exists()
            or type(registry_port) is not int
            or not 1 <= registry_port <= 65535
            or type(independently_pinned_original_rootfs_diffids) is not list
            or not 1 <= len(independently_pinned_original_rootfs_diffids) <= _MAX_LAYERS
            or any(
                type(x) is not str or _DIGEST.fullmatch(x) is None
                for x in independently_pinned_original_rootfs_diffids
            )
            or type(previous_dual_signed_registry_readback) is not dict
            or previous_dual_signed_registry_readback.get(
                "supplied_registry_bytes_match_both_owner_signatures"
            ) is not True
            or previous_dual_signed_registry_readback.get(
                "remote_config_full_runtime_and_original_rootfs_pins_match"
            ) is not True
            or previous_dual_signed_registry_readback.get("production_ready")
                is not False
            or previous_dual_signed_registry_readback.get("live_cutover_authorized")
                is not False
            or type(registry_runnable_manifest_bytes) is not bytes
            or not 1 <= len(registry_runnable_manifest_bytes) <= 1024*1024
        ):
            _deny()
        runnable = _json_strict(registry_runnable_manifest_bytes)
        layers = runnable.get("layers")
        if (
            runnable.get("schemaVersion") != 2
            or type(layers) is not list
            or len(layers) != len(independently_pinned_original_rootfs_diffids)
        ):
            _deny()
        # Validate the ENTIRE signed layer descriptor set before issuing
        # ANY network request. An invalid later layer must not trigger a
        # partial upstream download of earlier layers.
        compressed_total = 0
        decompressed_total = 0
        visited: set[str] = set()
        for descriptor, diff_id in zip(
            layers, independently_pinned_original_rootfs_diffids,
        ):
            if (
                type(descriptor) is not dict
                or set(descriptor) - {"mediaType","digest","size","annotations"}
                or descriptor.get("mediaType") not in _ACCEPTED
                or type(descriptor.get("digest")) is not str
                or _DIGEST.fullmatch(descriptor["digest"]) is None
                or descriptor["digest"] in visited
                or type(descriptor.get("size")) is not int
                or not 1 <= descriptor["size"] <= _MAX_COMPRESSED
                or compressed_total + descriptor["size"] > _MAX_TOTAL_COMPRESSED
            ):
                _deny()
            visited.add(descriptor["digest"])
            compressed_total += descriptor["size"]
        if compressed_total > _MAX_TOTAL_COMPRESSED:
            _deny()
        compressed_total = 0
        for descriptor, diff_id in zip(
            layers, independently_pinned_original_rootfs_diffids,
        ):
            result = _registry_local_blob(
                digest=descriptor["digest"],
                expected_size=descriptor["size"],
                media_type=descriptor["mediaType"],
                original_rootfs_diffid=diff_id,
                registry_port=registry_port,
            )
            compressed_total += result["compressed_bytes"]
            decompressed_total += result["uncompressed_bytes"]
            if decompressed_total > _MAX_TOTAL_DECOMPRESSED:
                _deny()
        return {
            "actual_original_registry_full_compressed_layers_SHA256_verified": True,
            "actual_original_registry_every_layer_decompressed_diffID_matched": True,
            "original_source_built_full_layer_count": len(layers),
            "compressed_layer_bytes_scanned": compressed_total,
            "decompressed_layer_bytes_verified": decompressed_total,
            "not_a_remote_GHCR_or_publisher_attestation": True,
            "full_image_layer_data_unpacked_or_executed": False,
            "external_registry_production_layer_verification_proven": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }
    except BaseException:
        _deny()


__all__ = (
    "V10OriginalLayerMaterialDenied",
    "verify_oci_layer_stream",
    "verify_original_source_built_registry_all_layers",
)

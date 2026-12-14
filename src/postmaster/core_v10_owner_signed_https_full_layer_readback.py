"""Verify original v10 owner-dual-signed OCI metadata AND EVERY HTTPS layer.

Read-only. Metadata v1/v2 Ed25519, original archive/rootfs/runnable config
are authenticated first; then the SAME pinned OCI child manifest is fetched
once by digest and every layer is streamed from exact GHCR or the isolated
CI-only X509 loopback origin. GHCR permits ONE signed-url CDN 307 for blobs,
never a bearer token forwarded to the CDN. Both compressed descriptor SHA256
and independent original uncompressed RootFS diffID are reverified.

No image download artifact written, activation, Docker/Portainer, user secrets,
plugin, SMTP, release publication, real publisher provenance or cutover.
"""
from __future__ import annotations

import http.client
import os
from pathlib import Path
import ssl
from typing import Any

from .core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy, _json_strict,
)
from .core_v10_owner_signed_https_registry_readback import (
    verify_v10_owner_signed_https_registry_readback,
    _transport_policy, _anonymous_public_ghcr_pull_token, _get_exact,
    _cdn_target_ghcr_blob_only, _DIGEST, _CHILD_MEDIA, _MAX_MANIFEST,
)
from .core_v10_original_oci_layer_stream import (
    verify_oci_layer_stream,
    V10OriginalLayerMaterialDenied,
    _ACCEPTED, _MAX_COMPRESSED, _MAX_TOTAL_COMPRESSED,
    _MAX_TOTAL_DECOMPRESSED, _MAX_LAYERS,
)

_DENIAL="v10 signed complete HTTPS OCI layers refused; no release or deployment"
_TIMEOUT=60


class V10OwnerHTTPSFullLayersDenied(PermissionError):
    """Fixed-redacted refusal without signed CDN URL or opaque registry data."""


def _deny() -> None:
    raise V10OwnerHTTPSFullLayersDenied(_DENIAL)


def _get_full_layer(
    *,
    host: str,
    port: int,
    namespace: str,
    context: ssl.SSLContext,
    bearer: str | None,
    layer_sha256: str,
    signed_length: int,
    media_type: str,
    original_diffid: str,
) -> dict[str, int | bool]:
    """Two-hop maximum, pinned remote GHCR→CDN, no auth to CDN."""
    if (
        host not in ("ghcr.io","127.0.0.1")
        or type(port) is not int or not 1<=port<=65535
        or (host=="ghcr.io" and port!=443)
        or type(layer_sha256) is not str
        or _DIGEST.fullmatch(layer_sha256) is None
        or type(signed_length) is not int
        or not 1<=signed_length<=_MAX_COMPRESSED
        or media_type not in _ACCEPTED
        or type(original_diffid) is not str
        or _DIGEST.fullmatch(original_diffid) is None
        or (bearer is not None and host!="ghcr.io")
        or type(namespace) is not str
        or not namespace or len(namespace)>180
        or any(p in ("",".","..") for p in namespace.split("/"))
    ):
        _deny()
    registry=http.client.HTTPSConnection(
        host,port=port,context=context,timeout=_TIMEOUT,
    )
    cdn=None
    try:
        headers={
            "Accept":"application/octet-stream",
            "Accept-Encoding":"identity",
            "Cache-Control":"no-transform",
            "User-Agent":"postmaster-v10-owner-signed-layer-audit",
            "Connection":"close",
        }
        if bearer is not None:
            # Only the approved origin GHCR:443 ever receives the public
            # anonymous pull token. Never copy these headers to CDN.
            headers["Authorization"]="Bearer "+bearer
        registry.request(
            "GET","/v2/"+namespace+"/blobs/"+layer_sha256,
            headers=headers,
        )
        result=registry.getresponse()
        if result.status==307 and host=="ghcr.io" and port==443:
            if (
                result.getheader("WWW-Authenticate") is not None
                or result.getheader("Content-Range") is not None
                or result.getheader("Content-Encoding","identity").lower()
                    !="identity"
            ):
                _deny()
            signed_cdn_path=_cdn_target_ghcr_blob_only(
                result.getheader("Location"),layer_sha256,
            )
            cdn=http.client.HTTPSConnection(
                "pkg-containers.githubusercontent.com",port=443,
                context=context,timeout=_TIMEOUT,
            )
            cdn.request("GET",signed_cdn_path,headers={
                "Accept":"application/octet-stream",
                "Accept-Encoding":"identity",
                "Cache-Control":"no-transform",
                "User-Agent":"postmaster-v10-owner-signed-layer-audit",
                "Connection":"close",
            })
            result=cdn.getresponse()
        if (
            result.status!=200
            or result.getheader("Location") is not None
            or result.getheader("Content-Range") is not None
            or result.getheader("WWW-Authenticate") is not None
            or result.getheader("Content-Encoding","identity").lower()
                !="identity"
            or (result.getheader("Content-Type") or "")
                .split(";",1)[0].strip().lower()
                not in ("application/octet-stream",media_type)
        ):
            _deny()
        reported=result.getheader("Docker-Content-Digest")
        if reported is not None and reported!=layer_sha256:
            _deny()
        declared=result.getheader("Content-Length")
        if declared is not None and (
            not declared.isascii() or not declared.isdecimal()
            or int(declared)!=signed_length
        ):
            _deny()
        return verify_oci_layer_stream(
            source=result,compressed_sha256=layer_sha256,
            compressed_length=signed_length,
            uncompressed_diffid=original_diffid,
            media_type=media_type,
        )
    except BaseException:
        _deny()
    finally:
        if cdn is not None:
            cdn.close()
        registry.close()


def verify_v10_owner_signed_https_complete_image_layers(
    *,
    v1_manifest_bytes: bytes,
    v1_detached_signature: bytes,
    v2_link_manifest_bytes: bytes,
    v2_detached_signature: bytes,
    owner_policy: OriginalV10SignedFeedOwnerPolicy,
    independently_pinned_source_commit: str,
    independently_pinned_archive_sha256: str,
    independently_pinned_local_oci_leaf_sha256: str,
    independently_pinned_original_store_id_sha256: str,
    independently_pinned_rootfs_diffids: list[str],
    independently_pinned_original_runtime_config: dict[str, Any],
    ci_loopback_ca_file: Path | None = None,
    explicit_ci_loopback_only: bool = False,
    explicit_preproduction_readonly_only: bool = False,
) -> dict[str, Any]:
    """Signatures and source runtime gate BEFORE any layer or token requests."""
    try:
        if (
            explicit_preproduction_readonly_only is not True
            or not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or type(independently_pinned_rootfs_diffids) is not list
            or not 1<=len(independently_pinned_rootfs_diffids)<=_MAX_LAYERS
            or any(
                type(d) is not str or _DIGEST.fullmatch(d) is None
                for d in independently_pinned_rootfs_diffids
            )
        ):
            _deny()
        pins=dict(
            v1_manifest_bytes=v1_manifest_bytes,
            v1_detached_signature=v1_detached_signature,
            v2_link_manifest_bytes=v2_link_manifest_bytes,
            v2_detached_signature=v2_detached_signature,
            owner_policy=owner_policy,
            independently_pinned_source_commit=independently_pinned_source_commit,
            independently_pinned_archive_sha256=independently_pinned_archive_sha256,
            independently_pinned_local_oci_leaf_sha256=independently_pinned_local_oci_leaf_sha256,
            independently_pinned_original_store_id_sha256=independently_pinned_original_store_id_sha256,
            independently_pinned_rootfs_diffids=independently_pinned_rootfs_diffids,
            independently_pinned_original_runtime_config=independently_pinned_original_runtime_config,
            ci_loopback_ca_file=ci_loopback_ca_file,
            explicit_ci_loopback_only=explicit_ci_loopback_only,
            explicit_preproduction_readonly_only=True,
        )
        metadata=verify_v10_owner_signed_https_registry_readback(**pins)
        if (
            metadata.get("actual_approved_registry_https_digest_bytes_verified") is not True
            or metadata.get("supplied_registry_bytes_match_both_owner_signatures") is not True
            or metadata.get("remote_config_full_runtime_and_original_rootfs_pins_match") is not True
            or metadata.get("production_ready") is not False
            or metadata.get("live_cutover_authorized") is not False
        ):
            _deny()
        host,port,namespace,context,loopback=_transport_policy(
            owner_policy,ci_loopback_ca_file,explicit_ci_loopback_only,
        )
        # The requested runnable digest is fixed in the signed v2 link,
        # never selected from a mutable tag, redirect, or unsigned config.
        link=_json_strict(v2_link_manifest_bytes)
        child_sha="sha256:"+link["registry_runnable_manifest_sha256"]
        bearer=None if loopback else _anonymous_public_ghcr_pull_token(
            namespace,context,
        )
        child=_get_exact(
            host,port,namespace,context,"manifests",child_sha,
            _CHILD_MEDIA,_MAX_MANIFEST,anonymous_ghcr_token=bearer,
        )
        manifest=_json_strict(child)
        layers=manifest.get("layers")
        if (
            manifest.get("schemaVersion")!=2
            or manifest.get("mediaType") not in _CHILD_MEDIA
            or type(layers) is not list
            or len(layers)!=len(independently_pinned_rootfs_diffids)
        ):
            _deny()
        # Validate the ENTIRE signed manifest before the FIRST layer GET.
        seen=set()
        descriptor_total=0
        for row in layers:
            if (
                type(row) is not dict
                or set(row)-{"mediaType","digest","size","annotations"}
                or row.get("mediaType") not in _ACCEPTED
                or type(row.get("digest")) is not str
                or _DIGEST.fullmatch(row["digest"]) is None
                or row["digest"] in seen
                or type(row.get("size")) is not int
                or not 1<=row["size"]<=_MAX_COMPRESSED
                or descriptor_total+row["size"]>_MAX_TOTAL_COMPRESSED
            ):
                _deny()
            seen.add(row["digest"])
            descriptor_total+=row["size"]
        compressed=0
        unpacked=0
        for row,diffid in zip(layers,independently_pinned_rootfs_diffids):
            material=_get_full_layer(
                host=host,port=port,namespace=namespace,context=context,
                bearer=bearer,layer_sha256=row["digest"],
                signed_length=row["size"],media_type=row["mediaType"],
                original_diffid=diffid,
            )
            if (
                material["compressed_descriptor_SHA256_verified"] is not True
                or material["uncompressed_rootfs_diffID_SHA256_verified"] is not True
            ):
                _deny()
            compressed+=material["compressed_bytes"]
            unpacked+=material["uncompressed_bytes"]
            if unpacked>_MAX_TOTAL_DECOMPRESSED:
                _deny()
        if compressed!=descriptor_total:
            _deny()
        return {
            "signed_source_runtime_and_registry_metadata_reverified_over_TLS":True,
            "all_OCI_layers_full_compressed_digest_verified_over_TLS":True,
            "all_OCI_layers_full_uncompressed_original_diffIDs_verified":True,
            "layer_count":len(layers),
            "compressed_layer_bytes_verified":compressed,
            "uncompressed_layer_bytes_verified":unpacked,
            "anonymous_public_GHCR_only":not loopback,
            "ci_ephemeral_localhost_registry_only":loopback,
            "external_publisher_or_GHCR_upload_provenance_verified":False,
            "image_downloaded_to_disk_or_installed":False,
            "real_operator_signer_used":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=("V10OwnerHTTPSFullLayersDenied",
         "verify_v10_owner_signed_https_complete_image_layers")

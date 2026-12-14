"""Verify ACTUAL registry representation bytes against both owner-signed v10 releases.

Pure verification stage: the caller must independently obtain these exact bytes
from an authenticated, operator-approved registry by immutable digest, and prove
the original Docker-save source identity separately. This module has NO I/O,
network, signing key, Docker control, SMTP, release publishing or activation.
A signed digest can authenticate supplied bytes; it cannot attest that a remote
publisher served them, or approve any production deployment.
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Any

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy, _json_strict,
)
from postmaster.core_v10_registry_distribution_feed import (
    verify_v10_independent_signed_registry_distribution_v2,
)

_INDEX = frozenset((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
))
_LEAF = frozenset((
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
_CONFIG = frozenset((
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
))
_LAYER = frozenset((
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
))
_MAX_MANIFEST = 1024 * 1024
_MAX_CONFIG = 1024 * 1024
_ENTRY = [
    "/opt/venv/bin/python",
    "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
]
_DENIAL = "independent v10 dual-signed registry content verification denied"
_FORBIDDEN_ENV = frozenset((
    "SMTP_HOST", "IMAP_HOST", "MAIL_PASSWORD", "MAIL_EMAIL",
    "GHCR_TOKEN", "GITHUB_TOKEN", "GITHUB_PAT", "PORTAINER_API_TOKEN",
    "DOCKER_HOST", "CLOUDFLARE_API_TOKEN", "CF_ACCESS_CLIENT_SECRET",
    "AWS_SECRET_ACCESS_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
))


class V10SignedRegistryReadbackDenied(PermissionError):
    """Fixed redacted refusal: never echo a remote registry blob or key."""


def _deny() -> None:
    raise V10SignedRegistryReadbackDenied(_DENIAL)


def _digest(raw: Any, expected: str, limit: int) -> None:
    if (
        type(raw) is not bytes
        or not 1 <= len(raw) <= limit
        or not hmac.compare_digest(
            "sha256:" + hashlib.sha256(raw).hexdigest(), expected
        )
    ):
        _deny()


def _decode(raw: bytes, limit: int) -> dict[str, Any]:
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        _deny()
    obj = _json_strict(raw)  # Reject duplicate keys, NaN and invalid UTF-8.
    if type(obj) is not dict:
        _deny()
    return obj


def _descriptor(obj: Any, media: frozenset[str], maximum: int) -> None:
    if (
        type(obj) is not dict
        or set(obj) - {"mediaType", "digest", "size", "annotations"}
        or obj.get("mediaType") not in media
        or type(obj.get("digest")) is not str
        or len(obj["digest"]) != 71
        or not obj["digest"].startswith("sha256:")
        or any(c not in "0123456789abcdef" for c in obj["digest"][7:])
        or type(obj.get("size")) is not int
        or not 1 <= obj["size"] <= maximum
        or ("annotations" in obj and type(obj["annotations"]) is not dict)
    ):
        _deny()


def _runnable(
    root: dict[str, Any], root_bytes: bytes, child_bytes: bytes,
    root_sha: str, runnable_sha: str,
) -> tuple[dict[str, Any], bool, bool]:
    media = root.get("mediaType")
    if media in _LEAF:
        if runnable_sha != root_sha or child_bytes != root_bytes:
            _deny()
        return root, False, False
    if (
        media not in _INDEX
        or set(root) - {"schemaVersion", "mediaType", "manifests", "annotations"}
        or root.get("schemaVersion") != 2
        or type(root.get("manifests")) is not list
        or not 1 <= len(root["manifests"]) <= 2
        or ("annotations" in root and type(root["annotations"]) is not dict)
    ):
        _deny()
    found = None
    attestation = False
    seen: set[str] = set()
    for entry in root["manifests"]:
        if (
            type(entry) is not dict
            or set(entry) - {"mediaType", "digest", "size", "platform", "annotations"}
            or type(entry.get("platform")) is not dict
        ):
            _deny()
        _descriptor(
            {k: v for k, v in entry.items() if k != "platform"},
            _LEAF, _MAX_MANIFEST,
        )
        digest = entry["digest"]
        if digest in seen:
            _deny()
        seen.add(digest)
        platform = entry["platform"]
        if platform == {"os": "linux", "architecture": "amd64"}:
            if found is not None or digest != runnable_sha or entry["size"] != len(child_bytes):
                _deny()
            found = entry
        elif platform == {"os": "unknown", "architecture": "unknown"}:
            ann = entry.get("annotations")
            if (
                attestation
                or type(ann) is not dict
                or ann.get("vnd.docker.reference.type") != "attestation-manifest"
                or ann.get("vnd.docker.reference.digest") != runnable_sha
                or len(ann) > 12
                or any(
                    type(k) is not str or len(k) > 128
                    or type(v) is not str or len(v) > 512
                    for k, v in ann.items()
                )
            ):
                _deny()
            attestation = True
        else:
            _deny()
    if found is None:
        _deny()
    child = _decode(child_bytes, _MAX_MANIFEST)
    if child.get("mediaType") != found["mediaType"]:
        _deny()
    return child, True, attestation


def verify_v10_owner_signed_registry_raw_readback(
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
    requested_immutable_image_ref: str,
    registry_docker_content_digest_header: str,
    registry_root_manifest_bytes: bytes,
    registry_runnable_manifest_bytes: bytes,
    registry_config_bytes: bytes,
    explicit_offline_preproduction_only: bool = False,
) -> dict[str, Any]:
    """Bind the owner-signed v1+v2 four files to supplied raw OCI bytes.

    Input bytes MUST come from a separately authenticated registry transport
    with no redirects, decompression, tag resolution or mutable-reference
    substitution. The returned receipt never asserts off-host publisher
    identity, transport provenance, production readiness or live activation.
    """
    try:
        if (
            explicit_offline_preproduction_only is not True
            or type(independently_pinned_original_runtime_config) is not dict
            or type(requested_immutable_image_ref) is not str
            or type(registry_docker_content_digest_header) is not str
        ):
            _deny()
        signed = verify_v10_independent_signed_registry_distribution_v2(
            link_manifest_bytes=v2_link_manifest_bytes,
            link_detached_signature=v2_detached_signature,
            v1_manifest_bytes=v1_manifest_bytes,
            v1_detached_signature=v1_detached_signature,
            owner_policy=owner_policy,
            independently_pinned_source_commit=independently_pinned_source_commit,
            independently_pinned_archive_sha256=independently_pinned_archive_sha256,
            independently_pinned_local_oci_leaf_sha256=independently_pinned_local_oci_leaf_sha256,
            independently_pinned_original_store_id_sha256=independently_pinned_original_store_id_sha256,
            independently_pinned_rootfs_diffids=independently_pinned_rootfs_diffids,
            explicit_offline_preproduction_only=True,
        )
        link = _decode(v2_link_manifest_bytes, 35000)
        root_sha = "sha256:" + link["registry_top_manifest_sha256"]
        child_sha = "sha256:" + link["registry_runnable_manifest_sha256"]
        config_sha = "sha256:" + link["registry_config_sha256"]
        if (
            requested_immutable_image_ref != signed["signed_registry_top_immutable_image_ref"]
            or registry_docker_content_digest_header != root_sha
        ):
            _deny()
        _digest(registry_root_manifest_bytes, root_sha, _MAX_MANIFEST)
        _digest(registry_runnable_manifest_bytes, child_sha, _MAX_MANIFEST)
        _digest(registry_config_bytes, config_sha, _MAX_CONFIG)
        root = _decode(registry_root_manifest_bytes, _MAX_MANIFEST)
        runnable, is_index, has_attestation = _runnable(
            root, registry_root_manifest_bytes, registry_runnable_manifest_bytes,
            root_sha, child_sha,
        )
        if (
            runnable.get("schemaVersion") != 2
            or runnable.get("mediaType") not in _LEAF
            or set(runnable) - {"schemaVersion", "mediaType", "config", "layers", "annotations"}
            or ("annotations" in runnable and type(runnable["annotations"]) is not dict)
        ):
            _deny()
        config_desc = runnable.get("config")
        _descriptor(config_desc, _CONFIG, _MAX_CONFIG)
        if config_desc["digest"] != config_sha or config_desc["size"] != len(registry_config_bytes):
            _deny()
        layers = runnable.get("layers")
        if type(layers) is not list or not 1 <= len(layers) <= 256:
            _deny()
        seen_layers: set[str] = set()
        for layer in layers:
            _descriptor(layer, _LAYER, 8 * 1024**3)
            if layer["digest"] in seen_layers:
                _deny()
            seen_layers.add(layer["digest"])
        config = _decode(registry_config_bytes, _MAX_CONFIG)
        runtime = config.get("config")
        rootfs = config.get("rootfs")
        if (
            config.get("os") != "linux" or config.get("architecture") != "amd64"
            or type(rootfs) is not dict
            or rootfs.get("type") != "layers"
            or rootfs.get("diff_ids") != independently_pinned_rootfs_diffids
            or len(independently_pinned_rootfs_diffids) != len(layers)
            or type(runtime) is not dict
            or runtime != independently_pinned_original_runtime_config
            or runtime.get("User") != "65532:65532"
            or runtime.get("Entrypoint") != _ENTRY
            or runtime.get("WorkingDir") != "/opt/postmaster"
            or runtime.get("Cmd") not in (None, [], ["python3"])
            or runtime.get("ExposedPorts") not in (None, {})
            or runtime.get("Volumes") not in (None, {})
            or runtime.get("OnBuild") not in (None, [])
            or type(runtime.get("Labels")) is not dict
            or type(runtime.get("Env")) is not list
            or not 1 <= len(runtime["Env"]) <= 100
            or any(
                type(item) is not str or "=" not in item
                or item.partition("=")[0] in _FORBIDDEN_ENV
                for item in runtime["Env"]
            )
            or "POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner"
                not in runtime["Env"]
        ):
            _deny()
        labels = runtime["Labels"]
        if (
            labels.get("org.opencontainers.image.revision")
                != independently_pinned_source_commit
            or labels.get("com.postmaster.runtime.status")
                != "PREPRODUCTION-NOT-DEPLOYABLE"
            or labels.get("com.postmaster.runtime.distribution")
                != "NO-AUTO-UPDATE"
            or labels.get("com.postmaster.runtime.cutover") != "DENIED"
        ):
            _deny()
        return {
            "kind": "postmaster.v10.preproduction.signed-distribution-raw-registry-byte-link.v1",
            "release_version": signed["release_version"],
            "release_sequence": signed["release_sequence"],
            "signed_image_ref": signed["signed_registry_top_immutable_image_ref"],
            "signed_original_archive_sha256": signed["signed_original_archive_sha256"],
            "raw_registry_root_sha256": root_sha,
            "raw_registry_runnable_sha256": child_sha,
            "raw_registry_config_sha256": config_sha,
            "supplied_registry_bytes_match_both_owner_signatures": True,
            "registry_index_selected_exactly_one_linux_amd64": is_index,
            "registry_attestation_descriptor_present_not_verified": has_attestation,
            "remote_config_full_runtime_and_original_rootfs_pins_match": True,
            "external_registry_transport_authenticated_by_this_module": False,
            "actual_external_registry_bytes_verified": False,
            "actual_GHCR_publisher_identity_proven": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }
    except Exception:
        _deny()


__all__ = (
    "V10SignedRegistryReadbackDenied",
    "verify_v10_owner_signed_registry_raw_readback",
)

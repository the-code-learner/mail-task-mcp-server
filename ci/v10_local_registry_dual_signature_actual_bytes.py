"""ACTUAL original Core+Rust pushed to disposable 127.0.0.1 Registry v2.

Host-only CI bridge: previously SHA-audited ORIGINAL Docker-save TAR/OCI leaf,
then reimported source-built image, real local push and byte GET. This function
creates a fresh ephemeral test signer (never a production publisher key),
writes the four pre-signed files using the real private atomic publisher,
reopens them and binds the raw registry INDEX/child/config to those signatures.
No live DATA, external GHCR, SMTP, Portainer, authorization or deploy.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from postmaster.core_v10_registry_distribution_readback import (
    verify_v10_owner_signed_registry_raw_readback,
)
from v10_local_dual_signed_distribution_publisher import (
    publish_v10_private_dual_signed_distribution,
    verify_v10_private_dual_signed_distribution,
    _read_private, _FILES, _MAX,
)
from v10_local_registry_exact_image_identity import (
    _read_local, _MAX_MANIFEST, _MAX_CONFIG,
)

_SHA64 = re.compile(r"[a-f0-9]{64}\Z")
_SHA40 = re.compile(r"[a-f0-9]{40}\Z")
_REPO = "127.0.0.1:50417/postmaster-v10-local-ci-only"
_URL = "http://127.0.0.1:50417/v2/postmaster-v10-local-ci-only"
_DENIED = "original v10 ephemeral dual-signed real registry byte bridge refused"


def _deny() -> None:
    raise PermissionError(_DENIED)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_original_source_built_dual_signed_registry_push(
    *,
    source_commit: str,
    original_docker_image_id: str,
    original_ordered_rootfs_diffids: list[str],
    original_full_runtime_config: dict[str, Any],
    real_registry_review: dict[str, Any],
    explicit_ephemeral_ci_only: bool = False,
) -> dict[str, Any]:
    """Only callable during the actual registry push, before digest-only pull."""
    try:
        run=os.environ.get("GITHUB_RUN_ID","")
        if re.fullmatch(r"[0-9]{1,24}",run) is None:
            _deny()
        original_archive=Path("/tmp/v10-original-image-portability-"+run+".tar")
        archive_sha = os.environ.get("POSTMASTER_V10_CI_ORIGINAL_ARCHIVE_SHA")
        leaf_sha = os.environ.get("POSTMASTER_V10_CI_ORIGINAL_OCI_LEAF_SHA")
        source_pin = os.environ.get("POSTMASTER_V10_CI_ORIGINAL_SOURCE_SHA")
        store_pin = os.environ.get("POSTMASTER_V10_CI_ORIGINAL_STORE_ID")
        if (
            explicit_ephemeral_ci_only is not True
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or os.geteuid() == 0
            or Path("/data").exists()
            or type(source_commit) is not str
            or _SHA40.fullmatch(source_commit) is None
            or source_pin != source_commit
            or type(original_docker_image_id) is not str
            or not original_docker_image_id.startswith("sha256:")
            or _SHA64.fullmatch(original_docker_image_id[7:]) is None
            or store_pin != original_docker_image_id[7:]
            or type(archive_sha) is not str or _SHA64.fullmatch(archive_sha) is None
            or type(leaf_sha) is not str or _SHA64.fullmatch(leaf_sha) is None
            or type(original_ordered_rootfs_diffids) is not list
            or not 1 <= len(original_ordered_rootfs_diffids) <= 256
            or type(original_full_runtime_config) is not dict
            or type(real_registry_review) is not dict
            or real_registry_review.get("original_host_pinned_complete_rootfs_diffids_match_remote") is not True
            or real_registry_review.get("original_host_pinned_runtime_config_matches_remote") is not True
            or real_registry_review.get("actual_remote_registry_manifest_content_sha256_verified") is not True
            or real_registry_review.get("actual_remote_registry_config_blob_sha256_verified") is not True
        ):
            _deny()
        root_digest = real_registry_review.get("remote_repository_manifest_sha256")
        child_digest = real_registry_review.get("remote_runnable_child_manifest_sha256")
        config_digest = real_registry_review.get("actual_remote_registry_config_sha256")
        for digest in (root_digest, child_digest, config_digest):
            if (
                type(digest) is not str or not digest.startswith("sha256:")
                or _SHA64.fullmatch(digest[7:]) is None
            ):
                _deny()
        # Real immutable address, never the temporary MUTABLE tag.
        root, headers = _read_local(_URL+"/manifests/"+root_digest, _MAX_MANIFEST)
        child, child_headers = _read_local(_URL+"/manifests/"+child_digest, _MAX_MANIFEST)
        config, config_headers = _read_local(_URL+"/blobs/"+config_digest, _MAX_CONFIG)
        if (
            headers.get("Docker-Content-Digest") != root_digest
            or child_headers.get("Docker-Content-Digest") not in (None, child_digest)
            or config_headers.get("Docker-Content-Digest") not in (None, config_digest)
            or _sha(root) != root_digest[7:]
            or _sha(child) != child_digest[7:]
            or _sha(config) != config_digest[7:]
        ):
            _deny()

        # Ephemeral CI signer only; the true owner signing key is never loaded.
        signer = Ed25519PrivateKey.generate()
        owner = OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=signer.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw,
            ),
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="beta", sequence_floor=1,
            previous_version="v10.0.0-beta.1",
        )
        v1 = make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2", channel="beta", sequence=2,
            source_commit=source_commit, image_repository=_REPO,
            oci_sha256=root_digest[7:], archive_sha256=archive_sha,
        )
        v2 = make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=owner,
            version="v10.0.0-beta.2", sequence=2,
            source_commit=source_commit,
            v1_signed_manifest_sha256=_sha(v1),
            original_archive_sha256=archive_sha,
            original_archive_primary_oci_leaf_sha256=leaf_sha,
            original_image_store_id_sha256=store_pin,
            original_rootfs_diffids=original_ordered_rootfs_diffids,
            registry_top_manifest_sha256=root_digest[7:],
            registry_runnable_manifest_sha256=child_digest[7:],
            registry_config_sha256=config_digest[7:],
        )
        pins = dict(
            independently_pinned_source_commit=source_commit,
            independently_pinned_archive_sha256=archive_sha,
            independently_pinned_local_oci_leaf_sha256=leaf_sha,
            independently_pinned_original_store_id_sha256=store_pin,
            independently_pinned_rootfs_diffids=original_ordered_rootfs_diffids,
        )
        with tempfile.TemporaryDirectory(
            prefix="postmaster-v10-private-distribution-", dir="/tmp",
        ) as directory:
            root_dir = Path(directory)
            receipt = publish_v10_private_dual_signed_distribution(
                private_root=root_dir,
                owner_policy=owner,
                pre_signed_v1_manifest=v1,
                pre_signed_v1_signature=signer.sign(v1),
                pre_signed_v2_link=v2,
                pre_signed_v2_signature=signer.sign(v2),
                **pins, explicit_offline_preproduction_only=True,
            )
            verified = verify_v10_private_dual_signed_distribution(
                private_root=root_dir, owner_policy=owner,
                **pins, explicit_offline_preproduction_only=True,
            )
            if (
                receipt["private_v10_atomic_dual_signature_bundle_committed"] is not True
                or verified["local_monotonic_pointer_and_four_signed_files_verified"] is not True
            ):
                _deny()
            folder = root_dir/"beta"/"release-2-v10.0.0-beta.2"
            blobs = [_read_private(folder / name, limit) for name, limit in zip(_FILES, _MAX)]
            # Verify the ORIGINAL physically committed bytes, not a second
            # fresh message generated from the same untrusted registry data.
            checked = verify_v10_owner_signed_registry_raw_readback(
                v1_manifest_bytes=blobs[0],
                v1_detached_signature=blobs[1],
                v2_link_manifest_bytes=blobs[2],
                v2_detached_signature=blobs[3],
                owner_policy=owner,
                **pins,
                independently_pinned_original_runtime_config=original_full_runtime_config,
                requested_immutable_image_ref=_REPO+"@"+root_digest,
                registry_docker_content_digest_header=headers["Docker-Content-Digest"],
                registry_root_manifest_bytes=root,
                registry_runnable_manifest_bytes=child,
                registry_config_bytes=config,
                explicit_offline_preproduction_only=True,
            )
        # Verify material, not ONLY descriptors. Every compressed OCI layer
        # of the ACTUAL original source-built Registry v2 push is streamed
        # and decompressed for BOTH the registry blob SHA and original
        # source image's independently pinned uncompressed rootfs diffID.
        # This occurs only AFTER the physical Ed25519 dual-signed metadata
        # were read back and authenticated above, BEFORE the Docker pull.
        from v10_original_registry_complete_layer_stream_audit import (
            verify_original_source_built_registry_all_layers,
        )
        actual_layers = verify_original_source_built_registry_all_layers(
            registry_runnable_manifest_bytes=child,
            independently_pinned_original_rootfs_diffids=
                original_ordered_rootfs_diffids,
            previous_dual_signed_registry_readback=checked,
            explicit_ephemeral_ci_only=True,
        )
        for field in (
            "actual_original_registry_full_compressed_layers_SHA256_verified",
            "actual_original_registry_every_layer_decompressed_diffID_matched",
        ):
            if actual_layers.get(field) is not True:
                _deny()
        if (
            actual_layers.get("original_source_built_full_layer_count")
                != len(original_ordered_rootfs_diffids)
            or actual_layers.get("production_ready") is not False
            or actual_layers.get("live_cutover_authorized") is not False
        ):
            _deny()
        # A second, independently signed owner policy is physically
        # committed for an ephemeral real HTTPS origin on the same runner.
        # It serves the ORIGINAL bytes read from the actual source-built
        # Registry v2 push, not synthetic fixture manifests.
        from v10_local_registry_real_tls_original_byte_relay import (
            attest_original_source_built_registry_with_real_private_TLS,
        )
        real_tls = attest_original_source_built_registry_with_real_private_TLS(
            registry_root=root,
            registry_child=child,
            registry_config=config,
            signer=signer,
            original_source_commit=source_commit,
            original_archive_sha256=archive_sha,
            original_oci_leaf_sha256=leaf_sha,
            original_image_store_sha256=store_pin,
            original_diffids=original_ordered_rootfs_diffids,
            original_full_runtime_config=original_full_runtime_config,
            explicit_ephemeral_ci_only=True,
            explicit_actual_registry_witnessed_layers=True,
            original_physical_archive=original_archive,
        )
        if (real_tls.get("source_built_witnessed_release_layer_count")!=actual_layers["original_source_built_full_layer_count"]
            or real_tls.get("source_built_witnessed_release_compressed_bytes")!=actual_layers["compressed_layer_bytes_scanned"]
            or real_tls.get("source_built_witnessed_release_uncompressed_bytes")!=actual_layers["decompressed_layer_bytes_verified"]):
            _deny()
        if any(real_tls.get(k) is not True for k in (
            "source_built_real_registry_byte_copy_reverified_over_real_CA_authenticated_TLS",
            "source_built_real_registry_OCI_bytes_bound_to_physical_reopened_two_owner_test_signatures",
            "source_built_actual_OCI_root_child_config_immutable_TLS_GETs_verified",
            "source_built_witnessed_release_full_TLS_layers_verified",
            "source_built_witnessed_release_same_head_after_stream",
            "source_built_witnessed_original_offline_archive_verified",
            "source_built_witnessed_original_archive_rehashed_after_stream",
        )) or any(real_tls.get(k) is not False for k in (
            "real_GHCR_origin_or_publisher_contacted",
            "real_operator_signing_key_used",
            "production_ready","live_cutover_authorized",
        )):
            _deny()
        if (
            checked["supplied_registry_bytes_match_both_owner_signatures"] is not True
            or checked["remote_config_full_runtime_and_original_rootfs_pins_match"] is not True
            or checked["production_ready"] is not False
            or checked["live_cutover_authorized"] is not False
            or checked["actual_external_registry_bytes_verified"] is not False
        ):
            _deny()
        return {
            "actual_ephemeral_loopback_registry_OCI_bytes_verified_against_both_owner_test_signatures": True,
            "original_verified_Docker_save_archive_and_leaf_retained_in_signed_release": True,
            "private_atomic_four_file_dual_signature_release_reopened": True,
            **real_tls,
            "requested_immutable_image_ref_matches_real_local_registry_namespace_port": True,
            **actual_layers,
            "actual_external_registry_or_GHCR_publisher_verified": False,
            "real_operator_signing_key_used": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }
    except BaseException:
        _deny()


__all__ = ("verify_original_source_built_dual_signed_registry_push",)

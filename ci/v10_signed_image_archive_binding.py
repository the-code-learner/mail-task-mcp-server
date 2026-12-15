"""Bind real detached owner Ed25519 metadata to original audited OCI TAR bytes.

STRICTLY CI-ONLY: no registry, Docker, mount, volume, host SMTP/IMAP,
installer, release publication, v9 state, upgrade or live cutover.
Unlike two disconnected acceptance receipts, the untrusted manifest
cannot substitute its own archive digest or OCI image identity.
The original host independently supplies source SHA and trust root.
This local OCI leaf digest parity is NOT a registry publisher attestation.
"""
from __future__ import annotations

import hmac
from pathlib import Path
import re
from typing import Any

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    V10IndependentSignedReleaseFeedDenied,
    verify_original_v10_independent_signed_release,
)
from v10_offline_image_archive_gate import (
    V10OfflineImageArchiveDenied,
    audit_original_offline_image_archive,
)

_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_SHA256=re.compile(r"[0-9a-f]{64}\Z")


class V10OriginalSignedArchivePairDenied(RuntimeError):
    """Fixed refusal; no leaked archive metadata or signing material."""


def _deny()->None:
    raise V10OriginalSignedArchivePairDenied(
        "independent original signed OCI archive pair refused; no deployment"
    )


def verify_original_v10_signed_archive_pair(
    *, archive:Path, manifest_bytes:bytes, detached_signature:bytes,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    expected_original_source_sha:str, explicit_ci_only:bool=False,
    expected_candidate_version:str|None=None,
)->dict[str,Any]:
    if (
        explicit_ci_only is not True
        or type(expected_original_source_sha) is not str
        or _SHA1.fullmatch(expected_original_source_sha) is None
        or not isinstance(archive,Path)
        or (expected_candidate_version is not None and type(expected_candidate_version) is not str)
    ):
        _deny()
    try:
        # Never accept a precomputed, forgeable "signed feed verified"
        # receipt. Re-verify the actual detached signature on exact bytes.
        signed=verify_original_v10_independent_signed_release(
            manifest_bytes=manifest_bytes,
            detached_signature=detached_signature,
            owner_policy=owner_policy,
            explicit_offline_verification=True,
        )
        if not hmac.compare_digest(
            signed["source_commit"],expected_original_source_sha
        ) or (expected_candidate_version is not None and
              signed["release_version"]!="v"+expected_candidate_version):
            _deny()
        # The digest anchor MUST come from the already authenticated
        # detached manifest. No caller-supplied "expected archive" override.
        audited=audit_original_offline_image_archive(
            archive=archive,
            expected_archive_sha256=signed["archive_sha256"],
            expected_source_sha=expected_original_source_sha,
            explicit_development_opt_in=True,
            expected_candidate_version=expected_candidate_version,
        )
        local_digest=audited.get("actual_oci_image_manifest_sha256")
        if (
            audited["modern_oci_layout_digests_verified"] is not True
            or (expected_candidate_version is not None and
                audited.get("candidate_version_config_label_verified") is not True)
            or type(local_digest) is not str
            or _SHA256.fullmatch(local_digest) is None
            or not hmac.compare_digest(
                signed["image_ref"].split("@sha256:",1)[1],local_digest
            )
        ):
            _deny()
    except (
        V10IndependentSignedReleaseFeedDenied,
        V10OfflineImageArchiveDenied,
    ):
        _deny()
    return {
        "kind":"postmaster.v10.preproduction.ci-only-signed-oci-byte-pair.v1",
        "original_git_commit_sha":expected_original_source_sha,
        "signed_release_sequence":signed["release_sequence"],
        "independent_host_ed25519_signature_verified":True,
        "signed_original_source_sha_matched":True,
        "signed_whole_archive_sha256_verified":True,
        "signed_primary_oci_manifest_digest_verified":True,
        "source_pinned_nonroot_image_config_and_layers_verified":True,
        **({"candidate_version_config_label_verified":True}
           if expected_candidate_version is not None else {}),
        "no_manifest_supplied_trust_anchor":True,
        "legacy_docker_save_without_primary_oci_manifest_denied":True,
        "docker_load_or_network_called":False,
        "publisher_registry_provenance_verified":False,
        "real_v10_feed_published":False,
        "fresh_install_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }

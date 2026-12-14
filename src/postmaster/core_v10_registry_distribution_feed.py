"""Independent v10 release: bind REAL registry root SHA to original signed OCI TAR.

v1 metadata signs an image_ref which has to identify the registry's
top-level manifest/index digest, NOT the unrelated Docker-save OCI primary
leaf. This v2 *additional signed link* authenticates both domains, the
runnable child and config hashes and exact source uncompressed layer diffIDs.

Both separately detached Ed25519 signatures MUST verify under an
independently preinstalled host owner policy and monotonic version/sequence.
It is intentionally verify-only and performs NO network, registry write,
legacy v9 feed read/write, operator migration, SMTP or activation.

A signature from an ephemeral CI key does not prove a trusted external
publisher, image provenance, GHCR availability or production readiness.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
    _ordered_version,
    _json_strict,
    V10IndependentSignedReleaseFeedDenied,
)

_SCHEMA="postmaster.v10.independent-registry-distribution-link.v2"
_FEED_ID="postmaster-v10-oss-independent"
_ROOT_REPO="the-code-learner/mail-task-mcp-server"
_SHA64=re.compile(r"[a-f0-9]{64}\Z")
_SHA40=re.compile(r"[a-f0-9]{40}\Z")
_MAX=35000
_KEYS=frozenset((
    "schema","feed_id","channel","version","sequence",
    "source_repository","source_commit","image_ref",
    "v1_signed_manifest_sha256",
    "original_archive_sha256","original_archive_primary_oci_leaf_sha256",
    "original_image_store_id_sha256","original_rootfs_diffids",
    "registry_top_manifest_sha256","registry_runnable_manifest_sha256",
    "registry_config_sha256","operator_migration_required",
    "production_ready","live_cutover_authorized",
))

class V10IndependentRegistryDistributionDenied(PermissionError):
    """Fixed refusal; never print registry IDs, source data or trust key."""


def _deny()->None:
    raise V10IndependentRegistryDistributionDenied(
        "independent v10 signed registry root to original source OCI denied"
    )


def _hex(value:Any,length:int=64)->bool:
    return type(value) is str and (
        _SHA64.fullmatch(value) if length==64
        else _SHA40.fullmatch(value)
    ) is not None


def _require_canonical(payload:dict[str,Any],owner:OriginalV10SignedFeedOwnerPolicy)->None:
    if (
        type(payload) is not dict
        or set(payload)!=_KEYS
        or payload.get("schema")!=_SCHEMA
        or payload.get("feed_id")!=_FEED_ID
        or payload.get("source_repository")!=_ROOT_REPO
        or payload.get("source_repository")!=owner.source_repository
        or payload.get("channel")!=owner.channel
        or not _hex(payload.get("source_commit"),40)
        or type(payload.get("sequence")) is not int
        or not owner.sequence_floor<payload["sequence"]<=2**63-1
        or payload.get("operator_migration_required") is not True
        or payload.get("production_ready") is not False
        or payload.get("live_cutover_authorized") is not False
        or any(not _hex(payload.get(k)) for k in (
            "v1_signed_manifest_sha256",
            "original_archive_sha256",
            "original_archive_primary_oci_leaf_sha256",
            "original_image_store_id_sha256",
            "registry_top_manifest_sha256",
            "registry_runnable_manifest_sha256",
            "registry_config_sha256",
        ))
        or type(payload.get("original_rootfs_diffids")) is not list
        or not 1<=len(payload["original_rootfs_diffids"])<=256
        or any(
            type(x) is not str
            or re.fullmatch(r"sha256:[a-f0-9]{64}",x) is None
            for x in payload["original_rootfs_diffids"]
        )
    ):
        _deny()
    order=_ordered_version(payload.get("version"))
    if (owner.channel=="stable")!=(order[2]==1):
        _deny()
    if owner.previous_version is not None and not (
        order>_ordered_version(owner.previous_version)
    ):
        _deny()
    image_ref=payload.get("image_ref")
    if image_ref != (
        owner.image_repository+"@sha256:"
        +payload["registry_top_manifest_sha256"]
    ):
        _deny()


def make_v10_canonical_signed_registry_distribution_link_v2(
    *,owner_policy:OriginalV10SignedFeedOwnerPolicy,
    version:str,sequence:int,source_commit:str,
    v1_signed_manifest_sha256:str,
    original_archive_sha256:str,
    original_archive_primary_oci_leaf_sha256:str,
    original_image_store_id_sha256:str,
    original_rootfs_diffids:list[str],
    registry_top_manifest_sha256:str,
    registry_runnable_manifest_sha256:str,
    registry_config_sha256:str,
)->bytes:
    """Canonical payload only. The offline owner separately signs bytes."""
    if not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy):
        _deny()
    payload={
        "schema":_SCHEMA,"feed_id":_FEED_ID,
        "channel":owner_policy.channel,
        "version":version,"sequence":sequence,
        "source_repository":owner_policy.source_repository,
        "source_commit":source_commit,
        "image_ref":owner_policy.image_repository+"@sha256:"+str(
            registry_top_manifest_sha256
        ),
        "v1_signed_manifest_sha256":v1_signed_manifest_sha256,
        "original_archive_sha256":original_archive_sha256,
        "original_archive_primary_oci_leaf_sha256":
            original_archive_primary_oci_leaf_sha256,
        "original_image_store_id_sha256":original_image_store_id_sha256,
        "original_rootfs_diffids":original_rootfs_diffids,
        "registry_top_manifest_sha256":registry_top_manifest_sha256,
        "registry_runnable_manifest_sha256":registry_runnable_manifest_sha256,
        "registry_config_sha256":registry_config_sha256,
        "operator_migration_required":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }
    _require_canonical(payload,owner_policy)
    raw=json.dumps(
        payload,sort_keys=True,separators=(",",":"),
        ensure_ascii=True,allow_nan=False,
    ).encode("ascii")
    if len(raw)>_MAX:
        _deny()
    return raw


def verify_v10_independent_signed_registry_distribution_v2(
    *,link_manifest_bytes:bytes,link_detached_signature:bytes,
    v1_manifest_bytes:bytes,v1_detached_signature:bytes,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    independently_pinned_source_commit:str,
    independently_pinned_archive_sha256:str,
    independently_pinned_local_oci_leaf_sha256:str,
    independently_pinned_original_store_id_sha256:str,
    independently_pinned_rootfs_diffids:list[str],
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """Two signed proofs with independent pins; no remote-byte verification.

    Callers MUST separately prove actual OCI TAR, published registry bytes,
    secure signer custody, global v9 writer fence and host cutover.
    """
    try:
        if (
            explicit_offline_preproduction_only is not True
            or not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or type(link_manifest_bytes) is not bytes
            or not 1<=len(link_manifest_bytes)<=_MAX
            or type(link_detached_signature) is not bytes
            or len(link_detached_signature)!=64
            or not _hex(independently_pinned_source_commit,40)
            or not _hex(independently_pinned_archive_sha256)
            or not _hex(independently_pinned_local_oci_leaf_sha256)
            or not _hex(independently_pinned_original_store_id_sha256)
            or type(independently_pinned_rootfs_diffids) is not list
        ):
            _deny()
        v1=verify_original_v10_independent_signed_release(
            manifest_bytes=v1_manifest_bytes,
            detached_signature=v1_detached_signature,
            owner_policy=owner_policy,
            explicit_offline_verification=True,
        )
        obj=_json_strict(link_manifest_bytes)
        _require_canonical(obj,owner_policy)
        canonical=json.dumps(
            obj,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        if not hmac.compare_digest(link_manifest_bytes,canonical):
            _deny()
        signer=Ed25519PublicKey.from_public_bytes(
            owner_policy.public_ed25519_key,
        )
        signer.verify(link_detached_signature,link_manifest_bytes)
        if (
            obj["v1_signed_manifest_sha256"]
                !=hashlib.sha256(v1_manifest_bytes).hexdigest()
            or obj["image_ref"]!=v1["image_ref"]
            or obj["source_commit"]!=v1["source_commit"]
            or obj["original_archive_sha256"]!=v1["archive_sha256"]
            or obj["version"]!=v1["release_version"]
            or obj["sequence"]!=v1["release_sequence"]
            or obj["source_commit"]!=independently_pinned_source_commit
            or obj["original_archive_sha256"]
                !=independently_pinned_archive_sha256
            or obj["original_archive_primary_oci_leaf_sha256"]
                !=independently_pinned_local_oci_leaf_sha256
            or obj["original_image_store_id_sha256"]
                !=independently_pinned_original_store_id_sha256
            or obj["original_rootfs_diffids"]
                !=independently_pinned_rootfs_diffids
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.signed-registry-to-source-distribution-link.v2",
            "release_version":obj["version"],
            "release_sequence":obj["sequence"],
            "source_commit":obj["source_commit"],
            "signed_v1_manifest_sha256":
                obj["v1_signed_manifest_sha256"],
            "signed_original_archive_sha256":
                obj["original_archive_sha256"],
            "signed_original_primary_OCI_leaf_sha256":
                obj["original_archive_primary_oci_leaf_sha256"],
            "signed_registry_top_immutable_image_ref":
                obj["image_ref"],
            "signed_registry_runnable_child_sha256":
                obj["registry_runnable_manifest_sha256"],
            "signed_registry_config_sha256":
                obj["registry_config_sha256"],
            "independently_pinned_source_and_archive_and_diffids_match":True,
            "both_owner_pinned_Ed25519_signatures_verified":True,
            "registry_root_digest_distinct_from_archive_leaf_in_contract":True,
            "v9_legacy_github_releases_not_queried":True,
            "actual_external_registry_bytes_verified":False,
            "actual_GHCR_publisher_identity_proven":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except (ValueError,TypeError,KeyError,UnicodeError,
            InvalidSignature,V10IndependentSignedReleaseFeedDenied):
        _deny()


__all__=(
    "V10IndependentRegistryDistributionDenied",
    "make_v10_canonical_signed_registry_distribution_link_v2",
    "verify_v10_independent_signed_registry_distribution_v2",
)

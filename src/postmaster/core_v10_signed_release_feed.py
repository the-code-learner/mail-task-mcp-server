"""Verify-only, host-owned independent v10 release feed: detached Ed25519.

The original v9 bootstrap follows the SAME repository's stable GitHub
Releases with no major ceiling. This module NEVER fetches that feed, never
publishes a release, downloads/runs an OCI image, starts a daemon, accesses
Portainer or changes any installed v9 data. It accepts a candidate manifest
ONLY when its bytes are signed by a preinstalled host-trusted Ed25519 key,
the source and image repositories match independently selected immutable
owner policy, and the OCI artifact is digest-addressed (no mutable tags).

A signed manifest is NOT publisher provenance, an OCI registry signature,
a source build attestation, an update authorization or live readiness.
The signing key and registered distribution namespace do not yet exist.
The v10 release installer must separately prove signed OCI provenance,
real daemon and complete no-loss upgrade/rollback before proceeding.

Public verifier never accepts a signing private key from plugins, MCP
calls or the signed manifest itself. Failures are indistinguishable and
must not disclose any manifest data or trust key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SHA256=re.compile(r"[a-f0-9]{64}\Z")
_SHA1=re.compile(r"[a-f0-9]{40}\Z")
_VERSION=re.compile(
    r"v10\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-beta\.([1-9][0-9]*))?\Z"
)
_REPO=re.compile(r"[a-z0-9][a-z0-9.-]*(?::[1-9][0-9]{0,4})?/[a-z0-9][a-z0-9_./-]*\Z")
_FEED_ID="postmaster-v10-oss-independent"
_SCHEMA="postmaster.v10.independent-signed-release-feed.v1"
_MAX_BODY=4096
_REQUIRED={
    "schema","feed_id","channel","version","sequence",
    "source_repository","source_commit","image_ref",
    "image_archive_sha256","operator_migration_required",
    "production_ready","live_cutover_authorized",
}


class V10IndependentSignedReleaseFeedDenied(RuntimeError):
    """Fixed redacted deny: this verifier cannot grant a deployment."""


def _deny()->None:
    raise V10IndependentSignedReleaseFeedDenied(
        "independent v10 signed release metadata denied"
    )


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def _json_strict(raw:bytes)->dict:
    try:
        payload=json.loads(
            raw.decode("utf-8","strict"),
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: _deny(),
        )
    except (ValueError,TypeError,UnicodeError,RecursionError):
        _deny()
    if type(payload) is not dict:
        _deny()
    return payload


def _ordered_version(version:str)->tuple[int,int,int,int]:
    match=_VERSION.fullmatch(version) if type(version) is str else None
    if match is None:
        _deny()
    minor,patch,beta=match.groups()
    if int(minor)>1_000_000 or int(patch)>1_000_000:
        _deny()
    if beta is None:
        return (int(minor),int(patch),1,0)
    if len(beta)>9:
        _deny()
    return (int(minor),int(patch),0,int(beta))


@dataclass(frozen=True)
class OriginalV10SignedFeedOwnerPolicy:
    """Immutable independently trusted *host* policy, never feed-supplied."""
    public_ed25519_key: bytes
    source_repository: str
    image_repository: str
    channel: str
    previous_version: str|None=None
    sequence_floor: int=0

    def __post_init__(self):
        if (
            type(self.public_ed25519_key) is not bytes
            or len(self.public_ed25519_key)!=32
            or type(self.source_repository) is not str
            or self.source_repository!="the-code-learner/mail-task-mcp-server"
            or type(self.image_repository) is not str
            or _REPO.fullmatch(self.image_repository) is None
            or (
                ":" in self.image_repository.split("/",1)[0]
                and int(self.image_repository.split("/",1)[0].rsplit(":",1)[1])>65535
            )
            or self.image_repository.startswith(("github.com/","api.github.com/"))
            or self.image_repository.endswith((":latest",":main"))
            or type(self.channel) is not str
            or self.channel not in ("stable","beta")
            or type(self.sequence_floor) is not int
            or not 0<=self.sequence_floor<=2**63-2
        ):
            _deny()
        if self.previous_version is not None:
            _ordered_version(self.previous_version)
        # Requiring host-provided trust root is deliberate: no embedded,
        # downloadable, fallback or self-certified signing key.


def verify_original_v10_independent_signed_release(
    *, manifest_bytes:bytes,detached_signature:bytes,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    explicit_offline_verification:bool=False,
)->dict[str,Any]:
    if (
        explicit_offline_verification is not True
        or not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
        or type(manifest_bytes) is not bytes
        or not 1<=len(manifest_bytes)<=_MAX_BODY
        or type(detached_signature) is not bytes
        or len(detached_signature)!=64
    ):
        _deny()
    # Canonical, independently signed BYTES; not an unsigned-decoded dict.
    payload=_json_strict(manifest_bytes)
    if (
        set(payload)!=_REQUIRED
        or payload.get("schema")!=_SCHEMA
        or payload.get("feed_id")!=_FEED_ID
        or payload.get("channel")!=owner_policy.channel
        or payload.get("source_repository")!=owner_policy.source_repository
        or type(payload.get("source_commit")) is not str
        or _SHA1.fullmatch(payload["source_commit"]) is None
        or type(payload.get("image_archive_sha256")) is not str
        or _SHA256.fullmatch(payload["image_archive_sha256"]) is None
        or type(payload.get("sequence")) is not int
        or not owner_policy.sequence_floor<payload["sequence"]<=2**63-1
        or payload.get("operator_migration_required") is not True
        or payload.get("production_ready") is not False
        or payload.get("live_cutover_authorized") is not False
        or type(payload.get("image_ref")) is not str
    ):
        _deny()
    canonical=json.dumps(
        payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    if not hmac.compare_digest(manifest_bytes,canonical):
        _deny()
    version=payload.get("version")
    order=_ordered_version(version)
    if (owner_policy.channel=="stable")!=(order[2]==1):
        _deny()
    if (
        owner_policy.previous_version is not None
        and not order>_ordered_version(owner_policy.previous_version)
    ):
        _deny()
    image_ref=payload["image_ref"]
    stem=owner_policy.image_repository+"@sha256:"
    if (
        not image_ref.startswith(stem)
        or len(image_ref)!=len(stem)+64
        or _SHA256.fullmatch(image_ref[len(stem):]) is None
        or "latest" in image_ref or "http://" in image_ref
        or "https://" in image_ref
    ):
        _deny()
    try:
        public=Ed25519PublicKey.from_public_bytes(
            owner_policy.public_ed25519_key
        )
        public.verify(detached_signature,manifest_bytes)
    except (ValueError,InvalidSignature):
        _deny()

    # Signature is authenticated, but this verifier is neither a publisher
    # nor updater. No production authorization is created by these flags.
    return {
        "kind":"postmaster.v10.preproduction.signed-independent-release-feed-verification.v1",
        "feed_id":_FEED_ID,
        "release_version":version,
        "release_sequence":payload["sequence"],
        "source_commit":payload["source_commit"],
        "image_ref":image_ref,
        "archive_sha256":payload["image_archive_sha256"],
        "detached_ed25519_verified":True,
        "owner_preinstalled_trust_anchor_required":True,
        "v9_legacy_github_releases_not_queried":True,
        "immutable_image_digest_required":True,
        "anti_rollback_sequence_checked":True,
        "real_v10_feed_published":False,
        "upstream_oci_publisher_attestation_verified":False,
        "operator_migration_required":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def make_original_v10_canonical_manifest_for_offline_fixtures(
    *,version:str,channel:str,source_commit:str,sequence:int,
    image_repository:str,oci_sha256:str,archive_sha256:str,
)->bytes:
    """Pure canonical ENCODER for synthetic tests only, never a signer."""
    if (
        type(version) is not str or type(channel) is not str
        or type(source_commit) is not str
        or type(sequence) is not int
        or type(image_repository) is not str
        or type(oci_sha256) is not str
        or type(archive_sha256) is not str
    ):
        _deny()
    payload={
        "schema":_SCHEMA,"feed_id":_FEED_ID,
        "version":version,"channel":channel,
        "sequence":sequence,
        "source_repository":"the-code-learner/mail-task-mcp-server",
        "source_commit":source_commit,
        "image_ref":image_repository+"@sha256:"+oci_sha256,
        "image_archive_sha256":archive_sha256,
        "operator_migration_required":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }
    encoded=json.dumps(
        payload,sort_keys=True,separators=(",",":"),
        ensure_ascii=True,allow_nan=False,
    ).encode("ascii")
    if len(encoded)>_MAX_BODY:
        _deny()
    return encoded

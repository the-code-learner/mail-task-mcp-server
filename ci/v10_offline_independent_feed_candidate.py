#!/usr/bin/env python3
"""CI-only detached Ed25519 v10 release metadata candidate, NEVER a publisher.

Proves the signing path cannot target the legacy v9 GitHub Releases feed,
select a tag instead of an immutable OCI digest, or sign arbitrary archive
hashes without reading the actual full source-pinned file. The signer is a
short-lived in-memory Ed25519PrivateKey supplied by an OFFLINE CI fixture,
never loaded from the repository, a plugin, an MCP request or an environment
variable. This code cannot publish an OCI image or make one production ready.

A real release requires a *different* operator-controlled publisher/HSM,
signed upstream OCI provenance, independent release metadata namespace and
operator-controlled migration admission. Do not copy this ephemeral signer
into the v10 Core/Runner/production environment.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import stat
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    V10IndependentSignedReleaseFeedDenied,
    make_original_v10_canonical_manifest_for_offline_fixtures,
    verify_original_v10_independent_signed_release,
)
from v10_signed_oci_layout_preflight import VerifiedV10DevOCILayout

_MAX_ARCHIVE_BYTES=512*1024*1024
_CHUNK=1024*1024


class V10OfflineIndependentCandidateDenied(RuntimeError):
    """Fixed refusal: no private key, release version, source or file leak."""


def _deny()->None:
    raise V10OfflineIndependentCandidateDenied(
        "independent v10 synthetic release preparation refused; no publication"
    )


@dataclass(frozen=True,repr=False)
class OfflineV10IndependentSignedCandidate:
    manifest_bytes:bytes
    detached_ed25519_signature:bytes
    manifest_sha256:str
    archive_sha256:str
    verified_version:str
    verified_sequence:int
    production_ready:bool=False
    live_cutover_authorized:bool=False
    legacy_v9_release_feed_mutated:bool=False
    published:bool=False


def _file_sha256_against_original_inode(
    source:Path,expected_sha256:str,
)->str:
    if (
        not isinstance(source,Path)
        or not source.is_absolute()
        or type(expected_sha256) is not str
        or len(expected_sha256)!=64
        or any(c not in "0123456789abcdef" for c in expected_sha256)
    ):
        _deny()
    fd=None
    try:
        # File parent is private. Reject all symlinks and multi-link aliases,
        # refuse ZERO bytes and cap actual read volume independently of the
        # input file's attacker-supplied length.
        parent=source.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid!=os.geteuid()
            or stat.S_IMODE(parent.st_mode)!=0o700
            or source.is_symlink()
        ):
            _deny()
        meta=source.lstat()
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid!=os.geteuid()
            or stat.S_IMODE(meta.st_mode)!=0o600
            or meta.st_nlink!=1
            or not 1<=meta.st_size<=_MAX_ARCHIVE_BYTES
        ):
            _deny()
        fd=os.open(str(source),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        opened=os.fstat(fd)
        base=(opened.st_dev,opened.st_ino,opened.st_size,
              opened.st_mtime_ns,opened.st_ctime_ns)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid!=os.geteuid()
            or stat.S_IMODE(opened.st_mode)!=0o600
            or opened.st_nlink!=1
            or not 1<=opened.st_size<=_MAX_ARCHIVE_BYTES
            or (meta.st_dev,meta.st_ino,meta.st_size,
                meta.st_mtime_ns,meta.st_ctime_ns)!=base
        ):
            _deny()
        digest=hashlib.sha256()
        total=0
        with os.fdopen(fd,"rb") as stream:
            fd=None
            while True:
                chunk=stream.read(_CHUNK)
                if not chunk:
                    break
                total+=len(chunk)
                if total>_MAX_ARCHIVE_BYTES:
                    _deny()
                digest.update(chunk)
            after=os.fstat(stream.fileno())
        other=source.lstat()
        if (
            total!=opened.st_size
            or base!=(after.st_dev,after.st_ino,after.st_size,
                     after.st_mtime_ns,after.st_ctime_ns)
            or base!=(other.st_dev,other.st_ino,other.st_size,
                     other.st_mtime_ns,other.st_ctime_ns)
            or not hmac.compare_digest(digest.hexdigest(),expected_sha256)
        ):
            _deny()
        return digest.hexdigest()
    except OSError:
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def prepare_synthetic_offline_independent_v10_release(
    *, archive_path:Path, expected_archive_sha256:str,
    verified_synthetic_oci:VerifiedV10DevOCILayout,
    independently_pinned_source_commit:str,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    private_ci_signer:Ed25519PrivateKey,
    version:str,sequence:int,
    explicit_synthetic_ci_only:bool=False,
)->OfflineV10IndependentSignedCandidate:
    """No publication: actual archive inode hash -> canonical Ed25519 -> verify.

    This is only an offline CI demonstration of the host-owned *separate*
    feed namespace and full-byte signing chain. No real build attestation.
    """
    if (
        explicit_synthetic_ci_only is not True
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or not isinstance(verified_synthetic_oci,VerifiedV10DevOCILayout)
        or verified_synthetic_oci.synthetic_only is not True
        or verified_synthetic_oci.external_signer_witness_verified is not True
        or verified_synthetic_oci.production_ready is not False
        or verified_synthetic_oci.live_cutover_authorized is not False
        or verified_synthetic_oci.smtp_or_plugin_execution_verified is not False
        or not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
        or not isinstance(private_ci_signer,Ed25519PrivateKey)
        or type(independently_pinned_source_commit) is not str
        or independently_pinned_source_commit!=verified_synthetic_oci.original_source_commit
        or type(sequence) is not int
        or type(version) is not str
    ):
        _deny()
    try:
        derived=private_ci_signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        if not hmac.compare_digest(
            derived,owner_policy.public_ed25519_key,
        ):
            _deny()
        archive_digest=_file_sha256_against_original_inode(
            archive_path,expected_archive_sha256,
        )
        manifest=make_original_v10_canonical_manifest_for_offline_fixtures(
            version=version,channel=owner_policy.channel,
            source_commit=independently_pinned_source_commit,
            sequence=sequence,
            image_repository=owner_policy.image_repository,
            oci_sha256=verified_synthetic_oci.oci_manifest_sha256,
            archive_sha256=archive_digest,
        )
        signature=private_ci_signer.sign(manifest)
        result=verify_original_v10_independent_signed_release(
            manifest_bytes=manifest,detached_signature=signature,
            owner_policy=owner_policy,explicit_offline_verification=True,
        )
        if (
            result["source_commit"]!=independently_pinned_source_commit
            or result["archive_sha256"]!=archive_digest
            or result["image_ref"]!=(
                owner_policy.image_repository+"@sha256:"+
                verified_synthetic_oci.oci_manifest_sha256
            )
            or result["real_v10_feed_published"] is not False
            or result["upstream_oci_publisher_attestation_verified"] is not False
            or result["production_ready"] is not False
            or result["live_cutover_authorized"] is not False
        ):
            _deny()
        return OfflineV10IndependentSignedCandidate(
            manifest_bytes=manifest,
            detached_ed25519_signature=signature,
            manifest_sha256=hashlib.sha256(manifest).hexdigest(),
            archive_sha256=archive_digest,
            verified_version=result["release_version"],
            verified_sequence=result["release_sequence"],
        )
    except (V10IndependentSignedReleaseFeedDenied,ValueError,TypeError):
        _deny()


__all__=(
    "V10OfflineIndependentCandidateDenied",
    "OfflineV10IndependentSignedCandidate",
    "prepare_synthetic_offline_independent_v10_release",
)

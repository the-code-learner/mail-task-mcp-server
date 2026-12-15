"""Owner-side v10-only release feed with independent signed TLS CAS.

The local atomic publisher remains offline and unchanged. This host wrapper
requires exact local/remote parity before any publication and after the
single CAS. A crash or uncertain reply quarantines mismatch; no repair,
retry or publication to GHCR/GitHub Releases is authorized by this module.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
import stat

from cryptography.hazmat.primitives import serialization
from postmaster.core_v10_signed_release_feed import OriginalV10SignedFeedOwnerPolicy
from v10_local_dual_signed_distribution_publisher import (
    _require_root,_owner_dir,_read_current,_verify_pair,_CURRENT,_ordered_version,
    publish_v10_private_dual_signed_distribution,
    verify_v10_private_dual_signed_distribution,
)
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient
from v10_remote_monotonic_head_authority import _MAX_GENERATIONS

_DENIAL="independent v10 witnessed release feed denied"
_LOCK=".independent-v10-witnessed-release.lock"


def _deny():
    raise PermissionError(_DENIAL) from None


def _canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def expected_release_witness_stream(*,owner_policy):
    """Stable independent namespace across source commits, not a local path."""
    if not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy):
        _deny()
    return hashlib.sha256(_canonical({
        "kind":"postmaster.v10.release-witness-stream.v1",
        "source_repository":owner_policy.source_repository,
        "image_repository":owner_policy.image_repository,
        "channel":owner_policy.channel,
    })).hexdigest()


def _client(remote,owner):
    if (type(remote) is not V10TrustedRemoteHeadClient
        or remote._stream!=expected_release_witness_stream(owner_policy=owner)
        or remote._public.public_bytes(serialization.Encoding.Raw,
            serialization.PublicFormat.Raw)==owner.public_ed25519_key
        or remote._owner!=os.getpid()):
        _deny()


@contextmanager
def _lease(root):
    _require_root(root)
    fd=os.open(root/_LOCK,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600)
    try:
        s=os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o600):
            _deny()
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        _require_root(root)
        yield
    finally:
        os.close(fd)


def _pointer(root,owner,pins=None):
    feed=root/owner.channel
    if not feed.exists() and not feed.is_symlink():
        return None
    _owner_dir(feed)
    return _read_current(feed=feed,owner=owner,pins=pins)


def _digest(pointer):
    return None if pointer is None else hashlib.sha256(_canonical(pointer)).hexdigest()


def _parity(remote,pointer):
    generation,head,checkpoint=remote.read()
    expected=_digest(pointer)
    if ((generation==0)!=(pointer is None)
        or (head is None)!=(expected is None)
        or (expected is not None and not hmac.compare_digest(head,expected))):
        _deny()
    return generation,head,checkpoint


def _pins(params):
    return {key:params[key] for key in (
        "independently_pinned_source_commit","independently_pinned_archive_sha256",
        "independently_pinned_local_oci_leaf_sha256","independently_pinned_original_store_id_sha256",
        "independently_pinned_rootfs_diffids")}


def _receipt(record,remote_state):
    generation,head,_=remote_state
    return {**record,"independent_signed_remote_release_HEAD_verified":True,
            "trusted_release_witness_generation":generation,
            "trusted_release_pointer_sha256":head,
            "external_publisher_or_GHCR_upload_provenance_verified":False,
            "production_ready":False,"live_cutover_authorized":False}


def verify_witnessed_release(*,remote,explicit_preproduction_only=False,**params):
    """Verify local four-file signatures AND live witness; no CAS or retry."""
    try:
        if explicit_preproduction_only is not True:
            _deny()
        root,owner=params["private_root"],params["owner_policy"]
        _client(remote,owner)
        with _lease(root):
            pointer=_pointer(root,owner,_pins(params))
            if pointer is None:
                _deny()
            before=_parity(remote,pointer)
            record=verify_v10_private_dual_signed_distribution(
                private_root=root,owner_policy=owner,**_pins(params),
                explicit_offline_preproduction_only=True)
            if _pointer(root,owner,_pins(params))!=pointer or _parity(remote,pointer)!=before:
                _deny()
            return _receipt(record,before)
    except Exception:
        _deny()


def publish_witnessed_release(*,remote,explicit_preproduction_only=False,**params):
    """Existing metadata-only CI publication; not external registry admission."""
    return _publish(remote=remote,explicit_preproduction_only=explicit_preproduction_only,
                    registry=None,params=params)


def publish_verified_witnessed_release(
    *,remote,independently_pinned_original_runtime_config,
    ci_loopback_ca_file=None,explicit_ci_loopback_only=False,
    explicit_preproduction_only=False,**params,
):
    """Verify all immutable registry bytes BEFORE advancing the signed feed.

    Existing signed-only path remains for explicit offline fixtures. This
    path does not upload, acquire signing keys or grant activation. It
    uses the existing complete HTTPS verifier under the witness lease.
    """
    if type(independently_pinned_original_runtime_config) is not dict:
        _deny()
    registry=dict(independently_pinned_original_runtime_config=independently_pinned_original_runtime_config,
                  ci_loopback_ca_file=ci_loopback_ca_file,
                  explicit_ci_loopback_only=explicit_ci_loopback_only)
    return _publish(remote=remote,explicit_preproduction_only=explicit_preproduction_only,
                    registry=registry,params=params)


def _publish(*,remote,explicit_preproduction_only,registry,params):
    """Local fsync then exactly one signed CAS; mismatch is manual-only."""
    try:
        if explicit_preproduction_only is not True:
            _deny()
        root,owner=params["private_root"],params["owner_policy"]
        _client(remote,owner)
        pins=_pins(params)
        signed=_verify_pair(v1=params["pre_signed_v1_manifest"],
            v1sig=params["pre_signed_v1_signature"],v2=params["pre_signed_v2_link"],
            v2sig=params["pre_signed_v2_signature"],owner=owner,pins=pins)
        with _lease(root):
            old=_pointer(root,owner)
            before=_parity(remote,old)
            generation,head,_=before
            if generation>=_MAX_GENERATIONS:
                _deny()
            material=None
            if registry is not None:
                if old is not None and (
                    signed["release_sequence"]<=old["sequence"]
                    or not _ordered_version(signed["release_version"])>
                           _ordered_version(old["version"])):
                    _deny()
                from postmaster.core_v10_owner_signed_https_full_layer_readback import (
                    verify_v10_owner_signed_https_complete_image_layers,
                )
                material=verify_v10_owner_signed_https_complete_image_layers(
                    v1_manifest_bytes=params["pre_signed_v1_manifest"],
                    v1_detached_signature=params["pre_signed_v1_signature"],
                    v2_link_manifest_bytes=params["pre_signed_v2_link"],
                    v2_detached_signature=params["pre_signed_v2_signature"],
                    owner_policy=owner,**pins,**registry,
                    explicit_preproduction_readonly_only=True)
                if (material.get("signed_source_runtime_and_registry_metadata_reverified_over_TLS") is not True
                    or material.get("all_OCI_layers_full_compressed_digest_verified_over_TLS") is not True
                    or material.get("all_OCI_layers_full_uncompressed_original_diffIDs_verified") is not True
                    or material.get("layer_count")!=len(pins["independently_pinned_rootfs_diffids"])
                    or material.get("production_ready") is not False
                    or material.get("live_cutover_authorized") is not False
                    or _pointer(root,owner)!=old or _parity(remote,old)!=before):
                    _deny()
            record=publish_v10_private_dual_signed_distribution(
                private_root=root,owner_policy=owner,**pins,
                pre_signed_v1_manifest=params["pre_signed_v1_manifest"],
                pre_signed_v1_signature=params["pre_signed_v1_signature"],
                pre_signed_v2_link=params["pre_signed_v2_link"],
                pre_signed_v2_signature=params["pre_signed_v2_signature"],
                explicit_offline_preproduction_only=True)
            new=_pointer(root,owner,pins)
            expected={"manifest_sha256":"pre_signed_v1_manifest","signature_sha256":"pre_signed_v1_signature",
                "link_sha256":"pre_signed_v2_link","link_signature_sha256":"pre_signed_v2_signature"}
            if (new is None or new["sequence"]!=signed["release_sequence"]
                or new["version"]!=signed["release_version"]
                or any(new[k]!=hashlib.sha256(params[v]).hexdigest() for k,v in expected.items())):
                _deny()
            new_head=_digest(new)
            ack=remote.publish(generation=generation+1,head_sha256=new_head,
                expected_previous_head_sha256=head)
            if (ack.get("independent_signed_remote_monotonic_HEAD_committed") is not True
                or ack.get("trusted_external_generation")!=generation+1
                or ack.get("trusted_external_head_sha256")!=new_head
                or _pointer(root,owner,pins)!=new):
                _deny()
            final=_parity(remote,new)
            if final[:2]!=(generation+1,new_head):
                _deny()
            result=_receipt(record,final)
            if material is not None:
                result.update(material)
                result.update(complete_registry_material_verified_before_publication=True,
                    prior_local_pointer_and_remote_HEAD_reverified_after_stream=True,
                    automatic_install_or_activation_authorized=False,
                    production_ready=False,live_cutover_authorized=False)
            return result
    except Exception:
        _deny()

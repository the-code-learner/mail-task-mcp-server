"""Read-only host preflight: bind the physical signed install TAR to current feed.

The registry root and local runnable OCI leaf are separate identities.
The archive supplies its authenticated runtime config and ordered diffIDs.
Neither an arbitrary decoded receipt nor a caller-selected config suffices.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,verify_original_v10_independent_signed_release,
)
from v10_signed_image_archive_binding import verify_original_v10_signed_archive_pair
from v10_offline_image_archive_gate import _file_sha256,_json_unique,_MAX_CONFIG_BYTES,_MAX_MANIFEST_BYTES
from v10_witnessed_complete_registry_admission import verify_witnessed_complete_registry_admission


def _deny():
    raise PermissionError("v10 witnessed distribution to signed offline install preflight refused") from None


def _identity(path):
    if (not isinstance(path,Path) or not path.is_absolute()
        or path.resolve(strict=True)!=path or path.is_relative_to(Path("/data"))):
        _deny()
    s=path.lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode) not in (0o400,0o600) or s.st_size<=0):
        _deny()
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns)


def _blob(tar,digest,limit):
    if type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}",digest) is None:
        _deny()
    member=tar.getmember("blobs/sha256/"+digest)
    if not member.isfile() or not 1<=member.size<=limit:
        _deny()
    with tar.extractfile(member) as stream:
        raw=stream.read(limit+1)
    if len(raw)!=member.size or hashlib.sha256(raw).hexdigest()!=digest:
        _deny()
    return _json_unique(raw)


def preflight_witnessed_distribution_for_offline_install(
    *,archive:Path,offline_manifest_bytes:bytes,offline_detached_signature:bytes,
    offline_owner_policy:OriginalV10SignedFeedOwnerPolicy,
    feed_owner_policy:OriginalV10SignedFeedOwnerPolicy,private_feed_root:Path,remote,
    independently_pinned_source_commit:str,independently_pinned_archive_sha256:str,
    independently_pinned_original_store_id_sha256:str,
    ci_loopback_ca_file:Path|None=None,explicit_ci_loopback_only:bool=False,
    explicit_preproduction_readonly_only:bool=False,
    expected_candidate_version:str|None=None,
):
    try:
        if (explicit_preproduction_readonly_only is not True or os.name!="posix"
            or os.geteuid()==0 or Path("/data").exists()
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(offline_owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or not isinstance(feed_owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or offline_owner_policy.public_ed25519_key!=feed_owner_policy.public_ed25519_key
            or offline_owner_policy.source_repository!=feed_owner_policy.source_repository
            or offline_owner_policy.channel!=feed_owner_policy.channel):
            _deny()
        marker=_identity(archive)
        offline=verify_original_v10_independent_signed_release(
            manifest_bytes=offline_manifest_bytes,detached_signature=offline_detached_signature,
            owner_policy=offline_owner_policy,explicit_offline_verification=True)
        if (offline["source_commit"]!=independently_pinned_source_commit
            or offline["archive_sha256"]!=independently_pinned_archive_sha256):
            _deny()
        proof=verify_original_v10_signed_archive_pair(archive=archive,
            manifest_bytes=offline_manifest_bytes,detached_signature=offline_detached_signature,
            owner_policy=offline_owner_policy,expected_original_source_sha=independently_pinned_source_commit,
            explicit_ci_only=True,expected_candidate_version=expected_candidate_version)
        if (proof["signed_whole_archive_sha256_verified"] is not True
            or proof["signed_primary_oci_manifest_digest_verified"] is not True
            or (expected_candidate_version is not None and
                proof.get("candidate_version_config_label_verified") is not True)
            or proof["production_ready"] is not False or proof["live_cutover_authorized"] is not False):
            _deny()
        leaf=offline["image_ref"].rsplit("@sha256:",1)[1]
        with tarfile.open(archive,mode="r:") as tar:
            manifest=_blob(tar,leaf,_MAX_MANIFEST_BYTES)
            digest=manifest["config"]["digest"]
            if type(digest) is not str or not digest.startswith("sha256:"):
                _deny()
            config=_blob(tar,digest[7:],_MAX_CONFIG_BYTES)
            diffids=config["rootfs"]["diff_ids"]
            runtime=config["config"]
            if type(runtime) is not dict or type(diffids) is not list or len(diffids)!=len(manifest["layers"]):
                _deny()
        if _identity(archive)!=marker or _file_sha256(archive)!=independently_pinned_archive_sha256:
            _deny()
        admitted=verify_witnessed_complete_registry_admission(
            private_root=private_feed_root,owner_policy=feed_owner_policy,remote=remote,
            independently_pinned_source_commit=independently_pinned_source_commit,
            independently_pinned_archive_sha256=independently_pinned_archive_sha256,
            independently_pinned_local_oci_leaf_sha256=leaf,
            independently_pinned_original_store_id_sha256=independently_pinned_original_store_id_sha256,
            independently_pinned_rootfs_diffids=diffids,independently_pinned_original_runtime_config=runtime,
            ci_loopback_ca_file=ci_loopback_ca_file,explicit_ci_loopback_only=explicit_ci_loopback_only,
            explicit_preproduction_readonly_only=True)
        if (admitted["release_sequence"]!=offline["release_sequence"]
            or admitted["release_version"]!=offline["release_version"]
            or admitted["source_commit"]!=offline["source_commit"]
            or admitted["signed_original_archive_sha256"]!=offline["archive_sha256"]
            or admitted["signed_original_primary_OCI_leaf_sha256"]!=leaf
            or admitted["witnessed_current_release_and_complete_registry_material_verified"] is not True
            or admitted["automatic_install_or_activation_authorized"] is not False
            or _identity(archive)!=marker or _file_sha256(archive)!=independently_pinned_archive_sha256
            or _identity(archive)!=marker):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.witnessed-offline-install-identity.v1",
            "release_version":offline["release_version"],"release_sequence":offline["release_sequence"],
            "source_commit":offline["source_commit"],"archive_sha256":offline["archive_sha256"],
            "local_signed_OCI_leaf_sha256":leaf,
            "remote_signed_registry_root_ref":admitted["signed_registry_top_immutable_image_ref"],
            "remote_signed_registry_child_sha256":admitted["signed_registry_runnable_child_sha256"],
            "remote_signed_registry_config_sha256":admitted["signed_registry_config_sha256"],
            "independently_pinned_original_store_id_sha256":independently_pinned_original_store_id_sha256,
            "archive_rootfs_diffids_sha256":hashlib.sha256(json.dumps(diffids,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest(),
            "archive_runtime_config_sha256":hashlib.sha256(json.dumps(
                {k:runtime.get(k) for k in ("User","Entrypoint","Cmd","WorkingDir","Env","Labels","ExposedPorts","Volumes",
                    "OnBuild","StopSignal","Healthcheck","Shell","ArgsEscaped","NetworkDisabled","Hostname","Domainname",
                    "MacAddress","AttachStdin","AttachStdout","AttachStderr","Tty","OpenStdin","StdinOnce")},
                sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest(),
            "trusted_release_pointer_sha256":admitted["trusted_release_pointer_sha256"],
            "archive_derived_runtime_and_ordered_diffids_match_complete_registry":True,
            "original_signed_offline_archive_and_current_witnessed_release_match":True,
            "original_archive_bytes_reverified_after_registry_stream":True,
            "trusted_release_witness_generation":admitted["trusted_release_witness_generation"],
            "witnessed_current_release_and_complete_registry_material_verified":True,
            "same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream":True,
            "layer_count":admitted["layer_count"],
            "compressed_layer_bytes_verified":admitted["compressed_layer_bytes_verified"],
            "uncompressed_layer_bytes_verified":admitted["uncompressed_layer_bytes_verified"],
            **({"candidate_version_config_label_verified":True}
               if expected_candidate_version is not None else {}),
            "installer_invoked":False,"automatic_install_or_activation_authorized":False,
            "production_ready":False,"live_cutover_authorized":False,
        }
    except Exception:
        _deny()

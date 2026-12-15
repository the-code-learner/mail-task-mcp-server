#!/usr/bin/env python3
"""Collect immutable OCI metadata for independent OFFLINE owner review.

Read-only, before owner signing: fixed dedicated public GHCR namespace,
independently pinned root digest, exact source-built physical archive,
no registry credentials, tags, Docker, release key, publication or Core.
This unsigned handoff is never a release or activation authorization.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from postmaster.core_v10_signed_release_feed import OriginalV10SignedFeedOwnerPolicy
from postmaster.core_v10_owner_signed_https_registry_readback import (
    _transport_policy,_anonymous_public_ghcr_pull_token,_get_exact,
    _ROOT_MEDIA,_CHILD_MEDIA,_BLOB_MEDIA,_MAX_MANIFEST,_MAX_CONFIG,
)
from postmaster.core_v10_registry_distribution_readback import (
    _decode,_runnable,_descriptor,_CONFIG,_LAYER,
)
from v10_local_dual_signed_distribution_publisher import _owner_dir,_write_once,_sync
from v10_verified_release_publication_cli import _path,_read,_sha,_unique,_SOURCE,_GHCR,_OWNER
from v10_owner_offline_release_signer import _REVIEW,_VERSION
from v10_review_archive_receipt import review_receipt,_identity
from v10_offline_image_archive_gate import _file_sha256

_SCHEMA="postmaster.v10.preproduction.owner-registry-review-intent.v1"
_DENIAL="v10 unsigned registry signing input refused; no publication"
_KEYS={"schema","archive","release_public_key_file","release_public_key_sha256",
       "owner","version","review_pins","expected_registry_root_sha256","output"}
_HEX=re.compile(r"[a-f0-9]{64}\Z")
_NAMES=("root","runnable","config")


def _deny():
    raise PermissionError(_DENIAL) from None


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def collect_from_owner_intent(*,intent_file:Path,expected_intent_sha256:str,
    explicit_preproduction_readonly_only:bool=False,ci_loopback_ca_file:Path|None=None):
    """Acquire raw registry bytes, not signatures or a trusted release receipt."""
    try:
        if (explicit_preproduction_readonly_only is not True or os.name!="posix"
            or os.geteuid()!=65532 or Path("/data").exists()
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(intent_file,Path)):
            _deny()
        intent_file=_path(str(intent_file))
        raw,identity=_read(intent_file,32768)
        _sha(raw,expected_intent_sha256)
        x=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda _: _deny())
        if (type(x) is not dict or set(x)!=_KEYS or x["schema"]!=_SCHEMA
            or json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                         allow_nan=False).encode("ascii")!=raw
            or type(x["owner"]) is not dict or set(x["owner"])!=_OWNER
            or x["owner"]["channel"]!="beta" or type(x["version"]) is not str
            or _VERSION.fullmatch(x["version"]) is None
            or type(x["review_pins"]) is not dict or set(x["review_pins"])!=_REVIEW
            or type(x["expected_registry_root_sha256"]) is not str
            or _HEX.fullmatch(x["expected_registry_root_sha256"]) is None):
            _deny()
        ci=ci_loopback_ca_file is not None
        if ci:
            if (os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_OS")!="Linux"
                or os.getenv("V10_PRIVATE_NETWORK_ISOLATED_CI")!="1"
                or not re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}/postmaster-v10-local-ci-only",
                                   x["owner"]["image_repository"])):
                _deny()
        elif x["owner"]["image_repository"]!=_GHCR:
            _deny()
        archive,key=(_path(x[k]) for k in ("archive","release_public_key_file"))
        output=Path(x["output"])
        if (not output.is_absolute() or output.resolve(strict=False)!=output
            or output.exists() or output.is_symlink() or output.is_relative_to(Path("/data"))
            or output.is_relative_to(Path("/var/run"))):
            _deny()
        _owner_dir(output.parent)
        _owner_dir(archive.parent)
        if len({archive,key,intent_file})!=3:
            _deny()
        public,key_id=_read(key,32)
        _sha(public,x["release_public_key_sha256"])
        owner=OriginalV10SignedFeedOwnerPolicy(public_ed25519_key=public,source_repository=_SOURCE,**x["owner"])
        marker=_identity(archive)
        if len({marker[:2],key_id,identity})!=3:
            _deny()
        pins=x["review_pins"]
        review=review_receipt(archive=archive,**pins,explicit_review_only=True)
        if (review["whole_archive_and_oci_bytes_reaudited"] is not True
            or review["runtime_config"]["Labels"].get("org.opencontainers.image.version")!=x["version"][1:]
            or review["production_ready"] is not False or review["live_cutover_authorized"] is not False):
            _deny()
        # This is deliberately separate from signed admission: its trust
        # input is an explicit independent digest from the approved upload.
        host,port,namespace,context,loopback=_transport_policy(owner,ci_loopback_ca_file,ci)
        bearer=None if loopback else _anonymous_public_ghcr_pull_token(namespace,context)
        top="sha256:"+x["expected_registry_root_sha256"]
        root=_get_exact(host,port,namespace,context,"manifests",top,
            _ROOT_MEDIA,_MAX_MANIFEST,require_docker_digest_header=True,anonymous_ghcr_token=bearer)
        root_obj=_decode(root,_MAX_MANIFEST)
        if root_obj.get("mediaType") in _CHILD_MEDIA:
            child,child_digest=root,top
        else:
            rows=root_obj.get("manifests")
            if (root_obj.get("schemaVersion")!=2 or type(rows) is not list
                or not 1<=len(rows)<=2 or any(type(row) is not dict for row in rows)):
                _deny()
            choices=[row for row in rows if row.get("platform")=={"os":"linux","architecture":"amd64"}]
            if len(choices)!=1:
                _deny()
            desc=choices[0]
            _descriptor({k:v for k,v in desc.items() if k!="platform"},_CHILD_MEDIA,_MAX_MANIFEST)
            child_digest=desc["digest"]
            child=_get_exact(host,port,namespace,context,"manifests",child_digest,
                _CHILD_MEDIA,_MAX_MANIFEST,anonymous_ghcr_token=bearer)
        runnable,_,_=_runnable(root_obj,root,child,top,child_digest)
        if (runnable.get("schemaVersion")!=2 or runnable.get("mediaType") not in _CHILD_MEDIA
            or set(runnable)-{"schemaVersion","mediaType","config","layers","annotations"}
            or ("annotations" in runnable and type(runnable["annotations"]) is not dict)):
            _deny()
        config_desc=runnable.get("config")
        _descriptor(config_desc,_CONFIG,_MAX_CONFIG)
        layers=runnable.get("layers")
        if type(layers) is not list or not 1<=len(layers)<=256 or len(layers)!=len(review["rootfs_diffids"]):
            _deny()
        seen=set()
        for row in layers:
            _descriptor(row,_LAYER,8*1024**3)
            if row["digest"] in seen:
                _deny()
            seen.add(row["digest"])
        config=_get_exact(host,port,namespace,context,"blobs",config_desc["digest"],
            _BLOB_MEDIA,_MAX_CONFIG,anonymous_ghcr_token=bearer)
        cfg=_decode(config,_MAX_CONFIG)
        if (len(config)!=config_desc["size"] or cfg.get("os")!="linux"
            or cfg.get("architecture")!="amd64" or type(cfg.get("rootfs")) is not dict
            or cfg["rootfs"].get("type")!="layers"
            or cfg["rootfs"].get("diff_ids")!=review["rootfs_diffids"]
            or cfg.get("config")!=review["runtime_config"]
            or _identity(archive)!=marker or _file_sha256(archive)!=pins["expected_archive_sha256"]
            or _identity(archive)!=marker or _read(intent_file,32768)!=(raw,identity)
            or _read(key,32)!=(public,key_id)):
            _deny()
        # Exclusive destination; failure leaves a quarantined directory.
        output.mkdir(mode=0o700)
        bodies=(root,child,config)
        for name,data in zip(_NAMES,bodies):
            _write_once(output/(name+".json"),data,1048576)
        _sync(output)
        _sync(output.parent)
        if (tuple(_read(output/(n+".json"),1048576)[0] for n in _NAMES)!=bodies
            or {p.name for p in output.iterdir()}!={n+".json" for n in _NAMES}):
            _deny()
        return {"kind":"postmaster.v10.preproduction.unsigned-registry-signing-input.v1",
                "source_commit":pins["expected_source_sha"],"archive_sha256":pins["expected_archive_sha256"],
                "release_version":x["version"],"local_oci_leaf_sha256":review["local_oci_leaf_sha256"],
                "registry_root_sha256":_digest(root),"registry_runnable_sha256":_digest(child),
                "registry_config_sha256":_digest(config),"raw_metadata_https_digest_verified":True,
                "original_runtime_and_ordered_diffids_match":True,
                "registry_layers_verified":False,"owner_release_signature_verified":False,
                "external_publisher_provenance_verified":False,"release_feed_published":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--intent-file",type=Path,required=True)
    p.add_argument("--expected-intent-sha256",required=True)
    p.add_argument("--explicit-preproduction-readonly-only",action="store_true")
    try:
        print(json.dumps(collect_from_owner_intent(**vars(p.parse_args(argv))),
                         sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Independent offline owner signer of NONDEPLOYABLE v10 beta metadata.

Never run inside Core, Runner or a connected publishing host. No private
key in source, environment, argument value, stdout, output bundle or CI
artifact. An independent owner supplies the reviewed physical archive and
raw, separately acquired registry metadata and retains the intent hash.
The existing publisher MUST still verify every remote layer and witness.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
    verify_original_v10_independent_signed_release,
)
from postmaster.core_v10_registry_distribution_feed import make_v10_canonical_signed_registry_distribution_link_v2
from postmaster.core_v10_registry_distribution_readback import verify_v10_owner_signed_registry_raw_readback
from v10_review_archive_receipt import review_receipt,_identity
from v10_local_dual_signed_distribution_publisher import _owner_dir,_write_once,_sync,_FILES,_MAX
from v10_verified_release_publication_cli import _path,_read,_sha,_unique,_SOURCE,_GHCR,_OWNER

_SCHEMA="postmaster.v10.preproduction.owner-offline-signing-intent.v1"
_DENIAL="v10 offline owner release signing refused; no publication"
_KEYS={"schema","archive","release_public_key_file","release_public_key_sha256",
       "owner","version","sequence","review_pins","registry","output"}
_REVIEW={"expected_archive_sha256","expected_source_sha","expected_leaf_sha256",
         "expected_store_id_sha256","run_id","run_attempt"}
_REGISTRY={"root_file","runnable_file","config_file","root_sha256","runnable_sha256","config_sha256"}
_VERSION=re.compile(r"v10\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-beta\.[1-9][0-9]*\Z")


def _deny():
    raise PermissionError(_DENIAL) from None


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sign_from_owner_intent(*,intent_file:Path,expected_intent_sha256:str,
    signer_seed_file:Path,explicit_offline_owner_signing:bool=False):
    """No network or publication, never infer authority from a CI receipt."""
    try:
        if (explicit_offline_owner_signing is not True or os.name!="posix"
            or os.geteuid()!=65532 or {name for _,name in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists() or Path("/var/run/docker.sock").exists()
            or any(k in os.environ for k in ("GITHUB_ACTIONS","GITHUB_RUN_ID","RUNNER_OS",
                                            "POSTMASTER_V10_OPERATOR_CI_ONLY"))
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"):
            _deny()
        intent_file,signer_seed_file=(_path(str(p)) for p in (intent_file,signer_seed_file))
        raw,identity=_read(intent_file,32768)
        _sha(raw,expected_intent_sha256)
        x=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda _: _deny())
        if (type(x) is not dict or set(x)!=_KEYS or x["schema"]!=_SCHEMA
            or json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                         allow_nan=False).encode("ascii")!=raw
            or type(x["owner"]) is not dict or set(x["owner"])!=_OWNER
            or x["owner"]["image_repository"]!=_GHCR or x["owner"]["channel"]!="beta"
            or type(x["version"]) is not str or _VERSION.fullmatch(x["version"]) is None
            or type(x["sequence"]) is not int or x["sequence"]<1
            or type(x["review_pins"]) is not dict or set(x["review_pins"])!=_REVIEW
            or type(x["registry"]) is not dict or set(x["registry"])!=_REGISTRY):
            _deny()
        archive,key=(_path(x[k]) for k in ("archive","release_public_key_file"))
        registry=x["registry"]
        names=("root","runnable","config")
        paths=tuple(_path(registry[n+"_file"]) for n in names)
        output=Path(x["output"])
        if (not output.is_absolute() or output.resolve(strict=False)!=output
            or output.exists() or output.is_symlink() or output.is_relative_to(Path("/data"))
            or output.is_relative_to(Path("/var/run"))):
            _deny()
        _owner_dir(output.parent)
        _owner_dir(archive.parent)
        inputs=(intent_file,signer_seed_file,key,archive,*paths)
        if (len(set(inputs))!=len(inputs)
            or signer_seed_file.parent in (output.parent,intent_file.parent,key.parent)
            or any(p.is_relative_to(output) for p in inputs)):
            _deny()
        values=[_read(p,limit) for p,limit in zip((key,*paths),(32,1048576,1048576,1048576))]
        public,root,child,config=(v for v,_ in values)
        _sha(public,x["release_public_key_sha256"])
        for n,b in zip(names,(root,child,config)):
            _sha(b,registry[n+"_sha256"])
        owner=OriginalV10SignedFeedOwnerPolicy(public_ed25519_key=public,source_repository=_SOURCE,**x["owner"])
        marker=_identity(archive)
        pins=x["review_pins"]
        review=review_receipt(archive=archive,**pins,explicit_review_only=True)
        if (review["whole_archive_and_oci_bytes_reaudited"] is not True
            or review["runtime_config"]["Labels"].get("org.opencontainers.image.version")!=x["version"][1:]
            or review["production_ready"] is not False or review["live_cutover_authorized"] is not False):
            _deny()
        seed,seed_id=_read(signer_seed_file,32)
        ids=[identity,seed_id,marker[:2],*(i for _,i in values)]
        if len(set(ids))!=len(ids) or len(seed)!=32:
            _deny()
        signer=Ed25519PrivateKey.from_private_bytes(seed)
        if not hmac.compare_digest(signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw),public):
            _deny()
        common=dict(version=x["version"],channel=owner.channel,source_commit=pins["expected_source_sha"],
                    sequence=x["sequence"],image_repository=owner.image_repository,
                    archive_sha256=pins["expected_archive_sha256"])
        v1=make_original_v10_canonical_manifest_for_offline_fixtures(**common,oci_sha256=_digest(root))
        offline=make_original_v10_canonical_manifest_for_offline_fixtures(**common,oci_sha256=review["local_oci_leaf_sha256"])
        v2=make_v10_canonical_signed_registry_distribution_link_v2(owner_policy=owner,
            version=x["version"],sequence=x["sequence"],source_commit=common["source_commit"],
            v1_signed_manifest_sha256=_digest(v1),original_archive_sha256=common["archive_sha256"],
            original_archive_primary_oci_leaf_sha256=review["local_oci_leaf_sha256"],
            original_image_store_id_sha256=pins["expected_store_id_sha256"],
            original_rootfs_diffids=review["rootfs_diffids"],registry_top_manifest_sha256=_digest(root),
            registry_runnable_manifest_sha256=_digest(child),registry_config_sha256=_digest(config))
        v1sig,v2sig,offline_sig=(signer.sign(v) for v in (v1,v2,offline))
        # Verify the original schemas AND raw index/child/config parity before
        # any signed file is written. The key stays inside this offline process.
        checked=verify_v10_owner_signed_registry_raw_readback(
            v1_manifest_bytes=v1,v1_detached_signature=v1sig,v2_link_manifest_bytes=v2,
            v2_detached_signature=v2sig,owner_policy=owner,
            independently_pinned_source_commit=common["source_commit"],
            independently_pinned_archive_sha256=common["archive_sha256"],
            independently_pinned_local_oci_leaf_sha256=review["local_oci_leaf_sha256"],
            independently_pinned_original_store_id_sha256=pins["expected_store_id_sha256"],
            independently_pinned_rootfs_diffids=review["rootfs_diffids"],
            independently_pinned_original_runtime_config=review["runtime_config"],
            requested_immutable_image_ref=owner.image_repository+"@sha256:"+_digest(root),
            registry_docker_content_digest_header="sha256:"+registry["root_sha256"],
            registry_root_manifest_bytes=root,registry_runnable_manifest_bytes=child,
            registry_config_bytes=config,explicit_offline_preproduction_only=True)
        local=verify_original_v10_independent_signed_release(manifest_bytes=offline,
            detached_signature=offline_sig,owner_policy=owner,explicit_offline_verification=True)
        if (checked["remote_config_full_runtime_and_original_rootfs_pins_match"] is not True
            or local["image_ref"]!=owner.image_repository+"@sha256:"+review["local_oci_leaf_sha256"]
            or local["release_version"]!=x["version"] or local["release_sequence"]!=x["sequence"]
            or _identity(archive)!=marker or _read(intent_file,32768)!=(raw,identity)
            or [_read(p,limit) for p,limit in zip((key,*paths),(32,1048576,1048576,1048576))]!=values
            or _read(signer_seed_file,32)!=(seed,seed_id)):
            _deny()
        # Exclusive output reservation; an interrupted run is quarantined,
        # never replaced or retried in place. Complete offline pair FIRST.
        output.mkdir(mode=0o700)
        offline_dir=output/"offline"
        bundle=output/"publication"
        offline_dir.mkdir(mode=0o700)
        _write_once(offline_dir/"offline-manifest.json",offline,4096)
        _write_once(offline_dir/"offline-signature.ed25519",offline_sig,64)
        _sync(offline_dir)
        bundle.mkdir(mode=0o700)
        for n,data,limit in zip(_FILES,(v1,v1sig,v2,v2sig),_MAX):
            _write_once(bundle/n,data,limit)
        _sync(bundle)
        _sync(output)
        _sync(output.parent)
        if (tuple(_read(bundle/n,limit)[0] for n,limit in zip(_FILES,_MAX))!=(v1,v1sig,v2,v2sig)
            or _read(offline_dir/"offline-manifest.json",4096)[0]!=offline
            or _read(offline_dir/"offline-signature.ed25519",64)[0]!=offline_sig):
            _deny()
        return {"kind":"postmaster.v10.preproduction.owner-offline-signing-receipt.v1",
                "release_version":x["version"],"release_sequence":x["sequence"],
                "source_commit":common["source_commit"],"archive_sha256":common["archive_sha256"],
                "local_oci_leaf_sha256":review["local_oci_leaf_sha256"],
                "registry_root_sha256":_digest(root),"three_detached_signatures_verified":True,
                "whole_workflow_conclusion_verified":False,"registry_transport_or_layers_verified":False,
                "registry_image_uploaded":False,"release_feed_published":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--intent-file",type=Path,required=True)
    p.add_argument("--expected-intent-sha256",required=True)
    p.add_argument("--signer-seed-file",type=Path,required=True)
    p.add_argument("--explicit-offline-owner-signing",action="store_true")
    try:
        print(json.dumps(sign_from_owner_intent(**vars(p.parse_args(argv))),sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

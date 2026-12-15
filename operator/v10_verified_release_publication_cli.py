#!/usr/bin/env python3
"""Explicit owner-file publisher of pre-signed v10-only release metadata.

The image must ALREADY be available by immutable digest in public GHCR.
No upload, registry write credential, release private key, witness private
key, Docker, Core, GitHub Release or automatic deployment. This is a
preproduction operator entrypoint, not an installer or publication service.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys

from postmaster.core_v10_signed_release_feed import OriginalV10SignedFeedOwnerPolicy
from v10_local_dual_signed_distribution_publisher import (
    _FILES,_MAX,_owner_dir,_require_root,_verify_pair,
)
from v10_release_witness_private_network_bootstrap import build_private_network_release_witness_by_host
from v10_witnessed_release_feed import publish_verified_witnessed_release

_SHA=re.compile(r"[0-9a-f]{64}\Z")
_SCHEMA="postmaster.v10.preproduction.owner-release-publication-intent.v1"
_SOURCE="the-code-learner/mail-task-mcp-server"
# Explicit v10-only package namespace; its provisioning is separate.
_GHCR="ghcr.io/the-code-learner/postmaster-v10"
_KEYS={"schema","feed_root","bundle_directory","release_public_key_file",
       "release_public_key_sha256","owner","pins","runtime_config","witness"}
_OWNER={"image_repository","channel","previous_version","sequence_floor"}
_PINS={"independently_pinned_source_commit","independently_pinned_archive_sha256",
       "independently_pinned_local_oci_leaf_sha256","independently_pinned_original_store_id_sha256",
       "independently_pinned_rootfs_diffids"}
_WITNESS={"endpoint_https_url","operator_token_file","pinned_public_key_file",
          "pinned_tls_ca_file","expected_witness_public_key_sha256","expected_ca_sha256"}
_DENIAL="v10 owner-file verified release publication refused; no automatic retry"


def _deny():
    raise PermissionError(_DENIAL) from None


def _unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            _deny()
        out[k]=v
    return out


def _path(value):
    if type(value) is not str or not value:
        _deny()
    p=Path(value)
    if (not p.is_absolute() or p.resolve(strict=True)!=p
        or p.is_relative_to(Path("/data")) or p.is_relative_to(Path("/var/run"))):
        _deny()
    return p


def _read(path,limit):
    _owner_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        fields=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,
                         x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode) not in (0o600,0o400)
            or s.st_nlink!=1 or not 1<=s.st_size<=limit
            or fields(s)!=fields(path.lstat())):
            _deny()
        with os.fdopen(fd,"rb",closefd=False) as f:
            raw=f.read(limit+1)
        if len(raw)!=s.st_size or fields(s)!=fields(os.fstat(fd)) or fields(s)!=fields(path.lstat()):
            _deny()
        return raw,(s.st_dev,s.st_ino)
    finally:
        os.close(fd)


def _sha(raw,expected):
    if (type(expected) is not str or _SHA.fullmatch(expected) is None
        or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected)):
        _deny()


def publish_from_owner_intent(*,intent_file:Path,expected_intent_sha256:str,
    explicit_preproduction_publication:bool=False,ci_loopback_ca_file:Path|None=None):
    """Only explicit CI fixture callers may supply a localhost registry CA.

    The CLI itself has no localhost override. The independently reviewed
    intent contains source/image pins, not values extracted from signed
    artifacts. No mutation until the existing complete registry verifier
    and witness admission succeed.
    """
    try:
        if (explicit_preproduction_publication is not True or os.name!="posix"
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
            or type(x["pins"]) is not dict or set(x["pins"])!=_PINS
            or type(x["runtime_config"]) is not dict
            or type(x["witness"]) is not dict or set(x["witness"])!=_WITNESS):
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
        root,bundle=(_path(x[k]) for k in ("feed_root","bundle_directory"))
        _require_root(root)
        _owner_dir(bundle)
        if root.is_relative_to(bundle) or bundle.is_relative_to(root):
            _deny()
        if {a.name for a in bundle.iterdir()}!=set(_FILES):
            _deny()
        release_key=_path(x["release_public_key_file"])
        witness=dict(x["witness"])
        trust_names=("operator_token_file","pinned_public_key_file","pinned_tls_ca_file")
        for name in trust_names:
            witness[name]=_path(witness[name])
        inputs=(intent_file,release_key,*(witness[n] for n in trust_names))
        if (len(set(inputs))!=len(inputs)
            or any(q.is_relative_to(root) or q.is_relative_to(bundle) for q in inputs)):
            _deny()
        public,key_identity=_read(release_key,32)
        _sha(public,x["release_public_key_sha256"])
        owner=OriginalV10SignedFeedOwnerPolicy(public_ed25519_key=public,source_repository=_SOURCE,**x["owner"])
        artifacts=tuple(_read(bundle/n,limit) for n,limit in zip(_FILES,_MAX))
        trust_ids=tuple(_read(witness[n],limit)[1] for n,limit in zip(trust_names,(65,32,16384)))
        identities=(identity,key_identity,*trust_ids,*(i for _,i in artifacts))
        if len(set(identities))!=len(identities):
            _deny()
        v1,v1sig,v2,v2sig=(a for a,_ in artifacts)
        _verify_pair(v1=v1,v1sig=v1sig,v2=v2,v2sig=v2sig,owner=owner,pins=x["pins"])
        remote=build_private_network_release_witness_by_host(
            owner_policy=owner,**witness,explicit_private_network_preproduction=True)
        result=publish_verified_witnessed_release(private_root=root,owner_policy=owner,remote=remote,
            pre_signed_v1_manifest=v1,pre_signed_v1_signature=v1sig,
            pre_signed_v2_link=v2,pre_signed_v2_signature=v2sig,**x["pins"],
            independently_pinned_original_runtime_config=x["runtime_config"],
            ci_loopback_ca_file=ci_loopback_ca_file,explicit_ci_loopback_only=ci,
            explicit_preproduction_only=True)
        if (result.get("complete_registry_material_verified_before_publication") is not True
            or result.get("independent_signed_remote_release_HEAD_verified") is not True
            or result.get("production_ready") is not False
            or result.get("live_cutover_authorized") is not False):
            _deny()
        # Output only the reviewed immutable release identity and witness
        # result. Never print intent, token, paths, public/private keys.
        return {"kind":"postmaster.v10.preproduction.owner-file-publication-receipt.v1",
                "release_version":result["release_version"],
                "release_sequence":result["release_sequence"],
                "trusted_release_witness_generation":result["trusted_release_witness_generation"],
                "trusted_release_pointer_sha256":result["trusted_release_pointer_sha256"],
                "complete_registry_material_verified_before_publication":True,
                "registry_image_uploaded":False,"github_v9_release_feed_changed":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--intent-file",type=Path,required=True)
    parser.add_argument("--expected-intent-sha256",required=True)
    parser.add_argument("--explicit-preproduction-publication",action="store_true")
    try:
        print(json.dumps(publish_from_owner_intent(**vars(parser.parse_args(argv))),
                         sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

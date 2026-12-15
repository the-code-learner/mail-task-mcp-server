#!/usr/bin/env python3
"""Read-only owner-file preflight for the exact published v10 install archive.

Host only: verify the independent release signer, private witness and every
registry layer against the physical local OCI TAR. No upload, Docker, Core,
installer, private signing key, deployment or write to the legacy feed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy, verify_original_v10_independent_signed_release,
)
from v10_verified_release_publication_cli import (
    _path, _read, _sha, _unique, _SOURCE, _GHCR, _OWNER, _WITNESS,
)
from v10_local_dual_signed_distribution_publisher import _require_root, _owner_dir
from v10_release_witness_private_network_bootstrap import build_private_network_release_witness_by_host
from v10_witnessed_offline_install_preflight import preflight_witnessed_distribution_for_offline_install

_SCHEMA="postmaster.v10.preproduction.owner-witnessed-install-intent.v1"
_DENIAL="v10 owner witnessed install preflight refused; no installation"
_KEYS={"schema","feed_root","archive","offline_manifest_file","offline_signature_file",
       "release_public_key_file","release_public_key_sha256","owner","pins","witness"}
_PINS={"independently_pinned_source_commit","independently_pinned_archive_sha256",
       "independently_pinned_original_store_id_sha256","expected_release_version",
       "expected_release_sequence"}
_TRUST=("operator_token_file","pinned_public_key_file","pinned_tls_ca_file")


def _deny():
    raise PermissionError(_DENIAL) from None


def verify_from_owner_intent(*,intent_file:Path,expected_intent_sha256:str,
    explicit_preproduction_readonly_only:bool=False,ci_loopback_ca_file:Path|None=None):
    """The public CLI cannot enable the separate isolated CI registry fixture."""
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
            or type(x["pins"]) is not dict or set(x["pins"])!=_PINS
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
        root,archive,manifest,signature,key=(_path(x[k]) for k in
            ("feed_root","archive","offline_manifest_file","offline_signature_file","release_public_key_file"))
        _require_root(root)
        _owner_dir(archive.parent)
        witness=dict(x["witness"])
        for name in _TRUST:
            witness[name]=_path(witness[name])
        paths=(intent_file,archive,manifest,signature,key,*(witness[n] for n in _TRUST))
        if (len(set(paths))!=len(paths) or any(p.is_relative_to(root) for p in paths)):
            _deny()
        public,key_id=_read(key,32)
        _sha(public,x["release_public_key_sha256"])
        data,manifest_id=_read(manifest,4096)
        sig,signature_id=_read(signature,64)
        trust_ids=tuple(_read(witness[n],limit)[1] for n,limit in zip(_TRUST,(65,32,16384)))
        identities=(identity,key_id,manifest_id,signature_id,*trust_ids)
        if len(set(identities))!=len(identities):
            _deny()
        owner=OriginalV10SignedFeedOwnerPolicy(public_ed25519_key=public,source_repository=_SOURCE,**x["owner"])
        pins=dict(x["pins"])
        version=pins.pop("expected_release_version")
        sequence=pins.pop("expected_release_sequence")
        offline=verify_original_v10_independent_signed_release(
            manifest_bytes=data,detached_signature=sig,owner_policy=owner,
            explicit_offline_verification=True)
        if (type(sequence) is not int or sequence<1 or type(version) is not str
            or owner.channel!="beta" or re.fullmatch(r"v10\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-beta\.[1-9][0-9]*",version) is None
            or offline["release_sequence"]!=sequence or offline["release_version"]!=version
            or offline["source_commit"]!=pins["independently_pinned_source_commit"]
            or offline["archive_sha256"]!=pins["independently_pinned_archive_sha256"]):
            _deny()
        remote=build_private_network_release_witness_by_host(
            owner_policy=owner,**witness,explicit_private_network_preproduction=True)
        report=preflight_witnessed_distribution_for_offline_install(
            archive=archive,offline_manifest_bytes=data,offline_detached_signature=sig,
            offline_owner_policy=owner,feed_owner_policy=owner,private_feed_root=root,remote=remote,
            **pins,ci_loopback_ca_file=ci_loopback_ca_file,explicit_ci_loopback_only=ci,
            explicit_preproduction_readonly_only=True,expected_candidate_version=version[1:])
        if (report.get("release_version")!=version or report.get("release_sequence")!=sequence
            or report.get("original_signed_offline_archive_and_current_witnessed_release_match") is not True
            or report.get("archive_derived_runtime_and_ordered_diffids_match_complete_registry") is not True
            or report.get("same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream") is not True
            or report.get("candidate_version_config_label_verified") is not True
            or report.get("installer_invoked") is not False
            or report.get("automatic_install_or_activation_authorized") is not False
            or report.get("production_ready") is not False or report.get("live_cutover_authorized") is not False):
            _deny()
        if (_read(intent_file,32768)!=(raw,identity) or _read(key,32)!=(public,key_id)
            or _read(manifest,4096)!=(data,manifest_id) or _read(signature,64)!=(sig,signature_id)):
            _deny()
        return {**report,"kind":"postmaster.v10.preproduction.owner-witnessed-install-preflight.v1"}
    except Exception:
        _deny()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--intent-file",type=Path,required=True)
    parser.add_argument("--expected-intent-sha256",required=True)
    parser.add_argument("--explicit-preproduction-readonly-only",action="store_true")
    try:
        print(json.dumps(verify_from_owner_intent(**vars(parser.parse_args(argv))),
                         sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

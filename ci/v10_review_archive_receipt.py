"""Reaudit an exact retained candidate TAR for operator review, never release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

from v10_offline_image_archive_gate import (
    audit_original_offline_image_archive,_file_sha256,_json_unique,
    _MAX_MANIFEST_BYTES,_MAX_CONFIG_BYTES,
)

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SOURCE=re.compile(r"[a-f0-9]{40}\Z")
_NUM=re.compile(r"[1-9][0-9]{0,19}\Z")


def _deny():
    raise PermissionError("v10 nondeployable review archive receipt refused") from None


def _identity(p):
    s=p.lstat()
    if (p.resolve(strict=True)!=p or not stat.S_ISREG(s.st_mode)
        or s.st_uid!=os.geteuid() or s.st_nlink!=1
        or stat.S_IMODE(s.st_mode) not in (0o400,0o600)):
        _deny()
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns)


def _blob(t,digest,limit):
    if type(digest) is not str or _SHA.fullmatch(digest) is None:
        _deny()
    m=t.getmember("blobs/sha256/"+digest)
    if not m.isfile() or not 1<=m.size<=limit:
        _deny()
    with t.extractfile(m) as f:
        raw=f.read(limit+1)
    if len(raw)!=m.size or hashlib.sha256(raw).hexdigest()!=digest:
        _deny()
    return _json_unique(raw)


def review_receipt(*,archive,expected_archive_sha256,expected_source_sha,
                   expected_leaf_sha256,expected_store_id_sha256,run_id,run_attempt,
                   explicit_review_only=False):
    try:
        if (explicit_review_only is not True or not isinstance(archive,Path)
            or not archive.is_absolute() or archive.is_relative_to(Path("/data"))
            or any(type(x) is not str or _SHA.fullmatch(x) is None for x in
                   (expected_archive_sha256,expected_leaf_sha256,expected_store_id_sha256))
            or type(expected_source_sha) is not str or _SOURCE.fullmatch(expected_source_sha) is None
            or any(type(n) is not str or _NUM.fullmatch(n) is None for n in (run_id,run_attempt))):
            _deny()
        marker=_identity(archive)
        result=audit_original_offline_image_archive(archive=archive,
            expected_archive_sha256=expected_archive_sha256,expected_source_sha=expected_source_sha,
            explicit_development_opt_in=True)
        if (result["archive_sha256_verified"] is not True
            or result["modern_oci_layout_digests_verified"] is not True
            or result["actual_oci_image_manifest_sha256"]!=expected_leaf_sha256
            or result["production_ready"] is not False or result["live_cutover_authorized"] is not False):
            _deny()
        with tarfile.open(archive,mode="r:") as tar:
            leaf=_blob(tar,expected_leaf_sha256,_MAX_MANIFEST_BYTES)
            digest=leaf["config"]["digest"]
            if type(digest) is not str or not digest.startswith("sha256:"):
                _deny()
            config=_blob(tar,digest[7:],_MAX_CONFIG_BYTES)
            diffids=config["rootfs"]["diff_ids"]
            if (type(diffids) is not list or not diffids or len(diffids)!=len(leaf["layers"])
                or len(diffids)!=result["docker_layer_count"]
                or any(type(d) is not str or re.fullmatch(r"sha256:[a-f0-9]{64}",d) is None for d in diffids)
                or type(config["config"]) is not dict):
                _deny()
        if (_identity(archive)!=marker or _file_sha256(archive)!=expected_archive_sha256
            or _identity(archive)!=marker):
            _deny()
        return {"kind":"postmaster.v10.preproduction.unsigned-oci-review-handoff.v1",
                "source_commit":expected_source_sha,"archive_sha256":expected_archive_sha256,
                "archive_size_bytes":marker[5],"local_oci_leaf_sha256":expected_leaf_sha256,
                "ci_reported_original_store_id_sha256":expected_store_id_sha256,
                "config_sha256":digest[7:],"rootfs_diffids":diffids,
                "runtime_config":config["config"],"github_run_id":run_id,"github_run_attempt":run_attempt,
                "whole_archive_and_oci_bytes_reaudited":True,
                "store_id_independently_rederived_from_tar":False,
                "successful_complete_workflow_must_be_verified_separately":True,
                "owner_release_signature_verified":False,"registry_image_uploaded":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--archive",required=True,type=Path)
    for name in ("expected-archive-sha256","expected-source-sha","expected-leaf-sha256",
                 "expected-store-id-sha256","run-id","run-attempt"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--explicit-review-only",action="store_true")
    try:
        r=review_receipt(**vars(p.parse_args(argv)))
        print(json.dumps(r,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False))
        return 0
    except PermissionError:
        print("v10 nondeployable review archive receipt refused",file=sys.stderr)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

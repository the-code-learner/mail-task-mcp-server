"""Report exact CI review export pins after upload, never release authority."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from v10_review_archive_receipt import _identity
from v10_offline_image_archive_gate import _file_sha256,_json_unique

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SOURCE=re.compile(r"[a-f0-9]{40}\Z")
_NUM=re.compile(r"[1-9][0-9]{0,19}\Z")
_KIND="postmaster.v10.preproduction.unsigned-oci-review-handoff.v1"
_DENIAL="v10 review export pins refused"


def _deny():
    raise PermissionError(_DENIAL) from None


def export_pins(*,directory,expected_source_sha,expected_archive_sha256,
                expected_review_sha256,run_id,run_attempt,artifact_id,artifact_digest,
                explicit_review_only=False):
    """Match the exact two files to pre-upload pins and Actions output metadata.

    The artifact digest/id are reported by the upload action; this helper does
    not download the archive from Actions, verify service provenance, attest
    workflow success, verify release signatures, or authorize deployment.
    """
    try:
        if (explicit_review_only is not True or not isinstance(directory,Path)
            or not directory.is_absolute() or directory.resolve(strict=True)!=directory
            or directory.is_relative_to(Path("/data"))
            or directory.stat().st_uid!=os.geteuid()
            or directory.stat().st_mode&0o777!=0o700
            or not directory.is_dir()
            or type(expected_source_sha) is not str or _SOURCE.fullmatch(expected_source_sha) is None
            or any(type(x) is not str or _SHA.fullmatch(x) is None for x in
                   (expected_archive_sha256,expected_review_sha256,artifact_digest))
            or any(type(x) is not str or _NUM.fullmatch(x) is None for x in
                   (run_id,run_attempt,artifact_id))
            or {p.name for p in directory.iterdir()}!={"image.oci.tar","review.json"}):
            _deny()
        archive,review=(directory/n for n in ("image.oci.tar","review.json"))
        am,rm=_identity(archive),_identity(review)
        if not 1<=rm[5]<=65536 or am[:2]==rm[:2]:
            _deny()
        fd=os.open(review,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            s=os.fstat(fd)
            if (s.st_dev,s.st_ino,s.st_size)!=(rm[0],rm[1],rm[5]):
                _deny()
            raw=os.read(fd,65537)
        finally:
            os.close(fd)
        if (len(raw)!=rm[5] or hashlib.sha256(raw).hexdigest()!=expected_review_sha256
            or _identity(review)!=rm):
            _deny()
        row=_json_unique(raw)
        if (type(row) is not dict or row.get("kind")!=_KIND
            or row.get("source_commit")!=expected_source_sha
            or row.get("archive_sha256")!=expected_archive_sha256
            or row.get("archive_size_bytes")!=am[5]
            or row.get("github_run_id")!=run_id or row.get("github_run_attempt")!=run_attempt
            or row.get("whole_archive_and_oci_bytes_reaudited") is not True
            or row.get("successful_complete_workflow_must_be_verified_separately") is not True
            or any(row.get(k) is not False for k in ("owner_release_signature_verified",
                 "registry_image_uploaded","production_ready","live_cutover_authorized"))):
            _deny()
        if (_file_sha256(archive)!=expected_archive_sha256 or _identity(archive)!=am
            or _identity(review)!=rm
            or {p.name for p in directory.iterdir()}!={"image.oci.tar","review.json"}):
            _deny()
        return {"kind":"postmaster.v10.preproduction.review-export-pins.v1",
                "source_commit":expected_source_sha,"archive_sha256":expected_archive_sha256,
                "review_json_sha256":expected_review_sha256,
                "github_run_id":run_id,"github_run_attempt":run_attempt,
                "actions_reported_artifact_id":artifact_id,
                "actions_reported_artifact_digest_sha256":artifact_digest,
                "local_export_bytes_rechecked_after_upload":True,
                "downloaded_artifact_service_bytes_verified":False,
                "successful_complete_workflow_must_be_verified_separately":True,
                "owner_release_signature_verified":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--directory",type=Path,required=True)
    for n in ("expected-source-sha","expected-archive-sha256","expected-review-sha256",
              "run-id","run-attempt","artifact-id","artifact-digest"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--explicit-review-only",action="store_true")
    try:
        print(json.dumps(export_pins(**vars(p.parse_args(argv))),sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

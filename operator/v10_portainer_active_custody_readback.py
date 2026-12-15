"""Offline recovery of a previously retained active deployment checkpoint.

The private custody file is provisioned outside the controller's journal.
Its SHA256 must be independently retained by the operator. This module
never creates a checkpoint, signs, contacts Portainer, or resumes a request.
Same-host CI only; neither filesystem ownership nor a hash pin constitutes
an off-host custody service.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat

from v10_portainer_packaged_service_plan import (
    canonical,_unique,readback_isolated_packaged_service_journal,
)

_DENIAL="v10 isolated active deployment checkpoint denied"
_SCHEMA="postmaster.v10.preproduction.active-portainer-custody.v1"
_FIELDS=frozenset(("schema","run","journal","expected_claim","controller_public_sha",
                   "owner_public_hex","publisher_public_hex","journal_key_hex",
                   "retained_count","retained_mac"))


def _deny():
    raise PermissionError(_DENIAL) from None


def _fingerprint(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,
            s.st_size,s.st_ctime_ns,s.st_mtime_ns)


def _hex32(value):
    if type(value) is not str or re.fullmatch(r"[a-f0-9]{64}",value) is None:
        _deny()
    return bytes.fromhex(value)


def readback_from_independent_custody(*,custody_file,expected_custody_sha256,
                                     explicit_offline_preproduction_only=False):
    """Bounded, physically pinned read. No keys or journal IDs in output."""
    dfd=fd=-1
    try:
        run=os.getenv("GITHUB_RUN_ID","")
        if (explicit_offline_preproduction_only is not True or os.name!="posix"
            or os.getenv("GITHUB_ACTIONS")!="true"
            or re.fullmatch(r"[0-9]{1,24}",run) is None
            or not isinstance(custody_file,Path)
            or custody_file.parent.parent!=Path("/tmp")
            or not custody_file.parent.name.startswith(
                "v10-ci-active-portainer-custody-"+run+"-")
            or custody_file.name!="retained-checkpoint.json"):
            _deny()
        _hex32(expected_custody_sha256)
        parent=custody_file.parent
        p=parent.lstat()
        if (not stat.S_ISDIR(p.st_mode) or p.st_uid!=os.geteuid()
            or stat.S_IMODE(p.st_mode)!=0o700):
            _deny()
        dfd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        if _fingerprint(os.fstat(dfd))!=_fingerprint(p):
            _deny()
        s=os.stat(custody_file.name,dir_fd=dfd,follow_symlinks=False)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1
            or not 1<=s.st_size<=16384):
            _deny()
        fd=os.open(custody_file.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dfd)
        if _fingerprint(os.fstat(fd))!=_fingerprint(s):
            _deny()
        with os.fdopen(fd,"rb",closefd=False) as f:
            raw=f.read(16385)
        if len(raw)!=s.st_size or not hmac.compare_digest(
                hashlib.sha256(raw).hexdigest(),expected_custody_sha256):
            _deny()
        obj=_unique(raw)
        if (set(obj)!=_FIELDS or canonical(obj)!=raw or obj["schema"]!=_SCHEMA
            or obj["run"]!=run or type(obj["journal"]) is not str
            or type(obj["expected_claim"]) is not dict):
            _deny()
        journal=Path(obj["journal"])
        if journal.as_posix()!=obj["journal"]:
            _deny()
        result=readback_isolated_packaged_service_journal(
            journal=journal,run=run,expected_claim=obj["expected_claim"],
            controller_public_sha=obj["controller_public_sha"],
            owner_public=_hex32(obj["owner_public_hex"]),
            publisher_public=_hex32(obj["publisher_public_hex"]),
            journal_key=_hex32(obj["journal_key_hex"]),
            retained_count=obj["retained_count"],retained_mac=obj["retained_mac"],
            explicit_offline_preproduction_only=True)
        if (_fingerprint(os.fstat(fd))!=_fingerprint(s)
            or _fingerprint(os.stat(custody_file.name,dir_fd=dfd,follow_symlinks=False))!=_fingerprint(s)
            or _fingerprint(os.fstat(dfd))!=_fingerprint(p)
            or _fingerprint(parent.lstat())!=_fingerprint(p)):
            _deny()
        return {"schema":_SCHEMA,"independent_custody_pin_verified":True,
                "controller_signature_reverified":True,
                "controller_claim_sha256":hashlib.sha256(canonical(obj["expected_claim"])).hexdigest(),
                "retained_prefix_reverified":True,
                "record_count":result["record_count"],
                "previous_process_journal_stage":result["previous_process_journal_stage"],
                "current_remote_state_verified":False,
                "automatic_create_or_delete_authorized":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)
        if dfd>=0:
            os.close(dfd)


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--custody-file",required=True,type=Path)
    parser.add_argument("--expected-custody-sha256",required=True)
    parser.add_argument("--explicit-offline-preproduction-only",action="store_true")
    args=parser.parse_args()
    try:
        result=readback_from_independent_custody(**vars(args))
    except Exception:
        raise SystemExit(_DENIAL) from None
    print(canonical(result).decode("ascii"))


if __name__=="__main__":
    main()

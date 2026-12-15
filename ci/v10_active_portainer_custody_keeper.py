"""CI-only separate process custody for the actual active CE controller.

The controller supplies a fully reviewed journal prefix over a private
stdin pipe. The keeper persists a write-once checkpoint and a separate
digest receipt, then the controller runs a fresh offline readback process.
Neither process has a Portainer API token or any transport operation.
Same host/UID, not an external authority or production trust anchor.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from v10_portainer_active_custody_readback import (
    _SCHEMA,_FIELDS,readback_from_independent_custody,
)
from v10_portainer_packaged_service_plan import canonical,_unique

_DENIAL="v10 isolated active deployment custody keeper denied"
_SELF=Path(__file__).resolve()
_READER=_SELF.parents[1]/"operator/v10_portainer_active_custody_readback.py"


def _deny():
    raise PermissionError(_DENIAL) from None


def _run_id():
    run=os.getenv("GITHUB_RUN_ID","")
    if (os.name!="posix" or os.getenv("GITHUB_ACTIONS")!="true"
        or re.fullmatch(r"[0-9]{1,24}",run) is None):
        _deny()
    return run


def _root(path,prefix,run):
    if (not isinstance(path,Path) or path.parent!=Path("/tmp")
        or not path.name.startswith(prefix+run+"-")):
        _deny()
    st=path.lstat()
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid()
        or stat.S_IMODE(st.st_mode)!=0o700):
        _deny()
    return st


def _sync_tmp():
    fd=os.open("/tmp",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_once(root,name,raw):
    if type(raw) is not bytes or not 1<=len(raw)<=16384 or "/" in name:
        _deny()
    dfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(dfd)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:
            _deny()
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(dfd)
        # Re-open by descriptor, rather than trusting a successful write.
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
        with os.fdopen(fd,"rb") as stream:
            s=os.fstat(stream.fileno())
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid()
                or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size!=len(raw)
                or stream.read(16385)!=raw):
                _deny()
    finally:
        os.close(dfd)


def _receipt_name(obj):
    job=obj["expected_claim"]["job"]
    count=obj["retained_count"]
    if (type(job) is not str or re.fullmatch(r"v10-stack-[a-z0-9-]{1,80}",job) is None
        or type(count) is not int or not 1<=count<=4):
        _deny()
    return job+"-"+str(count)+".json"


def _keep(*,custody_root,pin_root,raw):
    run=_run_id()
    _root(custody_root,"v10-ci-active-portainer-custody-",run)
    _root(pin_root,"v10-ci-active-portainer-pins-",run)
    if custody_root==pin_root or list(custody_root.iterdir()):
        _deny()
    obj=_unique(raw)
    if (set(obj)!=_FIELDS or canonical(obj)!=raw or obj["schema"]!=_SCHEMA or obj["run"]!=run):
        _deny()
    name=_receipt_name(obj)
    custody=custody_root/"retained-checkpoint.json"
    pin=hashlib.sha256(raw).hexdigest()
    receipt={"custody_file":str(custody),"custody_sha256":pin,
             "job":obj["expected_claim"]["job"],"retained_count":obj["retained_count"]}
    _write_once(custody_root,custody.name,raw)
    verified=readback_from_independent_custody(custody_file=custody,
        expected_custody_sha256=pin,explicit_offline_preproduction_only=True)
    if verified["record_count"]!=obj["retained_count"] or verified["automatic_create_or_delete_authorized"] is not False:
        _deny()
    _write_once(pin_root,name,canonical(receipt))
    _sync_tmp()
    return receipt


def _child_env():
    # No inherited Portainer token, other credentials or ambient PYTHONPATH.
    return {"GITHUB_ACTIONS":"true","GITHUB_RUN_ID":_run_id(),
            "PYTHONPATH":str(_SELF.parents[1]/"operator"),
            "PYTHONDONTWRITEBYTECODE":"1","PATH":"/usr/bin:/bin"}


def new_pin_root():
    run=_run_id()
    root=Path(tempfile.mkdtemp(prefix="v10-ci-active-portainer-pins-"+run+"-",dir="/tmp"))
    _sync_tmp()
    return root


def retain_checkpoint_via_exec(*,checkpoint,pin_root):
    """Only a successful keeper and independent fresh reader admit a phase."""
    run=_run_id()
    _root(pin_root,"v10-ci-active-portainer-pins-",run)
    raw=canonical(checkpoint)
    if not 1<=len(raw)<=16384:
        _deny()
    name=_receipt_name(checkpoint)
    root=Path(tempfile.mkdtemp(prefix="v10-ci-active-portainer-custody-"+run+"-",dir="/tmp"))
    _sync_tmp()
    expected={"custody_file":str(root/"retained-checkpoint.json"),
              "custody_sha256":hashlib.sha256(raw).hexdigest(),
              "job":checkpoint["expected_claim"]["job"],"retained_count":checkpoint["retained_count"]}
    result=subprocess.run([sys.executable,str(_SELF),"--custody-root",str(root),"--pin-root",str(pin_root)],
        input=raw,env=_child_env(),capture_output=True,timeout=20,check=False,close_fds=True)
    if result.returncode!=0 or result.stderr or result.stdout!=canonical(expected)+b"\n":
        _deny()
    # The receipt is kept outside both controller journal and custody file.
    # It is also independently pinned in the caller's memory for this run.
    if (pin_root/name).read_bytes()!=canonical(expected):
        _deny()
    verify_checkpoint_via_exec(expected)
    return expected


def verify_checkpoint_via_exec(receipt):
    result=subprocess.run([sys.executable,str(_READER),"--custody-file",receipt["custody_file"],
        "--expected-custody-sha256",receipt["custody_sha256"],"--explicit-offline-preproduction-only"],
        stdin=subprocess.DEVNULL,env=_child_env(),capture_output=True,timeout=20,check=False,close_fds=True)
    if result.returncode!=0 or result.stderr or not 1<=len(result.stdout)<=4096:
        _deny()
    doc=_unique(result.stdout[:-1])
    if (result.stdout!=canonical(doc)+b"\n" or doc.get("schema")!=_SCHEMA
        or doc.get("record_count",0)<receipt["retained_count"]
        or doc.get("independent_custody_pin_verified") is not True
        or doc.get("controller_signature_reverified") is not True
        or doc.get("retained_prefix_reverified") is not True
        or doc.get("current_remote_state_verified") is not False
        or doc.get("automatic_create_or_delete_authorized") is not False
        or doc.get("production_ready") is not False or doc.get("live_cutover_authorized") is not False):
        _deny()
    return doc


def finish_successful_custody(*,pin_root,receipts):
    """Reverify all retained prefixes against completed journals, then cleanup.

    Never called on an ambiguous or unsuccessful controller lifecycle.
    No recursive deletion and no deletion based on untrusted receipt bytes.
    """
    run=_run_id()
    _root(pin_root,"v10-ci-active-portainer-pins-",run)
    expected_names=set()
    for receipt in receipts:
        name=receipt["job"]+"-"+str(receipt["retained_count"])+".json"
        if name in expected_names or (pin_root/name).read_bytes()!=canonical(receipt):
            _deny()
        expected_names.add(name)
        doc=verify_checkpoint_via_exec(receipt)
        if doc["record_count"]!=4:
            _deny()
    if set(p.name for p in pin_root.iterdir())!=expected_names:
        _deny()
    for receipt in receipts:
        path=Path(receipt["custody_file"])
        _root(path.parent,"v10-ci-active-portainer-custody-",run)
        if path.name!="retained-checkpoint.json" or set(p.name for p in path.parent.iterdir())!={path.name}:
            _deny()
        path.unlink()
        path.parent.rmdir()
    for name in expected_names:
        (pin_root/name).unlink()
    pin_root.rmdir()
    _sync_tmp()


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--custody-root",required=True,type=Path)
    parser.add_argument("--pin-root",required=True,type=Path)
    args=parser.parse_args()
    try:
        raw=sys.stdin.buffer.read(16385)
        if not 1<=len(raw)<=16384:
            _deny()
        receipt=_keep(**vars(args),raw=raw)
    except Exception:
        raise SystemExit(_DENIAL) from None
    print(canonical(receipt).decode("ascii"))


if __name__=="__main__":
    main()

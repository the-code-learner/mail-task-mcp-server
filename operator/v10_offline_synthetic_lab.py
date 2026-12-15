#!/usr/bin/env python3
"""Run three fixed, already baked synthetic probes in an empty disposable VM.

Never use the machine/Engine running v9. No user-data input, bind mounts,
published ports, registry pulls, external network or CI identity spoofing.
An empty Engine is a conservative check, NOT evidence of VM independence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

from v10_review_archive_receipt import review_receipt,_identity
from v10_offline_image_archive_gate import _file_sha256

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SOURCE=re.compile(r"[a-f0-9]{40}\Z")
_SOCKET=Path("/run/docker.sock")
_DOCKER=Path("/usr/bin/docker")
_TAG="postmaster-v10-local-ci-only:smoke"
_MODES=(
    ("--ci-synthetic-smoke","postmaster.v10.preproduction.ci-only-first-python-rust-boot.v1",256,300),
    ("--ci-synthetic-migration","postmaster.v10.preproduction.ci-only-synthetic-v9-fullcycle.v1",768,900),
    ("--ci-original-smtp-replay","postmaster.v10.preproduction.ci-only-original-smtp-cross-ledger.v1",768,900),
)
_DENIAL="v10 isolated synthetic operator lab refused; no live deployment"


def _deny():
    raise PermissionError(_DENIAL) from None


def _pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            _deny()
        out[k]=v
    return out


def _json(raw):
    return json.loads(raw,object_pairs_hook=_pairs,parse_constant=lambda _: _deny())


def _review(*,archive,review_file,expected_review_sha256,expected_source_sha,expected_archive_sha256):
    if (not isinstance(archive,Path) or not isinstance(review_file,Path)
        or not archive.is_absolute() or not review_file.is_absolute()
        or archive==review_file or review_file.is_relative_to(Path("/data"))
        or any(type(x) is not str or _SHA.fullmatch(x) is None for x in
               (expected_review_sha256,expected_archive_sha256))
        or type(expected_source_sha) is not str or _SOURCE.fullmatch(expected_source_sha) is None):
        _deny()
    marker=_identity(review_file)
    if not 1<=marker[5]<=65536:
        _deny()
    fd=os.open(review_file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        if (s.st_dev,s.st_ino,s.st_size)!=(marker[0],marker[1],marker[5]):
            _deny()
        raw=os.read(fd,65537)
    finally:
        os.close(fd)
    if len(raw)!=marker[5] or _identity(review_file)!=marker or hashlib.sha256(raw).hexdigest()!=expected_review_sha256:
        _deny()
    r=_json(raw)
    if (r["source_commit"]!=expected_source_sha or r["archive_sha256"]!=expected_archive_sha256):
        _deny()
    actual=review_receipt(archive=archive,expected_archive_sha256=expected_archive_sha256,
        expected_source_sha=expected_source_sha,expected_leaf_sha256=r["local_oci_leaf_sha256"],
        expected_store_id_sha256=r["ci_reported_original_store_id_sha256"],
        run_id=r["github_run_id"],run_attempt=r["github_run_attempt"],explicit_review_only=True)
    if raw!=(json.dumps(actual,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii"):
        _deny()
    return actual


class LocalEngine:
    def __init__(self,config):
        self.config=config
        s=_SOCKET.lstat()
        if (not stat.S_ISSOCK(s.st_mode) or s.st_uid!=0 or not _DOCKER.is_file()
            or _DOCKER.is_symlink() or _DOCKER.stat().st_uid!=0
            or _DOCKER.stat().st_mode&0o022):
            _deny()
        self.socket_id=(s.st_dev,s.st_ino)

    def call(self,*args,timeout=60):
        s=_SOCKET.lstat()
        if (s.st_dev,s.st_ino)!=self.socket_id or s.st_uid!=0 or not stat.S_ISSOCK(s.st_mode):
            _deny()
        r=subprocess.run([str(_DOCKER),"--host=unix:///run/docker.sock",
                          "--config",str(self.config),*args],
            env={"PATH":"/usr/bin:/bin","HOME":str(self.config),"LANG":"C"},
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            timeout=timeout,close_fds=True)
        if r.returncode!=0 or len(r.stdout)>1024*1024 or len(r.stderr)>1024*1024:
            _deny()
        return r.stdout.decode("utf-8","strict").strip()

    def inventory(self):
        return (self.call("container","ls","-aq","--no-trunc").splitlines(),
                self.call("image","ls","-aq","--no-trunc").splitlines(),
                self.call("volume","ls","-q").splitlines())

    def empty(self):
        if (self.inventory()!=([],[],[])
            or self.call("info","--format","{{.OSType}}/{{.Architecture}}/{{.Swarm.LocalNodeState}}")!="linux/x86_64/inactive"
            or sorted(self.call("network","ls","--format","{{.Name}}").splitlines())!=["bridge","host","none"]):
            _deny()

    def inspect(self,kind,identity):
        if kind not in ("image","container"):
            _deny()
        rows=_json(self.call(kind,"inspect",identity))
        if type(rows) is not list or len(rows)!=1 or type(rows[0]) is not dict:
            _deny()
        return rows[0]


def _create_probe(engine,image_id,mode,tmpfs):
    # Shared by the real Engine policy regression; no arbitrary commands,
    # images by mutable tag, mounts, environment or flag overrides.
    if (re.fullmatch(r"sha256:[a-f0-9]{64}",image_id) is None
        or (mode,tmpfs) not in tuple((m,f"rw,nosuid,nodev,size={size}m,mode=1777")
                                     for m,_,size,_ in _MODES)):
        _deny()
    return engine.call("container","create","--pull=never","--init","--network=none",
        "--read-only","--user=65532:65532","--cap-drop=ALL","--ipc=private",
        "--security-opt=no-new-privileges:true","--pids-limit=256","--memory=3g",
        "--cpus=2","--restart=no","--tmpfs","/tmp:"+tmpfs,
        "--env","POSTMASTER_V10_DEV_ONLY=1","--env","POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1",
        "--name","v10-synthetic-lab-"+secrets.token_hex(8),image_id,mode)


def _container_policy(row,cid,image_id,mode,tmpfs):
    h,c=row["HostConfig"],row["Config"]
    if (row["Id"]!=cid or row["Image"]!=image_id or c["Cmd"]!=[mode]
        or c["User"]!="65532:65532" or h["Init"] is not True
        or h["NetworkMode"]!="none" or h["ReadonlyRootfs"] is not True
        or h["Privileged"] is not False or h["CapDrop"]!=["ALL"]
        or h.get("CapAdd") not in (None,[]) or h.get("SecurityOpt")!=["no-new-privileges:true"]
        or h["PidsLimit"]!=256 or h["Memory"]!=3*1024**3 or h["NanoCpus"]!=2000000000
        or h.get("RestartPolicy",{}).get("Name")!="no"
        or h.get("Tmpfs")!={"/tmp":tmpfs}
        or any(h.get(k) for k in ("Binds","Mounts","Devices","DeviceRequests","PortBindings","VolumesFrom","Links"))
        or h.get("PidMode") not in ("",None) or h.get("IpcMode")!="private"
        or h.get("UTSMode") not in ("",None) or row.get("Mounts") not in (None,[])
        or row["State"]["Running"] is not False):
        _deny()


def _probe_receipt(raw,source,mode,kind):
    if len(raw.splitlines())!=1:
        _deny()
    r=_json(raw)
    if (r["kind"]!=kind or r["original_git_commit"]!=source
        or r["real_rust_wasmtime_self_test"] is not True or r["nonroot"] is not True
        or r["production_ready"] is not False or r["live_cutover_authorized"] is not False):
        _deny()
    if mode==_MODES[0][0]:
        if (r["test_count"]!=6 or r["real_original_v10_core_asgi_lifespan"] is not True
            or r["real_sdk_mcp_file_tool"] is not True or r["network"]!="none"):
            _deny()
        return r["test_count"]
    if mode==_MODES[1][0]:
        if (type(r["original_test_cases_run"]) is not int or r["original_test_cases_run"]<70
            or r["source_v9_code_and_data_preserved"] is not True
            or r["independent_v9_rollback_rehearsal_exercised"] is not True
            or r["fresh_install_preflight_in_container"] is not True
            or r["real_user_v9_data_migrated"] is not False):
            _deny()
        return r["original_test_cases_run"]
    if (r["original_v9_replay_cross_ledger_test_cases"]!=26
        or r["original_v9_replay_cross_ledger_skips"]!=0
        or r["original_pending_smtp_attempt_and_sent_replays_denied"] is not True
        or r["original_live_smtp_imap_calls"]!=0 or r["old_user_volume_mounted"] is not False):
        _deny()
    return 26


def run_lab(*,archive,review_file,expected_review_sha256,expected_source_sha,
            expected_archive_sha256,explicit_empty_disposable_vm=False):
    try:
        if (explicit_empty_disposable_vm is not True or sys.platform!="linux"
            or Path("/data").exists() or any(os.getenv(k) for k in (
                "DOCKER_HOST","DOCKER_CONTEXT","MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST",
                "IMAP_HOST","CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET"))):
            _deny()
        r=_review(archive=archive,review_file=review_file,expected_review_sha256=expected_review_sha256,
            expected_source_sha=expected_source_sha,expected_archive_sha256=expected_archive_sha256)
        marker=_identity(archive)
        image_id="sha256:"+r["ci_reported_original_store_id_sha256"]
        with tempfile.TemporaryDirectory(prefix="v10-empty-lab-cli-") as config:
            engine=LocalEngine(Path(config))
            engine.empty()
            if _identity(archive)!=marker or _file_sha256(archive)!=expected_archive_sha256:
                _deny()
            engine.call("image","load","--input",str(archive),timeout=600)
            if _identity(archive)!=marker or _file_sha256(archive)!=expected_archive_sha256:
                _deny()
            if engine.inventory()!=([],[image_id],[]):
                _deny()
            im=engine.inspect("image",image_id)
            runtime=im["Config"]
            if (im["Id"]!=image_id or im.get("RepoTags")!=[_TAG]
                or im["RootFS"]["Layers"]!=r["rootfs_diffids"]
                or runtime["Labels"]["org.opencontainers.image.revision"]!=expected_source_sha
                or runtime["Labels"]["com.postmaster.runtime.status"]!="PREPRODUCTION-NOT-DEPLOYABLE"
                or runtime["Labels"]["com.postmaster.runtime.cutover"]!="DENIED"
                or runtime["Labels"]["com.postmaster.runtime.distribution"]!="NO-AUTO-UPDATE"
                or runtime["User"]!="65532:65532"
                or runtime["Entrypoint"]!=r["runtime_config"]["Entrypoint"]
                or runtime.get("Env")!=r["runtime_config"]["Env"]
                or runtime.get("Volumes") or runtime.get("ExposedPorts")):
                _deny()
            counts={}
            for mode,kind,size,timeout in _MODES:
                if engine.inventory()!=([],[image_id],[]):
                    _deny()
                tmpfs=f"rw,nosuid,nodev,size={size}m,mode=1777"
                cid=_create_probe(engine,image_id,mode,tmpfs)
                if _SHA.fullmatch(cid) is None:
                    _deny()
                try:
                    _container_policy(engine.inspect("container",cid),cid,image_id,mode,tmpfs)
                    raw=engine.call("container","start","--attach",cid,timeout=timeout)
                    state=engine.inspect("container",cid)["State"]
                    if (state["Running"] is not False or state["ExitCode"]!=0
                        or state.get("OOMKilled") is not False):
                        _deny()
                    counts[mode]=_probe_receipt(raw,expected_source_sha,mode,kind)
                finally:
                    # Only this newly created exact container ID; no prune,
                    # existing image removal, volume or foreign container cleanup.
                    engine.call("container","rm","--force",cid)
            if engine.inventory()!=([],[image_id],[]) or _identity(archive)!=marker or _file_sha256(archive)!=expected_archive_sha256:
                _deny()
        return {"kind":"postmaster.v10.preproduction.local-synthetic-lab.v1",
                "source_commit":expected_source_sha,"archive_sha256":expected_archive_sha256,
                "synthetic_probe_case_counts":counts,"only_new_disposable_containers_used":True,
                "reviewed_image_retained_in_lab_engine":True,"vm_independence_verified":False,
                "owner_release_signature_verified":False,"production_ready":False,
                "live_cutover_authorized":False}
    except Exception:
        _deny()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for n in ("archive","review-file"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("expected-review-sha256","expected-source-sha","expected-archive-sha256"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--explicit-empty-disposable-vm",action="store_true")
    try:
        print(json.dumps(run_lab(**vars(p.parse_args(argv))),sort_keys=True,separators=(",",":")))
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr)
        return 71


if __name__=="__main__":
    raise SystemExit(main())

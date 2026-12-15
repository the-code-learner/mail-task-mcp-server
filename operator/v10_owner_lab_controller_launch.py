"""Explicit one-use external lab launch. No production, v9 or recovery mutation.

Root owns the journal and Docker daemon access. A separate nonroot process
rechecks the original signed physical archive, complete registry layers and
live witness. No create/start before a separately signed short-lived request.
An ambiguous operation is never retried or automatically cleaned up.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from v10_owner_lab_local_image_review import (
    canonical,digest,_json,_read_root,verify_envelope,verify_inspected_image,
)

_SCHEMA="postmaster.v10.preproduction.owner-lab-controller-launch.v1"
_DOMAIN=b"postmaster.v10.preproduction.owner-lab-controller-launch.v1\0"
_DENIAL="v10 explicit isolated owner lab launch refused; no automatic retry"
_JOURNAL=Path("/var/lib/postmaster-v10-owner-lab-controller")
_HEX=re.compile(r"[a-f0-9]{64}\Z")
_CID=_HEX
_SAFE=re.compile(r"/[A-Za-z0-9_./-]+\Z")
_REPO=Path(__file__).resolve().parents[1]
_KEYS={"schema","decision","review_envelope_sha256","preflight_intent_file",
       "preflight_intent_sha256","not_before","expires_at","production_ready","live_cutover_authorized"}
_MAP={"source_commit":"source_commit","release_version":"release_version",
      "release_sequence":"release_sequence","archive_sha256":"archive_sha256",
      "local_OCI_leaf_sha256":"local_signed_OCI_leaf_sha256","registry_root_ref":"remote_signed_registry_root_ref",
      "registry_child_sha256":"remote_signed_registry_child_sha256","registry_config_sha256":"remote_signed_registry_config_sha256",
      "original_store_id_sha256":"independently_pinned_original_store_id_sha256",
      "rootfs_diffids_sha256":"archive_rootfs_diffids_sha256","runtime_config_sha256":"archive_runtime_config_sha256",
      "release_pointer_sha256":"trusted_release_pointer_sha256","release_witness_generation":"trusted_release_witness_generation"}

def _deny():
    raise PermissionError(_DENIAL) from None

def _hex(value):
    return type(value) is str and _HEX.fullmatch(value) is not None

def verify_launch(*,raw,pin,public,review_pin,now):
    try:
        if not isinstance(raw,bytes) or not 1<=len(raw)<=8192 or digest(raw)!=pin or len(public)!=32 or not _hex(review_pin):
            _deny()
        env=_json(raw)
        if set(env)!={"claim","signature_ed25519_base64"} or canonical(env)!=raw:_deny()
        c=env["claim"]
        if (type(c) is not dict or set(c)!=_KEYS or c["schema"]!=_SCHEMA or
            c["decision"]!="APPROVE_ONE_EXPLICIT_ISOLATED_LAB_CREATE_START" or
            c["review_envelope_sha256"]!=review_pin or not _hex(c["preflight_intent_sha256"]) or
            c["production_ready"] is not False or c["live_cutover_authorized"] is not False or
            type(c["not_before"]) is not int or type(c["expires_at"]) is not int or
            not c["not_before"]<=now<c["expires_at"] or not 1<=c["expires_at"]-c["not_before"]<=3600):
            _deny()
        p=c["preflight_intent_file"]
        if type(p) is not str or _SAFE.fullmatch(p) is None or str(Path(p))!=p or ".." in Path(p).parts or Path(p).is_relative_to(Path("/data")):
            _deny()
        sig=base64.b64decode(env["signature_ed25519_base64"],validate=True)
        if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=env["signature_ed25519_base64"]:_deny()
        Ed25519PublicKey.from_public_bytes(public).verify(sig,_DOMAIN+canonical(c))
        return c
    except Exception:
        _deny()

def match_fresh_report(claim,report):
    if (type(report) is not dict or report.get("kind")!="postmaster.v10.preproduction.owner-witnessed-install-preflight.v1" or
        any(type(report.get(v)) is not type(claim[k]) or report[v]!=claim[k] for k,v in _MAP.items()) or
        any(report.get(k) is not True for k in ("witnessed_current_release_and_complete_registry_material_verified",
            "same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream","candidate_version_config_label_verified")) or
        any(report.get(k) is not False for k in ("installer_invoked","automatic_install_or_activation_authorized",
            "production_ready","live_cutover_authorized"))):
        _deny()

def _dir(path,uid):
    if path.resolve(strict=True)!=path:_deny()
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=uid or stat.S_IMODE(s.st_mode)!=0o700:_deny()
    return (s.st_dev,s.st_ino)

def _no_mounts_below(paths):
    for line in Path("/proc/self/mountinfo").read_text("ascii").splitlines():
        p=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),line.split(" - ",1)[0].split()[4]))
        if any(p.is_relative_to(root) for root in paths):_deny()

def _mount_pins(service,claim):
    state,archive=(Path(v["source"]) for v in service["volumes"])
    if (state.parent!=Path("/tmp") or not state.name.startswith("postmaster-v10-owner-lab-") or
        archive.parent!=Path("/tmp") or not archive.name.startswith("postmaster-v10-owner-lab-archive-") or
        state==archive or {p.name for p in archive.iterdir()}!={"image.oci.tar"}):
        _deny()
    roots=(_dir(state,65532),_dir(archive,65532))
    _no_mounts_below((state,archive))
    p=archive/"image.oci.tar"
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        def identity(s):
            return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns)
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=65532 or s.st_nlink!=1 or stat.S_IMODE(s.st_mode) not in (0o400,0o600) or not 1<=s.st_size<=32*1024**3:_deny()
        h=hashlib.sha256()
        while chunk:=f.read(1024*1024):h.update(chunk)
        if h.hexdigest()!=claim["archive_sha256"] or identity(os.fstat(f.fileno()))!=identity(s) or identity(p.lstat())!=identity(s):_deny()
    if (_dir(state,65532),_dir(archive,65532))!=roots:_deny()
    return roots,identity(s)

def _command_check(service,claim):
    args=service["command"][3:]
    mode=claim["mode"]
    paths={"intent-file","trusted-release-root-file","operator-public-key-file","runtime-profile-file",
           "signed-operator-approval-file","ledger-root","runtime-profile-key-root","runtime-profile-state-root",
           mode+"-native-bootstrap-root",mode+"-native-ipc-root"}
    pins={"independent-operator-key-sha256":claim["operator_public_key_sha256"],
          "expected-release-key-sha256":claim["release_public_key_sha256"],"expected-intent-sha256":None}
    switches={"explicit-preproduction-only","explicit-isolated-operator-lab"}
    if mode=="upgrade":
        pins["expected-backup-manifest-sha256"]=None
        switches.add("explicit-detached-v9-backup-copy")
    values={}
    i=0
    while i<len(args):
        flag=args[i]
        if not flag.startswith("--") or flag[2:] in values:_deny()
        k=flag[2:]
        if k in switches:values[k]=True;i+=1;continue
        if k not in paths|pins.keys() or i+1>=len(args):_deny()
        v=args[i+1];i+=2
        if k in paths:
            p=Path(v)
            if _SAFE.fullmatch(v) is None or str(p)!=v or ".." in p.parts or not p.is_relative_to(Path("/tmp")) or len(p.parts)<3:_deny()
        elif not _hex(v) or pins[k] is not None and v!=pins[k]:_deny()
        values[k]=v
    if set(values)!=paths|pins.keys()|switches:_deny()

def verify_created(*,row,service,claim,image_id,project):
    try:
        hc=row["HostConfig"];cfg=row["Config"]
        expected={(v["source"],v["target"],not v.get("read_only",False)) for v in service["volumes"]}
        env=cfg["Env"]
        if (type(env) is not list or any(type(v) is not str or "=" not in v for v in env) or
            len({v.split("=",1)[0] for v in env})!=len(env)):_deny()
        e=dict(v.split("=",1) for v in env)
        if (row["Image"]!=image_id or cfg["Image"]!=claim["registry_root_ref"] or
            cfg["User"]!="65532:65532" or cfg["Entrypoint"]!=service["entrypoint"] or cfg["Cmd"]!=service["command"] or
            cfg["Labels"]["com.docker.compose.project"]!=project or cfg["Labels"]["com.docker.compose.service"]!="core" or
            any(e.get(k)!=v for k,v in service["environment"].items()) or
            any(k in e for k in ("GITHUB_ACTIONS","GITHUB_RUN_ID","RUNNER_OS","POSTMASTER_V10_OPERATOR_CI_ONLY")) or
            row["State"]["Status"]!="created" or row["State"]["Running"] is not False or row["RestartCount"]!=0 or
            hc["NetworkMode"]!="none" or hc["ReadonlyRootfs"] is not True or hc["Init"] is not True or
            hc["Privileged"] is not False or hc["RestartPolicy"]["Name"] not in ("","no") or
            hc.get("PortBindings") or hc.get("CapDrop")!=["ALL"] or hc.get("CapAdd") not in (None,[]) or
            hc.get("SecurityOpt")!=["no-new-privileges:true"] or hc.get("PidsLimit")!=256 or
            hc.get("Memory")!=3*1024**3 or hc.get("NanoCpus")!=2*10**9 or
            hc.get("Devices") or hc.get("DeviceRequests") or hc.get("PidMode") or hc.get("IpcMode")=="host" or
            hc.get("VolumesFrom") or hc.get("ExtraHosts") or
            any(m["Type"]!="bind" or m.get("Propagation")!="rprivate" for m in row["Mounts"]) or
            len(row["Mounts"])!=2 or {(m["Source"],m["Destination"],m["RW"]) for m in row["Mounts"]}!=expected):
            _deny()
    except Exception:
        _deny()

def _sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)

def _record(root,name,record):
    fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(canonical(record));f.flush();os.fsync(f.fileno())
    _sync(root)

def _subprocess(args,env,timeout):
    p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,check=True)
    if len(p.stdout)>1024*1024 or len(p.stderr)>1024*1024:_deny()
    return p.stdout

def launch(*,bundle,expected_envelope_sha256,expected_public_sha256,expected_launch_sha256,
           explicit_one_isolated_lab_launch=False):
    try:
        if (explicit_one_isolated_lab_launch is not True or sys.platform!="linux" or os.geteuid()!=0 or
            Path("/data").exists() or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1" or
            os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1" or
            bundle.parent!=Path("/tmp") or not bundle.name.startswith("postmaster-v10-controller-") or
            not all(_hex(v) for v in (expected_envelope_sha256,expected_public_sha256,expected_launch_sha256))):_deny()
        _dir(bundle,0);_dir(_JOURNAL,0)
        if {p.name for p in bundle.iterdir()}!={"approval.json","controller.pub","compose.yaml","launch.json","docker-config"}:_deny()
        config=bundle/"docker-config";_dir(config,0)
        if any(config.iterdir()):_deny()
        files={name:_read_root(bundle/name,limit) for name,limit in
            (("approval.json",32768),("controller.pub",32),("compose.yaml",32768),("launch.json",8192))}
        claim=verify_envelope(envelope=files["approval.json"],expected_envelope_sha256=expected_envelope_sha256,
            public=files["controller.pub"],expected_public_sha256=expected_public_sha256,yaml_bytes=files["compose.yaml"])
        def fresh_launch():
            return verify_launch(raw=files["launch.json"],pin=expected_launch_sha256,public=files["controller.pub"],
                review_pin=expected_envelope_sha256,now=int(time.time()))
        auth=fresh_launch()
        service=_json(files["compose.yaml"])["services"]["core"]
        _command_check(service,claim)
        state,archive=(Path(v["source"]) for v in service["volumes"])
        pre=Path(auth["preflight_intent_file"])
        if any(pre.is_relative_to(p) for p in (state,archive,bundle,_JOURNAL)):_deny()
        # Independently reverify, with no inherited privileged environment.
        # The owner CLI and its reviewed dependencies must be readable by
        # 65532 from a root-owned trusted checkout, as documented.
        env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1",
             "PYTHONPATH":":".join(str(_REPO/n) for n in ("src","scripts","ci","operator")),
             "POSTMASTER_V10_DEV_ONLY":"1","POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1"}
        report=_json(_subprocess(["/usr/bin/setpriv","--reuid=65532","--regid=65532","--clear-groups",
            "--no-new-privs",sys.executable,str(_REPO/"operator/v10_owner_witnessed_install_preflight_cli.py"),
            "--intent-file",str(pre),"--expected-intent-sha256",auth["preflight_intent_sha256"],
            "--explicit-preproduction-readonly-only"],env,1200))
        match_fresh_report(claim,report)
        mounts=_mount_pins(service,claim)
        docker=["/usr/bin/docker","--config",str(config),"--host","unix:///var/run/docker.sock"]
        docker_env={"PATH":"/usr/bin:/bin","HOME":str(bundle)}
        def call(*args,timeout=60):
            return _subprocess(docker+list(args),docker_env,timeout)
        def unchanged():
            fresh_launch()
            if any(_read_root(bundle/n,len(v))!=v for n,v in files.items()):_deny()
        def image():
            rows=_json(call("image","inspect",claim["registry_root_ref"]))
            if type(rows) is not list or len(rows)!=1:_deny()
            return verify_inspected_image(claim=claim,row=rows[0])["image_id"]
        image_id=image()
        project="postmaster-v10-owner-lab-"+expected_envelope_sha256[:24]
        compose=("compose","--project-directory",str(bundle),"--env-file","/dev/null",
                 "--project-name",project,"--profile","operator-lab","-f",str(bundle/"compose.yaml"))
        normalized=_json(call(*compose,"config","--format","json"))
        if set(normalized["services"])!={"core"}:_deny()
        n=normalized["services"]["core"]
        if any(n.get(k)!=service[k] for k in ("image","command","entrypoint","network_mode","pull_policy","user","environment")):_deny()
        if call("ps","-aq","--filter","label=com.docker.compose.project="+project).strip():_deny()
        unchanged()
        # One use per signed owner activation (not per controller signature).
        # No retry even if mkdir/fsync/create/start fails or is ambiguous.
        root=_JOURNAL/claim["owner_approval_sha256"]
        root.mkdir(mode=0o700)
        _sync(_JOURNAL)
        _record(root,"01-create-intent.json",{"project":project,"review_sha256":expected_envelope_sha256,
            "launch_sha256":expected_launch_sha256,"image_id":image_id,"production_ready":False})
        call(*compose,"create","--no-build","--pull","never","core",timeout=120)
        cid=call(*compose,"ps","--all","--quiet","core").decode("ascii").strip()
        if _CID.fullmatch(cid) is None:_deny()
        _record(root,"02-created-id.json",{"container_id":cid})
        def inspect():
            rows=_json(call("inspect",cid))
            if type(rows) is not list or len(rows)!=1 or rows[0]["Id"]!=cid:_deny()
            return rows[0]
        verify_created(row=inspect(),service=service,claim=claim,image_id=image_id,project=project)
        unchanged()
        if _mount_pins(service,claim)!=mounts or image()!=image_id:_deny()
        verify_created(row=inspect(),service=service,claim=claim,image_id=image_id,project=project)
        _record(root,"03-start-intent.json",{"container_id":cid})
        if call("start",cid).decode("ascii").strip()!=cid:_deny()
        _record(root,"04-start-ack.json",{"container_id":cid})
        # The baked approval must still be reconstructed and consumed.
        # Docker start ACK is NOT application readiness.
        return {"kind":"postmaster.v10.preproduction.explicit-owner-lab-launch.v1","container_id":cid,
            "project":project,"docker_start_acknowledged":True,"core_readiness_verified":False,
            "production_ready":False,"live_cutover_authorized":False,"automatic_retry_authorized":False}
    except Exception:
        _deny()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--bundle",type=Path,required=True)
    p.add_argument("--expected-envelope-sha256",required=True)
    p.add_argument("--expected-public-sha256",required=True)
    p.add_argument("--expected-launch-sha256",required=True)
    p.add_argument("--explicit-one-isolated-lab-launch",action="store_true")
    try:
        print(json.dumps(launch(**vars(p.parse_args(argv))),sort_keys=True),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71

if __name__=="__main__":
    raise SystemExit(main())

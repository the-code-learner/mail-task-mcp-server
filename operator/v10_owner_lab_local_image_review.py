"""Independent, read-only host Docker image admission for a witnessed lab.

The UID65532 owner generator never receives Docker privileges. An external
controller signs the exact review claim separately and retains both pins.
This CLI only reads the local Docker store; it cannot create, pull or start.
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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from v10_owner_lab_compose_shape import owner_lab_service_shape

_SCHEMA="postmaster.v10.preproduction.owner-lab-local-image-review.v1"
_DOMAIN=b"postmaster.v10.preproduction.owner-lab-local-image-review.v1\0"
_DENIAL="v10 external owner lab local image review refused; no Docker mutation"
_HEX=re.compile(r"[0-9a-f]{64}\Z")
_SHA=re.compile(r"sha256:[0-9a-f]{64}\Z")
_SOURCE=re.compile(r"[0-9a-f]{40}\Z")
_GHCR="ghcr.io/the-code-learner/postmaster-v10"
_FIELDS=("User","Entrypoint","Cmd","WorkingDir","Env","Labels","ExposedPorts","Volumes",
         "OnBuild","StopSignal","Healthcheck","Shell","ArgsEscaped","NetworkDisabled",
         "Hostname","Domainname","MacAddress","AttachStdin","AttachStdout","AttachStderr",
         "Tty","OpenStdin","StdinOnce")
_KEYS={"schema","mode","source_commit","release_version","release_sequence","archive_sha256",
       "local_OCI_leaf_sha256","registry_root_ref","registry_child_sha256","registry_config_sha256",
       "original_store_id_sha256","rootfs_diffids_sha256","runtime_config_sha256",
       "release_pointer_sha256","release_witness_generation","yaml_sha256",
       "owner_approval_sha256","release_public_key_sha256","operator_public_key_sha256",
       "production_ready","live_cutover_authorized","automatic_activation_authorized"}

def _deny():
    raise PermissionError(_DENIAL) from None

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def digest(b):
    return hashlib.sha256(b).hexdigest()

def _unique(rows):
    out={}
    for k,v in rows:
        if k in out:_deny()
        out[k]=v
    return out

def _json(raw):
    return json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda _: _deny())

def runtime_hash(runtime):
    if type(runtime) is not dict:
        _deny()
    # Docker inspection may add null/default engine metadata. Only these
    # execution-contract fields are compared; all archive bytes and full
    # raw registry config were already verified by the owner preflight.
    return digest(canonical({k:runtime.get(k) for k in _FIELDS}))

def diffids_hash(values):
    if (type(values) is not list or not 1<=len(values)<=256 or
        any(type(v) is not str or _SHA.fullmatch(v) is None for v in values)):
        _deny()
    return digest(canonical(values))

def _claim_shape(c,*,ci_fixture=False):
    if (type(c) is not dict or set(c)!=_KEYS or c["schema"]!=_SCHEMA or
        c["mode"] not in ("fresh","upgrade") or
        any(c[k] is not False for k in ("production_ready","live_cutover_authorized","automatic_activation_authorized")) or
        type(c["source_commit"]) is not str or _SOURCE.fullmatch(c["source_commit"]) is None or
        type(c["release_version"]) is not str or re.fullmatch(r"v10\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta\.[1-9][0-9]*",c["release_version"]) is None or
        any(type(c[k]) is not int or c[k]<1 for k in ("release_sequence","release_witness_generation"))):
        _deny()
    for k in _KEYS-{"schema","mode","source_commit","release_version","release_sequence","release_witness_generation",
                     "registry_root_ref","production_ready","live_cutover_authorized","automatic_activation_authorized"}:
        if type(c[k]) is not str or _HEX.fullmatch(c[k]) is None:_deny()
    root=c["registry_root_ref"]
    if type(root) is not str or "@" not in root:_deny()
    repo,sha=root.split("@",1)
    if _SHA.fullmatch(sha) is None:_deny()
    if ci_fixture:
        if re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}/postmaster-v10-local-ci-only",repo) is None:_deny()
    elif repo!=_GHCR:_deny()
    if c["release_public_key_sha256"]==c["operator_public_key_sha256"]:_deny()

def make_claim(*,report,yaml_bytes,mode,approval_sha,release_key_sha,operator_key_sha,ci_fixture=False):
    """Call only from the full verified owner materializer, not a cached report CLI."""
    if (report.get("witnessed_current_release_and_complete_registry_material_verified") is not True or
        report.get("same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream") is not True or
        report.get("candidate_version_config_label_verified") is not True or
        report.get("production_ready") is not False or report.get("live_cutover_authorized") is not False):
        _deny()
    c={"schema":_SCHEMA,"mode":mode,"source_commit":report["source_commit"],
       "release_version":report["release_version"],"release_sequence":report["release_sequence"],
       "archive_sha256":report["archive_sha256"],"local_OCI_leaf_sha256":report["local_signed_OCI_leaf_sha256"],
       "registry_root_ref":report["remote_signed_registry_root_ref"],
       "registry_child_sha256":report["remote_signed_registry_child_sha256"],
       "registry_config_sha256":report["remote_signed_registry_config_sha256"],
       "original_store_id_sha256":report["independently_pinned_original_store_id_sha256"],
       "rootfs_diffids_sha256":report["archive_rootfs_diffids_sha256"],
       "runtime_config_sha256":report["archive_runtime_config_sha256"],
       "release_pointer_sha256":report["trusted_release_pointer_sha256"],
       "release_witness_generation":report["trusted_release_witness_generation"],
       "yaml_sha256":digest(yaml_bytes),"owner_approval_sha256":approval_sha,
       "release_public_key_sha256":release_key_sha,"operator_public_key_sha256":operator_key_sha,
       "production_ready":False,"live_cutover_authorized":False,"automatic_activation_authorized":False}
    _claim_shape(c,ci_fixture=ci_fixture)
    return c

def verify_envelope(*,envelope,expected_envelope_sha256,public,expected_public_sha256,yaml_bytes,ci_fixture=False):
    if (not isinstance(envelope,bytes) or not 1<=len(envelope)<=32768 or len(public)!=32 or
        digest(envelope)!=expected_envelope_sha256 or digest(public)!=expected_public_sha256 or
        not isinstance(yaml_bytes,bytes) or not 1<=len(yaml_bytes)<=32768):_deny()
    try:
        row=_json(envelope)
        if set(row)!={"claim","signature_ed25519_base64"} or canonical(row)!=envelope:_deny()
        c=row["claim"]
        _claim_shape(c,ci_fixture=ci_fixture)
        if digest(public) in (c["release_public_key_sha256"],c["operator_public_key_sha256"]) or digest(yaml_bytes)!=c["yaml_sha256"]:_deny()
        encoded=row["signature_ed25519_base64"]
        sig=base64.b64decode(encoded,validate=True)
        if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=encoded:_deny()
        Ed25519PublicKey.from_public_bytes(public).verify(sig,_DOMAIN+canonical(c))
        obj=_json(yaml_bytes)
        if canonical(obj)+b"\n"!=yaml_bytes or set(obj)!={"name","services","x-postmaster-deployment"} or set(obj["services"])!={"core"}:_deny()
        if obj["name"]!="postmaster-v10-isolated-owner-lab":_deny()
        meta=obj["x-postmaster-deployment"]
        expected={"schema":3,"mode":c["mode"],"source_commit":c["source_commit"],
          "release_version":c["release_version"],"release_sequence":c["release_sequence"],
          "registry_root_ref":c["registry_root_ref"],"local_OCI_leaf_sha256":c["local_OCI_leaf_sha256"],
          "release_pointer_sha256":c["release_pointer_sha256"],"owner_approval_sha256":c["owner_approval_sha256"],
          "production_ready":False,"live_cutover_authorized":False,"full_runtime_claim_reverification_required":True}
        if meta!=expected:_deny()
        service=obj["services"]["core"]
        command=service["command"]
        if (type(command) is not list or command[:3]!=["--operator-core-lab",c["mode"],"serve"] or
            not 3<len(command)<=64 or any(type(v) is not str or not 1<=len(v)<=2048 for v in command)):_deny()
        state=Path(service["volumes"][0]["source"])
        archive=Path(service["volumes"][1]["source"])
        if (state.parent!=Path("/tmp") or not state.name.startswith("postmaster-v10-owner-lab-") or
            not archive.is_absolute() or archive.is_relative_to(Path("/data")) or
            state.is_relative_to(archive) or archive.is_relative_to(state)):_deny()
        if service!=owner_lab_service_shape(image_ref=c["registry_root_ref"],command=command,state=state,
            archive_dir=archive,source=c["source_commit"],archive_sha=c["archive_sha256"],leaf=c["local_OCI_leaf_sha256"]):_deny()
        return c
    except Exception:
        _deny()

def verify_inspected_image(*,claim,row,ci_fixture=False):
    """Use only the exact signed claim verified above and a local daemon row."""
    try:
        _claim_shape(claim,ci_fixture=ci_fixture)
        if type(row) is not dict or row.get("Os")!="linux" or row.get("Architecture")!="amd64":_deny()
        ref=claim["registry_root_ref"]
        allowed={ref.split("@",1)[1],*("sha256:"+claim[k] for k in
            ("registry_child_sha256","registry_config_sha256","original_store_id_sha256"))}
        digests=row["RepoDigests"]
        if (row["Id"] not in allowed or type(digests) is not list or not 1<=len(digests)<=20 or
            any(type(v) is not str for v in digests) or len(set(digests))!=len(digests) or ref not in digests):_deny()
        if row["RootFS"]["Type"]!="layers" or diffids_hash(row["RootFS"]["Layers"])!=claim["rootfs_diffids_sha256"]:_deny()
        cfg=row["Config"]
        labels=cfg["Labels"]
        if (runtime_hash(cfg)!=claim["runtime_config_sha256"] or cfg["User"]!="65532:65532" or
            cfg["Entrypoint"]!=["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"] or
            labels["org.opencontainers.image.revision"]!=claim["source_commit"] or
            labels["org.opencontainers.image.version"]!=claim["release_version"][1:] or
            labels["com.postmaster.runtime.status"]!="PREPRODUCTION-NOT-DEPLOYABLE" or
            labels["com.postmaster.runtime.cutover"]!="DENIED" or labels["com.postmaster.runtime.distribution"]!="NO-AUTO-UPDATE"):_deny()
        return {"kind":"postmaster.v10.preproduction.external-local-image-readback.v1",
            "image_id":row["Id"],"registry_root_ref":ref,"yaml_sha256":claim["yaml_sha256"],
            "local_store_graph_and_runtime_match":True,"production_ready":False,
            "live_cutover_authorized":False,"automatic_activation_authorized":False,"docker_mutated":False}
    except Exception:
        _deny()

def _read_root(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or stat.S_IMODE(s.st_mode) not in (0o400,0o600) or not 1<=s.st_size<=limit:_deny()
        data=f.read(limit+1)
        after=os.fstat(f.fileno())
        # Reading may legitimately update atime; compare stable identity and
        # modification metadata instead. A changed inode, size, mode, owner,
        # link count, ctime or mtime is still a hard refusal.
        def fingerprint(st):
            return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,
                    st.st_nlink,st.st_size,st.st_ctime_ns,st.st_mtime_ns)
        if len(data)!=s.st_size or fingerprint(after)!=fingerprint(s):_deny()
        return data

def review_local_host(*,bundle,expected_envelope_sha256,expected_public_sha256,explicit_local_image_review_only=False):
    try:
        if (explicit_local_image_review_only is not True or sys.platform!="linux" or os.geteuid()!=0 or
            Path("/data").exists() or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1" or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1" or
            not isinstance(bundle,Path) or bundle.parent!=Path("/tmp") or
            not bundle.name.startswith("postmaster-v10-controller-") or bundle.resolve(strict=True)!=bundle):_deny()
        s=bundle.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o700:_deny()
        if {p.name for p in bundle.iterdir()}!={"approval.json","controller.pub","compose.yaml","docker-config"}:_deny()
        config=bundle/"docker-config"
        st=config.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o700 or any(config.iterdir()):_deny()
        envelope=_read_root(bundle/"approval.json",32768)
        public=_read_root(bundle/"controller.pub",32)
        yaml=_read_root(bundle/"compose.yaml",32768)
        c=verify_envelope(envelope=envelope,expected_envelope_sha256=expected_envelope_sha256,
            public=public,expected_public_sha256=expected_public_sha256,yaml_bytes=yaml)
        # One fixed local daemon, no inherited DOCKER_HOST/contexts, no tag,
        # no registry network action, no plugin or compose action.
        result=subprocess.run(["/usr/bin/docker","--config",str(config),"--host","unix:///var/run/docker.sock",
            "image","inspect",c["registry_root_ref"]],env={"PATH":"/usr/bin:/bin","HOME":str(bundle)},
            stdin=subprocess.DEVNULL,capture_output=True,timeout=30,check=True)
        if not 1<=len(result.stdout)<=1024*1024:_deny()
        rows=_json(result.stdout)
        if type(rows) is not list or len(rows)!=1:_deny()
        proof=verify_inspected_image(claim=c,row=rows[0])
        if (_read_root(bundle/"approval.json",32768)!=envelope or _read_root(bundle/"controller.pub",32)!=public or
            _read_root(bundle/"compose.yaml",32768)!=yaml):_deny()
        return proof
    except Exception:
        _deny()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--bundle",type=Path,required=True)
    p.add_argument("--expected-envelope-sha256",required=True)
    p.add_argument("--expected-public-sha256",required=True)
    p.add_argument("--explicit-local-image-review-only",action="store_true")
    try:
        print(json.dumps(review_local_host(**vars(p.parse_args(argv))),sort_keys=True),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71

if __name__=="__main__":
    raise SystemExit(main())

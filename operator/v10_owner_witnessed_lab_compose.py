"""Materialize one registry-root-bound, explicitly profiled owner lab YAML.

Not the production stack, not a Docker action. The existing original baked
Core independently reconstructs and consumes the complete signed approval.
Only detached state and the original read-only OCI archive may be mounted.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from v10_verified_release_publication_cli import _path,_read,_sha,_unique,_SOURCE
from v10_local_dual_signed_distribution_publisher import _owner_dir,_write_once,_sync
from v10_owner_witnessed_install_preflight_cli import verify_from_owner_intent

_SCHEMA="postmaster.v10.preproduction.owner-witnessed-lab-compose-intent.v1"
_DENIAL="v10 witnessed owner lab Compose refused; no deployment"
_DOMAIN=b"postmaster.v10.owner-file-core-activation.v1\x00"
_KEYS={"schema","mode","preflight_intent_file","preflight_intent_sha256",
       "expected_registry_root_ref","state_root","paths","installation_intent_sha256",
       "release_public_key_sha256","operator_public_key_sha256","backup_manifest_sha256","output"}
_FILE_ARGS={"intent_file","trusted_release_root_file","operator_public_key_file",
            "runtime_profile_file","signed_operator_approval_file"}
_DIR_ARGS={"ledger_root","runtime_profile_key_root","runtime_profile_state_root"}
_SAFE=re.compile(r"/[A-Za-z0-9_./-]+\Z")
_HEX=re.compile(r"[a-f0-9]{64}\Z")
_ARCHIVE="/mnt/v10-real-source-oci/image.oci.tar"

def _deny():
    raise PermissionError(_DENIAL) from None

def _canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _digest(b):
    return hashlib.sha256(b).hexdigest()

def _json(b):
    return json.loads(b,object_pairs_hook=_unique,parse_constant=lambda _: _deny())

def _safe(p):
    if not isinstance(p,Path) or _SAFE.fullmatch(str(p)) is None or any(v in (".","..") for v in p.parts):
        _deny()
    return p

def _under(state,value):
    if type(value) is not str:
        _deny()
    p=_safe(Path(value))
    if str(p)!=value or not p.is_relative_to(Path("/tmp")) or len(p.parts)<3:
        _deny()
    host=_path(str(state/p.relative_to("/tmp")))
    if not host.is_relative_to(state):
        _deny()
    return host

def _disjoint(a,b):
    return not a.is_relative_to(b) and not b.is_relative_to(a)

def _no_mounts_below(state):
    raw=Path("/proc/self/mountinfo").read_bytes()
    if not 1<=len(raw)<=2*1024*1024:
        _deny()
    for line in raw.decode("ascii").splitlines():
        fields=line.partition(" - ")[0].split()
        if len(fields)<6:
            _deny()
        path=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4]))
        if path.is_relative_to(state):
            _deny()

def materialize_from_owner_intent(*,intent_file:Path,expected_intent_sha256:str,
    explicit_isolated_lab_yaml_only:bool=False,ci_loopback_ca_file:Path|None=None):
    try:
        if (explicit_isolated_lab_yaml_only is not True or os.geteuid()!=65532
            or sys.platform!="linux" or Path("/data").exists()
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"):
            _deny()
        intent_file=_path(str(intent_file))
        raw,marker=_read(intent_file,32768)
        _sha(raw,expected_intent_sha256)
        x=_json(raw)
        if (type(x) is not dict or set(x)!=_KEYS or x["schema"]!=_SCHEMA or _canonical(x)!=raw
            or x["mode"] not in ("fresh","upgrade")
            or any(type(x[k]) is not str or _HEX.fullmatch(x[k]) is None for k in
                ("preflight_intent_sha256","installation_intent_sha256","release_public_key_sha256","operator_public_key_sha256"))):
            _deny()
        mode=x["mode"]
        backup=x["backup_manifest_sha256"]
        if (mode=="fresh" and backup is not None) or (mode=="upgrade" and
            (type(backup) is not str or _HEX.fullmatch(backup) is None)):
            _deny()
        state=_safe(_path(x["state_root"]))
        if state.parent!=Path("/tmp") or not state.name.startswith("postmaster-v10-owner-lab-"):
            _deny()
        _owner_dir(state)
        _no_mounts_below(state)
        preflight=_path(x["preflight_intent_file"])
        pre_raw,pre_id=_read(preflight,32768)
        _sha(pre_raw,x["preflight_intent_sha256"])
        pre=_json(pre_raw)
        archive=_safe(_path(pre["archive"]))
        if (archive.name!="image.oci.tar" or {p.name for p in archive.parent.iterdir()}!={"image.oci.tar"}
            or not _disjoint(state,archive.parent) or pre["release_public_key_sha256"]!=x["release_public_key_sha256"]):
            _deny()
        _owner_dir(archive.parent)
        output=_safe(Path(x["output"]))
        if (not output.is_absolute() or output.resolve(strict=False)!=output or output.exists()
            or output.suffix not in (".yaml",".yml")):
            _deny()
        _owner_dir(output.parent)
        feed=_path(pre["feed_root"])
        for p in (intent_file,preflight,archive.parent,feed,output.parent,
                  *(_path(pre[k]) for k in ("release_public_key_file","offline_manifest_file","offline_signature_file")),
                  *(_path(pre["witness"][k]) for k in ("operator_token_file","pinned_public_key_file","pinned_tls_ca_file"))):
            if not _disjoint(state,p):
                _deny()
        if not _disjoint(output,archive.parent) or not _disjoint(output,feed):
            _deny()
        dirs=_DIR_ARGS|{mode+"_native_bootstrap_root",mode+"_native_ipc_root"}
        if type(x["paths"]) is not dict or set(x["paths"])!=_FILE_ARGS|dirs:
            _deny()
        paths={k:_under(state,v) for k,v in x["paths"].items()}
        if len(set(paths.values()))!=len(paths):
            _deny()
        for k in dirs:
            _owner_dir(paths[k])
        if any(paths["ledger_root"].iterdir()):
            _deny()
        files={k:_read(paths[k],32 if k in ("trusted_release_root_file","operator_public_key_file") else 8192)
               for k in _FILE_ARGS}
        local_raw=files["intent_file"][0]
        _sha(local_raw,x["installation_intent_sha256"])
        local=_json(local_raw)
        if (type(local) is not dict or local.get("schema")!="postmaster.v10.preproduction.owner-file-backed-offline-handoff.v1"
            or local.get("mode")!=mode):
            _deny()
        source=local["source"]
        stage=local["installation"]
        if (source["archive"]!=_ARCHIVE or source["commit"]!=pre["pins"]["independently_pinned_source_commit"]
            or source["archive_sha256"]!=pre["pins"]["independently_pinned_archive_sha256"]
            or source["release_source_repository"]!=_SOURCE or source["release_image_repository"]!=pre["owner"]["image_repository"]
            or source["release_channel"]!=pre["owner"]["channel"]
            or source["release_sequence_floor"]!=pre["owner"]["sequence_floor"]
            or source.get("release_previous_version")!=pre["owner"]["previous_version"]
            or stage.get("pinned_manifest_sha256")!=backup):
            _deny()
        workspace=_under(state,stage["workspace"])
        _owner_dir(workspace)
        if mode=="upgrade":
            detached=_under(state,stage["original_backup"])
            _owner_dir(detached)
            if not _disjoint(detached,workspace):
                _deny()
            _sha(_read(detached/"postmaster-v9-backup-manifest.json",16*1024*1024)[0],backup)
        public=files["trusted_release_root_file"][0]
        operator=files["operator_public_key_file"][0]
        _sha(public,x["release_public_key_sha256"])
        _sha(operator,x["operator_public_key_sha256"])
        if len(public)!=32 or len(operator)!=32 or public==operator:
            _deny()
        for field,hostkey,limit in (("release_manifest_file","offline_manifest_file",4096),
            ("release_signature_file","offline_signature_file",64),("release_public_key_file","release_public_key_file",32)):
            if _read(_under(state,source[field]),limit)[0]!=_read(_path(pre[hostkey]),limit)[0]:
                _deny()
        if _read(_path(pre["release_public_key_file"]),32)[0]!=public:
            _deny()
        approval_raw=files["signed_operator_approval_file"][0]
        envelope=_json(approval_raw)
        if (type(envelope) is not dict or set(envelope)!={"claim","signature_ed25519_base64"}
            or _canonical(envelope)!=approval_raw or type(envelope["claim"]) is not dict):
            _deny()
        claim=envelope["claim"]
        encoded=envelope["signature_ed25519_base64"]
        sig=base64.b64decode(encoded,validate=True)
        if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=encoded:
            _deny()
        Ed25519PublicKey.from_public_bytes(operator).verify(sig,_DOMAIN+_canonical(claim))
        context=_digest(_canonical({"mode":mode,"intent":x["installation_intent_sha256"],
                                    "release_key":x["release_public_key_sha256"],"backup_manifest":backup}))
        expected={"schema":"postmaster.v10.preproduction.owner-file-core-activation.v1",
            "decision":"APPROVE_ONE_ORIGINAL_NETWORKLESS_CORE_RUST_LIFETIME","mode":mode,
            "source_commit":source["commit"],"installation_intent_sha256":x["installation_intent_sha256"],
            "original_signed_archive_sha256":source["archive_sha256"],"independent_operator_public_key_sha256":x["operator_public_key_sha256"],
            "isolated_operator_lab_context_sha256":context,"packaged_owner_runtime_image_bytes_verified":True,
            "production_ready":False,"live_cutover_authorized":False}
        if any(type(claim.get(k)) is not type(v) or claim[k]!=v for k,v in expected.items()):
            _deny()
        # Never accept a cached/decoded report from a caller. The full remote
        # witness + signed original archive + complete layers run HERE.
        report=verify_from_owner_intent(intent_file=preflight,expected_intent_sha256=x["preflight_intent_sha256"],
            explicit_preproduction_readonly_only=True,ci_loopback_ca_file=ci_loopback_ca_file)
        if (report["remote_signed_registry_root_ref"]!=x["expected_registry_root_ref"]
            or report["local_signed_OCI_leaf_sha256"]!=claim.get("packaged_owner_runtime_OCI_leaf_sha256")
            or report["source_commit"]!=source["commit"] or report["archive_sha256"]!=source["archive_sha256"]
            or report["witnessed_current_release_and_complete_registry_material_verified"] is not True
            or report["production_ready"] is not False or report["live_cutover_authorized"] is not False
            or _read(intent_file,32768)!=(raw,marker) or _read(preflight,32768)!=(pre_raw,pre_id)):
            _deny()
        for k,prior in files.items():
            if _read(paths[k],32 if k in ("trusted_release_root_file","operator_public_key_file") else 8192)!=prior:
                _deny()
        _no_mounts_below(state)
        command=["--operator-core-lab",mode,"serve"]
        for k in sorted(x["paths"]):
            command.extend(("--"+k.replace("_","-"),x["paths"][k]))
        command.extend(("--independent-operator-key-sha256",x["operator_public_key_sha256"],
            "--expected-intent-sha256",x["installation_intent_sha256"],
            "--expected-release-key-sha256",x["release_public_key_sha256"],
            "--explicit-preproduction-only","--explicit-isolated-operator-lab"))
        if mode=="upgrade":
            command.extend(("--expected-backup-manifest-sha256",backup,"--explicit-detached-v9-backup-copy"))
        service={"profiles":["operator-lab"],"image":report["remote_signed_registry_root_ref"],
            "pull_policy":"never","entrypoint":["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"],
            "command":command,"network_mode":"none","read_only":True,"init":True,"user":"65532:65532",
            "restart":"no","cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
            "pids_limit":256,"mem_limit":"3g","cpus":2,
            "environment":{"POSTMASTER_V10_DEV_ONLY":"1","POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
                "POSTMASTER_V10_REAL_IMAGE_ARCHIVE":_ARCHIVE,"POSTMASTER_V10_REAL_IMAGE_SOURCE":source["commit"],
                "POSTMASTER_V10_REAL_IMAGE_SHA256":source["archive_sha256"],
                "POSTMASTER_V10_REAL_IMAGE_LEAF":report["local_signed_OCI_leaf_sha256"]},
            "volumes":[{"type":"bind","source":str(state),"target":"/tmp","bind":{"create_host_path":False}},
                {"type":"bind","source":str(archive.parent),"target":str(Path(_ARCHIVE).parent),
                 "read_only":True,"bind":{"create_host_path":False}}]}
        result={"name":"postmaster-v10-isolated-owner-lab","services":{"core":service},
            "x-postmaster-deployment":{"schema":3,"mode":mode,"source_commit":source["commit"],
                "release_version":report["release_version"],"release_sequence":report["release_sequence"],
                "registry_root_ref":report["remote_signed_registry_root_ref"],
                "local_OCI_leaf_sha256":report["local_signed_OCI_leaf_sha256"],
                "release_pointer_sha256":report["trusted_release_pointer_sha256"],
                "owner_approval_sha256":_digest(approval_raw),"production_ready":False,
                "live_cutover_authorized":False,"full_runtime_claim_reverification_required":True}}
        body=_canonical(result)+b"\n"
        _write_once(output,body,32768)
        _sync(output.parent)
        if _read(output,32768)[0]!=body:
            _deny()
        return {"kind":"postmaster.v10.preproduction.witnessed-owner-lab-compose.v1",
            "yaml_sha256":_digest(body),"registry_root_ref":service["image"],
            "local_OCI_leaf_sha256":report["local_signed_OCI_leaf_sha256"],
            "signed_owner_approval_subset_checked":True,"complete_activation_claim_reverification_required_in_runtime":True,
            "production_ready":False,"live_cutover_authorized":False,"docker_called":False}
    except Exception:
        _deny()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--intent-file",type=Path,required=True)
    p.add_argument("--expected-intent-sha256",required=True)
    p.add_argument("--explicit-isolated-lab-yaml-only",action="store_true")
    try:
        print(json.dumps(materialize_from_owner_intent(**vars(p.parse_args(argv))),sort_keys=True),flush=True)
        return 0
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71

if __name__=="__main__":
    raise SystemExit(main())

"""Synthetic only: independent owner signs packaged Core across real containers.

The owner process stays alive in a separate networkless OCI. Its signing
key is never serialized or passed to the serving Core container.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import time

import httpx
from test_v10_actual_exported_oci_original_operator import (
    RealExportedSourceImageOriginalV9OperatorTests,_ARCHIVE,
)
from test_v10_actual_owner_file_core_activation import RealOwnerFileCoreActivationTests
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_owner_file_bound_core_activation import _DOMAIN,_canonical
from v10_owner_packaged_runtime_image import require_packaged_execution_context

_CONTROL=Path("/tmp/v10-container-owner-control")
_ENTRY="/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"
_TITLE="Synthetic persisted container generation knowledge"
_DENY="v10 synthetic independent container owner fixture refused"


def _deny():
    raise PermissionError(_DENY)


def _read(name):
    p=_CONTROL/name
    s=p.lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=65532
        or stat.S_IMODE(s.st_mode)!=0o600 or not 1<=s.st_size<=65536):
        _deny()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        opened=os.fstat(f.fileno())
        raw=f.read(65537)
        if (opened.st_dev,opened.st_ino,opened.st_size)!=(s.st_dev,s.st_ino,s.st_size) or len(raw)!=s.st_size:
            _deny()
    return json.loads(raw)


def _write(name,obj):
    data=_canonical(obj)
    dest=_CONTROL/name
    temp=_CONTROL/(name+".owner-new")
    if dest.exists() or dest.is_symlink():
        _deny()
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.rename(temp,dest)
    d=os.open(_CONTROL,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def _wait(name,timeout=600):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if (_CONTROL/name).exists():
            return _read(name)
        time.sleep(.15)
    _deny()


def _prepare(mode,*,operator_lab=False):
    require_packaged_execution_context()
    if _CONTROL.exists() or _CONTROL.is_symlink():
        _deny()
    _CONTROL.mkdir(mode=0o700)
    # The helper and all private fixture state are baked, not mounted
    # source code. Signing key stays ONLY in this independent process.
    exported=RealExportedSourceImageOriginalV9OperatorTests(
        "test_real_built_oci_true_first_install_without_original_v9")
    owner=RealOwnerFileCoreActivationTests(
        "test_REAL_fresh_cli_independent_exec_TLS_signal_and_clean_HEAD")
    exported.setUp()
    owner.setUpClass()
    try:
        if operator_lab:
            from postmaster.core_v10_signed_release_feed import (
                OriginalV10SignedFeedOwnerPolicy,make_original_v10_canonical_manifest_for_offline_fixtures,
            )
            policy=OriginalV10SignedFeedOwnerPolicy(
                public_ed25519_key=exported.fixture.tar.policy.public_ed25519_key,
                source_repository="the-code-learner/mail-task-mcp-server",
                image_repository="ghcr.io/the-code-learner/postmaster-v10",
                channel="beta",sequence_floor=0)
            manifest=make_original_v10_canonical_manifest_for_offline_fixtures(
                version="v10.0.0-beta.1",channel="beta",source_commit=exported.source,
                sequence=1,image_repository=policy.image_repository,
                oci_sha256=exported.leaf,archive_sha256=exported.sha)
            exported.fixture.tar.policy=policy
            exported.fixture.tar.manifest=manifest
            exported.fixture.tar.signature=exported.signer.sign(manifest)
        exported_image={
            "expected_source_commit":exported.source,
            "owner_release_policy":exported.fixture.tar.policy,
            "signed_release_manifest":exported.fixture.tar.manifest,
            "detached_release_signature":exported.fixture.tar.signature,
            "archive_path":_ARCHIVE,
            "expected_archive_sha256":exported.sha,
        }
        if mode=="fresh":
            f,files,_,direct,approval=owner._fresh_cli_material(real_image=exported_image)
            headers=f.fresh.sdk.headers
            ca=f.ca
            unchanged=f.unchanged
        elif mode=="upgrade":
            original,sdk,ca,files,direct,approval=owner._upgrade_cli_material(real_image=exported_image)
            headers=sdk.headers
            unchanged=original.base.assert_original_untouched
        else:
            _deny()
        flags=direct[4:]
        role="--operator-core-lab" if operator_lab else "--core"
        env=os.environ.copy()
        if operator_lab:
            for name in ("POSTMASTER_V10_OPERATOR_CI_ONLY","GITHUB_ACTIONS","GITHUB_RUN_ID","RUNNER_OS"):
                env.pop(name,None)
            flags.extend(("--expected-intent-sha256",hashlib.sha256(files.intent.read_bytes()).hexdigest(),
                "--expected-release-key-sha256",hashlib.sha256(files.release_key.read_bytes()).hexdigest(),
                "--explicit-isolated-operator-lab"))
            if mode=="upgrade":
                pin=json.loads(files.intent.read_bytes())["installation"]["pinned_manifest_sha256"]
                flags.extend(("--expected-backup-manifest-sha256",pin,"--explicit-detached-v9-backup-copy"))
        def cli(action,extra=()):
            r=subprocess.run([sys.executable,_ENTRY,role,mode,action,*flags,*extra],
                             env=env,stdin=subprocess.DEVNULL,capture_output=True,close_fds=True,timeout=500)
            if r.returncode!=0 or len(r.stdout)>65536:
                _deny()
            return json.loads(r.stdout)
        # Recompute the signed claim within the actual baked runtime;
        # never approve a claim supplied by the serving container.
        files.claim=cli("preview")
        if (files.claim.get("packaged_owner_runtime_image_bytes_verified") is not True
            or files.claim.get("packaged_owner_runtime_OCI_leaf_sha256")!=exported.leaf
            or ("isolated_operator_lab_context_sha256" in files.claim)!=operator_lab):
            _deny()
        files.sign()
        recovery_file=files.approval.parent/"container-recovery.json"
        # Public certificate pin comes from the independent synthetic owner,
        # not from a connection to an untrusted relay endpoint.
        cert=files.native_root/"tls.pem"
        cert_sha=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        _write("probe.json",{"ca":str(ca),"headers":dict(headers),"mode":mode,"role":role,
                             "tls_cert_sha256":cert_sha,"host":HOST})
        _write("launch.json",{"flags":flags,"approval":approval,"mode":mode,
                              "recovery_file":str(recovery_file),
                              "claim_sha256":hashlib.sha256(_canonical(files.claim)).hexdigest()})
        print("SYNTHETIC_OWNER_READY",flush=True)
        for generation in (1,2):
            prior=_wait("clean-"+str(generation)+".json")
            if (prior.get("clean_signed_generation")!=generation
                or prior.get("event")!="clean_stop"
                or prior.get("production_ready") is not False
                or prior.get("packaged_owner_runtime_image_bytes_verified") is not True):
                _deny()
            pins=[*approval,"--expected-clean-generation",str(generation),
                  "--expected-clean-head-sha256",prior["trusted_independent_host_generation_head_sha256"],
                  "--expected-clean-profile-receipt-sha256",prior["first_party_profile_clean_receipt_sha256"]]
            proof=cli("verify-stopped",pins)
            if proof.get(mode+"_full_Core_generation_read_only_verified") is not True:
                _deny()
            unchanged()
            if generation==1:
                claim=cli("recovery-preview",pins)
                if (claim.get("prior_generation")!=1 or claim.get("next_generation")!=2
                    or claim.get("original_claim_sha256")!=hashlib.sha256(_canonical(files.claim)).hexdigest()):
                    _deny()
                sig=files.signer.sign(_DOMAIN+_canonical(claim))
                fd=os.open(recovery_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
                with os.fdopen(fd,"wb") as stream:
                    stream.write(_canonical({"claim":claim,"signature_ed25519_base64":base64.b64encode(sig).decode("ascii")}))
                    stream.flush()
                    os.fsync(stream.fileno())
                _write("recovery-ready.json",{"generation":2,"pins":pins})
            else:
                _write("final.json",{"both_stopped_generations_independently_verified":True,
                                     "original_fixture_unchanged":True,"production_ready":False})
        if _wait("finish.json")!={"finish":True}:
            _deny()
        print("SYNTHETIC_OWNER_COMPLETE",flush=True)
    finally:
        try:
            owner.doCleanups()
        finally:
            exported.doCleanups()


def _probe(generation,port):
    profile=_read("probe.json")
    if profile["role"]=="--operator-core-lab":
        from v10_owner_packaged_runtime_image import _require_baked_owner_runtime
        _require_baked_owner_runtime()
        if any(k in os.environ for k in ("POSTMASTER_V10_OPERATOR_CI_ONLY","GITHUB_ACTIONS","GITHUB_RUN_ID","RUNNER_OS")):
            _deny()
    else:
        require_packaged_execution_context()
    if generation not in (1,2) or not 1<=port<=65535:
        _deny()
    # Match the existing signed Compose init:true contract. Do NOT
    # weaken the compiled Rust parent PID >1 anti-orphan check.
    init=Path("/proc/1/cmdline").read_bytes().split(b"\0")
    if init[0]!=b"/sbin/docker-init" or init[1:4]!=[b"--",b"/opt/venv/bin/python",_ENTRY.encode()]:
        _deny()
    def children_of(pid):
        children=set()
        for task in Path("/proc",str(pid),"task").iterdir():
            try:
                children.update((task/"children").read_text().split())
            except FileNotFoundError:
                continue
        return children
    def ppid(pid):
        rows=[line for line in Path("/proc",str(pid),"status").read_text().splitlines()
              if line.startswith("PPid:")]
        if len(rows)!=1:
            _deny()
        return int(rows[0].split()[1])
    cores=[]
    for pid in children_of(1):
        try:
            cmd=Path("/proc",pid,"cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:
            continue
        if cmd[:4]==[b"/opt/venv/bin/python",_ENTRY.encode(),profile["role"].encode(),profile["mode"].encode()]:
            if len(cmd)<5 or cmd[4]!=(b"serve" if generation==1 else b"recover") or ppid(pid)!=1 or int(pid)<=1:
                _deny()
            cores.append(pid)
    if len(cores)!=1:
        _deny()
    runners=[]
    for pid in children_of(cores[0]):
        try:
            raw=Path("/proc",pid,"cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:
            continue
        if raw[:2]==[b"/opt/postmaster/bin/postmaster-plugin-runner",b"--ipc-parent-fenced-smoke"]:
            if ppid(pid)!=int(cores[0]):
                _deny()
            runners.append(pid)
    if len(runners)!=1:
        _deny()
    with httpx.Client(verify=ssl.create_default_context(cafile=profile["ca"]),trust_env=False,
                      base_url=f"https://127.0.0.1:{port}",timeout=30) as client:
        args={"action":"create","kind":"memory","title":_TITLE,"content":"isolated synthetic generation"}
        if generation==2:
            args={"action":"search","query":"persisted container generation"}
        response=client.post("/mcp",headers={**profile["headers"],"Host":HOST},json={
            "jsonrpc":"2.0","id":5381,"method":"tools/call",
            "params":{"name":"v10_core_knowledge","arguments":args},
        })
        if response.status_code!=200 or '"isError":true' in response.text or _TITLE not in response.text:
            _deny()
    print("SYNTHETIC_INIT_CORE_RUST_MCP_GENERATION_"+str(generation),flush=True)


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="prepare" and sys.argv[2] in ("fresh","upgrade"):
            _prepare(sys.argv[2])
        elif len(sys.argv)==3 and sys.argv[1]=="prepare-operator-lab" and sys.argv[2] in ("fresh","upgrade"):
            _prepare(sys.argv[2],operator_lab=True)
        elif len(sys.argv)==4 and sys.argv[1]=="probe":
            _probe(int(sys.argv[2]),int(sys.argv[3]))
        else:
            _deny()
    except BaseException:
        raise SystemExit(_DENY) from None

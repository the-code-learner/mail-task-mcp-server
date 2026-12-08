#!/usr/bin/env python3
"""Real OCI Core -> signed Rust Runner verification with original Linux PID authority.

Development-only. Deliberately use one nonroot container with the original
trusted Python Core as the Rust Runner process parent. Tested Core policy is
the real, signed WIT/Permission Broker path, not a simulated local ABI.

No network, no host volumes, no /data, no live mail, no Docker socket within
the container, no publication and no untrusted ZIP activation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


class CoreRunnerOciDenied(PermissionError):
    """Do not enable signed Runner without independently enforced OCI proof."""


def _check(ok:bool,reason:str)->None:
    if not ok:
        raise CoreRunnerOciDenied(reason)


def _docker(argv:list[str],timeout:int=60)->subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["docker",*argv],text=True,capture_output=True,timeout=timeout,
        )
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise CoreRunnerOciDenied("Docker kernel acceptance unavailable") from exc


def _inspect(cid:str)->dict:
    result=_docker(["inspect",cid])
    _check(result.returncode==0,"cannot inspect real Core/Runner container")
    try:
        doc=json.loads(result.stdout)
        _check(type(doc) is list and len(doc)==1 and type(doc[0]) is dict,
               "unrecognized Docker kernel policy document")
        return doc[0]
    except (ValueError,TypeError) as exc:
        raise CoreRunnerOciDenied("invalid Docker HostConfig evidence") from exc


def _policy(info:dict)->None:
    host=info["HostConfig"]
    image=info["Config"]
    _check(image.get("User")=="10001:10001","Core and child cannot be root")
    _check(host.get("Privileged") is False,"privileged OCI denied")
    # Docker's tiny PID1 init reaps its children; the actual trusted Core
    # MUST be a separate PID>1 so Rust can pin its ORIGINAL living parent.
    # NEVER weaken PR_SET_PDEATHSIG/getppid/SO_PEERCRED to accept PID1.
    _check(host.get("Init") is True,
           "container must use Docker --init to keep original Core parent PID>1")
    _check(host.get("ReadonlyRootfs") is True,"root filesystem must be immutable")
    _check(host.get("NetworkMode")=="none","test container must have no network")
    _check(host.get("PidMode") not in ("host",),"shared host PID namespace denied")
    _check(host.get("IpcMode") not in ("host",),"shared host IPC namespace denied")
    _check(host.get("CgroupnsMode")=="private","private cgroup namespace mandatory")
    _check(host.get("PidsLimit")==48,"bounded child PID budget required")
    _check(host.get("Memory")==1536*1024*1024,"bounded real memory required")
    _check(host.get("NanoCpus")==1_500_000_000,"bounded real CPU quota required")
    _check(host.get("CapDrop")==["ALL"],"drop ALL capabilities")
    _check(any(str(x).lower().startswith("no-new-privileges")
               for x in host.get("SecurityOpt",[])),
           "no-new-privileges must be enforced")
    _check(not (host.get("Binds") or host.get("Mounts")),
           "original mailbox/Core/secret volume mounts forbidden")
    _check(not (host.get("Devices") or []),"host device exposure denied")
    _check(not host.get("PublishAllPorts") and not host.get("PortBindings"),
           "no inbound published port or network listener permitted")
    tmpfs=host.get("Tmpfs")
    _check(type(tmpfs) is dict and list(tmpfs)==["/tmp"],
           "single bounded owner-writable /tmp required")
    spec=tmpfs["/tmp"].replace(" ","").split(",")
    _check(all(x in spec for x in (
        "rw","noexec","nosuid","nodev",
        "uid=10001","gid=10001","mode=0700",
    )),"private Core socket/temp path must be 0700 owned by trusted Core")
    _check(any(x in spec for x in ("size=67108864","size=64m")),
           "bounded temporary files not proven")
    _check(image.get("Entrypoint")==[
        "python","-m","unittest","discover","-s","/app/tests",
        "-p","test_v10_signed_external_wasm_installer.py","-v",
    ],"reviewed actual signed broker test must remain OCI entrypoint")
    env=image.get("Env") or []
    _check("POSTMASTER_V10_TEST_SIGNED_RUNNER_LANDLOCK=1" in env,
           "Landlock may not be silently omitted in signed Runner OCI")
    _check("POSTMASTER_V10_RUNNER_BIN=/usr/local/bin/postmaster-plugin-runner" in env,
           "signed real Rust Runner binary not configured")
    _check(not any(x.startswith((
        "SMTP_","MAIL_","POSTMASTER_MAIL_","POSTMASTER_MASTER_KEY=",
        "POSTMASTER_ENCRYPTION_KEY=","DOCKER_HOST=",
    )) for x in env),"Core mailbox/master credentials must not be in test")


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner-bin",required=True,type=Path)
    parser.add_argument("--dockerfile",type=Path,
                        default=Path("docker/Dockerfile.v10.core-runner-parent.dev"))
    args=parser.parse_args(argv)
    binary=args.runner_bin.resolve(strict=True)
    dockerfile=args.dockerfile.resolve(strict=True)
    source=Path(__file__).resolve().parents[1]
    _check(binary.is_file() and os.access(binary,os.X_OK),
           "real compiled Wasmtime Runner binary required")
    _check(dockerfile.is_file(),"reviewed dev-only Core/Runner Dockerfile missing")
    image="postmaster-v10-core-parent-signed-wit:ci-"+hashlib.sha256(
        binary.read_bytes()).hexdigest()[:14]
    with tempfile.TemporaryDirectory(prefix="postmaster-core-runner-oci-") as root:
        ctx=Path(root)
        # Exact reviewed file-set only. No repo's original v9 runtime
        # source, credentials, artifacts or unrelated uploaded files.
        (ctx/"src/postmaster").mkdir(parents=True)
        (ctx/"plugin-runner/target/debug").mkdir(parents=True)
        (ctx/"tests").mkdir()
        (ctx/"docker").mkdir()
        for item in [source/"src/postmaster/__init__.py",
                     *(source/"src/postmaster").glob("plugin_*_v10.py")]:
            dest=ctx/"src/postmaster"/item.name
            shutil.copyfile(item,dest)
            # Failure-only diagnostics in the isolated synthetic test
            # context. The source branch's actual signed installer remains
            # byte-identical and never emits real host/Core secrets. No
            # positive or denied execution path is changed.
            if item.name=="plugin_signed_wasm_installer_v10.py":
                text=dest.read_text()
                needle='''                    raise SignedWasmPackageDenied(
                        "external component was rejected by Wasmtime load or WIT ABI validation"
                    )'''
                _check(needle in text,"original signed Runner denied-path fixture changed")
                text=text.replace(needle,'''                    reason=(proc.stderr.read(2048).decode(
                        "utf-8",errors="replace",
                    ) if proc.stderr is not None else "")
                    raise SignedWasmPackageDenied(
                        "synthetic OCI original signed worker denied: "+reason[-1300:]
                    )''',1)
                dest.write_text(text)
        shutil.copyfile(
            source/"tests/test_v10_signed_external_wasm_installer.py",
            ctx/"tests/test_v10_signed_external_wasm_installer.py",
        )
        shutil.copyfile(binary,ctx/"plugin-runner/target/debug/postmaster-plugin-runner")
        shutil.copyfile(dockerfile,ctx/"docker/Dockerfile.v10.core-runner-parent.dev")
        build=_docker([
            "build","-f","docker/Dockerfile.v10.core-runner-parent.dev",
            "-t",image,str(ctx),
        ],timeout=600)
        _check(build.returncode==0,"cannot build isolated Core/Runner proof image: "+
               build.stderr[-1200:])
        try:
            created=_docker([
                "create",
                "--init",
                "--network","none","--read-only",
                "--user","10001:10001",
                "--cap-drop","ALL",
                "--security-opt","no-new-privileges",
                "--cgroupns","private",
                "--pids-limit","48","--memory","1536m","--cpus","1.5",
                "--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=10001,gid=10001",
                image,
            ])
            _check(created.returncode==0,"Docker refused mandatory Core/Runner kernel profile")
            cid=created.stdout.strip()
            _check(len(cid)==64 and all(ch in "0123456789abcdef" for ch in cid),
                   "noncanonical original Docker Core identity")
            try:
                _policy(_inspect(cid))
                executed=_docker(["start","--attach",cid],timeout=180)
                info=_inspect(cid)
                _check(executed.returncode==0 and info["State"]["ExitCode"]==0,
                       "real original Core-signed Runner WIT/policy/IPC test denied: "+
                       executed.stderr[-2000:])
                # The actual original unittest suite outputs to stderr,
                # never shell stdout; keep only stable synthetic test names
                # and count as evidence. Never print mailbox/credentials.
                expected=(
                    "test_real_signed_external_component_two_granted_wit_imports",
                    "test_signed_child_is_original_core_pid_and_kernel_filter_actual",
                    "test_same_uid_sibling_process_cannot_impersonate_original_core",
                    "test_signed_external_guest_requires_second_grant",
                    "test_revoking_signed_publisher_before_guest_import_denies",
                    "test_real_unsigned_or_tampered_component_never_activates_or_loads",
                )
                _check(all(t in executed.stderr for t in expected),
                       "not all signed package/denied grant/authenticated parent tests executed")
                _check("FAILED" not in executed.stderr and "OK" in executed.stderr,
                       "real signed Core/Runner suite not complete")
                print(json.dumps({
                    "ok":True,"development_only":True,
                    "real_original_core_pid_and_unix_peer_auth":True,
                    "same_uid_sibling_not_authorized":True,
                    "signed_ed25519_package_verified_before_wasm":True,
                    "original_core_broker_permissions_verified":True,
                    "real_typed_wit_after_landlock":True,
                    "no_network":True,"capabilities_dropped":True,
                    "uid":10001,"rootfs_readonly":True,
                    "host_data_mounts":0,
                    "arbitrary_untrusted_zip_enabled":False,
                    "production_deployment_ready":False,
                },sort_keys=True))
            finally:
                _docker(["rm","-f",cid])
        finally:
            _docker(["image","rm","-f",image])
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (CoreRunnerOciDenied,ValueError,KeyError,OSError) as exc:
        # Never output sensitive original account source or Core environment.
        raise SystemExit("v10 Core/Rust Runner OCI policy denied: "+str(exc))

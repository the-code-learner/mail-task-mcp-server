#!/usr/bin/env python3
"""Actual Docker/Linux kernel isolation regression for compiled Rust Runner.

Trusted developer CI only. Builds a minimal nonroot OCI image from a
temporary context containing ONLY the compiled Rust runner and Dockerfile.
Never attaches /data, mail accounts, credentials, Docker socket or network.

This verifies a container-level boundary and Rust's actual seccomp/Landlock.
It is NOT proof that the final Portainer v10 YAML, real multi-container
Core/RPC, user namespaces, production publisher or cgroup delegation works.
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

_MEMORY=768*1024*1024
_PIDS=32
_CPU=750_000_000
_PRIVATE_TMPFS="/run/postmaster-runner"
_SENTINEL="synthetic OCI access probe; never a production secret"


class RunnerOciDenied(RuntimeError):
    """OCI kernel probe unavailable or insufficiently isolated."""


def _cmd(argv:list[str],*,timeout:int=60)->subprocess.CompletedProcess:
    try:
        return subprocess.run(
            argv,text=True,capture_output=True,timeout=timeout,check=False,
        )
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise RunnerOciDenied("required Docker kernel execution unavailable") from exc


def _docker(argv:list[str],*,timeout:int=60)->subprocess.CompletedProcess:
    return _cmd(["docker",*argv],timeout=timeout)


def _require(ok:bool,message:str)->None:
    if not ok:
        raise RunnerOciDenied(message)


def _inspect(cid:str)->dict:
    result=_docker(["inspect",cid])
    _require(result.returncode==0,"Docker container inspection denied")
    try:
        x=json.loads(result.stdout)
        _require(type(x) is list and len(x)==1 and type(x[0]) is dict,
                 "unexpected Docker inspection shape")
        return x[0]
    except (ValueError,TypeError,KeyError) as exc:
        raise RunnerOciDenied("Docker inspection data invalid") from exc


def _assert_isolated(spec:dict,*,entrypoint:str|None)->None:
    host=spec["HostConfig"]
    image=spec["Config"]
    _require(host.get("Privileged") is False,
             "OCI Runner may not request privileged host access")
    _require(host.get("ReadonlyRootfs") is True,
             "OCI Runner writable root filesystem denied")
    _require(host.get("NetworkMode")=="none",
             "OCI Runner default network exposure denied")
    _require(host.get("PidMode") not in ("host",),
             "OCI Runner may not join host PID namespace")
    _require(host.get("IpcMode") not in ("host",),
             "OCI Runner may not join host IPC namespace")
    _require(host.get("UTSMode") not in ("host",),
             "OCI Runner may not join host UTS namespace")
    _require(host.get("CgroupnsMode")=="private",
             "OCI Runner must have private cgroup namespace")
    _require(host.get("PidsLimit")==_PIDS,
             "OCI Runner must have exact bounded PID count")
    _require(host.get("Memory")==_MEMORY,
             "OCI Runner must have exact cgroup memory bound")
    _require(host.get("NanoCpus")==_CPU,
             "OCI Runner must have exact cgroup CPU quota")
    caps=host.get("CapDrop") or []
    _require(type(caps) is list and {x.upper() for x in caps}=={"ALL"},
             "OCI Runner must drop every Linux capability")
    security=[x.lower() for x in (host.get("SecurityOpt") or [])]
    _require(any(x.startswith("no-new-privileges") for x in security),
             "OCI Runner must request no new privileges")
    _require(image.get("User")=="10001:10001",
             "OCI Runner must never execute with root identity")
    _require(not (host.get("Binds") or host.get("Mounts")),
             "OCI Runner must not inherit Core, plugin or Docker mounts")
    _require(not (host.get("Devices") or []),
             "OCI Runner cannot inherit extra host devices")
    _require(not host.get("PublishAllPorts")
             and not (host.get("PortBindings") or {}),
             "OCI Runner cannot publish host network ports")
    tmpfs=host.get("Tmpfs") or {}
    _require(type(tmpfs) is dict and list(tmpfs)==[_PRIVATE_TMPFS],
             "OCI Runner must have exactly one dedicated temporary IPC mount")
    flags=tmpfs[_PRIVATE_TMPFS].replace(" ","").split(",")
    _require(all(x in flags for x in (
        "rw","noexec","nosuid","nodev",
        "uid=10001","gid=10001","mode=0700",
    )),"OCI Runner IPC tmpfs must be nonexec private 0700 owned by Runner")
    _require(any(x in flags for x in ("size=65536","size=64k")),
             "OCI Runner IPC tmpfs exceeds bound")
    env=image.get("Env") or []
    _require(not any(
        name.startswith(("POSTMASTER_MAIL_","MAIL_PASSWORD=",
                         "POSTMASTER_ENCRYPTION_KEY=","DOCKER_HOST=",
                         "SMTP_PASSWORD=","POSTMASTER_OAUTH_TOKEN="))
        for name in env
    ),"OCI Runner container inherited a Core secret or Docker environment")
    if entrypoint is None:
        _require(
            image.get("Entrypoint")==["/usr/local/bin/postmaster-plugin-runner"],
            "OCI Runner entrypoint bypassed the reviewed Rust binary",
        )


def _run_isolated(image:str,args:list[str],*,
                  env:dict[str,str]|None=None,
                  entrypoint:str|None=None,
                  expect_success:bool=True)->str:
    options=[
        "create","--network","none","--read-only",
        "--cap-drop","ALL",
        "--security-opt","no-new-privileges",
        "--cgroupns","private",
        "--pids-limit",str(_PIDS),
        "--memory",str(_MEMORY),
        "--cpus","0.75",
        "--user","10001:10001",
        "--tmpfs",
        _PRIVATE_TMPFS+":rw,noexec,nosuid,nodev,size=65536,mode=0700,uid=10001,gid=10001",
    ]
    for name,value in sorted((env or {}).items()):
        _require(name in (
            "POSTMASTER_V10_DEV_ONLY","POSTMASTER_V10_REQUIRE_LANDLOCK",
            "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE",
        ),"OCI kernel harness cannot pass non-whitelisted environment")
        options.extend(["--env",name+"="+value])
    if entrypoint is not None:
        options.extend(["--entrypoint",entrypoint])
    created=_docker([*options,image,*args])
    _require(created.returncode==0,
             "Docker refused mandatory rootless OCI isolation flags: "+
             created.stderr[-700:])
    cid=created.stdout.strip()
    _require(len(cid)==64 and all(x in "0123456789abcdef" for x in cid),
             "noncanonical OCI container identity")
    try:
        _assert_isolated(_inspect(cid),entrypoint=entrypoint)
        done=_docker(["start","--attach",cid],timeout=120)
        exit_code=_inspect(cid)["State"]["ExitCode"]
        if expect_success:
            _require(done.returncode==0 and exit_code==0,
                     "OCI kernel test process denied: "+done.stderr[-700:])
        else:
            _require(exit_code!=0,
                     "incomplete Runner kernel isolation was silently accepted")
            _require(not done.stdout.strip(),
                     "rejected Runner kernel policy unexpectedly emitted success data")
        return done.stdout.strip()
    finally:
        _docker(["rm","-f",cid])


def main()->int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner-bin",type=Path,required=True)
    parser.add_argument("--dockerfile",type=Path,
                        default=Path("docker/Dockerfile.v10.runner-kernel.dev"))
    args=parser.parse_args()
    runner=args.runner_bin.resolve(strict=True)
    source=args.dockerfile.resolve(strict=True)
    _require(runner.is_file() and os.access(runner,os.X_OK),
             "compiled executable original Rust Runner required")
    _require(source.is_file(),"approved no-publish OCI probe image required")
    image="postmaster-v10-runner-kernel:ci-"+hashlib.sha256(
        runner.read_bytes()).hexdigest()[:14]
    with tempfile.TemporaryDirectory(prefix="postmaster-v10-runner-oci-") as tmp:
        folder=Path(tmp)
        shutil.copyfile(runner,folder/"postmaster-plugin-runner")
        (folder/"postmaster-plugin-runner").chmod(0o755)
        shutil.copyfile(source,folder/"Dockerfile")
        build=_docker([
            "build","-f",str(folder/"Dockerfile"),
            "-t",image,str(folder),
        ],timeout=600)
        _require(build.returncode==0,
                 "OCI image build failure: "+build.stderr[-900:])
        try:
            # The synthetic canary is *readable* before Landlock: a false
            # denial caused merely by a missing file cannot pass this test.
            baseline=_run_isolated(
                image,["/probe-core-only-sentinel"],
                entrypoint="/bin/cat",
            )
            _require(baseline==_SENTINEL,
                     "synthetic before-Landlock canary is not readable")
            # Actual checked nonroot kernel Landlock deny + private Unix
            # socket exception, after real Rust seccomp/no_new_privs.
            # The entrypoint command is explicit, never used as arbitrary
            # tool code: the component remains fixed compiled Rust.
            landlock=json.loads(_run_isolated(
                image,["--landlock-filesystem-probe",
                       _PRIVATE_TMPFS,"/probe-core-only-sentinel"],
                env={
                    "POSTMASTER_V10_DEV_ONLY":"1",
                    "POSTMASTER_V10_REQUIRE_LANDLOCK":"1",
                },
            ))
            _require(landlock=={
                "landlock_requested":True,
                "outside_read_denied":True,
                "unix_socket_allowed":True,
                "seccomp_mode":2,
            },"OCI Landlock must deny readable Core canary and preserve only IPC")
            seccomp=json.loads(_run_isolated(
                image,["--seccomp-policy-probe"],
                env={"POSTMASTER_V10_DEV_ONLY":"1"},
            ))
            must_be_true=[
                "core_parent_signal_denied","thread_signal_denied",
                "thread_group_signal_denied",
                "queued_process_signal_denied","queued_thread_signal_denied",
                "pidfd_signal_denied",
                "ipv4_socket_denied","unix_socket_allowed","execve_denied",
                "process_clone_denied","clone3_unavailable",
                "unix_sendmsg_denied","unix_recvmsg_denied",
                "unix_socketpair_denied","unix_sendto_addressed_denied",
                "unix_sendto_unaddressed_allowed",
                "io_uring_setup_denied","io_uring_enter_denied",
                "io_uring_register_denied","pidfd_getfd_denied",
            ]
            _require(seccomp.get("seccomp_mode")==2
                     and all(seccomp.get(k) is True for k in must_be_true),
                     "actual OCI Runner seccomp kernel filter unexpectedly permitted dangerous syscall")
            # Stronger than testing the kernel separately from Wasmtime:
            # the SAME Rust process must perform actual typed WIT guest
            # execution only AFTER installing seccomp and Landlock.
            guarded_wit=json.loads(_run_isolated(
                image,["--oci-kernel-wit-probe",
                       _PRIVATE_TMPFS,"/probe-core-only-sentinel"],
                env={
                    "POSTMASTER_V10_DEV_ONLY":"1",
                    "POSTMASTER_V10_REQUIRE_LANDLOCK":"1",
                },
            ))
            _require(guarded_wit=={
                "core_file_denied":True,
                "landlock_enforced":True,
                "no_new_privileges":True,
                "seccomp_mode":2,
                "typed_wasmtime_guest_result":3,
                "private_unix_ipc_allowed":True,
                "guest_wasi_imports":"none",
                "live_untrusted_zip_enabled":False,
            },"actual Wasmtime guest bypassed kernel confinement or failed after Landlock")
            _run_isolated(
                image,["--combined-kernel-denial-probe",
                       _PRIVATE_TMPFS,"/probe-core-only-sentinel"],
                env={"POSTMASTER_V10_DEV_ONLY":"1"},
                expect_success=False,
            )
            _run_isolated(
                image,["--namespace-isolation-probe"],
                env={
                    "POSTMASTER_V10_DEV_ONLY":"1",
                    "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1",
                },
                expect_success=False,
            )
            # WIT/Component Model engine remains operational under the
            # exact same constrained container and with no WASI imports.
            output=_run_isolated(image,["--self-test"])
            _require("typed WIT self-test succeeded" in output,
                     "real Wasmtime Component Model failed inside isolated OCI")
            print(json.dumps({
                "ok":True,"image_is_development_only":True,
                "docker_rootless_uid":10001,"network_mode":"none",
                "read_only_rootfs":True,"all_caps_dropped":True,
                "no_new_privileges":True,"memory_max_bytes":_MEMORY,
                "pids_max":_PIDS,"cpu_nanos":_CPU,
                "landlock_synthetic_core_file_denied":True,
                "runner_seccomp_denials_verified":len(must_be_true),
                "wasmtime_typed_wit_operational":True,
                "typed_wasmtime_guest_executed_after_landlock":True,
                "not_real_portainer_deployment":True,
                "actual_untrusted_zip_enabled":False,
                "production_ready":False,
            },sort_keys=True))
        finally:
            _docker(["image","rm","-f",image])
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (RunnerOciDenied,ValueError,KeyError) as exc:
        # Never echo subprocess environment, Core files, or secret content.
        raise SystemExit("v10 Runner OCI isolation denied: "+str(exc))

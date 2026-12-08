#!/usr/bin/env python3
"""Read-only admission of REAL Docker Compose Core-parent signed Runner policy.

This is NOT a v10 production installer or Portainer management script. It
runs neither Docker build nor up/down nor touches old volumes. GitHub CI
creates a fresh disposable container from synthetic signed-plugin fixture,
invokes this read-only inspector and then independently runs the test.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess

SERVICE="signed-runner-kernel-probe"
IMAGE="postmaster-v10-core-parent-kernel:ci-local-only"
MEMORY=1536*1024*1024
CPU=1_500_000_000
PIDS=48
_TINY_TMP="/tmp"
_EXPECTED_ENTRY=[
    "python","-m","unittest","discover","-s","/app/tests",
    "-p","test_v10_signed_external_wasm_installer.py","-v",
]
_ID=re.compile(r"[0-9a-f]{12,64}\Z")
_PROJ=re.compile(r"[a-z0-9][a-z0-9_-]{1,60}\Z")


class ComposeKernelDenied(PermissionError):
    """Refuse an insufficiently isolated original Core/Runner container."""


def _check(condition:bool,reason:str)->None:
    if condition is not True:
        raise ComposeKernelDenied(reason)


def _run(argv:list[str])->subprocess.CompletedProcess:
    try:
        return subprocess.run(argv,capture_output=True,text=True,
                              timeout=45,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise ComposeKernelDenied("required Docker Compose inspect unavailable") from exc


def _json_doc(argv:list[str])->object:
    result=_run(argv)
    _check(result.returncode==0,"trusted local Docker inspect denied")
    try:
        return json.loads(result.stdout)
    except (ValueError,TypeError) as exc:
        raise ComposeKernelDenied("invalid Docker Compose configuration JSON") from exc


def _one_compose_service(doc:object,*,repo_root:Path)->dict:
    _check(type(doc) is dict,"Docker Compose config must be an object")
    services=doc.get("services")
    _check(type(services) is dict and list(services)==[SERVICE],
           "synthetic Compose may define exactly one nonproduction service")
    service=services[SERVICE]
    _check(type(service) is dict,"synthetic Compose service malformed")
    _check(service.get("image")==IMAGE,"fixed locally built synthetic OCI image expected")
    build=service.get("build")
    _check(type(build) is dict,"synthetic Compose must build the reviewed local image")
    _check(Path(build.get("context","")).resolve(strict=True)==repo_root.resolve(strict=True),
           "synthetic Compose build context must be exact source checkout")
    _check(build.get("dockerfile")=="docker/Dockerfile.v10.core-runner-parent.dev",
           "reviewed original signed Core/Runner Dockerfile required")
    _check(service.get("init") is True,"signed Core requires separate PID1 init")
    _check(service.get("user")=="10001:10001","nonroot Core identity required")
    # Compose normalizes the explicit YAML 'privileged: false' away as
    # a default. Only True is dangerous here; the actual Docker
    # HostConfig MUST still report Privileged == False.
    _check(service.get("privileged") is False or "privileged" not in service,
           "privileged container forbidden")
    _check(service.get("read_only") is True,"immutable original Core rootfs required")
    _check(service.get("network_mode")=="none","test must not attach any network")
    _check(service.get("cgroup")=="private","private cgroup namespace mandatory")
    caps=service.get("cap_drop")
    _check(caps==["ALL"],"drop ALL Linux capabilities")
    _check(service.get("security_opt")==["no-new-privileges:true"],
           "no-new-privileges mandatory")
    _check(service.get("pids_limit")==PIDS,"bounded process count mandatory")
    _check(float(service.get("cpus",0))==1.5,"bounded CPUs mandatory")
    for prohibited in (
        "ports","expose","volumes","devices","secrets","env_file",
        "environment","networks","network_mode_host","pid","ipc",
        "extra_hosts","cap_add","pid_mode","depends_on",
    ):
        _check(prohibited not in service,
               "unreviewed Core/Runner Compose host capability present")
    _check(not (doc.get("volumes") or {}),"no persistent Docker named volumes allowed")
    _check(not (doc.get("secrets") or {}),"no external credentials allowed")
    _check(service.get("restart") in ("no",None),
           "synthetic image must not auto-restart")
    tmpfs=service.get("tmpfs")
    _check(type(tmpfs) is list and len(tmpfs)==1 and
           type(tmpfs[0]) is str and tmpfs[0].startswith("/tmp:"),
           "exactly one private Core-owned temporary directory required")
    tmp_flags=tmpfs[0].split(":",1)[1].split(",")
    for flag in (
        "rw","noexec","nosuid","nodev","size=67108864",
        "uid=10001","gid=10001","mode=0700",
    ):
        _check(flag in tmp_flags,
               "synthetic IPC tmpfs permissions/budget may not be relaxed")
    return service


def _physical_container(info:object,*,project:str)->None:
    _check(type(info) is dict,"Docker container inspection malformed")
    labels=info.get("Config",{}).get("Labels") or {}
    _check(
        labels.get("com.docker.compose.project")==project
        and labels.get("com.docker.compose.service")==SERVICE,
        "container does not belong to exact isolated CI project/service",
    )
    config=info["Config"]
    host=info["HostConfig"]
    _check(config.get("User")=="10001:10001",
           "kernel runtime not actual nonroot process identity")
    _check(config.get("Entrypoint")==_EXPECTED_ENTRY,
           "synthetic original signed WIT test entrypoint changed")
    _check(host.get("Init") is True,"physical Docker process PID1 init absent")
    _check(host.get("Privileged") is False,"physical container privileged")
    _check(host.get("ReadonlyRootfs") is True,"kernel rootfs became writable")
    _check(host.get("NetworkMode")=="none","kernel network not actually denied")
    _check(host.get("CgroupnsMode")=="private","physical cgroup namespace shared with host")
    _check(host.get("PidsLimit")==PIDS,"physical cgroup PID limit missing")
    _check(host.get("Memory")==MEMORY,"physical cgroup memory bound missing")
    _check(host.get("NanoCpus")==CPU,"physical cgroup CPU budget missing")
    _check(host.get("CapDrop")==["ALL"],"physical capability drop missing")
    _check(any(str(x).lower().startswith("no-new-privileges")
               for x in (host.get("SecurityOpt") or [])),
           "physical no-new-privileges missing")
    _check(not (host.get("Binds") or host.get("Mounts")),
           "physical Core/Runner inherited host/volume data mount")
    _check(not (host.get("Devices") or []),"physical Core/Runner host device exposed")
    _check(not host.get("PublishAllPorts") and not host.get("PortBindings"),
           "physical Core/Runner host listener exposed")
    tmpfs=host.get("Tmpfs")
    _check(type(tmpfs) is dict and list(tmpfs)==[_TINY_TMP],
           "physical Core/Runner tmpfs must be exactly /tmp")
    flags=tmpfs[_TINY_TMP].replace(" ","").split(",")
    for value in ("rw","noexec","nosuid","nodev","uid=10001","gid=10001","mode=0700"):
        _check(value in flags,"physical Core/Runner IPC tmpfs is not private")
    _check(any(value in flags for value in ("size=67108864","size=64m")),
           "physical Core/Runner tmpfs exceeds reviewed capacity")
    env=config.get("Env") or []
    _check("POSTMASTER_V10_TEST_COMPOSE_STRICT_DENY=1" in env,
           "synthetic strict plugin cgroup admission cannot be skipped")
    _check("POSTMASTER_V10_TEST_SIGNED_RUNNER_LANDLOCK=1" in env,
           "synthetic signed Landlock plugin admission cannot be skipped")
    _check(not config.get("ExposedPorts"),"no exposed network ports")
    for key in ("SMTP_","MAIL_","DOCKER_HOST=","POSTMASTER_MASTER_KEY=",
                "POSTMASTER_ENCRYPTION_KEY="):
        _check(not any(str(x).startswith(key) for x in (config.get("Env") or [])),
               "synthetic Core inherited environment credentials")


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose-file",type=Path,required=True)
    parser.add_argument("--container-id",required=True)
    parser.add_argument("--project-name",required=True)
    args=parser.parse_args(argv)
    _check(_ID.fullmatch(args.container_id) is not None,
           "exact canonical ephemeral container identity required")
    _check(_PROJ.fullmatch(args.project_name) is not None,
           "exact ephemeral Compose project identity required")
    source=args.compose_file.resolve(strict=True)
    root=source.parent.parent.parent
    _check(source==root/".github/ci/v10-signed-runner-kernel.compose.yml",
           "only reviewed synthetic Compose path may be inspected")
    config=_json_doc([
        "docker","compose","-f",str(source),
        "--project-name",args.project_name,"config","--format","json",
    ])
    _one_compose_service(config,repo_root=root)
    info=_json_doc(["docker","inspect",args.container_id])
    _check(type(info) is list and len(info)==1,
           "ambiguous Docker Compose container inspection")
    _physical_container(info[0],project=args.project_name)
    print(json.dumps({
        "ok":True,"compose_service_count":1,
        "actual_docker_hostconfig_verified":True,
        "original_core_init":True,"network_none":True,
        "read_only_rootfs":True,"all_caps_dropped":True,
        "nonroot_uid":10001,"pids_max":PIDS,
        "memory_max_bytes":MEMORY,"cpu_nanos":CPU,
        "external_host_data_mounts":0,
        "development_only":True,"portainer_live_test":False,
        "untrusted_external_zip_enabled":False,
        "production_ready":False,
    },sort_keys=True))
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (ComposeKernelDenied,ValueError,KeyError,TypeError,OSError) as exc:
        # Never include arbitrary private Docker mount/source descriptions.
        raise SystemExit("v10 synthetic Docker Compose kernel admission denied: "+str(exc))

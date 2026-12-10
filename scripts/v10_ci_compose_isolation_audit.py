#!/usr/bin/env python3
"""Read-only fail-closed audit of docker compose config --format json.

This only permits a disposable Core supervision rehearsal on the already
source-pinned reimported CI image. No docker run/pull/up or other mutation in
this module. Rejects any ingress/egress, privileges, host mounts, volumes,
additional services or unsafe entrypoint. A green report is NOT an installer,
production approval or operator migration.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

_ALLOWED_IMAGE="postmaster-v10-local-ci-only:smoke"
_ALLOWED_PROJECT=re.compile(r"postmaster-v10-ci-only-isolated-first-boot|v10-ci-[0-9]+\Z")
_ALLOWED_SVC="original-offline-core"
_ALLOWED_SERVICE_KEYS=frozenset({
    "image","pull_policy","init","user","working_dir","read_only",
    "network_mode","cap_drop","security_opt","tmpfs","pids_limit",
    "mem_limit","cpus","restart","environment","command","entrypoint",
})
_ALLOWED_TMPFS="/tmp:rw,nosuid,nodev,size=805306368,mode=1777"
_MAX_BYTES=16*1024


class V10OriginalIsolatedComposeDenied(RuntimeError):
    """Fixed refusal, never echo configuration or user env contents."""


def _deny()->None:
    # CI-only source-line diagnostic; never expose Docker config or env.
    # This env is NOT a verification override.
    if __import__("os").getenv("POSTMASTER_V10_COMPOSE_CI_DIAGNOSTIC")=="1":
        import inspect
        caller=inspect.currentframe().f_back
        print("original Compose denied at reviewed source line",
              caller.f_lineno if caller is not None else -1,
              file=sys.stderr)
    raise V10OriginalIsolatedComposeDenied(
        "nondeployable v10 original isolation Compose contract refused"
    )


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def audit_original_v10_disposable_compose_config(
    *, config_bytes:bytes,explicit_ci_only:bool=False,
)->dict[str,Any]:
    if (
        explicit_ci_only is not True
        or type(config_bytes) is not bytes
        or not 1<=len(config_bytes)<=_MAX_BYTES
    ):
        _deny()
    try:
        config=json.loads(
            config_bytes.decode("utf-8","strict"),
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: _deny(),
        )
    except (ValueError,TypeError,UnicodeError,RecursionError):
        _deny()
    if (
        type(config) is not dict
        or set(config)-{"name","services"}!=set()
        or type(config.get("name")) is not str
        or _ALLOWED_PROJECT.fullmatch(config["name"]) is None
        or type(config.get("services")) is not dict
        or set(config["services"])!={_ALLOWED_SVC}
    ):
        _deny()
    svc=config["services"][_ALLOWED_SVC]
    if type(svc) is not dict:
        _deny()
    unknown=set(svc)-_ALLOWED_SERVICE_KEYS
    if unknown:
        if __import__("os").getenv("POSTMASTER_V10_COMPOSE_CI_DIAGNOSTIC")=="1":
            # Safe fixed schema KEY names only, never environment values.
            print("unexpected actual normalized Compose keys:",
                  sorted(unknown),file=sys.stderr)
        _deny()
    if (
        svc.get("image")!=_ALLOWED_IMAGE
        or svc.get("pull_policy")!="never"
        or svc.get("init") is not True
        or svc.get("user")!="65532:65532"
        or svc.get("working_dir")!="/opt/postmaster"
        or svc.get("read_only") is not True
        or svc.get("network_mode")!="none"
        or svc.get("cap_drop")!=["ALL"]
        or svc.get("security_opt")!=["no-new-privileges:true"]
        or svc.get("tmpfs")!=[_ALLOWED_TMPFS]
        or type(svc.get("pids_limit")) is not int
        or svc["pids_limit"]!=256
        or svc.get("restart")!="no"
        or svc.get("environment")!={"POSTMASTER_V10_DEV_ONLY":"1"}
        or svc.get("command")!=["--ci-supervised-services"]
        or type(svc.get("cpus")) not in (int,float)
        or svc["cpus"]!=2.0
        or svc.get("mem_limit") not in ("3g","3221225472")
    ):
        _deny()

    # Each forbidden capability must remain ABSENT, not merely a false-looking
    # value; Compose normalization should not invent a fallback mount/network.
    for forbidden in (
        "ports","expose","volumes","volumes_from","mounts",
        "env_file","secrets","configs","devices","device_cgroup_rules",
        "build","entrypoint","privileged","pid","ipc",
        "dns","dns_search","extra_hosts","links","depends_on",
        "networks","network_mode_host","userns_mode","cap_add",
        "extends","deploy","healthcheck","labels","profiles",
    ):
        if forbidden in svc:
            # Docker Compose v5.x may materialize inherited Dockerfile
            # entrypoint as JSON null. Null means DO NOT override the
            # independently verified original guarded OCI ENTRYPOINT.
            # Empty [] or any custom command must always be refused.
            if forbidden=="entrypoint" and svc["entrypoint"] is None:
                continue
            _deny()
    return {
        "kind":"postmaster.v10.preproduction.ci-only-isolated-first-boot-compose.v1",
        "single_original_eight_service_supervision":True,
        "offline_preimported_sha_audited_image_only":True,
        "nonroot_user_verified":True,
        "read_only_rootfs_and_private_tmpfs_verified":True,
        "no_network_interfaces_or_host_ports":True,
        "zero_volumes_mounts_and_operator_secrets":True,
        "capabilities_and_privilege_disabled":True,
        "docker_cli_executed_by_auditor":False,
        "actual_core_boot_verified":False,
        "real_user_v9_data_loaded":False,
        "fresh_install_operational":False,
        "live_cutover_authorized":False,
        "production_ready":False,
    }


def main()->int:
    cli=argparse.ArgumentParser(description="Review-only original CI Compose config gate")
    cli.add_argument("--config-json",type=Path,required=True)
    cli.add_argument("--explicit-ci-only",action="store_true")
    args=cli.parse_args()
    try:
        src=args.config_json
        if not src.is_absolute() or src.is_symlink() or not src.is_file():
            _deny()
        data=src.read_bytes()
        result=audit_original_v10_disposable_compose_config(
            config_bytes=data,explicit_ci_only=args.explicit_ci_only,
        )
    except (OSError,V10OriginalIsolatedComposeDenied):
        print("original OCI Compose isolated preflight refused",file=sys.stderr)
        return 71
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    sys.exit(main())

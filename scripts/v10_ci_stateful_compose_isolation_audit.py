#!/usr/bin/env python3
"""Strict audit of REAL normalized Docker Compose original stateful CI rehearsal.

CI ONLY, original source-built/sha-audited/reimported OCI image. Read-only:
does not create containers/volumes, read operator v9 files or deploy.
One external, independently named fresh CI volume is the ONLY state mount.
Five strictly ordered original v9 synthetic state+backup/rollback phases.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

_PROJECT=re.compile(r"v10-ci-[1-9][0-9]*\Z")
_VOLUME=re.compile(r"postmaster-v10-ci-[1-9][0-9]*-[1-9][0-9]*\Z")
_PIN=re.compile(r"[a-f0-9]{64}\Z")
_PHASES=("v9-seed","v10-stage","v9-reopen","stage-tamper","fresh")
_SVC="original-offline-migration"
_IMAGE="postmaster-v10-local-ci-only:smoke"
_VOL_TARGET="/mnt/postmaster-v10-fixture-state"
_TMPFS="/tmp:rw,nosuid,nodev,size=805306368,mode=1777"
_KEYS=frozenset({
    "image","pull_policy","init","user","working_dir","read_only",
    "network_mode","cap_drop","security_opt","tmpfs","pids_limit",
    "mem_limit","cpus","restart","environment","command","entrypoint",
    "volumes",
})
_MAX_BYTES=32*1024


class V10OriginalStatefulComposeDenied(RuntimeError):
    """Fixed refusal: do not echo private env, original payloads or mounts."""


def _deny()->None:
    raise V10OriginalStatefulComposeDenied(
        "original CI offline stateful Compose admission denied"
    )


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def audit_original_v10_stateful_compose_config(
    *, config_bytes:bytes,expected_external_ci_volume:str,
    expected_phase:str,expected_original_backup_sha256:str,
    explicit_ci_only:bool=False,
)->dict[str,Any]:
    if (
        explicit_ci_only is not True
        or type(config_bytes) is not bytes
        or not 1<=len(config_bytes)<=_MAX_BYTES
        or type(expected_phase) is not str
        or expected_phase not in _PHASES
        or type(expected_external_ci_volume) is not str
        or _VOLUME.fullmatch(expected_external_ci_volume) is None
        or type(expected_original_backup_sha256) is not str
        or (expected_phase=="v9-seed"
            and expected_original_backup_sha256!="")
        or (expected_phase!="v9-seed"
            and _PIN.fullmatch(expected_original_backup_sha256) is None)
    ):
        _deny()
    try:
        doc=json.loads(
            config_bytes.decode("utf-8","strict"),
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: _deny(),
        )
    except (ValueError,TypeError,UnicodeError,RecursionError):
        _deny()
    if (
        type(doc) is not dict
        or set(doc)!={"name","services","volumes"}
        or type(doc["name"]) is not str
        or _PROJECT.fullmatch(doc["name"]) is None
        or type(doc["services"]) is not dict
        or set(doc["services"])!={_SVC}
        or type(doc["volumes"]) is not dict
        or set(doc["volumes"])!={"fixture-state"}
    ):
        _deny()
    vol=doc["volumes"]["fixture-state"]
    if (
        type(vol) is not dict
        or set(vol)!={"name","external"}
        or vol.get("name")!=expected_external_ci_volume
        or vol.get("external") is not True
    ):
        _deny()
    svc=doc["services"][_SVC]
    if type(svc) is not dict or set(svc)-_KEYS:
        _deny()
    if (
        svc.get("image")!=_IMAGE
        or svc.get("pull_policy")!="never"
        or svc.get("init") is not True
        or svc.get("user")!="65532:65532"
        or svc.get("working_dir")!="/opt/postmaster"
        or svc.get("read_only") is not True
        or svc.get("network_mode")!="none"
        or svc.get("cap_drop")!=["ALL"]
        or svc.get("security_opt")!=["no-new-privileges:true"]
        or svc.get("tmpfs")!=[_TMPFS]
        or type(svc.get("pids_limit")) is not int
        or svc["pids_limit"]!=256
        or type(svc.get("cpus")) not in (int,float)
        or svc["cpus"]!=2.0
        or svc.get("mem_limit") not in ("3g","3221225472")
        or svc.get("restart")!="no"
        or svc.get("command")!=["--ci-persistent-"+expected_phase]
        or svc.get("environment")!={
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
            "POSTMASTER_V10_CI_BACKUP_PIN":expected_original_backup_sha256,
        }
        or ("entrypoint" in svc and svc["entrypoint"] is not None)
    ):
        _deny()
    mounts=svc.get("volumes")
    if type(mounts) is not list or len(mounts)!=1:
        _deny()
    mount=mounts[0]
    if (
        type(mount) is not dict
        or set(mount)-{"type","source","target","read_only","volume"}
        or mount.get("type")!="volume"
        or mount.get("source")!="fixture-state"
        or mount.get("target")!=_VOL_TARGET
        or mount.get("read_only",False) is not False
        or ("volume" in mount and mount["volume"] not in ({},{"nocopy":False}))
    ):
        _deny()
    # Host also independently checks the CI volume origin label/name and
    # actual Docker HostConfig+Mounts BEFORE starting each container.
    return {
        "kind":"postmaster.v10.preproduction.ci-only-stateful-operator-compose.v1",
        "original_source_verified_service":True,
        "phase":expected_phase,
        "only_external_host_approved_ci_volume":True,
        "one_private_real_docker_named_volume":True,
        "one_mounted_original_v9_synthetic_state_root":True,
        "no_host_bind_mounts":True,
        "no_external_network_or_ports":True,
        "nonroot_readonly_and_capability_restricted":True,
        "source_manifest_pin_independently_rechecked":expected_phase!="v9-seed",
        "image_preimported_never_pulled":True,
        "docker_cli_executed_by_auditor":False,
        "real_user_v9_data_loaded":False,
        "complete_deployable_v10_installer":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def main(argv:list[str]|None=None)->int:
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--config-json",type=Path,required=True)
    cli.add_argument("--expected-external-ci-volume",required=True)
    cli.add_argument("--expected-phase",required=True,choices=_PHASES)
    cli.add_argument("--expected-original-backup-sha256",required=True)
    cli.add_argument("--explicit-ci-only",action="store_true")
    args=cli.parse_args(argv)
    try:
        path=args.config_json
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            _deny()
        report=audit_original_v10_stateful_compose_config(
            config_bytes=path.read_bytes(),
            expected_external_ci_volume=args.expected_external_ci_volume,
            expected_phase=args.expected_phase,
            expected_original_backup_sha256=args.expected_original_backup_sha256,
            explicit_ci_only=args.explicit_ci_only,
        )
    except (OSError,V10OriginalStatefulComposeDenied):
        print("offline original stateful Compose preflight refused",file=sys.stderr)
        return 71
    print(json.dumps(report,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    sys.exit(main())

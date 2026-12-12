"""Read-only, fail-closed Postmaster v9 Compose volume identity preview.

A Docker named volume called 'mcp_data' in YAML may physically be
<project>_mcp_data. Nothing in this audit guesses the name or creates a
replacement volume. The host must supply exact explicit names and metadata
obtained independently from docker volume inspect; labels and paths are
validated against the single operator-specified Compose project.

This does not contact Docker, read files inside volumes, copy databases,
quiesce v9 writers, start a process, install v10 or authorize cutover.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

_NAMES=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_LEGACY=("mcp_data","mcp_code","mcp_venv")
_TARGET=("v10_data","plugin_private")


class V10LegacyVolumeMapDenied(RuntimeError):
    """Fixed refusal; no project names or filesystem paths are printed."""


def _deny() -> None:
    raise V10LegacyVolumeMapDenied(
        "v10 original Compose volume identity preview denied; no migration authority"
    )


def _names(value:object,keys:tuple[str,...])->dict[str,str]:
    if (
        not isinstance(value,dict) or set(value)!=set(keys)
        or any(
            type(item) is not str or _NAMES.fullmatch(item) is None
            for item in value.values()
        )
        or len(set(value.values()))!=len(keys)
    ):
        _deny()
    return value


def audit_original_v9_compose_volume_mapping(
    *, project:str, original:dict[str,str], planned_new:dict[str,str],
    inspected:object,
)->dict[str,Any]:
    """Strictly verify three original Docker local named volumes (metadata).

    It cannot prove the host has stopped all writers, a v9/Portainer
    stack will not restart, or the new destination volumes do not exist.
    """
    if (
        os.name!="posix" or type(project) is not str
        or _NAMES.fullmatch(project) is None
    ):
        _deny()
    source=_names(original,_LEGACY)
    targets=_names(planned_new,_TARGET)
    if set(source.values()) & set(targets.values()):
        _deny()
    if not isinstance(inspected,list) or len(inspected)!=len(_LEGACY):
        _deny()
    by_name={}
    for record in inspected:
        if not isinstance(record,dict) or not isinstance(record.get("Name"),str):
            _deny()
        name=record["Name"]
        if name in by_name or name not in source.values():
            _deny()
        by_name[name]=record
    if set(by_name)!=set(source.values()):
        _deny()

    stable=[]
    physical=set()
    digest=hashlib.sha256(b"postmaster.v10.v9-compose-volume-map.v1\0")
    try:
        for role in _LEGACY:
            name=source[role]
            record=by_name[name]
            labels=record.get("Labels")
            options=record.get("Options")
            mount=record.get("Mountpoint")
            if (
                record.get("Driver")!="local"
                or record.get("Scope")!="local"
                or options not in (None,{})
                or not isinstance(labels,dict)
                or labels.get("com.docker.compose.project")!=project
                or labels.get("com.docker.compose.volume")!=role
                or type(mount) is not str or not mount.startswith("/")
            ):
                _deny()
            path=Path(mount)
            info=path.lstat()
            # Exact Docker volume mount path, not a bind, renamed mount,
            # symlink or ambiguous prefix. Rootless Docker uses another
            # parent directory, so no hardcoded /var/lib/docker prefix.
            if (
                not stat.S_ISDIR(info.st_mode) or path.is_symlink()
                or path.name!="_data" or path.parent.name!=name
                or path.resolve(strict=True)!=path
            ):
                _deny()
            identity=(info.st_dev,info.st_ino)
            if identity in physical:
                _deny()
            physical.add(identity)
            digest.update(
                f"{role}:{name}:{info.st_dev}:{info.st_ino}\0".encode("ascii")
            )
            stable.append((path,info.st_dev,info.st_ino,info.st_mode,
                           info.st_mtime_ns,info.st_ctime_ns))
        for path,dev,ino,mode,mtime,ctime in stable:
            after=path.lstat()
            if (
                after.st_dev!=dev or after.st_ino!=ino
                or after.st_mode!=mode or after.st_mtime_ns!=mtime
                or after.st_ctime_ns!=ctime
            ):
                _deny()
    except (OSError,ValueError,TypeError,UnicodeError):
        _deny()
    return {
        "kind":"postmaster.v10.preproduction.original-v9-volume-identity.v1",
        "original_v9_compose_project_labels_verified":True,
        "distinct_original_data_code_and_venv_volumes":True,
        "legacy_docker_volume_count":len(_LEGACY),
        "planned_v10_and_plugin_volumes_name_disjoint":True,
        "exact_explicit_original_volume_names_required":True,
        "original_volume_metadata_digest_sha256":digest.hexdigest(),
        "source_bytes_or_encryption_keys_read":False,
        "new_v10_volume_nonexistence_proved":False,
        "all_v9_writers_stopped_proved":False,
        "v9_portainer_no_restart_fence_proved":False,
        "original_data_code_rollback_verified":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def main() -> int:
    import argparse
    parser=argparse.ArgumentParser(
        description="Read-only original v9 Docker Compose named-volume identity preview"
    )
    parser.add_argument("--inspect-json",required=True,type=Path)
    parser.add_argument("--project",required=True)
    for role in _LEGACY:
        parser.add_argument("--original-"+role.replace("_","-"),required=True)
    for role in _TARGET:
        parser.add_argument("--new-"+role.replace("_","-"),required=True)
    args=parser.parse_args()
    file=args.inspect_json
    try:
        if (
            not file.is_absolute() or file.is_symlink() or not file.is_file()
            or file.stat().st_size>64*1024 or file.stat().st_size==0
        ):
            _deny()
        with file.open("r",encoding="utf-8") as handle:
            records=json.load(handle)
        receipt=audit_original_v9_compose_volume_mapping(
            project=args.project,
            original={k:getattr(args,"original_"+k) for k in _LEGACY},
            planned_new={k:getattr(args,"new_"+k) for k in _TARGET},
            inspected=records,
        )
        print(json.dumps(receipt,sort_keys=True,separators=(",",":")))
        return 0
    except (OSError,ValueError,TypeError,UnicodeError):
        _deny()


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except V10LegacyVolumeMapDenied as exc:
        raise SystemExit(str(exc)) from None

"""Fail-closed Docker bind-alias inventory for synthetic v9 multi-writer handoff.

Only a disposable CI host with a known, newly staged fixture may use
the live docker CLI wrapper. This does not discover non-Docker host
writers, block privileged host processes or grant production cutover.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess

from v10_original_v9_source_hardlink_gate import (
    OriginalV9HardlinkSourceDenied, audit_original_single_link_trees,
)

class OriginalWriterInventoryDenied(RuntimeError):
    pass

_CID=re.compile(r"^[0-9a-f]{64}$")
_MAX_CONTAINERS=128
_MAX_OUTPUT=2*1024*1024


def _deny() -> None:
    raise OriginalWriterInventoryDenied(
        "synthetic original v9 host writer inventory admission denied"
    )


def _overlap(a: str,b: str) -> bool:
    # Docker's Source paths are host absolute paths; compare path
    # components, not string prefixes (/data is not /database).
    if not a.startswith("/") or not b.startswith("/"):
        _deny()
    # Canonicalize aliases: the Docker inspect Source string may be
    # a symlink outside the obvious DATA/CODE path. A lexical path
    # check alone would miss a writable bind via that alias.
    a=os.path.realpath(a)
    b=os.path.realpath(b)
    if not a.startswith("/") or not b.startswith("/"):
        _deny()
    return a==b or a.startswith(b.rstrip("/")+"/") or b.startswith(a.rstrip("/")+"/")


def audit_container_records(
    protected: tuple[str,...],
    records: list[dict],
    *,
    allowed_live: frozenset[str]=frozenset(),
) -> int:
    """Return inspected relevant count; deny any unrecognized RW alias.

    A stopped writable container is *not* automatically safe: its
    restart policy, external orchestrator or a separate host actor could
    start it without this reviewer observing a new identity. Require
    the host to remove ALL such source-bound containers before freeze.
    """
    if not 1<=len(protected)<=8 or len(records)>_MAX_CONTAINERS:
        _deny()
    for path in protected:
        if not isinstance(path,str) or not path.startswith("/") or path=="/":
            _deny()
    seen=set()
    relevant=set()
    for rec in records:
        if not isinstance(rec,dict) or set(rec)!={
            "id","running","restarting","restart","mounts",
        }:
            _deny()
        cid=rec["id"]
        if not isinstance(cid,str) or not _CID.fullmatch(cid) or cid in seen:
            _deny()
        seen.add(cid)
        if (
            type(rec["running"]) is not bool
            or type(rec["restarting"]) is not bool
            or not isinstance(rec["restart"],str)
            or not isinstance(rec["mounts"],list)
            or len(rec["mounts"])>64
        ):
            _deny()
        matches=False
        for mount in rec["mounts"]:
            if not isinstance(mount,dict):
                _deny()
            if not {"Type","Source","RW"}.issubset(mount):
                _deny()
            source=mount["Source"]
            if not isinstance(source,str) or not source.startswith("/"):
                # Volumes named by Docker may use a non-directory source.
                if mount["Type"]=="bind":
                    _deny()
                continue
            if type(mount["RW"]) is not bool:
                _deny()
            if not any(_overlap(source,path) for path in protected):
                continue
            # A bind or other Docker mount to an original source is
            # dangerous if RW. Unknown mount kinds cannot be ignored.
            if mount["RW"]:
                if mount["Type"]!="bind":
                    _deny()
                matches=True
        if not matches:
            continue
        relevant.add(cid)
        if (
            rec["restart"]!="no" or rec["restarting"]
            or not rec["running"] or cid not in allowed_live
        ):
            _deny()
    if relevant!=allowed_live:
        _deny()
    return len(relevant)


def _docker(*args: str,timeout: int=20) -> str:
    out=subprocess.run(
        ["docker",*args],check=True,capture_output=True,text=True,
        close_fds=True,timeout=timeout,
    ).stdout
    if len(out)>_MAX_OUTPUT:
        _deny()
    return out.strip()


def inspect_running_writer_mounts(
    protected: tuple[Path,...],
    *,
    allowed_live: frozenset[str]=frozenset(),
) -> int:
    """Read ALL Docker container IDs, not names or a preselected list."""
    if os.name!="posix" or os.geteuid()!=0 or not protected:
        _deny()
    # Validate the ORIGINAL supplied roots before canonicalizing paths.
    # Resolving first would erase evidence that a root itself was a
    # symlink. The two-pass metadata witness also catches hidden links
    # to original file inodes, irrespective of Docker mount names.
    try:
        audit_original_single_link_trees(protected)
    except (OriginalV9HardlinkSourceDenied, OSError, TypeError):
        _deny()
    source=tuple(str(p) for p in protected)
    raw=_docker("ps","-aq","--no-trunc")
    ids=raw.splitlines() if raw else []
    if len(ids)>_MAX_CONTAINERS or len(ids)!=len(set(ids)):
        _deny()
    records=[]
    for cid in ids:
        if not _CID.fullmatch(cid):
            _deny()
        # Go-template emits ONLY mount/restart/state data; no container
        # environment, token, command, secret, name or log contents.
        line=_docker(
            "inspect","--type","container","--format",
            "{{.Id}}|{{.State.Running}}|{{.State.Restarting}}|"
            "{{.HostConfig.RestartPolicy.Name}}|{{json .Mounts}}",cid,
        )
        parts=line.split("|")
        if len(parts)!=5 or parts[0]!=cid:
            _deny()
        try:
            mounts=json.loads(parts[4])
        except (ValueError,TypeError):
            _deny()
        if mounts is None:
            mounts=[]
        if parts[1] not in ("true","false") or parts[2] not in ("true","false"):
            _deny()
        records.append({
            "id":cid,
            "running":parts[1]=="true",
            "restarting":parts[2]=="true",
            "restart":parts[3],
            "mounts":mounts,
        })
    return audit_container_records(source,records,allowed_live=allowed_live)

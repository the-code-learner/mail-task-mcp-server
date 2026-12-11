"""Fail-closed Docker lifecycle evidence across disposable v9 source freeze.

GitHub Actions ephemeral host ONLY: event reconciliation catches a transient
container with writable original DATA/CODE bind that creates, starts and
is removed BETWEEN point-in-time Docker and procfs inventories without
writing original files (therefore without inotify source mutation).

This is retrospective Docker daemon evidence, NOT an authoritative
production stop/restart lock. Docker's finite event history can overflow;
real operator migration still requires stopping restart supervisors.
"""
from __future__ import annotations

from datetime import datetime,timezone
import json
import os
from pathlib import Path
import re
import subprocess
import time

from v10_original_v9_docker_writer_inventory import inspect_running_writer_mounts

_DENIED="v10 original synthetic docker lifecycle event admission denied"
_CID=re.compile(r"^[0-9a-f]{64}$")
_RUNID=re.compile(r"^[0-9]{1,18}$")
_MAX_EVENTS=48
_MAX_OUTPUT=32768


class DockerLifecycleDenied(RuntimeError):
    pass


def _deny() -> None:
    raise DockerLifecycleDenied(_DENIED)


def ro_name(run_id: str) -> str:
    if not isinstance(run_id,str) or not _RUNID.fullmatch(run_id):
        _deny()
    return f"postmaster-v10-original-nine-ro-oci-{run_id}"


def _stamp(timestamp_ns: int) -> str:
    if type(timestamp_ns) is not int or timestamp_ns<=0:
        _deny()
    # ISO-8601 with microseconds, accepted by Docker --since/--until.
    return datetime.fromtimestamp(
        timestamp_ns/1_000_000_000,timezone.utc,
    ).isoformat(timespec="microseconds").replace("+00:00","Z")


def audit_container_event_records(
    records: list[dict],*,expected_name:str,expected_image:str,
    started_ns:int,finished_ns:int,
)->str:
    """Require one exact create→start of the only allowed OCI B container.

    Unrelated short-lived container starts, trusted-name impostors, a
    restart, a second launch and missing history all deny. No access to
    Docker environment variables, secrets, logs or filesystem content.
    """
    if (
        not isinstance(records,list) or not 1<=len(records)<=_MAX_EVENTS
        or not isinstance(expected_name,str)
        or not expected_name.startswith("postmaster-v10-")
        or len(expected_name)>110
        or not isinstance(expected_image,str)
        or not expected_image.startswith("postmaster-v10-original-nine-cross-oci:")
        or len(expected_image)>145
        or type(started_ns) is not int
        or type(finished_ns) is not int
        or finished_ns<=started_ns
        or finished_ns-started_ns>180*1_000_000_000
    ):
        _deny()
    actions=[]
    identity=None
    for event in records:
        if not isinstance(event,dict):
            _deny()
        if event.get("Type")!="container" or event.get("Action") not in ("create","start","restart"):
            _deny()
        when=event.get("timeNano")
        if type(when) is not int or when<started_ns or when>finished_ns:
            _deny()
        actor=event.get("Actor")
        if not isinstance(actor,dict) or not isinstance(actor.get("Attributes"),dict):
            _deny()
        cid=actor.get("ID")
        attrs=actor["Attributes"]
        if not isinstance(cid,str) or not _CID.fullmatch(cid):
            _deny()
        if (
            attrs.get("name")!=expected_name
            or attrs.get("image")!=expected_image
            or event.get("id",cid)!=cid
        ):
            _deny()
        if identity is not None and cid!=identity:
            _deny()
        identity=cid
        actions.append(event["Action"])
    if actions!=["create","start"] or identity is None:
        _deny()
    return identity


def _docker(*args:str,timeout:int=25)->str:
    done=subprocess.run(
        ("docker",*args),stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        text=True,check=True,close_fds=True,timeout=timeout,
    )
    if len(done.stdout)>_MAX_OUTPUT:
        _deny()
    return done.stdout.strip()


def fetch_container_events(started_ns:int,finished_ns:int)->list[dict]:
    if (
        type(started_ns) is not int or type(finished_ns) is not int
        or finished_ns<=started_ns
        or finished_ns-started_ns>180*1_000_000_000
        or os.name!="posix" or os.geteuid()!=0
    ):
        _deny()
    output=_docker(
        "events","--since",_stamp(started_ns),
        "--until",_stamp(finished_ns),
        "--filter","type=container",
        "--filter","event=create",
        "--filter","event=start",
        "--filter","event=restart",
        "--format","{{json .}}",
        timeout=30,
    )
    lines=output.splitlines() if output else []
    if len(lines)>_MAX_EVENTS:
        _deny()
    result=[]
    for line in lines:
        if not line or len(line)>8192:
            _deny()
        try:
            event=json.loads(line)
        except (ValueError,TypeError):
            _deny()
        if not isinstance(event,dict):
            _deny()
        result.append(event)
    return result


def require_expected_single_ro_oci(
    started_ns:int,finished_ns:int,*,image:str,run_id:str,
)->str:
    records=fetch_container_events(started_ns,finished_ns)
    return audit_container_event_records(
        records,expected_name=ro_name(run_id),
        expected_image=image,started_ns=started_ns,finished_ns=finished_ns,
    )


def prove_transient_rw_docker_alias_denied(
    root:Path,workspace:str,image:str,*,run_id:str,
)->bool:
    """Live Docker proof: short-lived writable source mount leaves no FD.

    No source file is opened, read via SQLite or mutated; no SMTP/network
    service starts. Every created CID belongs to this single test run.
    """
    if (
        os.environ.get("GITHUB_ACTIONS")!="true"
        or not _RUNID.fullmatch(run_id)
        or not root.is_absolute() or not (root/"data").is_dir()
        or not (root/"code").is_dir()
    ):
        _deny()
    if inspect_running_writer_mounts((root/"data",root/"code"))!=0:
        _deny()
    name=f"postmaster-v10-ephemeral-rw-alias-{run_id}"
    started=time.time_ns()
    cid=""
    try:
        cid=_docker(
            "create","--pull=never","--restart=no",
            "--name",name,"--network=none","--read-only",
            "--user","65532:65532","--cap-drop=ALL",
            "--security-opt","no-new-privileges",
            "--pids-limit=32","--memory=256m","--cpus=1",
            "--mount",f"type=bind,source={workspace},target=/repo,readonly",
            "--mount",f"type=bind,source={root/'data'},target=/source-rw",
            image,"-c","print('synthetic-container-no-source-write')",
        )
        if not _CID.fullmatch(cid):
            _deny()
        if _docker("start",cid)!=cid:
            _deny()
        if _docker("wait",cid)!="0":
            _deny()
    finally:
        if _CID.fullmatch(cid):
            _docker("rm","--force",cid)
    finished=time.time_ns()
    # The point-in-time inventory sees no stopped/run source-bound CID.
    if inspect_running_writer_mounts((root/"data",root/"code"))!=0:
        _deny()
    actual=fetch_container_events(started,finished)
    if audit_container_event_records(
        actual,expected_name=name,expected_image=image,
        started_ns=started,finished_ns=finished,
    )!=cid:
        _deny()
    # Yet a freeze expecting ONLY the genuine RO verifier must DENY it.
    try:
        audit_container_event_records(
            actual,expected_name=ro_name(run_id),
            expected_image=image,started_ns=started,finished_ns=finished,
        )
    except DockerLifecycleDenied:
        return True
    _deny()

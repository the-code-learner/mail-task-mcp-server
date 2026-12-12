"""REAL Docker restart=always recurrence and then disarm on ephemeral v9 source.

This fixture exercises an actual supervisor restart across an UNKNOWN writable
source bind. It disarms ONLY the exact container created in this process, on
a GITHUB_ACTIONS ephemeral host and a trusted disposable nine-service
source. No generic operator shutdown tool, Docker socket in guest, SMTP
process or production migration authority is provided.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import time

from v10_original_v9_host_writer_pidfd_handoff import _source_host_root,_run,_pidfd_exited
from v10_original_v9_docker_writer_inventory import (
    inspect_running_writer_mounts,OriginalWriterInventoryDenied,
)
from v10_original_v9_multiwriter_host_handoff import _intruder,_clean
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest

_CID=re.compile(r"^[0-9a-f]{64}$")
_DENIED="v10 original synthetic docker restart-policy disarm admission denied"
_PHASE="preflight"  # only fixed public test phases, never IDs/paths/secrets


class V10SyntheticRestartDisarmDenied(RuntimeError):
    pass


def _deny() -> None:
    raise V10SyntheticRestartDisarmDenied(_DENIED)


def inspect_known_disposable(
    raw: str, *,owned_id:str,run_id:str,data:Path,workspace:str,
)->dict:
    """Parse only minified Docker state + mount descriptors; never env/logs."""
    if (
        not isinstance(raw,str) or len(raw)>16384
        or not isinstance(owned_id,str) or not _CID.fullmatch(owned_id)
        or not isinstance(run_id,str) or not run_id.isdecimal()
        or not 1<=len(run_id)<=18 or run_id.startswith("0")
        or not isinstance(data,Path) or not data.is_absolute()
        or not isinstance(workspace,str) or not workspace.startswith("/")
    ):
        _deny()
    parts=raw.strip().split("|")
    if len(parts)!=7:
        _deny()
    cid,name,policy,running,restarting,pid,mount_json=parts
    if (
        cid!=owned_id
        or name!="/postmaster-v10-unknown-alias-"+run_id
        or policy not in ("always","no")
        or running not in ("true","false")
        or restarting not in ("true","false")
        or not pid.isdecimal() or len(pid)>12
    ):
        _deny()
    number=int(pid)
    if (running=="true" and number<=1) or number>2147483647:
        _deny()
    if running=="false" and restarting=="false" and number!=0:
        _deny()
    try:
        mounts=json.loads(mount_json)
    except (ValueError,TypeError):
        _deny()
    if not isinstance(mounts,list) or len(mounts)!=2:
        _deny()
    got={}
    for mount in mounts:
        if (
            not isinstance(mount,dict)
            or mount.get("Type")!="bind"
            or type(mount.get("RW")) is not bool
            or not isinstance(mount.get("Source"),str)
            or not isinstance(mount.get("Destination"),str)
        ):
            _deny()
        dest=mount["Destination"]
        if dest in got:
            _deny()
        got[dest]=(mount["Source"],mount["RW"])
    if (
        got!={
            "/repo":(workspace,False),
            "/shadow-writable-v9":(str(data),True),
        }
    ):
        _deny()
    return {
        "id":cid,"restart":policy,"running":running=="true",
        "restarting":restarting=="true","pid":number,
    }


def _state(cid:str,*,run_id:str,data:Path,workspace:str)->dict:
    if not _CID.fullmatch(cid):
        _deny()
    # Restrict inspect to exact synthetic name + two known mount paths.
    raw=_run(
        "docker","inspect","--type","container","--format",
        "{{.Id}}|{{.Name}}|{{.HostConfig.RestartPolicy.Name}}|"
        "{{.State.Running}}|{{.State.Restarting}}|{{.State.Pid}}|"
        "{{json .Mounts}}",
        cid,timeout=15,
    )
    return inspect_known_disposable(
        raw,owned_id=cid,run_id=run_id,data=data,workspace=workspace,
    )


def _refuse_original_source(roots:tuple[Path,Path])->None:
    try:
        inspect_running_writer_mounts(roots)
    except OriginalWriterInventoryDenied:
        return
    _deny()


def _host()->None:
    global _PHASE
    # _source_host_root enforces GitHub ephemeral host, UID0 exclusively
    # here, run-id, preconstructed private nonroot DATA/CODE and zero
    # original credentials, user v9 mount points or provider interactions.
    root,workspace,image=_source_host_root()
    if os.environ.get("GITHUB_ACTIONS")!="true":
        _deny()
    run_id=os.environ.get("GITHUB_RUN_ID","")
    protected=(root/"data",root/"code")
    if (
        not run_id.isdecimal() or not (root/"data"/"analytics.db").is_file()
        or inspect_running_writer_mounts(protected)!=0
    ):
        _deny()
    _PHASE="before_initial_source_pin"
    frozen=(_entry_digest(protected[0]),_entry_digest(protected[1]))
    cid=""
    restarted=False
    try:
        _PHASE="create_original_rw_restart_always"
        cid=_intruder(root,workspace,image,restart="always")
        initial=_state(
            cid,run_id=run_id,data=protected[0],workspace=workspace,
        )
        if initial["restart"]!="always" or not initial["running"]:
            _deny()
        original_pid=initial["pid"]
        _refuse_original_source(protected)
        # Docker/Portainer can explicitly restart the same source-bound
        # CID, even after the previous Linux PID died. A Docker policy is
        # NOT proof of autonomous restarts on every CI daemon: both manual
        # docker kill and PIDFD process crash were observed NOT to trigger
        # restart=always on this ephemeral environment. Do not invent
        # autonomous restart evidence. Exercise a genuine *explicit*
        # Docker daemon restart with PIDFD evidence of the old task exit.
        _PHASE="observed_external_docker_restart"
        pidfd=os.pidfd_open(original_pid,0)
        try:
            if _pidfd_exited(pidfd):
                _deny()
            current=_state(
                cid,run_id=run_id,data=protected[0],workspace=workspace,
            )
            if (
                current["pid"]!=original_pid or current["restart"]!="always"
                or not current["running"]
            ):
                _deny()
            _run("docker","restart","--time=0",cid)
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                now=_state(
                    cid,run_id=run_id,data=protected[0],workspace=workspace,
                )
                if (
                    now["restart"]=="always" and now["running"]
                    and now["pid"]>1 and now["pid"]!=original_pid
                    and not now["restarting"] and _pidfd_exited(pidfd)
                ):
                    restarted=True
                    break
                time.sleep(.10)
            if not restarted:
                _deny()
        finally:
            os.close(pidfd)
        # The same CID reappeared with a NEW host PID and STILL owns
        # the source RW bind. No point-in-time "writer exited" check
        # may interpret SIGKILL as quiescence while restart=always.
        _refuse_original_source(protected)
        _PHASE="disable_owned_container_restart"
        if _run("docker","update","--restart=no",cid)!=cid:
            _deny()
        disarmed=_state(
            cid,run_id=run_id,data=protected[0],workspace=workspace,
        )
        if (
            disarmed["restart"]!="no" or not disarmed["running"]
            or disarmed["pid"]!=now["pid"]
        ):
            _deny()
        # Disabling the policy alone DOES NOT make a still-running RW
        # original source writer safe.
        _refuse_original_source(protected)
        _PHASE="intentional_final_stopped_container"
        if _run("docker","kill","--signal=KILL",cid)!=cid:
            _deny()
        if _run("docker","wait",cid)!="137":
            _deny()
        stopped=_state(
            cid,run_id=run_id,data=protected[0],workspace=workspace,
        )
        if (
            stopped["restart"]!="no"
            or stopped["running"] or stopped["restarting"]
            or stopped["pid"]!=0
        ):
            _deny()
        # Even stopped/no-restart source-bound containers remain a
        # future explicit-start surface; they MUST be removed before
        # calling the source frozen.
        _refuse_original_source(protected)
        # restart=no does NOT stop an external Docker/Portainer actor
        # from explicitly starting this source-bound container again.
        # This real reattachment is refused before final removal too.
        _PHASE="external_manual_start_even_after_policy_no"
        _run("docker","start",cid)
        revived=_state(
            cid,run_id=run_id,data=protected[0],workspace=workspace,
        )
        if (
            revived["restart"]!="no" or not revived["running"]
            or revived["pid"]<=1 or revived["pid"]==now["pid"]
        ):
            _deny()
        _refuse_original_source(protected)
        _PHASE="final_stop_after_untrusted_explicit_start"
        _run("docker","kill","--signal=KILL",cid)
        if _run("docker","wait",cid)!="137":
            _deny()
        stopped_again=_state(
            cid,run_id=run_id,data=protected[0],workspace=workspace,
        )
        if (
            stopped_again["restart"]!="no" or stopped_again["running"]
            or stopped_again["restarting"] or stopped_again["pid"]!=0
        ):
            _deny()
        _refuse_original_source(protected)
        _PHASE="remove_stopped_owned_container_mount"
        if _run("docker","rm",cid)!=cid:
            _deny()
        cid=""
        if inspect_running_writer_mounts(protected)!=0:
            _deny()
        if frozen!=(_entry_digest(protected[0]),_entry_digest(protected[1])):
            _deny()
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.original-docker-restart-disarm.v1",
            "actual_explicit_docker_restart_reattached_same_id_new_kernel_pid":True,
            "original_writable_source_mount_never_admitted_during_restart":True,
            "restart_policy_changed_to_no_before_final_stop":True,
            "live_writer_refused_even_after_restart_policy_disarmed":True,\n            "external_docker_start_after_no_restart_policy_still_denied":True,
            "stopped_source_bound_container_refused_until_removed":True,
            "disarmed_container_was_explicitly_restartable_until_removed":True,
            "source_data_code_physical_inodes_and_bytes_unchanged":True,
            "only_test_created_container_mutated":True,
            "real_operator_host_no_restart_fence":False,
            "production_ready":False,
            "smtp_started":False,
            "live_cutover_authorized":False,
        },sort_keys=True))
    finally:
        _clean(cid)
        # Unknown IDs, policies, containers or user volumes are NEVER
        # enumerated for "fixup"; inspect-only global inventory remains.


if __name__=="__main__":
    try:
        if sys.argv[1:]!=["host"]:
            _deny()
        _host()
    except Exception:
        # Only a fixed nonsecret diagnostic stage, never a Docker CID,
        # original source path, mount path or container environment.
        raise SystemExit(_DENIED+" at "+_PHASE) from None

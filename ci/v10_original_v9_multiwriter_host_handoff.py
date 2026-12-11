"""Two independent original-schema SQLite writers and unknown alias in real CI.

Strictly disposable, GitHub-hosted sandbox: no live user v9 stack, no
host shutdown/discovery of actual production processes, no SMTP/IMAP.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from v10_original_v9_host_writer_pidfd_handoff import (
    _source_host_root,_run,_inspect,_host_sqlite_fd_open,
    _pidfd_exited,_require_exited,
)
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_docker_writer_inventory import (
    OriginalWriterInventoryDenied,inspect_running_writer_mounts,
)

_DENIED="v10 original synthetic multi-writer handoff denied"


def _deny() -> None:
    raise RuntimeError(_DENIED)


def _require_refusal(protected: tuple[Path,...]) -> None:
    try:
        inspect_running_writer_mounts(protected)
    except OriginalWriterInventoryDenied:
        return
    _deny()


def _start_holder(
    root:Path,workspace:str,image:str,role:str,
) -> tuple[str,int]:
    if role not in ("analytics","scheduler"):
        _deny()
    data=root/"data"
    name=f"postmaster-v10-multi-{role}-{os.environ['GITHUB_RUN_ID']}"
    marker=(root/("synthetic-writer.ready" if role=="analytics"
                  else "synthetic-scheduler-writer.ready"))
    if marker.exists() or marker.is_symlink():
        _deny()
    cid=_run(
        "docker","run","--detach","--pull=never",f"--restart={restart}",
        "--name",name,"--network=none","--read-only",
        "--user","65532:65532","--cap-drop=ALL",
        "--security-opt","no-new-privileges",
        "--pids-limit=64","--memory=512m","--cpus=1",
        "--tmpfs","/tmp:rw,nosuid,nodev,size=67108864,mode=1777,uid=65532,gid=65532",
        "--mount",f"type=bind,source={workspace},target=/repo,readonly",
        "--mount",f"type=bind,source={data},target=/original-v9-data",
        "--mount",f"type=bind,source={root},target=/export",
        image,"/repo/ci/v10_original_v9_host_writer_pidfd_handoff.py",
        "hold" if role=="analytics" else "hold-scheduler",
    )
    if len(cid)!=64 or any(c not in "0123456789abcdef" for c in cid):
        _deny()
    deadline=time.monotonic()+15
    while time.monotonic()<deadline and not marker.exists():
        time.sleep(.04)
    if not marker.is_file() or marker.is_symlink() or (
        marker.read_text()!="synthetic-original-v9-sqlite-handle-open\n"
    ):
        _deny()
    pid,running,_exit=_inspect(cid)
    target=data/("analytics.db" if role=="analytics" else "scheduler.db")
    if pid<=1 or not running or not _host_sqlite_fd_open(pid,target):
        _deny()
    pidfd=os.pidfd_open(pid,0)
    if _pidfd_exited(pidfd):
        os.close(pidfd)
        _deny()
    return cid,pidfd


def _stop_holder(cid:str,pidfd:int) -> None:
    if _pidfd_exited(pidfd):
        _deny()
    _run("docker","kill","--signal=KILL",cid)
    if _run("docker","wait",cid)!="137":
        _deny()
    deadline=time.monotonic()+10
    while not _pidfd_exited(pidfd) and time.monotonic()<deadline:
        time.sleep(.04)
    _pid,live,exit_code=_inspect(cid)
    if live or exit_code!=137:
        _deny()
    _require_exited(pidfd,was_supervisor_observed_alive=True)
    # A stopped container with writable original mounts is still
    # a restartable attack surface; remove its mount metadata now.
    _run("docker","rm",cid)


def _intruder(root:Path,workspace:str,image:str,*,restart:str="no")->str:
    if restart not in ("no","always"):
        _deny()
    name=f"postmaster-v10-unknown-alias-{os.environ['GITHUB_RUN_ID']}"
    cid=_run(
        "docker","run","--detach","--pull=never","--restart=no",
        "--name",name,"--network=none","--read-only",
        "--user","65532:65532","--cap-drop=ALL",
        "--security-opt","no-new-privileges",
        "--pids-limit=32","--memory=256m","--cpus=1",
        "--mount",f"type=bind,source={workspace},target=/repo,readonly",
        "--mount",f"type=bind,source={root/'data'},target=/shadow-writable-v9",
        image,"-c","import time; time.sleep(120)",
    )
    if len(cid)!=64 or any(c not in "0123456789abcdef" for c in cid):
        _deny()
    pid,live,_exit=_inspect(cid)
    if pid<=1 or not live:
        _deny()
    return cid


def _clean(cid:str)->None:
    if cid and len(cid)==64 and all(x in "0123456789abcdef" for x in cid):
        subprocess.run(
            ["docker","rm","--force",cid],
            close_fds=True,timeout=20,check=False,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        )


def _host() -> None:
    root,workspace,image=_source_host_root()
    if not (root/"data"/"scheduler.db").is_file():
        _deny()
    data,code=root/"data",root/"code"
    protected=(data,code)
    if inspect_running_writer_mounts(protected)!=0:
        _deny()
    opened=[]
    invader=""
    try:
        first=_start_holder(root,workspace,image,"analytics")
        opened.append(first)
        inspect_running_writer_mounts(
            protected,allowed_live=frozenset((first[0],)),
        )
        _require_refusal(protected)
        second=_start_holder(root,workspace,image,"scheduler")
        opened.append(second)
        if inspect_running_writer_mounts(
            protected,allowed_live=frozenset((first[0],second[0])),
        )!=2:
            _deny()
        # Multiple genuine SQLite FD owners are alive; no one-writer
        # shortcut or guessed stale-worker timeout can admit this.
        _require_refusal(protected)
        for cid,fd in opened:
            if _pidfd_exited(fd):
                _deny()
        _stop_holder(*first)
        # One original scheduled-mail DB writer is still running.
        inspect_running_writer_mounts(
            protected,allowed_live=frozenset((second[0],)),
        )
        _require_refusal(protected)
        _stop_holder(*second)
        if inspect_running_writer_mounts(protected)!=0:
            _deny()
        # Immutable source pin begins only after BOTH writer pidfds
        # have exited and all Docker RW bind owners were removed.
        frozen=(_entry_digest(data),_entry_digest(code))
        invader=_intruder(root,workspace,image)
        # A previously unknown container binds the frozen original
        # data writable but does not open SQLite; still fail closed.
        _require_refusal(protected)
        _clean(invader)
        invader=""
        if inspect_running_writer_mounts(protected)!=0:
            _deny()
        # Even if the operator mistakenly trust-listed this exact
        # container identity, an always-restart Docker policy can
        # reactivate the source bind after it appears stopped.
        invader=_intruder(root,workspace,image,restart="always")
        try:
            inspect_running_writer_mounts(
                protected,allowed_live=frozenset((invader,)),
            )
        except OriginalWriterInventoryDenied:
            pass
        else:
            _deny()
        _clean(invader)
        invader=""
        if inspect_running_writer_mounts(protected)!=0:
            _deny()
        if frozen!=(_entry_digest(data),_entry_digest(code)):
            _deny()
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.original-v9-multiwriter-host.v1",
            "source_original_schema_sqlite_writers":2,
            "both_original_writers_kernel_pidfd_verified":True,
            "all_writers_must_stop_before_admission":True,
            "one_remaining_writer_denied_after_first_sigkill":True,
            "unknown_third_writable_alias_denied":True,
            "real_restart_always_writer_denied_even_if_identity_allowed":True,
            "no_docker_source_writable_mounts_after_cleanup":True,
            "post_quiescence_original_data_code_bytes_and_inodes_pinned":True,
            "original_mail_worker_sent":False,
            "operator_host_wide_proof":False,
            "production_ready":False,
        },sort_keys=True))
    finally:
        _clean(invader)
        for cid,fd in reversed(opened):
            _clean(cid)
            os.close(fd)
        # Remove ONLY the two known synthetic readiness files outside
        # DATA/CODE so the existing single-writer CI can run afterward.
        for marker in ("synthetic-writer.ready","synthetic-scheduler-writer.ready"):
            target=root/marker
            if target.is_symlink():
                _deny()
            if target.exists():
                info=target.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=65532:
                    _deny()
                target.unlink()


if __name__=="__main__":
    try:
        if sys.argv[1:]!=["host"]:
            _deny()
        _host()
    except Exception:
        raise SystemExit(_DENIED) from None

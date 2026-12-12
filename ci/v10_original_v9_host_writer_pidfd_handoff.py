"""Disposable original-v9 host writer lifecycle proof before v10 RO OCI handoff.

This is NOT a production supervisor or an installer. Runs only on an
ephemeral GitHub Actions runner with a newly constructed synthetic fixture.
The host owns Docker and pidfd. The guest has neither a Docker socket nor
host credentials. It cannot authorize live v9 migration or mail delivery.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import select
import socket
import sqlite3
import stat
import subprocess
import sys
import time

from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_sqlite_prequiescence_forensics import (
    synthetic_original_sqlite_witness,original_sqlite_witness_delta,
)

_DENIED="v10 original synthetic host writer quiescence admission denied"
_SOURCE=Path("/original-v9-data")


def _deny() -> None:
    raise RuntimeError(_DENIED)


def _pidfd_exited(pidfd: int) -> bool:
    """Only actual Linux pidfd, never a PID alone or a generic readable FD."""
    if not hasattr(os,"pidfd_open") or not hasattr(select,"poll"):
        _deny()
    try:
        if os.readlink(f"/proc/self/fd/{pidfd}")!="anon_inode:[pidfd]":
            _deny()
        poll=select.poll()
        poll.register(pidfd,select.POLLIN|select.POLLHUP|select.POLLERR)
        events=poll.poll(0)
        if not events:
            return False
        return all(
            fd==pidfd and (mask & select.POLLIN)
            and not (mask & (select.POLLERR|select.POLLNVAL))
            for fd,mask in events
        )
    except (OSError,ValueError):
        _deny()


def _require_exited(pidfd: int, *, was_supervisor_observed_alive: bool) -> None:
    if not was_supervisor_observed_alive or not _pidfd_exited(pidfd):
        _deny()


def _run(*argv: str, timeout: int=35) -> str:
    completed=subprocess.run(
        argv,check=True,close_fds=True,timeout=timeout,
        capture_output=True,text=True,
    )
    return completed.stdout.strip()


def _guest_hold(database_name: str="analytics.db") -> None:
    """Real read-write SQLite descriptor, but no UPDATE or SMTP."""
    if database_name not in ("analytics.db","scheduler.db"):
        _deny()
    if (
        os.name!="posix" or os.geteuid()!=65532 or os.getegid()!=65532
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or {name for _,name in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or not _SOURCE.is_dir() or _SOURCE.is_symlink()
        or os.statvfs(_SOURCE).f_flag & os.ST_RDONLY
    ):
        _deny()
    original=_SOURCE/database_name
    info=original.lstat()
    if (
        not stat.S_ISREG(info.st_mode) or info.st_uid!=65532
        or info.st_nlink!=1 or (stat.S_IMODE(info.st_mode) & 0o022)
    ):
        _deny()
    connection=sqlite3.connect(
        f"file:{original}?mode=rw",uri=True,timeout=1,
        isolation_level=None,
    )
    # The source file is open with read/write SQLite authority.
    # This proves the host cannot assume quiescence just because
    # another container can bind-mount the same source as read-only.
    connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    marker_name=("synthetic-writer.ready" if database_name=="analytics.db"
                 else "synthetic-scheduler-writer.ready")
    ready=Path("/export")/marker_name
    fd=os.open(ready,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as stream:
        stream.write("synthetic-original-v9-sqlite-handle-open\n")
        stream.flush()
        os.fsync(stream.fileno())
    while True:
        time.sleep(3600)


def _source_host_root() -> tuple[Path,str,str]:
    if (
        os.name!="posix" or os.geteuid()!=0 or not hasattr(os,"pidfd_open")
        or os.environ.get("GITHUB_ACTIONS")!="true"
        or not os.environ.get("GITHUB_RUN_ID","").isdigit()
    ):
        _deny()
    run_id=os.environ["GITHUB_RUN_ID"]
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    root=Path(os.environ["ORIGINAL_ROOT"])
    workspace=Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    if (
        not root.is_absolute() or root.is_symlink()
        or root.parent.resolve(strict=True)!=temp
        or not root.name.startswith("postmaster-v10-original-nine-ro-")
        or not root.is_dir() or workspace.is_symlink()
        or not (workspace/"ci"/"v10_original_v9_host_writer_pidfd_handoff.py").is_file()
    ):
        _deny()
    identity=root.stat()
    if (
        identity.st_uid!=65532 or stat.S_IMODE(identity.st_mode)!=0o700
        or not (root/"data"/"analytics.db").is_file()
        or len(tuple((root/"data").rglob("*.db")))<1
        or (root/"synthetic-writer.ready").exists()
    ):
        _deny()
    image=f"postmaster-v10-original-nine-cross-oci:{run_id}"
    return root,str(workspace),image


def _inspect(cid: str) -> tuple[int,bool,int]:
    values=_run(
        "docker","inspect","--format",
        "{{.State.Pid}} {{.State.Running}} {{.State.ExitCode}}",cid,
    ).split()
    if len(values)!=3 or values[1] not in ("true","false"):
        _deny()
    return int(values[0]),values[1]=="true",int(values[2])


def _host_sqlite_fd_open(pid: int, expected: Path) -> bool:
    """Kernel dev/inode comparison, not process name, command or PID text."""
    target=expected.stat()
    if os.stat(f"/proc/{pid}").st_uid!=65532:
        _deny()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            opened=fd.stat()
        except FileNotFoundError:
            continue
        if opened.st_dev==target.st_dev and opened.st_ino==target.st_ino:
            return True
    return False


def _host_proof() -> None:
    print("synthetic-host-stage=preflight",file=sys.stderr,flush=True)
    root,workspace,image=_source_host_root()
    print("synthetic-host-stage=trusted-fixture",file=sys.stderr,flush=True)
    data=root/"data"
    code=root/"code"
    # This is only diagnostic observation: while the real synthetic
    # original writer remains allowed to run, SQLite may update WAL/SHM
    # or the database. Do NOT pin the immutable migration baseline yet.
    pre_writer_source=(_entry_digest(data),_entry_digest(code))
    pre_writer_sqlite=synthetic_original_sqlite_witness(data)
    print("synthetic-host-stage=pre-writer-diagnostic",file=sys.stderr,flush=True)
    name=f"postmaster-v10-synthetic-sqlite-holder-{os.environ['GITHUB_RUN_ID']}"
    cid=""
    pidfd=-1
    try:
        cid=_run(
            "docker","run","--detach","--pull=never",
            "--name",name,"--network=none","--read-only",
            "--user","65532:65532","--cap-drop=ALL",
            "--security-opt","no-new-privileges",
            "--pids-limit=64","--memory=512m","--cpus=1",
            "--tmpfs","/tmp:rw,nosuid,nodev,size=67108864,mode=1777,uid=65532,gid=65532",
            "--mount",f"type=bind,source={workspace},target=/repo,readonly",
            # This intentionally simulates an original host writer still
            # holding a writable view, NEVER a production/user source.
            "--mount",f"type=bind,source={data},target=/original-v9-data",
            "--mount",f"type=bind,source={root},target=/export",
            image,"/repo/ci/v10_original_v9_host_writer_pidfd_handoff.py","hold",
        )
        print("synthetic-host-stage=container-created",file=sys.stderr,flush=True)
        if len(cid)!=64 or any(ch not in "0123456789abcdef" for ch in cid):
            _deny()
        deadline=time.monotonic()+15
        marker=root/"synthetic-writer.ready"
        while time.monotonic()<deadline and not marker.exists():
            time.sleep(.05)
        if not marker.is_file() or marker.read_text()!="synthetic-original-v9-sqlite-handle-open\n":
            # No path, DB contents or tokens; only this newly-created
            # synthetic container's life-state and bounded stderr.
            _pid,is_running,exit_code=_inspect(cid)
            print(json.dumps({
                "synthetic_holder_ready":False,
                "synthetic_holder_running":is_running,
                "synthetic_holder_exit_code":exit_code,
            },sort_keys=True),file=sys.stderr)
            diagnostic=_run("docker","logs","--tail","8",cid)
            if diagnostic:
                print(diagnostic[:350],file=sys.stderr)
            _deny()
        print("synthetic-host-stage=guest-ready",file=sys.stderr,flush=True)
        pid,running,_exit_code=_inspect(cid)
        if pid<=1 or not running or not _host_sqlite_fd_open(pid,data/"analytics.db"):
            _deny()
        print("synthetic-host-stage=sqlite-fd-matched",file=sys.stderr,flush=True)
        pidfd=os.pidfd_open(pid,0)
        if _pidfd_exited(pidfd):
            _deny()
        print("synthetic-host-stage=live-pidfd-attested",file=sys.stderr,flush=True)
        refused=False
        try:
            _require_exited(pidfd,was_supervisor_observed_alive=True)
        except RuntimeError as exc:
            refused=str(exc)==_DENIED
        if not refused:
            _deny()
        print("synthetic-host-stage=live-writer-denied",file=sys.stderr,flush=True)
        # A separate host controller kills precisely the new synthetic
        # CID, never a production stack or another Docker container.
        _run("docker","kill","--signal=KILL",cid)
        result=_run("docker","wait",cid)
        if result!="137":
            _deny()
        print("synthetic-host-stage=container-sigkill-exit137",file=sys.stderr,flush=True)
        deadline=time.monotonic()+10
        while not _pidfd_exited(pidfd) and time.monotonic()<deadline:
            time.sleep(.05)
        _pid,running,exit_code=_inspect(cid)
        if running or exit_code!=137:
            _deny()
        _require_exited(pidfd,was_supervisor_observed_alive=True)
        print("synthetic-host-stage=pidfd-confirmed-exit",file=sys.stderr,flush=True)
        # The ORIGINAL source is only frozen AFTER the independent
        # writer has definitively exited. Its earlier SQLite activity
        # can legitimately alter raw pages and sidecars. Do not silently
        # weaken any *post-quiescence* physical/rollback verification.
        frozen=(_entry_digest(data),_entry_digest(code))
        pre_freeze_changed=pre_writer_source!=frozen
        post_writer_sqlite=synthetic_original_sqlite_witness(data)
        sqlite_forensics=original_sqlite_witness_delta(
            pre_writer_sqlite,post_writer_sqlite,
        )
        # The holder opens SQLite and executes SELECT only. A logical
        # row/content delta would be an independently observed hazard.
        if not sqlite_forensics["analytics_logically_equal"]:
            _deny()
        if frozen!=(_entry_digest(data),_entry_digest(code)):
            _deny()
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.original-v9-host-writer-pidfd.v1",
            "real_linux_pidfd_and_sqlite_rw_descriptor_verified":True,
            "original_writer_running_blocks_migration_admission":True,
            "real_independent_container_sigkill_exit_137_verified":True,
            "writer_may_modify_source_before_quiescence":True,
            "pre_quiescence_source_physical_change_observed":pre_freeze_changed,
            "pre_quiescence_sqlite_detached_forensics":sqlite_forensics,
            "post_writer_exit_source_data_and_code_pinned":True,
            "fresh_readonly_verifier_may_start_only_after_writer_exit":True,
            "production_ready":False,
            "live_migration_authorized":False,
            "original_smtp_worker_started":False,
        },sort_keys=True))
    finally:
        if pidfd>=0:
            os.close(pidfd)
        if cid:
            subprocess.run(
                ["docker","rm","--force",cid],check=False,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                close_fds=True,timeout=20,
            )
        # Explicitly retire ONLY the CI-owned original holder marker,
        # outside DATA/CODE, so the subsequent continuous source watcher
        # can safely re-admit the same original synthetic fixture.
        marker=root/"synthetic-writer.ready"
        if marker.is_symlink():
            _deny()
        if marker.exists():
            meta=marker.lstat()
            if (
                not stat.S_ISREG(meta.st_mode) or meta.st_uid!=65532
                or marker.read_text()!="synthetic-original-v9-sqlite-handle-open\n"
            ):
                _deny()
            marker.unlink()


def main() -> None:
    if len(sys.argv)!=2:
        _deny()
    if sys.argv[1]=="hold":
        _guest_hold()
    elif sys.argv[1]=="hold-scheduler":
        _guest_hold("scheduler.db")
    elif sys.argv[1]=="host":
        _host_proof()
    else:
        _deny()


if __name__=="__main__":
    try:
        main()
    except Exception:
        raise SystemExit(_DENIED) from None

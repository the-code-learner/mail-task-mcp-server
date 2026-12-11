"""Two native Linux original-SQLite writers and unknown inode-alias handoff.

Root-host supervision ONLY on disposable GitHub Actions runner. Unlike
Docker inventory, verifies ordinary host Python processes with genuine
source FDs. Still NOT a race-free production host lifecycle lock.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time

from v10_original_v9_host_writer_pidfd_handoff import (
    _source_host_root,_pidfd_exited,_require_exited,
)
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_docker_writer_inventory import inspect_running_writer_mounts
from v10_original_v9_native_host_procfs_admission import (
    OriginalNativeWriterDenied,native_original_writers,
    require_no_native_original_writers,
)

_DENIED="v10 original synthetic native host writer handoff denied"
_ROLES=("analytics","scheduler","alias")


def _deny()->None:
    raise RuntimeError(_DENIED)


def _marker(root:Path,role:str)->Path:
    if role not in _ROLES:
        _deny()
    return root/("synthetic-native-"+role+".ready")


def _guest_hold(role:str)->None:
    if (
        role not in _ROLES
        or os.name!="posix" or os.geteuid()!=0 or os.getegid()!=0
        or os.environ.get("GITHUB_ACTIONS")!="true"
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or os.environ.get("GITHUB_RUN_ID","").isdigit() is False
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()
    root=Path(os.environ["ORIGINAL_ROOT"])
    info=root.lstat()
    if (
        root.is_symlink() or not stat.S_ISDIR(info.st_mode)
        or info.st_uid!=65532 or stat.S_IMODE(info.st_mode)!=0o700
    ):
        _deny()
    data=root/"data"
    if not data.is_dir() or data.is_symlink():
        _deny()
    source=data/("scheduler.db" if role=="scheduler" else "analytics.db")
    connection=None
    raw_fd=-1
    try:
        if role=="alias":
            # The worker opens the *outside* symlink, never the canonical
            # protected source pathname. Same kernel inode must be found.
            target=root/"synthetic-native-alias-source"
            if not target.is_symlink() or target.resolve(strict=True)!=source:
                _deny()
            raw_fd=os.open(
                target,os.O_RDWR|os.O_CLOEXEC|os.O_NONBLOCK,
            )
        else:
            connection=sqlite3.connect(
                f"file:{source}?mode=rw",uri=True,timeout=1,
                isolation_level=None,
            )
            connection.execute(
                "SELECT name FROM sqlite_master LIMIT 1"
            ).fetchone()
        marker=_marker(root,role)
        fd=os.open(
            marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,
        )
        with os.fdopen(fd,"w") as stream:
            stream.write("synthetic-native-original-v9-handle-open\n")
            stream.flush()
            os.fsync(stream.fileno())
        while True:
            time.sleep(3600)
    finally:
        if connection is not None:
            connection.close()
        if raw_fd>=0:
            os.close(raw_fd)


def _root_host_source_fd_open(pid:int,expected:Path)->bool:
    """Root-only synthetic host writer is pinned by actual dev/inode."""
    if pid<=1 or os.stat(f"/proc/{pid}").st_uid!=0:
        _deny()
    target=expected.stat()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            actual=fd.stat()
        except FileNotFoundError:
            continue
        if actual.st_dev==target.st_dev and actual.st_ino==target.st_ino:
            return True
    return False


def _start(
    role:str,root:Path,workspace:str,
)->tuple[subprocess.Popen,int]:
    marker=_marker(root,role)
    if marker.exists() or marker.is_symlink():
        _deny()
    env={
        "PATH":"/usr/bin:/bin",
        "GITHUB_ACTIONS":"true",
        "GITHUB_RUN_ID":os.environ["GITHUB_RUN_ID"],
        "ORIGINAL_ROOT":str(root),
        "POSTMASTER_V10_DEV_ONLY":"1",
        "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
    }
    # Real privileged host writer: unlike nonroot Docker bind mounts,
    # root on the Actions host can access the synthetic source directly.
    # Never point this process at operator data or an installed v9 path.
    child=subprocess.Popen(
        [sys.executable,str(Path(workspace)/"ci"/
            "v10_original_v9_native_host_handoff.py"),"hold",role],
        env=env,stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        close_fds=True,start_new_session=True,
        user=0,group=0,cwd=workspace,
    )
    try:
        deadline=time.monotonic()+12
        while time.monotonic()<deadline and not marker.exists() and child.poll() is None:
            time.sleep(.04)
        if (
            child.poll() is not None
            or not marker.is_file() or marker.is_symlink()
            or marker.read_text()!="synthetic-native-original-v9-handle-open\n"
        ):
            print("synthetic-native-actor-not-ready="+role+
                  " exit_code="+str(child.poll()),file=sys.stderr,flush=True)
            _deny()
        source=root/"data"/("scheduler.db" if role=="scheduler" else "analytics.db")
        if not _root_host_source_fd_open(child.pid,source):
            _deny()
        fd=os.pidfd_open(child.pid,0)
        if _pidfd_exited(fd):
            os.close(fd)
            _deny()
        return child,fd
    except BaseException:
        # Never leak an untracked synthetic child if first-party
        # readiness, inode or pidfd attestation fails.
        if child.poll() is None:
            child.kill()
        child.wait(timeout=10)
        raise


def _stop(child:subprocess.Popen,pidfd:int)->None:
    if _pidfd_exited(pidfd) or not hasattr(signal,"pidfd_send_signal"):
        _deny()
    signal.pidfd_send_signal(pidfd,signal.SIGKILL)
    if child.wait(timeout=10)!=-signal.SIGKILL:
        _deny()
    deadline=time.monotonic()+5
    while not _pidfd_exited(pidfd) and time.monotonic()<deadline:
        time.sleep(.04)
    _require_exited(pidfd,was_supervisor_observed_alive=True)


def _require_native_denial(roots:tuple[Path,...])->None:
    try:
        require_no_native_original_writers(roots)
    except OriginalNativeWriterDenied:
        return
    _deny()


def _host()->None:
    print("synthetic-native-stage=host-start",file=sys.stderr,flush=True)
    root,workspace,_image=_source_host_root()
    print("synthetic-native-stage=fixture-verified",file=sys.stderr,flush=True)
    data,code=root/"data",root/"code"
    roots=(data,code)
    if inspect_running_writer_mounts(roots)!=0:
        _deny()
    print("synthetic-native-stage=docker-inventory-clear",file=sys.stderr,flush=True)
    require_no_native_original_writers(roots)
    print("synthetic-native-stage=procfs-inventory-clear",file=sys.stderr,flush=True)
    children:list[tuple[subprocess.Popen,int]]=[]
    alias=root/"synthetic-native-alias-source"
    try:
        first=_start("analytics",root,workspace)
        children.append(first)
        print("synthetic-native-stage=first-sqlite-fd-ready",file=sys.stderr,flush=True)
        second=_start("scheduler",root,workspace)
        children.append(second)
        print("synthetic-native-stage=second-sqlite-fd-ready",file=sys.stderr,flush=True)
        found=set(native_original_writers(roots))
        if not {first[0].pid,second[0].pid}.issubset(found):
            _deny()
        _require_native_denial(roots)
        # Docker has NO original RW source containers, despite two
        # actual host-side SQLite writer processes being alive.
        if inspect_running_writer_mounts(roots)!=0:
            _deny()
        _stop(*first)
        print("synthetic-native-stage=first-pidfd-exited",file=sys.stderr,flush=True)
        found=set(native_original_writers(roots))
        if first[0].pid in found or second[0].pid not in found:
            _deny()
        _require_native_denial(roots)
        _stop(*second)
        print("synthetic-native-stage=second-pidfd-exited",file=sys.stderr,flush=True)
        require_no_native_original_writers(roots)
        frozen=(_entry_digest(data),_entry_digest(code))
        if alias.exists() or alias.is_symlink():
            _deny()
        alias.symlink_to(data/"analytics.db")
        intruder=_start("alias",root,workspace)
        children.append(intruder)
        print("synthetic-native-stage=third-alias-fd-ready",file=sys.stderr,flush=True)
        found=set(native_original_writers(roots))
        if intruder[0].pid not in found:
            _deny()
        _require_native_denial(roots)
        _stop(*intruder)
        print("synthetic-native-stage=third-pidfd-exited",file=sys.stderr,flush=True)
        require_no_native_original_writers(roots)
        if inspect_running_writer_mounts(roots)!=0:
            _deny()
        if frozen!=(_entry_digest(data),_entry_digest(code)):
            _deny()
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.original-v9-native-host-procfs.v1",
            "original_native_sqlite_writer_processes":2,
            "privileged_host_writer_outside_docker_detected":True,
            "source_rw_fdinfo_and_shared_mapping_kernel_inspected":True,
            "docker_inventory_misses_native_host_sqlite_writers":True,
            "native_host_writer_live_denies_migration":True,
            "one_remaining_native_writer_still_denies_migration":True,
            "unexpected_symlink_inode_alias_writer_denies_migration":True,
            "trusted_pidfd_exits_before_original_source_freeze":True,
            "original_post_quiescence_data_code_physically_unchanged":True,
            "operator_host_wide_proof":False,
            "production_ready":False,
            "smtp_started":False,
        },sort_keys=True))
    finally:
        for child,pidfd in reversed(children):
            if child.poll() is None:
                child.kill()  # only this exact Popen-created CI child
            child.wait(timeout=10)
            os.close(pidfd)
        for role in _ROLES:
            marker=_marker(root,role)
            if marker.is_symlink():
                _deny()
            if marker.exists():
                info=marker.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=65532:
                    _deny()
                marker.unlink()
        if alias.is_symlink():
            if alias.resolve(strict=True)!=data/"analytics.db":
                _deny()
            alias.unlink()


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="hold":
            _guest_hold(sys.argv[2])
        elif sys.argv[1:]==["host"]:
            _host()
        else:
            _deny()
    except Exception:
        raise SystemExit(_DENIED) from None

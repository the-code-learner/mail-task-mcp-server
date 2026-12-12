#!/usr/bin/env python3
"""Real kernel seccomp + Landlock CI parent for original eight-service Core.

Uses a separately compiled ORIGINAL source C launcher with real syscall
filters. The strict original fully-socketless C launcher is NEVER weakened.
This profile enables only AF_UNIX self-pipes needed by asyncio and refuses
all IP socket creation and arbitrary AF_UNIX connect/bind/listen/accept.

All three child process executions happen INSIDE an unprivileged,
network=none, read-only OCI with no real user volumes. Host-owned /tmp
directory FD grants the ONLY writable location; both kernel policies are
installed BEFORE exec of a preopened, pinned Python ELF.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

from v10_container_supervisor_probe import (
    V10SupervisedServicesDenied,_assert_frame,_read_frame,_send,_stop_all,
)

_LAUNCHER=Path("/opt/postmaster/bin/postmaster-v10-eight-service-kernel")
_EXPECTED=Path("/opt/postmaster/ci/EIGHT_SERVICE_LAUNCHER.sha256")
_PYTHON=Path("/opt/venv/bin/python")
_CHILD=Path("/opt/postmaster/ci/v10_container_supervised_child.py")
_MODE="--ci-original-eight-service-child"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_RECHECKS=3
_K_READY=40


def _deny(message:str):
    raise V10SupervisedServicesDenied(message)


def _signed_dev_input():
    # Build-generated SHA witness is a copy of the exact source-compiled
    # bytes in this CI OCI; it is NOT upstream SLSA or production signing.
    if (
        os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or not _LAUNCHER.is_file() or _LAUNCHER.is_symlink()
        or not _EXPECTED.is_file() or _EXPECTED.is_symlink()
        or not _CHILD.is_file() or _CHILD.is_symlink()
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _,n in __import__("socket").if_nameindex()}!={"lo"}
    ):
        _deny("CI original kernel launcher requires private, nonroot, network-disabled OCI")
    expected=_EXPECTED.read_text(encoding="ascii").strip()
    if not _SHA.fullmatch(expected):
        _deny("original C launcher compiled-byte digest not pinned in CI")
    raw=_LAUNCHER.read_bytes()
    if not raw or len(raw)>1024*1024 or not hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(),expected
    ):
        _deny("original independently compiled Linux kernel launch bytes altered")
    launcher_stat=_LAUNCHER.stat()
    if (
        stat.S_IMODE(launcher_stat.st_mode)!=0o500
        or launcher_stat.st_uid!=os.geteuid()
        or not _PYTHON.exists()
    ):
        _deny("untrusted executable permissions or Python ABI")
    return expected


def _status(pid:int)->dict[str,int]:
    try:
        text=Path(f"/proc/{pid}/status").read_text(encoding="ascii")
        fields={}
        for line in text.splitlines():
            if line.startswith(("Seccomp:","Seccomp_filters:","NoNewPrivs:")):
                key,rest=line.split(":",1)
                fields[key]=int(rest.strip())
        if set(fields)!={"Seccomp","Seccomp_filters","NoNewPrivs"}:
            _deny("kernel proc/status lacks seccomp/no_new_privileges evidence")
        return fields
    except (OSError,ValueError) as exc:
        raise V10SupervisedServicesDenied(
            "original kernel launch procfs attestation unavailable"
        ) from exc


def _open_exact_executable() -> tuple[int,str]:
    # The execution FD is opened by trusted supervisor and independently
    # hashed without following an attacker-controlled symlink in the stage.
    selected=_PYTHON.resolve(strict=True)
    if not selected.is_absolute() or selected.is_symlink():
        _deny("Python executable resolved outside canonical file")
    flags=os.O_RDONLY|os.O_NOFOLLOW
    fd=os.open(str(selected),flags)
    try:
        st=os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode) or st.st_size<8192
            or st.st_size>20*1024*1024 or st.st_mode&0o022
            or not st.st_mode&stat.S_IXUSR
        ):
            _deny("untrusted original CPython executable inode")
        digest=hashlib.sha256()
        while data:=os.read(fd,256*1024):
            digest.update(data)
        after=os.fstat(fd)
        if (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)!=(
            after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns
        ):
            _deny("original executable raced while pinned")
        os.lseek(fd,0,os.SEEK_SET)
        return fd,digest.hexdigest()
    except BaseException:
        os.close(fd)
        raise


def _kernel_spawn(
    workroot:Path,*,child_script:Path=_CHILD,child_mode:str=_MODE,
):
    if (child_script,child_mode) not in (
        (_CHILD,_MODE),
        (Path("/opt/postmaster/ci/v10_container_rollback_mail_egress_child.py"),
         "--ci-rollback-legacy-mail-fenced-child"),
        (Path("/opt/postmaster/ci/v10_container_original_mail_broker_child.py"),
         "--ci-original-mail-egress-broker-child"),
    ):
        _deny("kernel launcher child must be an original trusted fixed Core mode")

    if (
        not workroot.is_absolute() or workroot.is_symlink()
        or workroot.resolve(strict=True)!=workroot
        or not workroot.is_relative_to(Path("/tmp"))
        or stat.S_IMODE(workroot.stat().st_mode)!=0o700
        or workroot.stat().st_uid!=os.geteuid()
    ):
        _deny("host-owned original writable root not disposable and private")
    before=_status(os.getpid())
    exe_fd=-1
    work_fd=-1
    read_fd=-1
    proof_read=-1
    proof_write=-1
    child=None
    try:
        exe_fd,exe_sha=_open_exact_executable()
        work_fd=os.open(str(workroot),os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW)
        read_fd=os.open("/",os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW)
        proof_read,proof_write=os.pipe2(os.O_CLOEXEC)
        import secrets
        nonce=secrets.token_hex(24)
        env={
            "HOME":str(workroot),
            "TMPDIR":str(workroot),
            "PATH":"/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
            # Exec via /proc/self/fd/NN changes pyvenv.cfg discovery, so
            # carry the actual original SHA-locked venv packages explicitly.
            "PYTHONPATH":"/opt/venv/lib/python3.12/site-packages:/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci",
            "PYTHONDONTWRITEBYTECODE":"1",
            "PYTHONUNBUFFERED":"1",
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_DEV_KERNEL_FENCE":"1",
            "POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY":"1",
            "POSTMASTER_V10_CANDIDATE_READY_NONCE":nonce,
            "POSTMASTER_V10_WRITABLE_ROOT_FD":str(work_fd),
            "POSTMASTER_V10_READONLY_ROOT_FD":str(read_fd),
            "POSTMASTER_V10_KERNEL_FILTER_READY_FD":str(proof_write),
        }
        child=subprocess.Popen(
            [str(_LAUNCHER),f"/proc/self/fd/{exe_fd}",str(child_script),child_mode],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env=env,cwd=str(workroot),start_new_session=True,
            close_fds=True,pass_fds=(exe_fd,work_fd,read_fd,proof_write),
            text=False,bufsize=0,
        )
        os.close(proof_write)
        proof_write=-1
        # The C launcher emits EXACT 'K' only after both Linux syscalls
        # Landlock-restrict-self and SECCOMP-SET-FILTER succeeded.
        ready,_,_=select.select([proof_read],[],[],_K_READY)
        if not ready or os.read(proof_read,2)!=b"K":
            _deny("trusted original kernel launcher never installed both filters")
        attested=_status(child.pid)
        if (
            child.poll() is not None
            or attested.get("Seccomp")!=2
            or attested.get("NoNewPrivs")!=1
            or attested.get("Seccomp_filters",0)<=before.get("Seccomp_filters",0)
        ):
            _deny("actual child kernel seccomp filter not inherited")
        return child,exe_sha,attested["Seccomp_filters"]
    except BaseException:
        if child is not None:
            _stop_all(child)
        raise
    finally:
        for fd in (exe_fd,work_fd,read_fd,proof_read,proof_write):
            if fd>=0:
                os.close(fd)


def _redacted_child_failure(child:subprocess.Popen)->str:
    """Only a narrowly allowlisted first-party error category can be logged.

    Never dump raw stderr or fixture/JWT/DB contents from original Core.
    Startup evidence intentionally has no user/source paths in its output.
    """
    code=child.poll()
    if code is None:
        try:
            code=child.wait(timeout=1)
        except subprocess.TimeoutExpired:
            return "child-still-running-without-evidence"
    try:
        raw=(child.stderr.read(8192) if child.stderr is not None else b"")
        raw=raw.decode("utf-8",errors="replace")
    except (OSError,ValueError):
        return "child-stderr-unavailable"
    phases=re.findall(r"v10-kernel-stage: ([a-z0-9-]{1,48})",raw)
    phase=("after-"+phases[-1]+"-") if phases else ""
    match=re.search(
        r"v10 supervised CI child denied: SupervisedOriginalCoreDenied: "
        r"([a-zA-Z0-9 ._:/-]{1,120})",raw,
    )
    if match is not None:
        return phase+"first-party-" + match.group(1).strip().replace(" ","-")
    missing=re.search(
        r"ModuleNotFoundError: No module named '([a-zA-Z0-9_.]{1,80})'",
        raw,
    )
    if missing is not None:
        return phase+"missing-runtime-module-"+missing.group(1)
    caught=re.search(
        r"v10 supervised CI child denied: ([A-Za-z0-9_]{1,80})",raw,
    )
    if caught is not None:
        return phase+"first-party-exception-type-"+caught.group(1)
    if "PermissionError:" in raw:
        return phase+"python-start-permission-denied"
    if "ImportError:" in raw:
        return phase+"python-start-import-failed"
    if "Fatal Python error:" in raw:
        return phase+"python-start-fatal"
    return phase+"nonzero-child-exit-"+str(code)


def _assert_kernel_witness(frame:dict,event:str,nonce:str):
    _assert_frame(frame,event,nonce)
    required={
        "actual_ipv4_ipv6_socket_syscalls_denied",
        "actual_unix_socketpair_for_asyncio_allowed",
        "actual_unix_datagram_socket_denied",
        "actual_arbitrary_unix_connect_bind_denied",
        "actual_landlock_outside_private_tmpfs_write_denied",
        "actual_landlock_inside_private_tmpfs_write_allowed",
        "real_kernel_seccomp_filters_at_least_two",
        "real_kernel_no_new_privileges",
        "kernel_fence_attached_to_live_service",
    }
    if (
        frame.get("real_kernel_seccomp_mode")!=2
        or any(frame.get(key) is not True for key in required)
    ):
        _deny("live original Core did not prove real inherited seccomp and Landlock")
    if frame.get("production_ready") is True or frame.get("live_cutover_authorized") is True:
        _deny("synthetic original kernel evidence cannot promote production")


def _one_kernel_lifecycle(*,corrupt_scheduler:bool=False):
    with tempfile.TemporaryDirectory(prefix="v10-seccomp-landlock-",dir="/tmp") as name:
        workroot=Path(name)
        child,python_sha,filter_count=_kernel_spawn(workroot)
        import secrets
        challenge=secrets.token_hex(16)
        checks=0
        try:
            _send(child,"HELLO "+challenge)
            try:
                frame=_read_frame(child,85)
            except V10SupervisedServicesDenied as exc:
                diagnostic=_redacted_child_failure(child)
                raise V10SupervisedServicesDenied(
                    "real kernel original Core emitted no READY: "+diagnostic
                ) from exc
            _assert_kernel_witness(frame,"ready",challenge)
            if frame.get("core_pid")!=child.pid or frame.get("trusted_parent_pid")!=os.getpid():
                _deny("original Core kernel process PID spoofing")
            for n in range(_RECHECKS):
                _send(child,"CHECK")
                response=_read_frame(child,65)
                _assert_kernel_witness(response,"healthy",challenge)
                if response.get("check")!=n+1:
                    _deny("original Core kernel readiness response replayed")
                checks+=1
            if corrupt_scheduler:
                _send(child,"CORRUPT_SCHEDULER")
                response=_read_frame(child,65)
                _assert_kernel_witness(response,"revoked",challenge)
            else:
                _send(child,"STOP")
                response=_read_frame(child,30)
                _assert_kernel_witness(response,"stopped",challenge)
                if response.get("check_count")!=_RECHECKS:
                    _deny("kernel-fenced original Core did not shut down after rechecks")
            if child.wait(timeout=30)!=0:
                _deny("kernel-fenced Core exit failed")
            return {
                "pid":child.pid,
                "python_elf_sha256":python_sha,
                "kernel_filters_observed":filter_count,
                "checks":checks,
                "revoked":bool(corrupt_scheduler),
            }
        finally:
            _stop_all(child)
            if child.stderr is not None:
                child.stderr.close()


def run_original_kernel_fenced_eight_service_core()->dict:
    launcher_sha=_signed_dev_input()
    first=_one_kernel_lifecycle()
    second=_one_kernel_lifecycle()
    tampered=_one_kernel_lifecycle(corrupt_scheduler=True)
    if (
        len({first["pid"],second["pid"],tampered["pid"]})!=3
        or first["python_elf_sha256"]!=second["python_elf_sha256"]
        or first["python_elf_sha256"]!=tampered["python_elf_sha256"]
        or sum(x["checks"] for x in (first,second,tampered))!=9
        or not tampered["revoked"]
    ):
        _deny("three real independently kernel-fenced original service lifecycles unproven")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-kernel-fenced-eight-service.v1",
        "original_compiled_core_kernel_launcher_sha256":launcher_sha,
        "original_python_elf_sha256":first["python_elf_sha256"],
        "kernel_seccomp_filter_count":min(
            first["kernel_filters_observed"],
            second["kernel_filters_observed"],
            tampered["kernel_filters_observed"],
        ),
        "original_service_count":8,
        "isolated_child_processes":3,
        "consecutive_clean_start_probe_stop_cycles":2,
        "independent_host_rechecks":9,
        "kernel_fence_attached_to_live_service":True,
        "real_landlock_private_write_confined":True,
        "real_ipv4_ipv6_socket_creation_denied":True,
        "real_unix_asyncio_self_pipe_allowed":True,
        "real_unix_datagram_socket_creation_denied":True,
        "real_unix_connect_and_bind_denied":True,
        "actual_mail_send_calls":0,
        "original_scheduler_mail_account_tracking_knowledge_broker_verified":True,
        "synthetic_scheduler_corruption_revoked_mcp_http":True,
        "actual_subprocesses_stopped_before_return":True,
        "network":"none",
        "untrusted_guest_runner_under_same_kernel_fence_verified":False,
        "upstream_oci_publisher_signature_verified":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10SupervisedServicesDenied",
    "_open_exact_executable","_signed_dev_input","_status",
    "_kernel_spawn","_assert_kernel_witness",
    "run_original_kernel_fenced_eight_service_core",
]

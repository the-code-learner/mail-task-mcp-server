"""Actual Linux SQLite last-close + native writer quiescence-window proof.

CI PREPRODUCTION ONLY: on synthetic fresh nonroot original v9 DATA/CODE.
A clean writer-inventory scan is NOT enough: original SQLite may checkpoint
from an already-open connection after the first scan. Keep actual inotify
armed across a callback, physical byte/inode/mode checks before and after,
and recheck native open writable descriptors. A transient writer that
opens/writes/closes between scans is denied.

No source sqlite3 connections, Docker control, SMTP, Portainer, release,
runtime Core activation or permission to operate on an actual v9 install.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import stat
import sys
from typing import Callable

from v10_original_v9_inotify_source_guard import OriginalSourceInotifyWatch
from v10_original_v9_native_host_procfs_admission import (
    require_no_native_original_writers,
)

_EXPECTED_ROOT="postmaster-v10-last-close-ci-"
_MAX_ENTRIES=7500
_MAX_TOTAL=1024*1024*1024
_DENIED="v10 original synthetic last writer stable window denied"


class OriginalV9LastWriterWindowDenied(RuntimeError):
    """Fixed refusal; never disclose original SQL, mail, secrets or paths."""


def _deny()->None:
    raise OriginalV9LastWriterWindowDenied(_DENIED)


def _require_synthetic_roots(data:Path,code:Path)->tuple[Path,Path]:
    if (
        sys.platform!="linux"
        or os.geteuid()!=65532
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or Path("/data").exists()
        # The GitHub CI HOST has a daemon socket, but this real nonroot
        # UID65532 source audit must have NO ability to open it. Deny
        # accessible sockets, not merely a socket inode owned by root.
        or os.access("/var/run/docker.sock",os.R_OK)
        or os.access("/var/run/docker.sock",os.W_OK)
        # Path(...) is a concrete PosixPath on Linux; exact type(Path)
        # incorrectly rejects every valid source path.
        or not isinstance(data,Path) or not isinstance(code,Path)
        or data==code or data.parent!=code.parent
        or data.parent.parent!=Path("/tmp")
        or not data.parent.name.startswith(_EXPECTED_ROOT)
        or {data.name,code.name}!={"data","code"}
        or not hasattr(os,"O_NOFOLLOW")
    ):
        _deny()
    for path in (data.parent,data,code):
        if path.is_symlink() or not path.is_dir():
            _deny()
        s=path.lstat()
        if (
            not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=65532
            or stat.S_IMODE(s.st_mode)!=0o700
            or s.st_nlink<2
            or path.resolve(strict=True)!=path
        ):
            _deny()
    if data.stat().st_dev!=code.stat().st_dev:
        _deny()
    return data,code


def _fingerprint_tree(roots:tuple[Path,Path])->str:
    """No sqlite3 connections, O_NOFOLLOW, fd-stable physical bytes."""
    total=0
    count=0
    sha=hashlib.sha256()
    for root in roots:
        for directory,names,files in os.walk(root,followlinks=False):
            names.sort()
            files.sort()
            parent=Path(directory)
            if parent.is_symlink():
                _deny()
            info=parent.lstat()
            if not stat.S_ISDIR(info.st_mode):
                _deny()
            rel=parent.relative_to(root).as_posix()
            sha.update(repr((root.name,"dir",rel,info.st_dev,info.st_ino,
                             stat.S_IMODE(info.st_mode),info.st_uid,
                             info.st_gid)).encode())
            count+=1
            if count>_MAX_ENTRIES:
                _deny()
            for name in names+files:
                path=parent/name
                if path.is_symlink():
                    _deny()
                before=path.lstat()
                if (
                    before.st_uid!=65532 or
                    not (
                        stat.S_ISDIR(before.st_mode)
                        or stat.S_ISREG(before.st_mode)
                    )
                ):
                    _deny()
                if not stat.S_ISREG(before.st_mode):
                    continue
                count+=1
                if count>_MAX_ENTRIES or before.st_nlink!=1:
                    _deny()
                total+=before.st_size
                if before.st_size>512*1024*1024 or total>_MAX_TOTAL:
                    _deny()
                flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC
                fd=os.open(str(path),flags)
                try:
                    opened=os.fstat(fd)
                    marker=lambda s:(
                        s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,
                        s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns,
                    )
                    if marker(before)!=marker(opened):
                        _deny()
                    inner=hashlib.sha256()
                    observed=0
                    while chunk:=os.read(fd,65536):
                        observed+=len(chunk)
                        if observed>before.st_size:
                            _deny()
                        inner.update(chunk)
                    if (
                        observed!=before.st_size
                        or marker(os.fstat(fd))!=marker(before)
                        or marker(path.lstat())!=marker(before)
                    ):
                        _deny()
                    sha.update(repr((
                        root.name,"file",path.relative_to(root).as_posix(),
                        *marker(before),inner.hexdigest(),
                    )).encode())
                finally:
                    os.close(fd)
    if count<3:
        _deny()
    return sha.hexdigest()


def verify_original_synthetic_last_writer_freeze_window(
    *,original_v9_data_root:Path,original_v9_code_root:Path,
    nonmutating_oci_readonly_action:Callable[[],None],
    explicit_offline_preproduction_only:bool=False,
)->dict:
    """One-use real kernel watch around original SOURCE read-only action.

    It is intentionally not an operator admission receipt: no Docker
    restart-fence, no host privileged writer control, no source readonly
    mount and no continuity beyond this bounded function.
    """
    if (
        explicit_offline_preproduction_only is not True
        or not callable(nonmutating_oci_readonly_action)
    ):
        _deny()
    roots=_require_synthetic_roots(
        original_v9_data_root,original_v9_code_root,
    )
    try:
        # The source process is UID65532, so the existing global /proc
        # scanner intentionally denies without root. Pass ONLY the
        # current synthetic test PID to exercise real kernel FD/mmap
        # detection. This does NOT claim to scan other host writers;
        # that requires the separately implemented root-owned Docker
        # and host-wide procfs coordinator.
        require_no_native_original_writers(
                roots,pids=(os.getpid(),),
            )
        with OriginalSourceInotifyWatch(roots) as watch:
            watch.assert_quiet()
            before=_fingerprint_tree(roots)
            watch.assert_quiet()
            require_no_native_original_writers(
                roots,pids=(os.getpid(),),
            )
            watch.assert_quiet()
            result=nonmutating_oci_readonly_action()
            if result is not None:
                _deny()
            watch.assert_quiet()
            require_no_native_original_writers(
                roots,pids=(os.getpid(),),
            )
            after=_fingerprint_tree(roots)
            watch.assert_quiet()
            if not hmac.compare_digest(before,after):
                _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-v9-last-writer-window.v1",
            "real_linux_current_pid_native_writer_scan_before_and_after":True,
            "real_kernel_inotify_monitored_during_complete_window":True,
            "all_original_v9_DATA_CODE_file_inodes_and_physical_bytes_unchanged":True,
            "source_sqlite_connection_opened_by_auditor":False,
            "original_v9_writer_lifecycle_and_docker_restart_fenced":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=(
    "OriginalV9LastWriterWindowDenied",
    "verify_original_synthetic_last_writer_freeze_window",
)

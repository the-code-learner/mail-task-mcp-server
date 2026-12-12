"""Kernel procfs negative admission for native original-v9 source handles.

Strictly a disposable host-side CI proof, NOT a global writer-stop lock.
Walks real /proc PIDs and verifies kernel device+inode for open source FDs
and writable MAP_SHARED mappings; never reads source via SQLite, issues
signals, or parses provider credentials. Uninspectable processes fail closed.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import stat

_DENIED="v10 original native source writer procfs admission denied"
_MAX_SOURCE_ENTRIES=7500
_MAX_PIDS=8192
_MAX_FDS=4096
_MAX_PROC_TEXT=4*1024*1024


class OriginalNativeWriterDenied(RuntimeError):
    pass


def _deny() -> None:
    raise OriginalNativeWriterDenied(_DENIED)


def _source_inodes(roots: tuple[Path,...]) -> dict[tuple[int,int], bool]:
    """Identity index of all original data/code files and directories."""
    if not roots or len(roots)>8:
        _deny()
    result={}
    count=0
    for root in roots:
        try:
            rootstat=root.lstat()
            if (
                not stat.S_ISDIR(rootstat.st_mode) or root.is_symlink()
                or not root.is_absolute()
            ):
                _deny()
            entries=[root]
            for item in root.rglob("*"):
                entries.append(item)
                if len(entries)>_MAX_SOURCE_ENTRIES:
                    _deny()
            for item in entries:
                count+=1
                if count>_MAX_SOURCE_ENTRIES:
                    _deny()
                info=item.lstat()
                if stat.S_ISLNK(info.st_mode):
                    # Symlinks have no open target inode of their own.
                    continue
                if not (stat.S_ISREG(info.st_mode)
                        or stat.S_ISDIR(info.st_mode)):
                    _deny()
                result[(info.st_dev,info.st_ino)]=stat.S_ISDIR(info.st_mode)
        except (OSError,ValueError):
            _deny()
    if not result:
        _deny()
    return result


def _bounded_read(path: Path)->str:
    try:
        with path.open("rb") as stream:
            raw=stream.read(_MAX_PROC_TEXT+1)
        if len(raw)>_MAX_PROC_TEXT:
            _deny()
        return raw.decode("ascii")
    except (OSError,UnicodeError):
        _deny()


def _fd_is_writable(pid:int,fd:int)->bool:
    info=_bounded_read(Path(f"/proc/{pid}/fdinfo/{fd}"))
    flags=[line.split(":",1)[1].strip()
           for line in info.splitlines() if line.startswith("flags:")]
    if len(flags)!=1 or not flags[0] or any(ch not in "01234567" for ch in flags[0]):
        _deny()
    access=int(flags[0],8) & os.O_ACCMODE
    if access not in (os.O_RDONLY,os.O_WRONLY,os.O_RDWR):
        _deny()
    return access!=os.O_RDONLY


def _proc_shared_writable_mapping(
    pid:int,source_inodes:dict[tuple[int,int],bool],
)->bool:
    """Catch MAP_SHARED writable originals even after source FD close."""
    content=_bounded_read(Path(f"/proc/{pid}/maps"))
    for line in content.splitlines():
        parts=line.split(maxsplit=5)
        if len(parts)<5:
            _deny()
        perms=parts[1]
        if len(perms)!=4 or perms[1] not in ("w","-") or perms[3] not in ("s","p"):
            _deny()
        if perms[1]!="w" or perms[3]!="s":
            continue
        device=parts[3].split(":")
        if len(device)!=2:
            _deny()
        try:
            dev=os.makedev(int(device[0],16),int(device[1],16))
            ino=int(parts[4],10)
        except ValueError:
            _deny()
        if (dev,ino) in source_inodes:
            return True
    return False


def _proc_fd_writers(
    pid:int,source_inodes:dict[tuple[int,int],bool],
)->bool:
    directory=Path(f"/proc/{pid}/fd")
    try:
        entries=list(directory.iterdir())
        if len(entries)>_MAX_FDS:
            _deny()
        for item in entries:
            if not item.name.isdecimal():
                _deny()
            fd=int(item.name)
            try:
                info=item.stat()
            except FileNotFoundError:
                # A process closed this FD while it was inspected.
                continue
            identity=(info.st_dev,info.st_ino)
            if identity not in source_inodes:
                continue
            # Any directory FD can be reused with openat(O_CREAT),
            # even if /proc/fdinfo displays O_RDONLY.
            if source_inodes[identity] or _fd_is_writable(pid,fd):
                return True
    except FileNotFoundError:
        # Process exited during this scan. Next full scan rechecks.
        return False
    except (OSError,ValueError):
        _deny()
    return False


def _processes(pids:tuple[int,...]|None)->tuple[int,...]:
    if pids is not None:
        if not pids or len(pids)>_MAX_PIDS:
            _deny()
        if any(type(pid) is not int or pid<=0 for pid in pids):
            _deny()
        if len(set(pids))!=len(pids):
            _deny()
        return tuple(sorted(pids))
    if os.name!="posix" or os.geteuid()!=0 or not Path("/proc/self/fd").is_dir():
        _deny()
    try:
        entries=[int(p.name) for p in Path("/proc").iterdir()
                 if p.name.isdecimal()]
    except OSError:
        _deny()
    if not entries or len(entries)>_MAX_PIDS:
        _deny()
    return tuple(sorted(entries))


def native_original_writers(
    roots:tuple[Path,...],
    *,
    pids:tuple[int,...]|None=None,
)->tuple[int,...]:
    """Return observed writers; caller must refuse when nonempty.

    This scan is an observation, NOT a production admission token:
    processes can start/open paths after the scan. Trusted CI tests may
    restrict pids; production-like CI calls MUST use pids=None/root.
    """
    identities=_source_inodes(roots)
    found=[]
    for pid in _processes(pids):
        try:
            # Kernel zombies have already closed FDs and VM mappings;
            # avoid mistaking exited processes for live writers.
            if not Path(f"/proc/{pid}").exists():
                continue
            by_fd=_proc_fd_writers(pid,identities)
            by_mapping=_proc_shared_writable_mapping(pid,identities)
            if by_fd or by_mapping:
                found.append(pid)
        except FileNotFoundError:
            # PID exited between /proc enumeration and inspection.
            continue
        except (OSError,ValueError,UnicodeError):
            _deny()
    return tuple(found)


def require_no_native_original_writers(
    roots:tuple[Path,...], *,
    pids:tuple[int,...]|None=None,
)->None:
    if native_original_writers(roots,pids=pids):
        _deny()

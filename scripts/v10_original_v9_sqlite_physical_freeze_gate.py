"""Host-only original v9 SQLite physical source byte-invariance sentinel.

The complete original nine-service migration verifier checks logical SQL
rows, DATA+CODE, code, secrets, empty folders, metadata and rollback;
the owner restart supervisor checks the adopted SMTP journal. This
additional narrowly-scoped sentinel detects ANY original v9 SQLite
physical page/inode/sidecar churn *during read-only restart review*.

It NEVER opens SQLite connections (even read-only sqlite3 can checkpoint
a live WAL on final close). Instead it uses O_RDONLY|O_NOFOLLOW file
descriptors, fstat twice and bounded streaming SHA256. A sealed
comparison is an inspection only, never SMTP authority.

The source must already be stopped and frozen by the trusted Core
installer. This does not quiesce v9 writers by itself, and does not
replace the full nine-service DATA+CODE / signed rollback verifier.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from typing import Final

_KIND: Final = "postmaster.v10.preproduction.original-v9-sqlite-source-raw-freeze.v1"
_EXT=(".db",".sqlite",".sqlite3")
_SIDECARS=("-wal","-shm","-journal")
_MAX_FILES=128
_MAX_FILE_BYTES=512*1024*1024
_MAX_TOTAL_BYTES=1024*1024*1024
_MAX_RELATIVE=256


class OriginalV9SQLitePhysicalFreezeDenied(PermissionError):
    """Fixed refusal; never disclose a DB name, sender or original data."""


def _deny()->None:
    raise OriginalV9SQLitePhysicalFreezeDenied(
        "original Core v10 source SQLite physical invariant unavailable"
    )


@dataclass(frozen=True,repr=False)
class OriginalV9SQLitePhysicalFreezeReceiptV10:
    """Diagnostic, not mail/owner/guest/grant authority."""
    original_database_count:int
    original_sidecar_count:int
    source_physical_hmac_sha256:str
    kind:str=_KIND
    exact_original_inode_and_bytes_checked:bool=True
    readonly_fd_only:bool=True
    kernel_readonly_source_mount_verified:bool=False
    legacy_source_changed:bool=False
    smtp_or_worker_authorized:bool=False
    automatic_retry_allowed:bool=False
    cutover_authorized:bool=False
    production_ready:bool=False


def _root_info(root:Path)->os.stat_result:
    if not isinstance(root,Path) or not root.is_absolute():
        _deny()
    try:
        if root.is_symlink() or root.resolve(strict=True)!=root:
            _deny()
        info=root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=os.geteuid()
            # This is the ORIGINAL v9 tree. Legacy valid installs may
            # have 0755 or 0750 directories. Preserving their POSIX
            # modes is essential; forbid writable-by-others paths,
            # never chmod the source to satisfy a v10 expectation.
            or (stat.S_IMODE(info.st_mode)&0o022)!=0
        ):
            _deny()
        return info
    except (OSError,ValueError,RuntimeError):
        _deny()


def _is_db(relative:str)->bool:
    return relative.lower().endswith(_EXT)


def _is_sidecar(relative:str)->bool:
    return any(relative.lower().endswith(s) for s in _SIDECARS)


def _digest_original_fd(path:Path)->tuple:
    """One exact O_NOFOLLOW inode, no SQLite library, no file mutation."""
    try:
        if path.is_symlink():
            _deny()
        before=path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid!=os.geteuid()
            or before.st_nlink!=1
            or before.st_size<0 or before.st_size>_MAX_FILE_BYTES
        ):
            _deny()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            actual=os.fstat(fd)
            if (
                actual.st_dev!=before.st_dev
                or actual.st_ino!=before.st_ino
                or actual.st_size!=before.st_size
                or actual.st_mtime_ns!=before.st_mtime_ns
                or actual.st_ctime_ns!=before.st_ctime_ns
            ):
                _deny()
            digest=hashlib.sha256()
            remaining=_MAX_FILE_BYTES+1
            total=0
            while True:
                block=os.read(fd,min(1024*1024,remaining))
                if not block:
                    break
                total+=len(block)
                remaining-=len(block)
                if remaining<=0:
                    _deny()
                digest.update(block)
            after_fd=os.fstat(fd)
            after_path=path.lstat()
            fields=(
                "st_dev","st_ino","st_size","st_mtime_ns",
                "st_ctime_ns","st_mode","st_nlink","st_uid",
            )
            if (
                total!=before.st_size
                or any(getattr(before,k)!=getattr(after_fd,k)
                       or getattr(before,k)!=getattr(after_path,k)
                       for k in fields)
            ):
                _deny()
            return (
                before.st_dev,before.st_ino,before.st_uid,
                stat.S_IMODE(before.st_mode),
                before.st_size,before.st_mtime_ns,before.st_ctime_ns,
                digest.hexdigest(),
            )
        finally:
            os.close(fd)
    except (OSError,TypeError,ValueError,OverflowError):
        _deny()


def _scan(root:Path)->tuple[tuple[tuple,...],int,int]:
    start=_root_info(root)
    rows=[]
    folders=0
    try:
        for folder,dirs,filenames in os.walk(
            root,followlinks=False,
            onerror=lambda exc:_deny(),
        ):
            folders+=1
            if folders>256:
                _deny()
            directory=Path(folder)
            dstat=directory.lstat()
            if (
                directory.is_symlink()
                or not stat.S_ISDIR(dstat.st_mode)
                or dstat.st_uid!=os.geteuid()
            ):
                _deny()
            for item in dirs:
                if (directory/item).is_symlink():
                    _deny()
            for name in sorted(filenames):
                path=directory/name
                relative=path.relative_to(root).as_posix()
                if (
                    len(relative)>_MAX_RELATIVE
                    or not (_is_db(relative) or _is_sidecar(relative))
                ):
                    continue
                if len(rows)>=_MAX_FILES:
                    _deny()
                rows.append((relative,_digest_original_fd(path)))
        rows.sort(key=lambda item:item[0])
        dbs={relative for relative,_ in rows if _is_db(relative)}
        if not dbs:
            _deny()
        sidecars=0
        for relative,_ in rows:
            if _is_sidecar(relative):
                sidecars+=1
                if not any(
                    relative.endswith(s) and relative[:-len(s)] in dbs
                    for s in _SIDECARS
                ):
                    _deny()
        if sum(item[1][4] for item in rows)>_MAX_TOTAL_BYTES:
            _deny()
        end=_root_info(root)
        if (
            start.st_dev!=end.st_dev or start.st_ino!=end.st_ino
            or start.st_mtime_ns!=end.st_mtime_ns
            or start.st_ctime_ns!=end.st_ctime_ns
        ):
            _deny()
        return tuple(rows),len(dbs),sidecars
    except (OSError,TypeError,ValueError,RuntimeError):
        _deny()


def _require_kernel_readonly_mount(root:Path)->None:
    """Actual kernel VFS mount property, NEVER trust chmod / host flag."""
    try:
        # A chmod(0444) file is not source isolation: its owner can
        # chmod back. A ro bind mount is enforced at the mount/VFS layer.
        # This also rejects a root merely *claimed* read-only by caller.
        if (
            not hasattr(os,"ST_RDONLY")
            or os.statvfs(root).f_flag & os.ST_RDONLY != os.ST_RDONLY
        ):
            _deny()
    except (OSError,ValueError,TypeError):
        _deny()


class OriginalV9SQLitePhysicalFreezeGateV10:
    """Host-provided original data root; NEVER a plugin/HTTP argument."""

    def __init__(
        self,*,original_v9_data_root:Path,
        independent_host_hmac_key:bytes,
        explicit_original_writers_stopped:bool=False,
        explicit_core_development_review_only:bool=False,
        require_kernel_readonly_mount:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or explicit_original_writers_stopped is not True
            or explicit_core_development_review_only is not True
            or type(require_kernel_readonly_mount) is not bool
            or type(independent_host_hmac_key) is not bytes
            or len(independent_host_hmac_key)!=32
        ):
            _deny()
        self._root=original_v9_data_root
        self._key=independent_host_hmac_key
        self._pid=os.getpid()
        self._kernel_readonly_mount_required=require_kernel_readonly_mount
        origin=_root_info(self._root)
        if self._kernel_readonly_mount_required:
            _require_kernel_readonly_mount(self._root)
        self._device=origin.st_dev
        self._inode=origin.st_ino
        rows,db_count,sidecar_count=_scan(self._root)
        self._count=db_count
        self._sidecars=sidecar_count
        self._sealed=self._seal(rows)

    def _seal(self,rows:tuple)->str:
        body=json.dumps(
            [_KIND,rows],separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(self._key,body,hashlib.sha256).hexdigest()

    def audit_exact_original_source_without_sqlite_by_host(
        self,
    )->OriginalV9SQLitePhysicalFreezeReceiptV10:
        """Fail closed on any physical DB/sidecar/inode change after freeze."""
        if os.getpid()!=self._pid:
            _deny()
        current=_root_info(self._root)
        if self._kernel_readonly_mount_required:
            _require_kernel_readonly_mount(self._root)
        if (
            current.st_dev!=self._device
            or current.st_ino!=self._inode
        ):
            _deny()
        rows,db_count,sidecar_count=_scan(self._root)
        if (
            db_count!=self._count or sidecar_count!=self._sidecars
            or not hmac.compare_digest(self._sealed,self._seal(rows))
        ):
            _deny()
        return OriginalV9SQLitePhysicalFreezeReceiptV10(
            original_database_count=db_count,
            original_sidecar_count=sidecar_count,
            source_physical_hmac_sha256=self._sealed,
            kernel_readonly_source_mount_verified=
                self._kernel_readonly_mount_required,
        )


__all__=(
    "OriginalV9SQLitePhysicalFreezeDenied",
    "OriginalV9SQLitePhysicalFreezeReceiptV10",
    "OriginalV9SQLitePhysicalFreezeGateV10",
)

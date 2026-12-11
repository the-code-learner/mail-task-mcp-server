"""Read-only raw source probe and detached logical SQLite witness for CI #405.

The original v9 source is NEVER passed to sqlite3. The analytical
connection exists only on a temporary private copy of DB+WAL+SHM. Emit
hashes and presence metadata, never SQL rows, secrets or recipient text.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile

_NAMES=("analytics.db","analytics.db-wal","analytics.db-shm",
        "scheduler.db","scheduler.db-wal","scheduler.db-shm")
_MAX_BYTES=128*1024*1024
_MAX_ROWS=200_000
_MAX_SERIALIZED=64*1024*1024


class OriginalSqliteForensicsDenied(RuntimeError):
    pass


def _deny() -> None:
    raise OriginalSqliteForensicsDenied(
        "synthetic original v9 SQLite forensics denied"
    )


def _safe_copy_and_raw_witness(source: Path, target: Path | None) -> dict:
    try:
        info=source.lstat()
    except FileNotFoundError:
        return {"present":False}
    if (
        not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
        or not 0<=info.st_size<=_MAX_BYTES
    ):
        _deny()
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
    try:
        fd=os.open(source,flags)
        with os.fdopen(fd,"rb") as reader:
            opened=os.fstat(reader.fileno())
            if (
                opened.st_dev,opened.st_ino,opened.st_mode,
                opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns
            )!=(
                info.st_dev,info.st_ino,info.st_mode,
                info.st_size,info.st_mtime_ns,info.st_ctime_ns
            ):
                _deny()
            digest=hashlib.sha256()
            count=0
            with open(target,"xb") if target is not None else open(os.devnull,"wb") as copy:
                while data:=reader.read(1024*1024):
                    count+=len(data)
                    if count>info.st_size:
                        _deny()
                    digest.update(data)
                    if target is not None:
                        copy.write(data)
                if target is not None:
                    copy.flush()
                    os.fsync(copy.fileno())
            closed=os.fstat(reader.fileno())
            if count!=info.st_size or (
                closed.st_dev,closed.st_ino,closed.st_size,
                closed.st_mtime_ns,closed.st_ctime_ns
            )!=(
                opened.st_dev,opened.st_ino,opened.st_size,
                opened.st_mtime_ns,opened.st_ctime_ns
            ):
                _deny()
    except OSError:
        _deny()
    return {
        "present":True,
        "sha256":digest.hexdigest(),
        "bytes":info.st_size,
        "device":info.st_dev,
        "inode":info.st_ino,
        "mode":stat.S_IMODE(info.st_mode),
        "mtime_ns":info.st_mtime_ns,
        "ctime_ns":info.st_ctime_ns,
    }


def _detached_logical_digest(copy: Path) -> str:
    if not copy.is_file():
        _deny()
    sha=hashlib.sha256()
    rows=0
    size=0
    connection=sqlite3.connect(
        f"file:{copy}?mode=ro",uri=True,timeout=2,
    )
    try:
        connection.execute("PRAGMA query_only=ON")
        check=connection.execute("PRAGMA integrity_check").fetchone()
        if check!=("ok",):
            _deny()
        tables=connection.execute(
            "SELECT name,sql FROM sqlite_master WHERE type='table' "
            "ORDER BY name"
        ).fetchall()
        for name,schema in tables:
            if not isinstance(name,str):
                _deny()
            sha.update(json.dumps([name,schema],ensure_ascii=True).encode()+b"\0")
            quoted='"'+name.replace('"','""')+'"'
            for row in connection.execute("SELECT * FROM "+quoted):
                rows+=1
                if rows>_MAX_ROWS:
                    _deny()
                serialized=json.dumps(
                    row,ensure_ascii=True,default=repr,
                    separators=(",",":"),
                ).encode()
                size+=len(serialized)
                if size>_MAX_SERIALIZED:
                    _deny()
                sha.update(serialized+b"\0")
        return sha.hexdigest()
    finally:
        connection.close()


def synthetic_original_sqlite_witness(data_root: Path) -> dict:
    """Return bounded physical and independent logical hash evidence."""
    root=data_root.lstat()
    if not stat.S_ISDIR(root.st_mode) or data_root.is_symlink():
        _deny()
    with tempfile.TemporaryDirectory(
        prefix="v10-original-sqlite-detached-"
    ) as temp:
        private=Path(temp)
        physical={}
        for name in _NAMES:
            source=data_root/name
            # Copy strictly to private snapshot before any SQLite inspect.
            output=private/name
            info=_safe_copy_and_raw_witness(source,output)
            physical[name]=info
            if info["present"]:
                output.chmod(0o600)
        if not physical["analytics.db"]["present"]:
            _deny()
        logical=_detached_logical_digest(private/"analytics.db")
        return {"physical":physical,"analytics_logical_sha256":logical}


def original_sqlite_witness_delta(before: dict,after: dict) -> dict:
    """No personal content, only original synthetic file/hashes/metadata."""
    old=before["physical"]
    new=after["physical"]
    if tuple(old)!=_NAMES or tuple(new)!=_NAMES:
        _deny()
    return {
        "changed_files":[name for name in _NAMES if old[name]!=new[name]],
        "analytics_logically_equal":
            before["analytics_logical_sha256"]==
            after["analytics_logical_sha256"],
        "analytics_before_raw_sha256":old["analytics.db"].get("sha256"),
        "analytics_after_raw_sha256":new["analytics.db"].get("sha256"),
        "analytics_wal_before":old["analytics.db-wal"]["present"],
        "analytics_wal_after":new["analytics.db-wal"]["present"],
        "analytics_shm_before":old["analytics.db-shm"]["present"],
        "analytics_shm_after":new["analytics.db-shm"]["present"],
        "analytics_wal_before_raw_sha256":old["analytics.db-wal"].get("sha256"),
        "analytics_wal_after_raw_sha256":new["analytics.db-wal"].get("sha256"),
        "analytics_shm_before_raw_sha256":old["analytics.db-shm"].get("sha256"),
        "analytics_shm_after_raw_sha256":new["analytics.db-shm"].get("sha256"),
        "analytics_shm_raw_changed":
            old["analytics.db-shm"].get("sha256")!=
            new["analytics.db-shm"].get("sha256"),
        "analytics_logical_before_sha256":before["analytics_logical_sha256"],
        "analytics_logical_after_sha256":after["analytics_logical_sha256"],
    }

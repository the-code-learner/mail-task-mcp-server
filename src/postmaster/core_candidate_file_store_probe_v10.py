"""Independent, bounded original v10 FileStore proof on a FROZEN offline copy.

No FileStore constructor is called: constructors perform migrations and GC.
The audited metadata database is opened read-only/immutable and original
content-addressed blobs are checked by inode, length and SHA-256. A digest
summarizes the immutable data evidence for the host-owned candidate health
gate. This can neither authorize deployment nor establish a trusted backup
floor by itself. NEVER run it on a live writable v9/v10 FileStore.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import quote

from .core_candidate_health_v10 import HostServiceEvidenceV10

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_PREFIX=re.compile(r"[a-f0-9]{2}\Z")
_SUFFIX=re.compile(r"[a-f0-9]{62}\Z")
_MAX_FILES=10000
_MAX_BYTES=512*1024*1024
_CHUNK=1024*1024


class FrozenFileStoreDenied(RuntimeError):
    """Staged data is not a complete, immutable original FileStore proof."""


@dataclass(frozen=True)
class FrozenFileStoreReceiptV10:
    file_count: int
    unique_blobs: int
    logical_bytes: int
    physical_bytes: int
    evidence_sha256: str
    synthetic_offline_only: bool = True

    def host_health_evidence(self) -> HostServiceEvidenceV10:
        return HostServiceEvidenceV10("file_store","read_only",self.evidence_sha256)


def _path(path: Path, *, directory: bool) -> Path:
    if not isinstance(path,Path) or not path.is_absolute():
        raise FrozenFileStoreDenied("absolute trusted offline snapshot path required")
    try:
        # Exact lexical path, not an attacker-selected realpath or symlinked
        # destination. The trusted host must independently pin the snapshot.
        if path.is_symlink() or path.resolve(strict=True)!=path:
            raise FrozenFileStoreDenied("untrusted linked snapshot path")
        st=path.stat()
        if (
            (not stat.S_ISDIR(st.st_mode) if directory else
             not stat.S_ISREG(st.st_mode))
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
        ):
            raise FrozenFileStoreDenied("unsafe offline snapshot inode")
    except OSError as exc:
        raise FrozenFileStoreDenied("offline snapshot unavailable") from exc
    return path


def _hash_inode(path: Path, *, max_bytes: int) -> tuple[str,int]:
    if path.is_symlink():
        raise FrozenFileStoreDenied("linked stored blob refused")
    flags=os.O_RDONLY | getattr(os,"O_CLOEXEC",0) | getattr(os,"O_NOFOLLOW",0)
    try:
        fd=os.open(str(path),flags)
    except OSError as exc:
        raise FrozenFileStoreDenied("stored blob unavailable") from exc
    try:
        st=os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode) or st.st_size<0
            or st.st_size>max_bytes
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
        ):
            raise FrozenFileStoreDenied("stored blob size or inode invalid")
        hashed=hashlib.sha256()
        length=0
        while chunk:=os.read(fd,_CHUNK):
            length+=len(chunk)
            if length>max_bytes:
                raise FrozenFileStoreDenied("staged blob exceeds host verification budget")
            hashed.update(chunk)
        end=os.fstat(fd)
        if (
            (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
            != (end.st_dev,end.st_ino,end.st_size,end.st_mtime_ns,end.st_ctime_ns)
            or length!=st.st_size
        ):
            raise FrozenFileStoreDenied("staged blob changed during audit")
        return hashed.hexdigest(),length
    finally:
        os.close(fd)


def audit_original_frozen_filestore_v10(
    *, database: Path, store_root: Path,
    max_files: int=_MAX_FILES, max_read_bytes: int=_MAX_BYTES,
) -> FrozenFileStoreReceiptV10:
    """Compare every original v10 DB record and every canonical SHA-256 blob.

    Database must be separately backed up with SQLite's backup API or a
    correct WAL-aware frozen snapshot BEFORE this host probe is invoked.
    Refuse unresolved writer reservations and GC, orphan blobs, any unexpected
    directories, changing files, noncanonical metadata and untrusted links.
    """
    if (
        type(max_files) is not int or not 1<=max_files<=1000000
        or type(max_read_bytes) is not int
        or not 1<=max_read_bytes<=2**40
    ):
        raise FrozenFileStoreDenied("invalid independent host audit budget")
    database=_path(database,directory=False)
    root=_path(store_root,directory=True)
    blobs=_path(root/"blobs",directory=True)
    incoming=_path(blobs/".incoming",directory=True)
    if any(incoming.iterdir()):
        raise FrozenFileStoreDenied("unresolved staged incoming files")
    if any(database.with_name(database.name+s).exists() for s in ("-wal","-shm")):
        raise FrozenFileStoreDenied("FileStore WAL not checkpointed offline")
    before,_=_hash_inode(database,max_bytes=max_read_bytes)
    uri="file:"+quote(str(database),safe="/")+"?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise FrozenFileStoreDenied("FileStore SQLite integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise FrozenFileStoreDenied("FileStore SQLite foreign keys invalid")
            tables={
                row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if not {"stored_files","file_store_reservations",
                    "file_store_pending_gc"}<=tables:
                raise FrozenFileStoreDenied("FileStore schema missing")
            for table in ("file_store_reservations","file_store_pending_gc"):
                if db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]:
                    raise FrozenFileStoreDenied("unfinished original FileStore writer or GC")
            columns={
                row[1] for row in db.execute("PRAGMA table_info(stored_files)")
            }
            if not {"id","owner_id","project_id","sha256",
                    "size_bytes","filename","tags_json"}<=columns:
                raise FrozenFileStoreDenied("original FileStore metadata incomplete")
            rows=db.execute(
                "SELECT id,owner_id,project_id,sha256,size_bytes "
                "FROM stored_files ORDER BY id"
            ).fetchall()
    except (sqlite3.Error,TypeError,ValueError) as exc:
        raise FrozenFileStoreDenied("read-only original FileStore verification failed") from exc

    if len(rows)>max_files:
        raise FrozenFileStoreDenied("FileStore audit row budget exceeded")
    physical: dict[str,int]={}
    logical=0
    summary=hashlib.sha256(b"postmaster.v10.frozen-file-store.host-proof.v1\n")
    summary.update(bytes.fromhex(before))
    for file_id,owner,project,digest,size in rows:
        if (
            type(file_id) is not str or not 1<=len(file_id)<=128
            or type(owner) is not str or not 1<=len(owner)<=256
            or (project is not None and
                (type(project) is not str or not 1<=len(project)<=256))
            or type(digest) is not str or not _SHA.fullmatch(digest)
            or type(size) is not int or not 0<=size<=max_read_bytes
        ):
            raise FrozenFileStoreDenied("invalid staged FileStore metadata")
        if digest in physical and physical[digest]!=size:
            raise FrozenFileStoreDenied("same FileStore digest with inconsistent length")
        physical[digest]=size
        logical+=size
        if logical>max_read_bytes:
            raise FrozenFileStoreDenied("FileStore logical audit budget exceeded")
        summary.update(json.dumps(
            [file_id,owner,project,digest,size],
            separators=(",",":"),ensure_ascii=True,
        ).encode("ascii")+b"\n")
    total_physical=sum(physical.values())
    if total_physical>max_read_bytes:
        raise FrozenFileStoreDenied("FileStore physical audit budget exceeded")
    for digest,expected_size in sorted(physical.items()):
        blob_parent=_path(blobs/digest[:2],directory=True)
        blob=blob_parent/digest[2:]
        obtained,length=_hash_inode(blob,max_bytes=max_read_bytes)
        if length!=expected_size or obtained!=digest:
            raise FrozenFileStoreDenied("original FileStore blob content failed SHA-256")
    # Refuse orphans or unknown file names rather than silently omit data
    # during a v9→v10 staged migration.
    discovered=set()
    for entry in blobs.iterdir():
        if entry.name==".incoming":
            continue
        if entry.is_symlink() or not entry.is_dir() or not _PREFIX.fullmatch(entry.name):
            raise FrozenFileStoreDenied("unexpected FileStore blob root entry")
        _path(entry,directory=True)
        for blob in entry.iterdir():
            if blob.is_symlink() or not blob.is_file() or not _SUFFIX.fullmatch(blob.name):
                raise FrozenFileStoreDenied("unexpected stored blob entry")
            digest=entry.name+blob.name
            if digest not in physical:
                raise FrozenFileStoreDenied("orphan stored blob in staged FileStore")
            discovered.add(digest)
    if discovered != set(physical):
        raise FrozenFileStoreDenied("missing original FileStore blob")
    after,_=_hash_inode(database,max_bytes=max_read_bytes)
    if after!=before:
        raise FrozenFileStoreDenied("FileStore metadata changed during audit")
    return FrozenFileStoreReceiptV10(
        file_count=len(rows),unique_blobs=len(physical),
        logical_bytes=logical,physical_bytes=total_physical,
        evidence_sha256=summary.hexdigest(),
    )


__all__=[
    "FrozenFileStoreDenied","FrozenFileStoreReceiptV10",
    "audit_original_frozen_filestore_v10",
]

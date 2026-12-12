"""Bounded host-only original v9 DATA+CODE inode-link / topology admission.

Path canonicalization detects symlinks, not a hardlink outside original
DATA/CODE sharing a protected inode. Forbid any original regular file with
st_nlink != 1. Two independent full metadata walks detect changes during
admission, without reading contents or opening any SQLite connection.

This remains an observation, NEVER an exclusive writer lease: mutations
after the last scan must be caught by separate host/quiescence/inotify/
kernel read-only isolation. No deployment or SMTP authority.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat

_MAX_ROOTS = 8
_MAX_ENTRIES = 32768
_MAX_DEPTH = 40
_SCHEMA = b"postmaster.v10.original-v9-single-link-snapshot.v2\0"


class OriginalV9HardlinkSourceDenied(RuntimeError):
    """Fixed redacted refusal: never leak source paths or filenames."""


def _deny() -> None:
    raise OriginalV9HardlinkSourceDenied(
        "original v9 source inode-link admission denied; no migration authority"
    )


def _identity(info: os.stat_result) -> tuple[int, ...]:
    # Never use st_atime: harmless directory listings and metadata reads
    # can update access time. All identity/change-sensitive fields remain.
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _scan_once(roots: tuple[Path, ...]) -> tuple[int, int, str]:
    sha = hashlib.sha256(_SCHEMA)
    seen_roots: set[tuple[int, int]] = set()
    entries = files = 0
    for index, root in enumerate(roots):
        first = root.lstat()
        if (
            root.is_symlink() or not stat.S_ISDIR(first.st_mode)
            or root.resolve(strict=True) != root
            or (first.st_dev, first.st_ino) in seen_roots
        ):
            _deny()
        seen_roots.add((first.st_dev, first.st_ino))
        sha.update(repr((index, ".", _identity(first))).encode("ascii") + b"\0")
        for path, folders, names, directory_fd in os.fwalk(
            root, topdown=True, follow_symlinks=False,
            onerror=lambda exc: _deny(),
        ):
            rel = Path(path).relative_to(root)
            if len(rel.parts) > _MAX_DEPTH:
                _deny()
            opened = os.fstat(directory_fd)
            named = Path(path).lstat()
            # fwalk opens directories by FD; the original path can
            # nevertheless be renamed/replaced during the walk.
            if (
                not stat.S_ISDIR(opened.st_mode)
                or _identity(opened) != _identity(named)
            ):
                _deny()
            entries += 1
            if entries > _MAX_ENTRIES:
                _deny()
            sha.update(
                repr((index, "dir", rel.as_posix(), _identity(opened)))
                .encode("utf-8", "surrogateescape") + b"\0"
            )
            for name in sorted(folders):
                entries += 1
                if entries > _MAX_ENTRIES:
                    _deny()
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode):
                    _deny()
                sha.update(
                    repr((index, "childdir", (rel/name).as_posix(), _identity(info)))
                    .encode("utf-8", "surrogateescape") + b"\0"
                )
            for name in sorted(names):
                entries += 1
                if entries > _MAX_ENTRIES:
                    _deny()
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                # Refuse hardlinks, file symlinks, FIFOs, devices, sockets.
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    _deny()
                files += 1
                sha.update(
                    repr((index, "file", (rel/name).as_posix(), _identity(info)))
                    .encode("utf-8", "surrogateescape") + b"\0"
                )
            if (
                _identity(os.fstat(directory_fd)) != _identity(opened)
                or _identity(Path(path).lstat()) != _identity(opened)
            ):
                _deny()
        if _identity(root.lstat()) != _identity(first) or root.is_symlink():
            _deny()
    if files == 0:
        _deny()
    return files, entries, sha.hexdigest()


def audit_original_single_link_trees(roots: tuple[Path, ...]) -> dict:
    """Two-pass stable source topology; metadata only, no source writes."""
    if (
        os.name != "posix" or not isinstance(roots, tuple)
        or not 1 <= len(roots) <= _MAX_ROOTS
        or any(
            not isinstance(root, Path) or not root.is_absolute()
            for root in roots
        )
    ):
        _deny()
    try:
        initial = _scan_once(roots)
        repeated = _scan_once(roots)
        if initial != repeated:
            _deny()
        return {
            "original_regular_files": initial[0],
            "original_directory_entries": initial[1],
            "inode_link_inventory_sha256": initial[2],
            "two_full_metadata_walks_identical": True,
            "hardlinked_original_source_admitted": False,
            "exclusive_no_new_writer_proved": False,
            "production_ready": False,
        }
    except (OSError, RuntimeError, ValueError, UnicodeError, TypeError):
        _deny()

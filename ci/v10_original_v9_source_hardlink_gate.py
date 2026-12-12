"""Bounded host-only original v9 DATA+CODE hardlink source admission.

A Docker bind Source path may be an outside hardlink to a protected file:
realpath and path-prefix checks cannot discover that shared inode. Reject
EVERY original file with st_nlink != 1 before admitting a source snapshot,
even if no matching Docker path is visible. This does not enumerate links
outside original trees and is NOT an OS-wide exclusive writer lease.

Never opens source file bodies, SQLite connections, credentials or Docker.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat

_MAX_ROOTS = 8
_MAX_ENTRIES = 32768
_MAX_DEPTH = 40


class OriginalV9HardlinkSourceDenied(RuntimeError):
    """Fixed redacted refusal: never leak source paths or filenames."""


def _deny() -> None:
    raise OriginalV9HardlinkSourceDenied(
        "original v9 source inode-link admission denied; no migration authority"
    )


def audit_original_single_link_trees(roots: tuple[Path, ...]) -> dict:
    """Bounded metadata-only source inventory, for an already trusted root.

    Return metadata-only counts and stable inode/link digest. All regular
    files must have one physical directory entry. No call to sqlite3, open
    source file bytes, chmod, unlink or hardlink ever occurs here.
    """
    if (
        os.name != "posix" or not isinstance(roots, tuple)
        or not 1 <= len(roots) <= _MAX_ROOTS
        or any(not isinstance(root, Path) or not root.is_absolute() for root in roots)
    ):
        _deny()
    hashes = hashlib.sha256(b"postmaster.v10.original-v9-single-link-snapshot.v1\0")
    seen_roots: set[tuple[int, int]] = set()
    entries = files = 0
    try:
        for index, root in enumerate(roots):
            root_info = root.lstat()
            if (
                not stat.S_ISDIR(root_info.st_mode)
                or root.is_symlink()
                or (root_info.st_dev, root_info.st_ino) in seen_roots
            ):
                _deny()
            seen_roots.add((root_info.st_dev, root_info.st_ino))
            # Refuse parent aliases. Host invoker must pass canonical DATA/CODE.
            if root.resolve(strict=True) != root:
                _deny()
            hashes.update(
                f"root:{index}:{root_info.st_dev}:{root_info.st_ino}\0".encode("ascii")
            )
            # fwalk opens directory FDs, does not traverse symlinked dirs,
            # and lstat below explicitly rejects unknown special entries.
            for path, folders, names, dfd in os.fwalk(
                root, topdown=True, follow_symlinks=False,
                onerror=lambda exc: _deny(),
            ):
                relative = Path(path).relative_to(root)
                if len(relative.parts) > _MAX_DEPTH:
                    _deny()
                dstat = os.fstat(dfd)
                if not stat.S_ISDIR(dstat.st_mode):
                    _deny()
                entries += 1
                if entries > _MAX_ENTRIES:
                    _deny()
                for name in sorted(folders):
                    entries += 1
                    if entries > _MAX_ENTRIES:
                        _deny()
                    info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode):
                        _deny()
                for name in sorted(names):
                    entries += 1
                    if entries > _MAX_ENTRIES:
                        _deny()
                    info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    # No hardlinked source files anywhere in DATA or CODE.
                    # A symlink, FIFO, device or socket is not an immutable
                    # source file and may permit bypass of path inventory.
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        _deny()
                    files += 1
                    # Hash metadata only. Relative names are included in a
                    # digest and NEVER returned or printed by this API.
                    raw = (
                        f"file:{index}:{(relative/name).as_posix()}:"
                        f"{info.st_dev}:{info.st_ino}:{info.st_nlink}\0"
                    )
                    hashes.update(raw.encode("utf-8", "surrogateescape"))
            after = root.lstat()
            if (
                after.st_dev != root_info.st_dev
                or after.st_ino != root_info.st_ino
                or after.st_mtime_ns != root_info.st_mtime_ns
                or after.st_ctime_ns != root_info.st_ctime_ns
            ):
                _deny()
        if files == 0:
            _deny()
        return {
            "original_regular_files": files,
            "original_directory_entries": entries,
            "inode_link_inventory_sha256": hashes.hexdigest(),
            "hardlinked_original_source_admitted": False,
            "exclusive_no_new_writer_proved": False,
            "production_ready": False,
        }
    except (OSError, RuntimeError, ValueError, UnicodeError, TypeError):
        _deny()

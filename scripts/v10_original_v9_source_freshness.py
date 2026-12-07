#!/usr/bin/env python3
"""Read-only proof: source v9 state has NOT advanced since its pinned backup.

The existing offline v10 snapshots verify that they preserve the exact
business state captured at backup creation. That by itself does not prove a
formerly running v9 instance never wrote *after* snapshot creation.

This guard compares every original persistent file, SQLite logical row/schema
under WAL-aware reads, directory, symlink, POSIX file mode and user xattr
against the original source manifest in the externally SHA-pinned snapshot.
It runs twice, before and after v10 staging+rollback rehearsal. It NEVER
changes old state. A live writer must still be stopped at the OS/process
level, not merely via an operator-provided boolean.
"""
from __future__ import annotations

from pathlib import Path

from v10_migration_safety import (
    MigrationSafetyError,inventory,_directory_inventory,
    _xattr_inventory,_logical_source_invariant,
)
from v10_state_transition import _validate_backup


class V10OriginalSourceDriftDenied(MigrationSafetyError):
    """No migration admission if original source changed since its backup."""


def assert_v9_source_matches_snapshot(
    *, original_data_root:Path, original_code_root:Path,
    original_backup:Path,pinned_manifest_sha256:str,
)->dict:
    if (
        not isinstance(original_data_root,Path)
        or not isinstance(original_code_root,Path)
        or not isinstance(original_backup,Path)
        or any(not x.is_absolute() or x.is_symlink()
               for x in (original_data_root,original_code_root,original_backup))
    ):
        raise V10OriginalSourceDriftDenied(
            "original v9 source and backup must use trusted absolute roots"
        )
    # This verifies the actual backup content and its externally pinned SHA
    # before comparing it to the old data, never vice versa.
    metadata=_validate_backup(original_backup,pinned_manifest_sha256)
    roots={"data":original_data_root,"code":original_code_root}
    if set(metadata["source_scopes"])!=set(roots):
        raise V10OriginalSourceDriftDenied("incomplete v9 source mount inventory")
    try:
        now,_=inventory(roots)
        _logical_source_invariant(metadata["source_manifest"],now)
        if _directory_inventory(roots)!=metadata["source_directories"]:
            raise V10OriginalSourceDriftDenied(
                "original v9 directory structure or permission bits changed"
            )
        if _xattr_inventory(roots)!=metadata["source_user_xattrs"]:
            raise V10OriginalSourceDriftDenied(
                "original v9 extended filesystem metadata changed"
            )
    except (OSError,ValueError,TypeError,MigrationSafetyError) as exc:
        raise V10OriginalSourceDriftDenied(
            "original v9 user data no longer matches the pinned backup"
        ) from exc
    return {
        "ok":True,
        "original_v9_snapshot_still_current":True,
        "source_changed_since_backup":False,
        "requires_all_original_writers_stopped":True,
        "candidate_test_only":True,
        "live_cutover_authorized":False,
    }


__all__=["assert_v9_source_matches_snapshot","V10OriginalSourceDriftDenied"]

#!/usr/bin/env python3
"""Offline v9 rollback restore *rehearsal*, never into the live Postmaster.

An upgrade that cannot be reversed safely is not an acceptable migration.
Restore an externally pinned verified snapshot to a NEW sandbox root with
both original /data AND /opt/postmaster code trees, independently compare
every file and its mode, symlink, empty folder, SQLite content and schema.
Never issues a live deployment or rollback permission.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys

from v10_migration_safety import (
    MigrationSafetyError, _directory_inventory, inventory,
    _xattr_inventory,
)
from v10_cutover_audit import semantic_sqlite_digest
from v10_state_transition import (
    V10StageDenied, _safe_destination, _validate_backup,
)


class V10RollbackRehearsalDenied(V10StageDenied):
    pass


def verify_v9_restore_rehearsal(
    backup: Path, rehearsal: Path, *, expected_manifest_sha256: str,
) -> dict:
    """Verify already-restored clone: neither this check nor its caller write."""
    metadata=_validate_backup(backup,expected_manifest_sha256)
    if rehearsal.is_symlink() or not rehearsal.is_dir():
        raise V10RollbackRehearsalDenied("isolated v9 rollback root missing")
    if backup.resolve(strict=True)==rehearsal.resolve(strict=True):
        raise V10RollbackRehearsalDenied("cannot treat source backup as restored copy")
    roots={"data":rehearsal/"data","code":rehearsal/"code"}
    if any(not p.is_dir() or p.is_symlink() for p in roots.values()):
        raise V10RollbackRehearsalDenied("rollback missing original data or code mount")
    actual, counts=inventory(roots)
    if actual!=metadata["backup_manifest"]:
        raise V10RollbackRehearsalDenied("rollback file content/mode identity changed")
    old_directories=metadata["backup_directories"]
    if _directory_inventory(roots)!=old_directories:
        raise V10RollbackRehearsalDenied("rollback empty folders/permissions lost")
    if _xattr_inventory(roots)!=metadata.get("backup_user_xattrs"):
        raise V10RollbackRehearsalDenied("rollback original extended metadata lost")
    if counts!=metadata["backup_counts"]:
        raise V10RollbackRehearsalDenied("rollback file inventory counts changed")
    checked_sqlite=0
    for row in metadata["backup_manifest"]:
        if row["kind"]!="sqlite":
            continue
        scope,relative=row["scope"],row["path"]
        if semantic_sqlite_digest(backup/scope/relative)!=semantic_sqlite_digest(
            roots[scope]/relative
        ):
            raise V10RollbackRehearsalDenied("rollback SQLite logical rows differ")
        checked_sqlite+=1
    return {
        "ok":True,
        "offline_recovery_files_verified":len(actual),
        "offline_recovery_sqlite_databases_verified":checked_sqlite,
        "original_v9_data_and_code_roots_restored":True,
        "original_v9_volumes_unchanged":True,
        "live_rollback_authorized":False,
        "live_cutover_authorized":False,
    }


def rehearse_v9_restore(
    backup: Path, destination: Path, *, expected_manifest_sha256: str,
    protected: tuple[Path,...] = (),
) -> dict:
    """Create only an ISOLATED new clone, never overwrite a live volume."""
    try:
        _validate_backup(backup,expected_manifest_sha256)
        dest=_safe_destination(destination,(backup,*protected))
    except V10StageDenied as exc:
        # Keep a uniform rollback-denied result even if the protection
        # rejected an overlapping LIVE mount before creating any files.
        raise V10RollbackRehearsalDenied(
            "rollback rehearsal prerequisite or isolated destination denied"
        ) from exc
    try:
        # Atomic final claim; two independently restored v9 rollback copies
        # must never share/overwrite the same target under a TOCTOU race.
        dest.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise V10RollbackRehearsalDenied(
            "v9 rollback rehearsal target already claimed"
        ) from exc
    try:
        for scope in ("data","code"):
            shutil.copytree(
                backup/scope,dest/scope,symlinks=True,
                copy_function=shutil.copy2,
            )
        return verify_v9_restore_rehearsal(
            backup,dest,expected_manifest_sha256=expected_manifest_sha256,
        )
    except Exception as exc:
        # Keep a partial clone for diagnosis. Never claim restored.
        raise V10RollbackRehearsalDenied(
            "offline v9 rollback rehearsal failed; partial clone unusable"
        ) from exc


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    opts=parser.add_mutually_exclusive_group(required=True)
    opts.add_argument("--rehearse-restore",type=Path)
    opts.add_argument("--verify-restored",type=Path)
    parser.add_argument("--backup",required=True,type=Path)
    parser.add_argument("--expected-manifest-sha256",required=True)
    parser.add_argument("--protect-root",action="append",type=Path,default=[])
    args=parser.parse_args(argv)
    try:
        if args.rehearse_restore is not None:
            result=rehearse_v9_restore(
                args.backup,args.rehearse_restore,
                expected_manifest_sha256=args.expected_manifest_sha256,
                protected=tuple(args.protect_root),
            )
        else:
            result=verify_v9_restore_rehearsal(
                args.backup,args.verify_restored,
                expected_manifest_sha256=args.expected_manifest_sha256,
            )
        print(json.dumps(result,sort_keys=True))
        return 0
    except (V10StageDenied,MigrationSafetyError,OSError,ValueError,TypeError) as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "message":"v9 isolated recovery proof incomplete; no live rollback permitted",
            "live_rollback_authorized":False,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Copy-only UID/GID rebind of a fully verified v10 candidate stage.

This is a PRIVILEGED, OFFLINE, one-shot development utility. The source
must be the **new** already-validated candidate copy, never v9 /data,
Portainer's running volume or the immutable backup/rollback. The target
must be an entirely NEW disjoint path on a separate writable staging
mount. Every original byte, symlink, original mode, directory and user
xattr must survive (only the owner UID/GID of the NEW copy changes).

A green report does NOT authorize live deployment or untrusted plugin
execution. The original source candidate and the full v9 rollback stay
unchanged and independently recoverable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys

from v10_migration_safety import (
    MigrationSafetyError,inventory,_directory_inventory,
    _xattr_inventory,
)
from v10_state_transition import (
    _safe_destination,V10StageDenied,verify_fresh,
    verify_upgrade_stage,
)


class V10CopyOnlyUidDenied(PermissionError):
    """The copy was not proven fully intact or UID conversion was unsafe."""


def _snapshot(data:Path)->tuple:
    roots={"data":data}
    return (
        inventory(roots),
        _directory_inventory(roots),
        _xattr_inventory(roots),
    )


def _tree_paths(root:Path)->tuple[Path,...]:
    """Trusted copies only, leaf-first; never follow any symlink."""
    result=[root]
    for folder,dirs,files in os.walk(
        root,followlinks=False,
        onerror=lambda e: (_ for _ in ()).throw(
            V10CopyOnlyUidDenied("cannot enumerate complete new candidate")
        ),
    ):
        for name in (*dirs,*files):
            path=Path(folder)/name
            info=path.lstat()
            if not (stat.S_ISDIR(info.st_mode)
                    or stat.S_ISREG(info.st_mode)
                    or stat.S_ISLNK(info.st_mode)):
                raise V10CopyOnlyUidDenied("unsupported file in copied candidate")
            if stat.S_ISREG(info.st_mode) and info.st_nlink!=1:
                raise V10CopyOnlyUidDenied(
                    "hardlinked candidate needs separate migration policy"
                )
            result.append(path)
    return tuple(sorted(result,key=lambda p:len(p.parts),reverse=True))


def _assert_mapped_owners(paths:tuple[Path,...],uid:int,gid:int)->None:
    for path in paths:
        s=path.lstat()
        if s.st_uid!=uid or s.st_gid!=gid:
            raise V10CopyOnlyUidDenied(
                "new candidate contains incomplete UID/GID conversion"
            )


def copy_verified_candidate_to_uid(
    *,mode:str,source_stage:Path,destination:Path,
    target_uid:int,target_gid:int,
    original_backup:Path|None=None,pinned_manifest_sha256:str|None=None,
    protected:tuple[Path,...]=(),
)->dict:
    if (os.name!="posix" or os.geteuid()!=0 or
        type(target_uid) is not int or target_uid<1 or
        type(target_gid) is not int or target_gid<1):
        raise V10CopyOnlyUidDenied(
            "privileged offline operator required for nonroot owner mapping"
        )
    if (
        mode not in {"fresh","upgrade"}
        or not isinstance(source_stage,Path)
        or not source_stage.is_absolute()
        or source_stage.is_symlink()
        or not source_stage.is_dir()
    ):
        raise V10CopyOnlyUidDenied("verified disjoint candidate origin required")
    if mode=="fresh" and (original_backup is not None
                          or pinned_manifest_sha256 is not None):
        raise V10CopyOnlyUidDenied("fresh owner mapping cannot read v9 backup")
    if mode=="upgrade" and (
        not isinstance(original_backup,Path)
        or not original_backup.is_absolute()
        or not isinstance(pinned_manifest_sha256,str)
    ):
        raise V10CopyOnlyUidDenied(
            "original v9 pinned complete snapshot required for owner mapping"
        )
    try:
        # BEFORE copying, audit every original v9-preserved file, mode,
        # xattr, SQLite row and the exact migration stage marker.
        if mode=="upgrade":
            verify_upgrade_stage(
                original_backup,source_stage,
                expected_manifest_sha256=pinned_manifest_sha256,
            )
        else:
            verify_fresh(source_stage)
        source_data=source_stage/"data"
        original=_snapshot(source_data)
        # Excludes original sources/backups/rollback and protected live roots,
        # even if an operator accidentally gives /data as the new destination.
        exclude=(source_stage,*protected)
        if original_backup is not None:
            exclude=(*exclude,original_backup)
        dest=_safe_destination(destination,exclude)
        dest.mkdir(mode=0o700)
        target_data=dest/"data"
        shutil.copytree(
            source_data,target_data,symlinks=True,copy_function=shutil.copy2,
        )
        if _snapshot(target_data)!=original:
            raise V10CopyOnlyUidDenied(
                "copied candidate bytes, SQLite, modes or xattrs differ"
            )
        # UID changes ONLY on the NEW copy, never source, old backup or
        # original v9 live volume. No recursive chmod: mode bits retained.
        paths=_tree_paths(dest)
        for path in paths:
            os.chown(path,target_uid,target_gid,follow_symlinks=False)
        _assert_mapped_owners(paths,target_uid,target_gid)
        if _snapshot(target_data)!=original:
            raise V10CopyOnlyUidDenied(
                "UID/GID rebind lost candidate content or filesystem metadata"
            )
        if _snapshot(source_data)!=original:
            raise V10CopyOnlyUidDenied(
                "source candidate changed while converting a separate copy"
            )
        if mode=="upgrade":
            verify_upgrade_stage(
                original_backup,dest,
                expected_manifest_sha256=pinned_manifest_sha256,
            )
        else:
            verify_fresh(dest)
        # Only after ALL comparisons, record the operation outside the data
        # root (never modifying the original version-3 staged file manifest).
        note=dest/".postmaster-v10-copied-owner.json"
        with note.open("x",encoding="utf-8") as file:
            json.dump({
                "format_version":1,
                "mode":mode,
                "runtime_uid":target_uid,
                "runtime_gid":target_gid,
                "original_backup_manifest_sha256":pinned_manifest_sha256,
                "source_stage_preserved":True,
                "state":"COPIED_AND_VERIFIED_NOT_ACTIVATED",
                "live_cutover_authorized":False,
            },file,sort_keys=True)
            file.write("\n")
        os.chmod(note,0o600)
        os.chown(note,target_uid,target_gid)
        _assert_mapped_owners(_tree_paths(dest),target_uid,target_gid)
        return {
            "ok":True,"mode":mode,
            "uid_mapped_candidate_copy":True,
            "source_stage_unchanged":True,
            "original_v9_snapshot_unchanged":True,
            "copied_file_inventory_verified":True,
            "owner_only_filesystem_permissions_preserved":True,
            "candidate_test_only":True,
            "live_cutover_authorized":False,
        }
    except (OSError,ValueError,TypeError,MigrationSafetyError,shutil.Error) as exc:
        # A partial destination is forensic evidence, NOT activation ready.
        raise V10CopyOnlyUidDenied(
            "copy-only UID mapping incomplete; new candidate unusable"
        ) from exc


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fresh",action="store_true")
    mode.add_argument("--upgrade",action="store_true")
    parser.add_argument("--source-stage",type=Path,required=True)
    parser.add_argument("--destination",type=Path,required=True)
    parser.add_argument("--target-uid",type=int,required=True)
    parser.add_argument("--target-gid",type=int,required=True)
    parser.add_argument("--backup",type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--protect-root",action="append",type=Path,default=[])
    args=parser.parse_args(argv)
    try:
        result=copy_verified_candidate_to_uid(
            mode="fresh" if args.fresh else "upgrade",
            source_stage=args.source_stage,
            destination=args.destination,
            target_uid=args.target_uid,target_gid=args.target_gid,
            original_backup=args.backup,
            pinned_manifest_sha256=args.manifest_sha256,
            protected=tuple(args.protect_root),
        )
        print(json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "detail":"copy-only candidate owner conversion denied",
            "candidate_test_only":True,"live_cutover_authorized":False,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    raise SystemExit(main())


__all__=["copy_verified_candidate_to_uid","V10CopyOnlyUidDenied"]

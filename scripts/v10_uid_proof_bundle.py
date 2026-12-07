#!/usr/bin/env python3
"""Read-only original v9 backup/rollback/private-env -> new OCI-UID proof bundle.

This does not convert or open the live v9 volumes for writing, and does NOT
replace the full pinned original snapshot or its independently recoverable
rollback. It copies already-verified snapshot+rollback and both approved
private env files to ONE entirely new, owner-private staging tree for the
actual v10 native nonroot container to revalidate.

A separate one-shot offline operator (not Core/Runner) may run this as root
inside a container with ONLY new target writable and original trees mounted
read-only. Complete original backup/restore semantics and environment bytes
must verify again after the UID transition. Never prints private paths,
credentials or business identities. No activation/rollback is performed.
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
    _directory_inventory,_xattr_inventory,inventory,
)
from v10_state_transition import _safe_destination,_validate_backup
from v10_v9_restore_rehearsal import verify_v9_restore_rehearsal
from v10_external_config_audit import (
    read_private_env_values,compare_legacy_environment,
)
from v10_uid_reowner import _tree_paths,_assert_mapped_owners


class V10OwnerProofBundleDenied(PermissionError):
    """No trustworthy owner-mapped original rollback/config proof exists."""


def _fingerprint(path:Path)->str:
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()


def _inventory(root:Path)->tuple:
    roots={"bundle":root}
    return (
        inventory(roots),
        _directory_inventory(roots),
        _xattr_inventory(roots),
    )


def prepare_private_oci_proof_bundle(
    *,original_backup:Path,original_rollback:Path,
    old_private_env:Path,candidate_private_env:Path,
    pinned_manifest_sha256:str,destination:Path,
    target_uid:int,target_gid:int,
    protected:tuple[Path,...]=(),
)->dict:
    if (
        os.name!="posix" or os.geteuid()!=0
        or type(target_uid) is not int or target_uid<1
        or type(target_gid) is not int or target_gid<1
        or not all(isinstance(p,Path) and p.is_absolute() and not p.is_symlink()
                   for p in (original_backup,original_rollback,
                             old_private_env,candidate_private_env,destination))
    ):
        raise V10OwnerProofBundleDenied(
            "privileged offline owner-proof input and nonroot target required"
        )
    for source in (original_backup,original_rollback):
        if not source.is_dir():
            raise V10OwnerProofBundleDenied("original snapshot/rollback not a full directory")
    for source in (old_private_env,candidate_private_env):
        if not source.is_file():
            raise V10OwnerProofBundleDenied("original external private config unavailable")
    if len({
        original_backup.resolve(strict=True),
        original_rollback.resolve(strict=True),
        old_private_env.resolve(strict=True),
        candidate_private_env.resolve(strict=True),
    })!=4:
        raise V10OwnerProofBundleDenied("original secret/rollback roots overlap")
    # Verified original state must be complete BEFORE creating the new root.
    _validate_backup(original_backup,pinned_manifest_sha256)
    verify_v9_restore_rehearsal(
        original_backup,original_rollback,
        expected_manifest_sha256=pinned_manifest_sha256,
    )
    old=read_private_env_values(old_private_env)
    proposed=read_private_env_values(candidate_private_env)
    compare_legacy_environment(old,proposed)
    old_hash=_fingerprint(old_private_env)
    new_hash=_fingerprint(candidate_private_env)
    expected={
        "snapshot":_inventory(original_backup),
        "rollback":_inventory(original_rollback),
    }
    sources=(
        original_backup,original_rollback,
        old_private_env,candidate_private_env,*protected,
    )
    dest=_safe_destination(destination,sources)
    dest.mkdir(mode=0o700)
    stage="copy_private_sources"
    try:
        private=dest/"private"
        private.mkdir(mode=0o700)
        shutil.copytree(
            original_backup,dest/"snapshot",
            symlinks=True,copy_function=shutil.copy2,
        )
        shutil.copytree(
            original_rollback,dest/"rollback",
            symlinks=True,copy_function=shutil.copy2,
        )
        shutil.copy2(old_private_env,private/"old.env")
        shutil.copy2(candidate_private_env,private/"new.env")
        security=dest/"security"
        security.mkdir(mode=0o700)
        stage="verify_copied_private_sources"
        if (_inventory(dest/"snapshot")!=expected["snapshot"]
            or _inventory(dest/"rollback")!=expected["rollback"]):
            raise V10OwnerProofBundleDenied(
                "new snapshot or rollback copy lost bytes, SQLite, modes or xattrs"
            )
        if (_fingerprint(private/"old.env")!=old_hash
            or _fingerprint(private/"new.env")!=new_hash):
            raise V10OwnerProofBundleDenied(
                "original external private environment changed during copy"
            )
        stage="copy_only_owner_mapping"
        # Change only NEW bundle. After this operation, default nonroot
        # Core can read its own copied backup/rollback and secrets.
        for path in _tree_paths(dest):
            os.chown(path,target_uid,target_gid,follow_symlinks=False)
        _assert_mapped_owners(_tree_paths(dest),target_uid,target_gid)
        stage="post_owner_integrity_verification"
        _validate_backup(dest/"snapshot",pinned_manifest_sha256)
        verify_v9_restore_rehearsal(
            dest/"snapshot",dest/"rollback",
            expected_manifest_sha256=pinned_manifest_sha256,
        )
        if (_inventory(dest/"snapshot")!=expected["snapshot"]
            or _inventory(dest/"rollback")!=expected["rollback"]
            or _fingerprint(private/"old.env")!=old_hash
            or _fingerprint(private/"new.env")!=new_hash):
            raise V10OwnerProofBundleDenied(
                "owner mapping changed original backup or private configuration"
            )
        if (read_private_env_values(private/"old.env")!=old
            or read_private_env_values(private/"new.env")!=proposed):
            raise V10OwnerProofBundleDenied(
                "new nonroot Core private configuration differs from original"
            )
        # Originals must remain cryptographically verifiable too.
        _validate_backup(original_backup,pinned_manifest_sha256)
        verify_v9_restore_rehearsal(
            original_backup,original_rollback,
            expected_manifest_sha256=pinned_manifest_sha256,
        )
        if (_fingerprint(old_private_env)!=old_hash
            or _fingerprint(candidate_private_env)!=new_hash):
            raise V10OwnerProofBundleDenied(
                "original private application settings changed during copy"
            )
        stage="private_receipt_write"
        receipt=dest/".postmaster-v10-owner-proof.json"
        with receipt.open("x",encoding="utf-8") as file:
            json.dump({
                "format_version":1,
                "original_manifest_sha256":pinned_manifest_sha256,
                "runtime_uid":target_uid,"runtime_gid":target_gid,
                "full_legacy_rollback_verified":True,
                "external_environment_original_bytes_preserved":True,
                "state":"COPIED_PRIVATE_TEST_INPUTS_NOT_ACTIVATED",
                "live_cutover_authorized":False,
            },file,sort_keys=True)
            file.write("\n")
        os.chmod(receipt,0o600)
        os.chown(receipt,target_uid,target_gid)
        _assert_mapped_owners(_tree_paths(dest),target_uid,target_gid)
        return {
            "ok":True,"private_proof_bundle_ready":True,
            "original_v9_snapshot_unchanged":True,
            "new_runtime_uid":target_uid,
            "new_security_ledger_is_empty":True,
            "original_environment_values_preserved":True,
            "original_v9_rollback_verified":True,
            "candidate_test_only":True,
            "live_cutover_authorized":False,
        }
    except Exception as exc:
        denied=V10OwnerProofBundleDenied(
            "new owner-mapped proof bundle partial and NOT usable"
        )
        denied.failed_step=stage
        raise denied from exc


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-backup",type=Path,required=True)
    parser.add_argument("--original-rollback",type=Path,required=True)
    parser.add_argument("--old-private-env",type=Path,required=True)
    parser.add_argument("--candidate-env",type=Path,required=True)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--destination",type=Path,required=True)
    parser.add_argument("--target-uid",type=int,required=True)
    parser.add_argument("--target-gid",type=int,required=True)
    parser.add_argument("--protect-root",action="append",type=Path,default=[])
    args=parser.parse_args(argv)
    try:
        print(json.dumps(prepare_private_oci_proof_bundle(
            original_backup=args.original_backup,
            original_rollback=args.original_rollback,
            old_private_env=args.old_private_env,
            candidate_private_env=args.candidate_env,
            pinned_manifest_sha256=args.manifest_sha256,
            destination=args.destination,
            target_uid=args.target_uid,target_gid=args.target_gid,
            protected=tuple(args.protect_root),
        ),sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "detail":"original proof/config owner transition incomplete",
            "failed_step":getattr(exc,"failed_step","input_validation"),
            "candidate_test_only":True,
            "live_cutover_authorized":False,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    raise SystemExit(main())


__all__=["prepare_private_oci_proof_bundle","V10OwnerProofBundleDenied"]

#!/usr/bin/env python3
"""Opt-in STRICT offline v9→v10 source/target four-store host parity.

The trusted source digests are NOT calculated from the proposed target:
they come from backup_manifest records inside a version-3 FULL backup
whose MANIFEST SHA-256 was separately pinned before staging. The existing
v10 cutover audit and private environment comparator remain additional
mandatory checks. This cannot initiate or authorize a real deployment.

The currently supported strict adapter is the original v9.8.x SQLite
layout with all four stores + two key files resident in /data. Older
variants or paths inside legacy mcp_code REQUIRE A SEPARATE ADAPTER, not
fabricated empty state or a silently skipped verifier.
"""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Mapping

from postmaster.core_candidate_mail_identity_parity_v10 import (
    FrozenMailIdentityParityDenied,
    prove_frozen_four_store_mail_identity_parity_v10,
)
from v10_configured_storage_audit import LEGACY_DEFAULTS
from v10_cutover_audit import V10DataAuditDenied
from v10_state_path_audit import _parse_legacy_path, expected_migrated_setting
from v10_state_transition import _validate_backup, V10StageDenied
from v10_migration_safety import MigrationSafetyError

_DATABASE_KEYS={
    "file_store":"FILE_STORE_DB_PATH",
    "scheduler":"SCHEDULER_DB_PATH",
    "tracking":"EMAIL_ANALYTICS_DB_PATH",
    "mail_accounts":"MAIL_ACCOUNTS_DB_PATH",
}
_SECRET_KEYS={
    "mail_accounts":"MAIL_ACCOUNTS_KEY_PATH",
    "tracking":"EMAIL_ANALYTICS_KEY_PATH",
}
_FILE_ROOT="FILE_STORE_ROOT"


class V10StrictFourStoreDenied(V10DataAuditDenied):
    """Pinned manifest and configured original four-store parity missing."""


def _resolve(
    *,key:str,old:Mapping[str,bytes],new:Mapping[str,bytes],
    backup:Path,stage:Path,
) -> tuple[Path,Path,str]:
    if key not in LEGACY_DEFAULTS:
        raise V10StrictFourStoreDenied("unsupported original storage setting")
    raw=old.get(key,LEGACY_DEFAULTS[key])
    if type(raw) is not bytes:
        raise V10StrictFourStoreDenied("old configured storage path invalid")
    if key in old and new.get(key)!=expected_migrated_setting(key,raw):
        raise V10StrictFourStoreDenied("original storage path changed in v10")
    try:
        scope,rel=_parse_legacy_path(raw)
    except (V10StageDenied,UnicodeError,ValueError) as exc:
        raise V10StrictFourStoreDenied(
            "original configured state path cannot be reconciled"
        ) from exc
    if scope!="data" or not rel:
        raise V10StrictFourStoreDenied(
            "non-data-volume store requires explicit legacy migration adapter"
        )
    src_root=backup/"data"
    dst_root=stage/"data"
    for root in (src_root,dst_root):
        if root.is_symlink() or not root.is_dir():
            raise V10StrictFourStoreDenied("original or staged data root missing")
        resolved=root/rel
        try:
            if resolved.resolve(strict=False)!=resolved:
                raise V10StrictFourStoreDenied("configured store traverses linked path")
            if not resolved.is_relative_to(root):
                raise V10StrictFourStoreDenied("configured store escaped data root")
        except OSError as exc:
            raise V10StrictFourStoreDenied("configured store path could not be verified") from exc
    return src_root/rel,dst_root/rel,rel


def _pinned_backup_records(
    *,backup:Path,manifest_sha256:str,
) -> dict[str,dict]:
    try:
        # Validates exact source hash, complete v3 two-volume manifest,
        # original SQLite logical rows, modes and file/dir inventories.
        # Fail BEFORE comparing any untrusted target data.
        manifest=_validate_backup(backup,manifest_sha256)
        records=manifest["backup_manifest"]
        index={}
        for item in records:
            if item.get("scope")!="data" or item.get("kind")=="sqlite_sidecar":
                continue
            path=item.get("path")
            if type(path) is not str or path in index:
                raise V10StrictFourStoreDenied("ambiguous manifest store mapping")
            index[path]=item
        return index
    except (V10StageDenied,MigrationSafetyError,KeyError,ValueError,TypeError) as exc:
        raise V10StrictFourStoreDenied("full externally pinned backup manifest invalid") from exc


def _require_record(
    *,index:Mapping[str,dict],relative:str,kind:str,
) -> str:
    row=index.get(relative)
    if row is None or row.get("kind")!=kind:
        raise V10StrictFourStoreDenied("expected original store absent from verified manifest")
    digest=row.get("sha256")
    if type(digest) is not str or len(digest)!=64 or any(
        c not in "0123456789abcdef" for c in digest
    ):
        raise V10StrictFourStoreDenied("original manifest record digest invalid")
    return digest


def audit_strict_four_store_v10_backup(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],
    candidate_environment:Mapping[str,bytes],
    max_rows:int=150000,max_db_bytes:int=512*1024*1024,
) -> dict[str,object]:
    """Full original V3 backup pin → 4 store data + raw crypto key parity.

    Does not open live v9 data. All secrets stay in memory and no file names,
    account addresses or credential digests are included in the report.
    """
    if not isinstance(backup,Path) or not isinstance(stage,Path):
        raise V10StrictFourStoreDenied("absolute backup and stage required")
    if not backup.is_absolute() or not stage.is_absolute():
        raise V10StrictFourStoreDenied("absolute isolated offline roots required")
    if not isinstance(old_environment,Mapping) or not isinstance(candidate_environment,Mapping):
        raise V10StrictFourStoreDenied("trusted private original environment required")
    index=_pinned_backup_records(
        backup=backup,manifest_sha256=expected_manifest_sha256,
    )
    source={}
    target={}
    original_pins={}
    source_keys={}
    staged_keys={}
    key_pins={}
    for name,key in _DATABASE_KEYS.items():
        src,dst,rel=_resolve(
            key=key,old=old_environment,new=candidate_environment,
            backup=backup,stage=stage,
        )
        source[name]=src
        target[name]=dst
        original_pins[name]=_require_record(index=index,relative=rel,kind="sqlite")
    for name,key in _SECRET_KEYS.items():
        src,dst,rel=_resolve(
            key=key,old=old_environment,new=candidate_environment,
            backup=backup,stage=stage,
        )
        source_keys[name]=src
        staged_keys[name]=dst
        key_pins[name]=_require_record(index=index,relative=rel,kind="file")
    old_root,new_root,rel=_resolve(
        key=_FILE_ROOT,old=old_environment,new=candidate_environment,
        backup=backup,stage=stage,
    )
    try:
        receipt=prove_frozen_four_store_mail_identity_parity_v10(
            original=source,staged=target,
            expected_original_database_sha256=original_pins,
            original_keys=source_keys,staged_keys=staged_keys,
            expected_original_key_sha256=key_pins,
            original_file_root=old_root,
            staged_file_root=new_root,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
    except FrozenMailIdentityParityDenied as exc:
        raise V10StrictFourStoreDenied(
            "pinned original four-store no-loss admission failed"
        ) from exc
    if receipt.production_migration_authorized:
        raise V10StrictFourStoreDenied("strict offline verifier cannot grant deployment")
    return {
        "ok":True,
        "offline_only":True,
        "live_cutover_authorized":False,
        "strict_four_store_source_pinned":True,
        "original_mail_accounts":receipt.original_account_count,
        "verified_original_encrypted_mail_tokens":
            receipt.original_encrypted_secrets_decrypted,
        "pending_mail_sender_bindings":receipt.pending_scheduled_mail_accounts_reconciled,
        "original_tables_compared":receipt.original_database_tables_compared,
        "original_rows_compared":receipt.original_database_rows_compared,
        "original_unique_file_blobs_verified":receipt.original_stored_file_blobs_verified,
        "original_tracking_binary_hmac_key_preserved":
            receipt.tracking_original_hmac_bytes_preserved,
        "requires_all_other_store_and_secret_mount_compatibility":True,
    }


__all__=[
    "V10StrictFourStoreDenied",
    "audit_strict_four_store_v10_backup",
]

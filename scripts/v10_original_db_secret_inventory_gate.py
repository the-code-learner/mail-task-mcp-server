#!/usr/bin/env python3
"""Fail closed on UNKNOWN original Postmaster v9 SQLite or secret files.

The existing full externally pinned V3 backup captures EVERY original file
in TWO volumes, but exact physical copy is not enough to prove that a
new v10 app knows how to use historical plugin SQLite, credentials and
unmanaged project stores. This final optional development-only SENTINEL
classifies the SQLite and recognizable secret-file categories in the
complete original backup manifest. Any unclassified original SQLite DB
or key/PEM/P12/PFX/dot-env requires an EXPLICIT versioned extension adapter.

This is NOT a complete arbitrary file-type or plugin semantic inventory.
Opaque other files are still preserved by the prior full V3 backup and
their application integration needs separately reviewed adapters.
This module never scans live directories, opens writable v9 databases,
loads secret material into RAM or creates a new store.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Mapping

from v10_cutover_audit import V10DataAuditDenied
from v10_state_transition import (
    _validate_backup,verify_upgrade_stage,V10StageDenied,
)
from v10_migration_safety import MigrationSafetyError
from v10_strict_four_store_preflight import (
    _resolve,V10StrictFourStoreDenied,
)
from v10_strict_nine_service_preflight import (
    audit_strict_nine_service_v10_backup,V10StrictNineServiceDenied,
)


class V10OriginalInventoryDenied(V10DataAuditDenied):
    """Unaccounted historical v9 user or plugin data requires an adapter."""


_DB_KEYS=(
    "FILE_STORE_DB_PATH",
    "SCHEDULER_DB_PATH",
    "EMAIL_ANALYTICS_DB_PATH",
    "MAIL_ACCOUNTS_DB_PATH",
    "CONTEXT_DB_PATH",
    "MAILBOX_CACHE_DB_PATH",
)
_KEY_KEYS=(
    "MAIL_ACCOUNTS_KEY_PATH",
    "EMAIL_ANALYTICS_KEY_PATH",
    "UNSUBSCRIBE_KEY_PATH",
)
_FIXED_DB_FILES=(
    "contacts-v984.db","tracking-approvals-v990.db",
)
_EXTRA_SECRET_SUFFIXES=(".key",".pem",".p12",".pfx",".env")
_MAX_RECORDS=200000


def _is_secret_like(path:str)->bool:
    """Conservative path category, NEVER content sniff/secret exposure."""
    name=path.rsplit("/",1)[-1].lower()
    return (
        name==".env" or name.startswith(".env.")
        or name.endswith(_EXTRA_SECRET_SUFFIXES)
        or name.endswith((".credentials",".secret"))
    )


def _audit_original_inventory(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],
    candidate_environment:Mapping[str,bytes],
    max_records:int=_MAX_RECORDS,
    structured_data_preview:bool=False,
)->dict[str,object]:
    """Full 8-store/9-service semantics plus ALL source DB/secret sentinels.

    Do not infer the original's database/key inventory from *only the new
    target*. The original two-volume backup manifest is independently
    pinned BEFORE staging, and the original source path classification
    is compared against actual old Portainer env-backed locations.
    """
    if (
        not isinstance(backup,Path) or not backup.is_absolute()
        or not isinstance(stage,Path) or not stage.is_absolute()
        or type(max_records) is not int or not 1<=max_records<=_MAX_RECORDS
        or not isinstance(old_environment,Mapping)
        or not isinstance(candidate_environment,Mapping)
    ):
        raise V10OriginalInventoryDenied(
            "original full backup, private configuration and bounded inventory required"
        )
    try:
        # Must never allow a new SQLite/key inventory shortcut to skip
        # exact historical rows, SMTP consent or encrypted key provenance.
        prior=audit_strict_nine_service_v10_backup(
            backup=backup,stage=stage,
            expected_manifest_sha256=expected_manifest_sha256,
            old_environment=old_environment,
            candidate_environment=candidate_environment,
        )
        manifest=_validate_backup(backup,expected_manifest_sha256)
        if (
            not prior["strict_nine_service_source_pinned"]
            or prior["live_cutover_authorized"]
            or manifest["format_version"]!=3
            or manifest["source_scopes"]!=["code","data"]
        ):
            raise V10OriginalInventoryDenied(
                "complete authenticated original nine-service evidence absent"
            )
        records=manifest.get("backup_manifest")
        if (
            not isinstance(records,list) or len(records)>max_records
            or not records
        ):
            raise V10OriginalInventoryDenied(
                "original secret/SQLite inventory incomplete or exceeds budget"
            )
        approved_db={("data",name) for name in _FIXED_DB_FILES}
        approved_keys=set()
        _,_,blobs_root=_resolve(
            key="FILE_STORE_ROOT",old=old_environment,
            new=candidate_environment,backup=backup,stage=stage,
        )
        stored_blob_prefix=blobs_root.rstrip("/")+"/blobs/"
        for key in _DB_KEYS:
            _,_,relative=_resolve(
                key=key,old=old_environment,new=candidate_environment,
                backup=backup,stage=stage,
            )
            approved_db.add(("data",relative))
        for key in _KEY_KEYS:
            _,_,relative=_resolve(
                key=key,old=old_environment,new=candidate_environment,
                backup=backup,stage=stage,
            )
            approved_keys.add(("data",relative))
        if (
            len(approved_db)!=len(_DB_KEYS)+len(_FIXED_DB_FILES)
            or len(approved_keys)!=len(_KEY_KEYS)
            or approved_db & approved_keys
        ):
            raise V10OriginalInventoryDenied(
                "two independently declared original state identities overlap"
            )
        structured_receipt=None
        if structured_data_preview:
            # No caller-supplied path exception or precomputed receipt.
            # Verify against the same original manifest and environment.
            from v10_original_structured_data_backup import (
                verified_original_structured_data,OriginalStructuredDataDenied,
                _KEY,_DEFAULT,
            )
            from v10_state_path_audit import _parse_legacy_path
            try:
                with verified_original_structured_data(
                    backup=backup,stage=stage,
                    expected_manifest_sha256=expected_manifest_sha256,
                    old_environment=old_environment,
                    candidate_environment=candidate_environment,
                ) as (source,receipt):
                    structured_receipt=dict(receipt)
                    if source is not None:
                        scope,relative=_parse_legacy_path(old_environment.get(_KEY,_DEFAULT))
                        identity=(scope,relative)
                        if scope!="data" or identity in approved_db or identity in approved_keys:
                            raise V10OriginalInventoryDenied("overlapping native store identities")
                        approved_db.add(identity)
            except OriginalStructuredDataDenied:
                raise V10OriginalInventoryDenied("native structured data source verification failed") from None
        all_db=set()
        all_secrets=set()
        original_file_count=0
        processed=set()
        digest=hashlib.sha256(
            b"postmaster.v10.v3.known-original-sqlite-secret.v1\0"
        )
        for item in records:
            if not isinstance(item,dict):
                raise V10OriginalInventoryDenied("original V3 source record malformed")
            scope=item.get("scope")
            relative=item.get("path")
            kind=item.get("kind")
            sha=item.get("sha256")
            if (
                scope not in ("data","code")
                or type(relative) is not str or not relative
                or type(kind) is not str
                or type(sha) is not str or len(sha)!=64
                or any(c not in "0123456789abcdef" for c in sha)
            ):
                raise V10OriginalInventoryDenied(
                    "untrusted full backup inventory record"
                )
            identity=(scope,relative)
            if identity in processed:
                raise V10OriginalInventoryDenied(
                    "two original files occupy the same state identity"
                )
            processed.add(identity)
            if kind=="sqlite_sidecar":
                continue
            original_file_count+=1
            if kind=="sqlite":
                all_db.add(identity)
            elif (
                kind=="file"
                and not (scope=="data" and relative.startswith(stored_blob_prefix))
            ):
                # A plugin may store a REAL SQLite database under .cache,
                # .dat, .bin etc. The V3 inventory classifies SQLite by
                # suffix only. Inspect exactly 16 source bytes to avoid
                # silently treating a disguised live database as an
                # inert opaque file. User-uploaded stored-file blobs are
                # already fully SHA/size checked by the FileStore proof
                # and must NOT be confused with an active plugin DB.
                try:
                    path=backup/scope/relative
                    with path.open("rb") as source_file:
                        if source_file.read(16)==b"SQLite format 3\x00":
                            all_db.add(identity)
                except OSError as exc:
                    raise V10OriginalInventoryDenied(
                        "original persistent state header could not be inspected"
                    ) from exc
            if (
                kind in ("file","sqlite","symlink")
                and _is_secret_like(relative)
            ):
                all_secrets.add(identity)
            # Domain-separate the manifest's canonical immutable source
            # records: this digest contains NO plaintext or secret bytes.
            digest.update(scope.encode("ascii")+b"\0")
            digest.update(relative.encode("utf-8")+b"\0")
            digest.update(kind.encode("ascii")+b"\0")
            digest.update(bytes.fromhex(sha))
        if not approved_db<=all_db:
            raise V10OriginalInventoryDenied(
                "previously verified original service SQLite schema no longer inventoried"
            )
        if not approved_keys<=all_secrets:
            raise V10OriginalInventoryDenied(
                "one original registered encryption/signing key was omitted"
            )
        unknown_db=all_db-approved_db
        unknown_secret=all_secrets-approved_keys
        if unknown_db or unknown_secret:
            # Paths and key names may embed personal/project metadata.
            # Do NOT disclose them in exceptions, audit output or logs.
            raise V10OriginalInventoryDenied(
                "additional old SQLite/secret containers need reviewed versioned plugin adapter"
            )
        stage_receipt=verify_upgrade_stage(
            backup,stage,expected_manifest_sha256=expected_manifest_sha256,
        )
        if not stage_receipt.get("ok"):
            raise V10OriginalInventoryDenied(
                "complete original source-to-stage physical archive parity absent"
            )
        digest.update(bytes.fromhex(expected_manifest_sha256))
        result={
            **prior,
            "strict_original_db_secret_inventory_source_pinned":not structured_data_preview,
            "original_sqlite_databases_classified":len(all_db),
            "original_secret_containers_classified":len(all_secrets),
            "original_persistent_files_inventory_checked":original_file_count,
            "unclassified_original_sqlite_databases":0,
            "unclassified_original_secret_containers":0,
            "original_inventory_sha256":digest.hexdigest(),
            "requires_any_other_plugin_or_opaque_state_adapter":True,
            "requires_independently_reviewed_oci_and_live_rollback":True,
            "live_cutover_authorized":False,
        }
        if structured_data_preview:
            # Do NOT issue the legacy eight-store admission flag.
            result.update({
                "strict_original_native_inventory_preview_verified":True,
                "structured_data_backup_receipt":structured_receipt,
                "native_ninth_runtime_admission_verified":False,
                "production_ready":False,
            })
        return result
    except (
        V10StrictNineServiceDenied,V10StrictFourStoreDenied,
        V10StageDenied,MigrationSafetyError,UnicodeError,TypeError,
        KeyError,ValueError,OverflowError,
    ) as exc:
        raise V10OriginalInventoryDenied(
            "original v9 database, secret or full archive inventory not proven"
        ) from exc


__all__=[
    "V10OriginalInventoryDenied",
    "audit_strict_original_db_secret_inventory_v10",
]


def audit_strict_original_db_secret_inventory_v10(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],
    candidate_environment:Mapping[str,bytes],
    max_records:int=_MAX_RECORDS,
)->dict[str,object]:
    """Original eight-store activation prerequisite; semantics unchanged."""
    return _audit_original_inventory(
        backup=backup,stage=stage,expected_manifest_sha256=expected_manifest_sha256,
        old_environment=old_environment,candidate_environment=candidate_environment,
        max_records=max_records,structured_data_preview=False,
    )


def preview_original_native_inventory_with_structured_data(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],candidate_environment:Mapping[str,bytes],
    explicit_development_opt_in:bool=False,max_records:int=_MAX_RECORDS,
)->dict[str,object]:
    """Nine-store inventory evidence only; never authorizes runtime startup."""
    if explicit_development_opt_in is not True:
        raise V10OriginalInventoryDenied("explicit native inventory preview required")
    return _audit_original_inventory(
        backup=backup,stage=stage,expected_manifest_sha256=expected_manifest_sha256,
        old_environment=old_environment,candidate_environment=candidate_environment,
        max_records=max_records,structured_data_preview=True,
    )

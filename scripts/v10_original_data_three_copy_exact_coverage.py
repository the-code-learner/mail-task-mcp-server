"""Prove no original v9 DATA manifest file was lost between THREE v10 copies.

The trusted first-party host independently verifies:
  1. signed full original v9 DATA+CODE, independent v9 rollback,
  2. all eight HMAC-sealed SQLite private file copies,
  3. all SHA256 HMAC-sealed first-party StoredFile blob copies and orphans,
  4. all AES256-GCM sealed inert legacy/secret residual data.
This is strict SET PARTITION + per-file original V3 digest/size/type proof,
NOT an HTTP service, writable migration, mail dispatcher or cutover.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import stat
from typing import Any

from v10_original_eight_db_private_derivative import (
    _read_manifest as _db_manifest,
)
from v10_original_file_blobs_private_derivative import (
    _read_manifest as _blob_manifest,
)
from v10_original_opaque_data_sealed_vault import (
    _read_manifest as _opaque_manifest,
    verify_original_v9_opaque_data_vault,
)
from v10_state_transition import _validate_backup
from v10_strict_four_store_preflight import _pinned_backup_records


class OriginalV10DataThreeCopyCoverageDenied(RuntimeError):
    """Fixed refusal; no legacy filenames, private paths or key material."""


def _deny()->None:
    raise OriginalV10DataThreeCopyCoverageDenied(
        "original v9 data manifest three-copy physical coverage denied"
    )


def audit_original_v9_data_three_copy_coverage(
    *,opaque_derivative_parameters:dict[str,Any],
    explicit_development_opt_in:bool=False,
)->dict[str,Any]:
    """Full V3 DATA manifest exact union of authenticated private partitions."""
    try:
        if (
            explicit_development_opt_in is not True
            or not isinstance(opaque_derivative_parameters,dict)
        ):
            _deny()
        checked=verify_original_v9_opaque_data_vault(
            **opaque_derivative_parameters,
        )
        if (
            checked.get("authenticated_aes256gcm_chunk_readback_verified") is not True
            or checked.get("bound_to_original_private_eight_sqlite_and_file_blobs") is not True
            or checked.get("production_ready") is not False
            or checked.get("live_cutover_authorized") is not False
        ):
            _deny()
        blob_params=opaque_derivative_parameters["blob_derivative_parameters"]
        db_params=blob_params["database_derivative_parameters"]
        store=blob_params["store"]
        mount=store._mount
        backup=mount._backup
        pin=db_params["offline_install_parameters"]["pinned_manifest_sha256"]
        candidate=opaque_derivative_parameters["candidate_name"]
        manifest=_validate_backup(backup,pin)
        originals=_pinned_backup_records(
            backup=backup,manifest_sha256=pin,
        )
        sqlite_doc=_db_manifest(
            db_params["root"]/candidate/"manifest.json",
        )["payload"]
        blob_doc=_blob_manifest(
            blob_params["root"]/candidate/"manifest.json",
        )["payload"]
        opaque_doc=_opaque_manifest(
            opaque_derivative_parameters["root"]/candidate/"manifest.json",
        )["payload"]
        if (
            sqlite_doc.get("original_eight_stores") is None
            or blob_doc.get("blobs") is None
            or opaque_doc.get("files") is None
            or opaque_doc.get("symlinks") is None
        ):
            _deny()
        observed={}
        counts={"sqlite":0,"blobs":0,"opaque_files":0,"symlinks":0}
        def take(relative:str,*,kind:str,size:int,digest:str,
                 mode:int|None=None,link_target:str|None=None)->None:
            if (
                type(relative) is not str or relative in observed
                or type(kind) is not str or kind not in ("file","sqlite","symlink")
                or type(size) is not int or size<0
                or type(digest) is not str or len(digest)!=64
                or any(c not in "0123456789abcdef" for c in digest)
            ):
                _deny()
            source=originals.get(relative)
            if (
                source is None or source.get("kind")!=kind
                or source.get("bytes")!=size or source.get("sha256")!=digest
            ):
                _deny()
            if kind=="symlink":
                if (
                    type(link_target) is not str
                    or source.get("link_target")!=link_target
                ):
                    _deny()
            elif type(mode) is not int or source.get("mode")!=mode:
                _deny()
            observed[relative]=True
        sql=sqlite_doc["original_eight_stores"]
        if type(sql) is not dict or set(sql)!=set(mount._stores):
            _deny()
        for name,record in sql.items():
            pinned=mount._stores[name]
            relative=record.get("relative")
            ident=record.get("source_identity")
            if (
                relative!=pinned.relative
                or type(ident) is not list or len(ident)!=8
                or record.get("source_sha256")!=pinned.physical_sha256
            ):
                _deny()
            take(
                relative,kind="sqlite",size=record["bytes"],
                digest=record["source_sha256"],
                mode=stat.S_IMODE(ident[3]),
            )
            counts["sqlite"]+=1
        if counts["sqlite"]!=8:
            _deny()
        blob_root=store.blob_root.relative_to(mount._stage/"data").as_posix()
        blobs=blob_doc["blobs"]
        if type(blobs) is not dict or len(blobs)>100000:
            _deny()
        for sha,entry in blobs.items():
            ident=entry.get("source_identity")
            if (
                type(sha) is not str or len(sha)!=64
                or type(ident) is not list or len(ident)!=8
            ):
                _deny()
            relative=blob_root+"/"+sha[:2]+"/"+sha[2:]
            take(
                relative,kind="file",size=entry["size"],
                digest=sha,mode=stat.S_IMODE(ident[3]),
            )
            counts["blobs"]+=1
        opaque=opaque_doc["files"]
        if type(opaque) is not dict or len(opaque)>32768:
            _deny()
        for relative,entry in opaque.items():
            take(
                relative,kind=entry["kind"],size=entry["size"],
                digest=entry["sha256"],mode=entry["mode"],
            )
            counts["opaque_files"]+=1
        symlinks=opaque_doc["symlinks"]
        if type(symlinks) is not dict or len(symlinks)>32768:
            _deny()
        for relative,entry in symlinks.items():
            take(
                relative,kind="symlink",size=0,
                digest=entry["source_sha256"],
                link_target=entry["target"],
            )
            counts["symlinks"]+=1
        # The source V3 manifest includes non-journal paths in original
        # data only. Even a perfectly signed but omitted extra user file
        # is NOT permitted to disappear during v10 migration.
        if set(observed)!=set(originals) or len(observed)!=len(originals):
            _deny()
        original_dirs=[
            x for x in manifest["backup_directories"]
            if x.get("scope")=="data"
        ]
        xattrs=[
            x for x in manifest["backup_user_xattrs"]
            if x.get("scope")=="data"
        ]
        if (
            opaque_doc["original_empty_directory_and_modes"]!=original_dirs
            or opaque_doc["original_user_extended_metadata_sha256"]!=xattrs
            or opaque_doc["raw_file_count"]!=counts["opaque_files"]
            or opaque_doc["inert_symlink_count"]!=counts["symlinks"]
            or blob_doc["metadata_rows"]<
               blob_doc["referenced_blobs"]
        ):
            _deny()
        # Hash only REVIEWED aggregate evidence. No private filename,
        # key, owner identity, ciphertext or plaintext in readiness.
        return {
            "kind":"postmaster.v10.preproduction.original-v9-data-three-derivative-coverage.v1",
            "original_v9_manifest_data_file_records_covered":len(originals),
            "source_pinned_original_sqlite_files":counts["sqlite"],
            "source_pinned_original_storedfile_blob_files":counts["blobs"],
            "source_pinned_original_opaque_files":counts["opaque_files"],
            "source_pinned_inert_original_symlinks":counts["symlinks"],
            "all_original_v9_data_manifest_paths_disjoint_and_covered":True,
            "all_original_v9_data_sha_size_mode_and_link_target_equal":True,
            "original_empty_directories_and_user_xattrs_inert_metadata_sealed":True,
            "independent_original_v9_data_code_rollback_preserved":True,
            "original_secrets_not_adopted_for_runtime":True,
            "original_historical_scheduled_mail_not_sent":True,
            "runtime_write_or_plugin_execution_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()

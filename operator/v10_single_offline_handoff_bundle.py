"""ONE first-party original install + signed OCI + single-YAML handoff.

Operator PREPRODUCTION offline only: this is the missing one-use integration
between the ORIGINAL full nine-service DATA+CODE physical backup/rollback
installer, independently signed Ed25519 actual OCI TAR leaf, original Docker
v9 named volume mapping and a single immutable-digest Compose artifact.

Never starts Core/Runner/Docker/Portainer, auto-sends mail, publishes an
image, or infers production authorizations from a signed release.
The operator has a separately owned 32-byte evidence HMAC key; its source
and the stage admission key MUST be different, and neither enters Compose.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from typing import Any

from v10_operator_signed_staging_preview import (
    _PREVIEW_REQUIRED,_PREVIEW_OPTIONAL,_STAGE_REQUIRED,_STAGE_OPTIONAL,
    preview_signed_v10_operator_staging,
    verify_original_v10_complete_install_bound_to_signed_preview,
)
from v10_original_complete_offline_install_workflow import (
    complete_original_v10_offline_install,
    verify_original_v10_complete_offline_install,
)
from v10_signed_image_archive_binding import verify_original_v10_signed_archive_pair
from v10_signed_runtime_compose_materializer import (
    materialize_v10_signed_single_yaml_runtime_preview,
)

_KIND="postmaster.v10.preproduction.one-offline-real-install-signed-oci-and-compose.v1"
_SECRET=b"postmaster.v10.preproduction.host-owned-one-use-original-install-oci-and-yaml.v1\0"
_REFUSAL="v10 one-use original install and immutable signed Core YAML handoff denied"
_MAX=4096


class V10OriginalSingleOfflineHandoffDenied(PermissionError):
    """Fixed refusal: no original path/account/signer/SMTP details."""


def _deny()->None:
    raise V10OriginalSingleOfflineHandoffDenied(_REFUSAL)


def _owner_file(path:Path,*,required:bool=False)->None:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.suffix!=".json" or path.is_symlink()
        or not path.parent.is_dir() or path.parent.is_symlink()
        or path.parent.resolve(strict=True)!=path.parent
    ):
        _deny()
    folder=path.parent.lstat()
    if (
        not stat.S_ISDIR(folder.st_mode)
        or folder.st_uid!=os.geteuid()
        or stat.S_IMODE(folder.st_mode)!=0o700
    ):
        _deny()
    if not required:
        if path.exists() or path.is_symlink():
            _deny()
        return
    try:
        info=path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o600
            or info.st_nlink!=1
            or not 1<=info.st_size<=_MAX
        ):
            _deny()
    except OSError:
        _deny()


def _read_receipt(path:Path)->dict[str,Any]:
    _owner_file(path,required=True)
    fd=-1
    try:
        before=path.lstat()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        opened=os.fstat(fd)
        marker=lambda s:(
            s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,
            s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns,
        )
        if marker(before)!=marker(opened):
            _deny()
        raw=os.read(fd,_MAX+1)
        if len(raw)!=before.st_size or marker(os.fstat(fd))!=marker(before):
            _deny()
        if marker(path.lstat())!=marker(before):
            _deny()
        def pairs(rows):
            seen={}
            for k,v in rows:
                if k in seen:
                    _deny()
                seen[k]=v
            return seen
        record=json.loads(raw,object_pairs_hook=pairs)
        if not isinstance(record,dict) or not record:
            _deny()
        return record
    except BaseException:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _read_owner_compose(path:Path)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.suffix not in (".yaml",".yml")
        or path.is_symlink() or not path.parent.is_dir()
    ):
        _deny()
    before=path.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid!=os.geteuid()
        or stat.S_IMODE(before.st_mode)!=0o600
        or before.st_nlink!=1
        or not 1<=before.st_size<=192*1024
    ):
        _deny()
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        meta=lambda s:(
            s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,
            s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns,
        )
        if meta(os.fstat(fd))!=meta(before):
            _deny()
        data=os.read(fd,192*1024+1)
        if (
            len(data)!=before.st_size
            or meta(os.fstat(fd))!=meta(before)
            or meta(path.lstat())!=meta(before)
        ):
            _deny()
        return data
    finally:
        os.close(fd)


def _write_once(path:Path,body:dict[str,Any])->None:
    _owner_file(path)
    raw=json.dumps(
        body,sort_keys=True,separators=(",",":"),
        ensure_ascii=True,allow_nan=False,
    ).encode("ascii")+b"\n"
    if not 1<=len(raw)<=_MAX:
        _deny()
    fd=-1
    try:
        fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        written=0
        while written<len(raw):
            count=os.write(fd,raw[written:])
            if count<=0:
                _deny()
            written+=count
        os.fsync(fd)
        info=os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1
        ):
            _deny()
    except BaseException:
        _deny()
    finally:
        if fd>=0:os.close(fd)
    parent=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)


def _validate(
    *,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    explicit_offline_preproduction_only:bool,
    require_existing:bool,
)->tuple[str,bytes]:
    if (
        explicit_offline_preproduction_only is not True
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not isinstance(preview_parameters,dict)
        or not _PREVIEW_REQUIRED.issubset(preview_parameters)
        or set(preview_parameters)-_PREVIEW_REQUIRED-_PREVIEW_OPTIONAL
        or not isinstance(offline_install_parameters,dict)
        or not _STAGE_REQUIRED.issubset(offline_install_parameters)
        or set(offline_install_parameters)-_STAGE_REQUIRED-_STAGE_OPTIONAL
        or not isinstance(planned_new_volume_names,dict)
        or set(planned_new_volume_names)!={"v10_data","plugin_private"}
        or preview_parameters.get("mode")!=offline_install_parameters.get("mode")
        or preview_parameters.get("mode") not in ("fresh","upgrade")
        or not isinstance(output_compose,Path)
        or not isinstance(output_receipt,Path)
        or output_compose.parent!=output_receipt.parent
        or output_compose==output_receipt
        or output_compose.suffix not in (".yaml",".yml")
    ):
        _deny()
    _owner_file(output_receipt,required=require_existing)
    if output_compose.exists() == (not require_existing):
        _deny()
    if output_compose.is_symlink():
        _deny()
    mode=preview_parameters["mode"]
    if (
        mode=="upgrade"
        and preview_parameters.get("proposed_new_volume_names")!=planned_new_volume_names
    ):
        _deny()
    if mode=="fresh":
        # Fail BEFORE any mutable stage is created. The first-party
        # fresh workflow itself also enforces this, but operator source
        # and release must not be mixed into one candidate transaction.
        if any(preview_parameters.get(k) is not None for k in (
            "legacy_compose_project","original_volume_names",
            "proposed_new_volume_names","original_volume_inspection",
        )) or any(offline_install_parameters.get(k) is not None for k in (
            "original_backup","pinned_manifest_sha256","old_environment",
            "no_send_host_key","adoption_host_key",
            "runtime_generation_sha256",
        )):
            _deny()
    else:
        if any(offline_install_parameters.get(k) is None for k in (
            "original_backup","pinned_manifest_sha256","old_environment",
            "no_send_host_key","adoption_host_key",
            "runtime_generation_sha256",
        )):
            _deny()
    key=preview_parameters.get("host_evidence_key")
    if (
        type(key) is not bytes or len(key)!=32
        or any(
            key==offline_install_parameters.get(k)
            for k in ("admission_host_key","no_send_host_key","adoption_host_key")
        )
    ):
        _deny()
    return mode,key


def _signed_original_readback(
    preview_parameters:dict,offline_install_parameters:dict,
)->dict[str,Any]:
    receipt=verify_original_v10_complete_install_bound_to_signed_preview(
        preview_parameters=preview_parameters,
        offline_install_parameters=offline_install_parameters,
    )
    if any(receipt.get(k) is not True for k in (
        "full_first_party_offline_transaction_reverified",
        "signed_oci_archive_and_compose_verified",
    )) or any(receipt.get(k) is not False for k in (
        "source_writers_realtime_fenced",
        "new_signed_image_deployed",
        "post_restart_smtp_replay_authorized",
        "portainer_stack_replaced",
        "production_ready","live_cutover_authorized",
    )):
        _deny()
    return receipt


def _compose_parameters(
    preview:dict,planned:dict,output:Path,
)->dict[str,Any]:
    return dict(
        mode=preview["mode"],
        output=output,
        expected_source_commit=preview["expected_source_commit"],
        source_built_image_archive=preview["archive_path"],
        signed_release_manifest=preview["signed_release_manifest"],
        detached_release_signature=preview["detached_release_signature"],
        operator_owner_policy=preview["owner_release_policy"],
        inert_normalized_compose_json=preview["normalized_compose_json"],
        planned_new_volume_names=planned,
        original_v9_compose_project=preview.get("legacy_compose_project"),
        original_v9_volume_names=preview.get("original_volume_names"),
        original_v9_docker_volume_inspection=preview.get("original_volume_inspection"),
        explicit_offline_preproduction_only=True,
    )


def _unsigned_receipt(
    *,mode:str,preview:dict[str,Any],stage:dict[str,Any],
    original:dict[str,Any],compose:dict[str,Any],
)->dict[str,Any]:
    if (
        stage.get("install_mode")!=mode
        or stage.get("production_ready") is not False
        or stage.get("live_cutover_authorized") is not False
        or stage.get("automatic_delivery_allowed") is not False
        or original.get("install_mode")!=mode
        or original.get("pinned_source_commit")!=preview["expected_source_commit"]
        or original.get("signed_archive_sha256")!=preview["expected_archive_sha256"]
        or compose.get("mode")!=mode
        or compose.get("whole_source_built_image_ED25519_SHA256_and_OCI_leaf_verified")
           is not True
        or compose.get("full_v10_daemon_operational") is not False
        or compose.get("production_ready") is not False
        or compose.get("live_cutover_authorized") is not False
        or compose.get("docker_compose_create_or_start_called") is not False
    ):
        _deny()
    return {
        "kind":_KIND,
        "mode":mode,
        "original_nine_service_source_migrated":mode=="upgrade",
        "fresh_has_zero_original_v9_mail":mode=="fresh",
        "original_v9_rollback_verified":mode=="upgrade",
        "original_pending_mail_in_core_full_WAL_held":
            original["original_smtp_core_wal_jobs_held"],
        "source_commit":preview["expected_source_commit"],
        "signed_release_manifest_sha256":hashlib.sha256(
            preview["signed_release_manifest"]
        ).hexdigest(),
        "archive_sha256":preview["expected_archive_sha256"],
        "immutable_signed_OCI_image_ref":compose["immutable_signed_image_ref"],
        "bound_original_source_preview_hmac_sha256":
            original["full_stage_signed_preview_hmac_sha256"],
        "single_immutable_image_compose_sha256":compose["candidate_yaml_sha256"],
        "all_original_v9_DATA_CODE_secrets_and_rollback_preserved":True,
        "one_use_offline_first_party_install":True,
        "no_provider_SMTP_IMAP_or_plugin_worker":True,
        "signed_actual_OCI_leaf_and_full_archive_verified":True,
        "operator_v9_restart_and_global_writer_fence_proved":False,
        "actual_Core_Rust_lifetime_started":False,
        "publisher_registry_provenance_verified":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def _seal(body:dict[str,Any],key:bytes)->str:
    raw=json.dumps(
        body,sort_keys=True,separators=(",",":"),
        ensure_ascii=True,allow_nan=False,
    ).encode("ascii")
    return hmac.new(key,_SECRET+raw,hashlib.sha256).hexdigest()


def assemble_v10_one_use_signed_offline_handoff_bundle(
    *,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """Original one-use offline stage and immutable-image Compose in ONE call.

    No automatic cleanup or retry of an interrupted stage. In particular,
    an uncertain failure AFTER original DATA+CODE staging is a manual
    operator review, never a green new release or mail replay.
    """
    try:
        mode,key=_validate(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=explicit_offline_preproduction_only,
            require_existing=False,
        )
        # Validate signed source and actual OCI TAR leaf BEFORE any
        # mutable first-party SQLite/candidate directories are created.
        preview_signed_v10_operator_staging(**preview_parameters)
        pair=verify_original_v10_signed_archive_pair(
            archive=preview_parameters["archive_path"],
            manifest_bytes=preview_parameters["signed_release_manifest"],
            detached_signature=preview_parameters["detached_release_signature"],
            owner_policy=preview_parameters["owner_release_policy"],
            expected_original_source_sha=preview_parameters["expected_source_commit"],
            explicit_ci_only=True,
        )
        if (
            pair.get("signed_primary_oci_manifest_digest_verified") is not True
            or pair.get("signed_whole_archive_sha256_verified") is not True
            or pair.get("publisher_registry_provenance_verified") is not False
        ):
            _deny()
        first=complete_original_v10_offline_install(
            **offline_install_parameters,
        )
        signed=_signed_original_readback(
            preview_parameters,offline_install_parameters,
        )
        compose=materialize_v10_signed_single_yaml_runtime_preview(
            **_compose_parameters(
                preview_parameters,planned_new_volume_names,output_compose,
            )
        )
        # Re-read source DATA+CODE+rollback, release signature and
        # signed archive after writing Compose, before sealing a receipt.
        again=_signed_original_readback(
            preview_parameters,offline_install_parameters,
        )
        if again!=signed:
            _deny()
        body=_unsigned_receipt(
            mode=mode,preview=preview_parameters,stage=first,
            original=again,compose=compose,
        )
        record={**body,"hmac_sha256":_seal(body,key)}
        _write_once(output_receipt,record)
        return verify_v10_one_use_signed_offline_handoff_bundle(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=True,
        )
    except BaseException:
        _deny()


def verify_v10_one_use_signed_offline_handoff_bundle(
    *,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """Read-only receipt + full independently signed source re-verification."""
    try:
        mode,key=_validate(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=explicit_offline_preproduction_only,
            require_existing=True,
        )
        record=_read_receipt(output_receipt)
        signature=record.pop("hmac_sha256",None)
        if type(signature) is not str or not hmac.compare_digest(
            signature,_seal(record,key)
        ):
            _deny()
        signed=_signed_original_readback(
            preview_parameters,offline_install_parameters,
        )
        # Recheck real Ed25519 signer, actual whole OCI archive and
        # primary OCI leaf even when we already hold a sealed local
        # receipt. A moved/edited Docker-save TAR never reuses authority.
        pair=verify_original_v10_signed_archive_pair(
            archive=preview_parameters["archive_path"],
            manifest_bytes=preview_parameters["signed_release_manifest"],
            detached_signature=preview_parameters["detached_release_signature"],
            owner_policy=preview_parameters["owner_release_policy"],
            expected_original_source_sha=preview_parameters["expected_source_commit"],
            explicit_ci_only=True,
        )
        if (
            pair.get("signed_primary_oci_manifest_digest_verified") is not True
            or pair.get("signed_whole_archive_sha256_verified") is not True
        ):
            _deny()
        from postmaster.core_v10_signed_release_feed import (
            verify_original_v10_independent_signed_release,
        )
        release=verify_original_v10_independent_signed_release(
            manifest_bytes=preview_parameters["signed_release_manifest"],
            detached_signature=preview_parameters["detached_release_signature"],
            owner_policy=preview_parameters["owner_release_policy"],
            explicit_offline_verification=True,
        )
        # The Compose file was atomically created owner-only by the
        # signed materializer, no Docker or YAML parser is executed here.
        raw=_read_owner_compose(output_compose)
        body={
            **record,
            "hmac_sha256":signature,
        }
        if (
            record.get("kind")!=_KIND
            or record.get("mode")!=mode
            or record.get("source_commit")!=preview_parameters["expected_source_commit"]
            or record.get("archive_sha256")!=preview_parameters["expected_archive_sha256"]
            or record.get("signed_release_manifest_sha256")!=hashlib.sha256(
                preview_parameters["signed_release_manifest"]
            ).hexdigest()
            or record.get("immutable_signed_OCI_image_ref")!=release["image_ref"]
            or record.get("bound_original_source_preview_hmac_sha256")!=
                signed["full_stage_signed_preview_hmac_sha256"]
            or record.get("single_immutable_image_compose_sha256")!=
                hashlib.sha256(raw).hexdigest()
            or record.get("original_pending_mail_in_core_full_WAL_held")!=
                signed["original_smtp_core_wal_jobs_held"]
            or record.get("operator_v9_restart_and_global_writer_fence_proved") is not False
            or record.get("actual_Core_Rust_lifetime_started") is not False
            or record.get("production_ready") is not False
            or record.get("live_cutover_authorized") is not False
            or not hmac.compare_digest(_seal(record,key),signature)
        ):
            _deny()
        return body
    except BaseException:
        _deny()


def attest_v10_preexisting_completed_original_offline_install_by_host(
    *,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    planned_new_volume_names:dict[str,str],
    output_compose:Path,output_receipt:Path,
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """Seal the ALREADY-completed original one-use install without replay.

    The genuine original first-party install has a durable, unique one-use
    transaction, and some callers have already completed it before the
    trusted Core host gets constructed. DO NOT call the installer twice or
    make a fake partial receipt. Fully re-open the existing immutable
    original DATA+CODE stage, secrets, v9 rollback and SMTP-held Core WAL,
    check the real signed physical OCI TAR and only then write the same
    immutable Compose and host-owned evidence HMAC as the ordinary assembler.

    This does NOT adopt an incomplete interrupted job. All source/transaction
    and final-stage checks are exactly the same as the original one-shot
    assembler, except the already-committed first-party result is obtained
    via its original full readback verifier, NEVER its mutating installer.
    """
    try:
        mode,key=_validate(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=explicit_offline_preproduction_only,
            require_existing=False,
        )
        # Both legitimate installation paths are already committed.
        # FRESH has no v9 source/backup/holds; UPGRADE must preserve all
        # original nine-service DATA+CODE, rollback and held SMTP WAL.
        # _validate + the genuine original transaction readback enforce
        # exactly one mode, and no existing output may be replaced.
        # The original signature + OCI leaf MUST be authentic BEFORE any
        # new Compose output exists. Never infer identity from HMAC alone.
        preview_signed_v10_operator_staging(**preview_parameters)
        pair=verify_original_v10_signed_archive_pair(
            archive=preview_parameters["archive_path"],
            manifest_bytes=preview_parameters["signed_release_manifest"],
            detached_signature=preview_parameters["detached_release_signature"],
            owner_policy=preview_parameters["owner_release_policy"],
            expected_original_source_sha=preview_parameters["expected_source_commit"],
            explicit_ci_only=True,
        )
        if (
            pair.get("signed_primary_oci_manifest_digest_verified") is not True
            or pair.get("signed_whole_archive_sha256_verified") is not True
            or pair.get("publisher_registry_provenance_verified") is not False
        ):
            _deny()
        # Critically, NO complete_original_v10_offline_install call here:
        # check the exact persisted original one-use transaction instead.
        completed=verify_original_v10_complete_offline_install(
            **offline_install_parameters,
        )
        signed=_signed_original_readback(
            preview_parameters,offline_install_parameters,
        )
        composed=materialize_v10_signed_single_yaml_runtime_preview(
            **_compose_parameters(
                preview_parameters,planned_new_volume_names,output_compose,
            )
        )
        again=_signed_original_readback(
            preview_parameters,offline_install_parameters,
        )
        if signed!=again:
            _deny()
        body=_unsigned_receipt(
            mode=mode,preview=preview_parameters,stage=completed,
            original=again,compose=composed,
        )
        _write_once(output_receipt,{
            **body,"hmac_sha256":_seal(body,key),
        })
        return verify_v10_one_use_signed_offline_handoff_bundle(
            preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            planned_new_volume_names=planned_new_volume_names,
            output_compose=output_compose,output_receipt=output_receipt,
            explicit_offline_preproduction_only=True,
        )
    except BaseException:
        _deny()


__all__=(
    "V10OriginalSingleOfflineHandoffDenied",
    "assemble_v10_one_use_signed_offline_handoff_bundle",
    "attest_v10_preexisting_completed_original_offline_install_by_host",
    "verify_v10_one_use_signed_offline_handoff_bundle",
)

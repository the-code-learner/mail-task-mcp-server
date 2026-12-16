"""Bind original v10 signed OCI archive, inert Compose and legacy volume names.

Preproduction, read-only host verifier. It never uses Docker, opens original
user DATA/CODE, starts Core/Runner, grants plugin access, calls SMTP/IMAP,
publishes a release or approves any production/Portainer cutover.

Independent trust anchors are supplied by the calling operator: Ed25519
public key/policy, source Git commit, real archive SHA and a private
ephemeral evidence HMAC key. A valid release manifest alone never proves
that its claimed archive bytes exist, or that a v9 volume belongs to the
intended Compose project; both are reverified here.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from v10_operator_volume_map_preview import (
    audit_original_v9_compose_volume_mapping,
)
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
)

_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_SHA256=re.compile(r"[0-9a-f]{64}\Z")
_IMAGE="ghcr.io/the-code-learner/postmaster-mcp@sha256:REPLACE_WITH_VERIFIED_IMAGE_DIGEST"
_ENTRY="/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN"
_NAMES={
    "original-v9-data":"REPLACE_WITH_INSPECTED_ACTUAL_MCP_DATA_VOLUME_NAME",
    "original-v9-code":"REPLACE_WITH_INSPECTED_ACTUAL_MCP_CODE_VOLUME_NAME",
    "new-v10-data":"REPLACE_WITH_DISTINCT_NEW_V10_DATA_VOLUME_NAME",
    "plugin-private":"REPLACE_WITH_DISTINCT_NEW_PLUGIN_VOLUME_NAME",
}
_MOUNTS={
    "core":{
        "new-v10-data":("/v10-data",False),
        "plugin-private":("/plugin-private",False),
    },
    "offline-migration":{
        "original-v9-data":("/original-v9-data",True),
        "original-v9-code":("/original-v9-code",True),
        "new-v10-data":("/v10-data",False),
    },
}


class V10OperatorSignedStagingDenied(RuntimeError):
    """Fixed redacted refusal: never leak original path, credentials or name."""


def _deny()->None:
    raise V10OperatorSignedStagingDenied(
        "v10 signed operator staging preview denied; no deployment authority"
    )


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def _reject_json_constant(value:str)->None:
    _deny()


def _normalized_compose(raw:bytes)->dict:
    if type(raw) is not bytes or not 1<=len(raw)<=192*1024:
        _deny()
    try:
        payload=json.loads(
            raw.decode("utf-8"),object_pairs_hook=_unique_pairs,
            parse_constant=_reject_json_constant,
        )
    except (ValueError,TypeError,UnicodeError):
        _deny()
    if (
        not isinstance(payload,dict)
        or payload.get("name")!="postmaster-v10-unreleased-candidate"
        or set(payload.get("services",{}))!=set(_MOUNTS)
        or set(payload.get("volumes",{}))!=set(_NAMES)
        or payload.get("networks") not in (None,{})
        or payload.get("secrets") not in (None,{})
        or payload.get("configs") not in (None,{})
    ):
        _deny()
    for role, expected in _NAMES.items():
        record=payload["volumes"][role]
        if (
            not isinstance(record,dict)
            or record.get("external") is not True
            or record.get("name")!=expected
            or set(record)-{"name","external"}
        ):
            _deny()
    for name,mounts in _MOUNTS.items():
        service=payload["services"][name]
        profile=(
            "v10-offline-migration-unreleased" if name=="offline-migration"
            else "v10-unreleased"
        )
        expected_image=_IMAGE
        if (
            not isinstance(service,dict)
            or service.get("image")!=expected_image
            or service.get("pull_policy")!="never"
            or service.get("entrypoint")!=[_ENTRY]
            or service.get("profiles")!=[profile]
            or service.get("network_mode")!="none"
            or service.get("read_only") is not True
            or service.get("init") is not True
            or service.get("user")!="65532:65532"
            or service.get("restart")!="no"
            or service.get("privileged",False) is not False
            or service.get("cap_drop")!=["ALL"]
            or service.get("security_opt")!=["no-new-privileges:true"]
            or service.get("ports") not in (None,[])
            or service.get("networks") not in (None,[],{})
            or service.get("environment") not in (None,{})
            or service.get("secrets") not in (None,[])
            or service.get("devices") not in (None,[])
            or service.get("volumes") is None
            or len(service["volumes"])!=len(mounts)
            or service.get("build") is not None
            or service.get("extra_hosts") not in (None,[])
            or service.get("pid") is not None
            or service.get("ipc") is not None
            or service.get("userns_mode") is not None
        ):
            _deny()
        seen={}
        for vol in service["volumes"]:
            if (
                not isinstance(vol,dict) or vol.get("type")!="volume"
                or type(vol.get("source")) is not str
                or vol["source"] in seen
                or type(vol.get("target")) is not str
            ):
                _deny()
            is_ro=vol.get("read_only",False)
            if type(is_ro) is not bool:
                _deny()
            seen[vol["source"]]=(vol["target"],is_ro)
        if seen!=mounts:
            _deny()
    return payload


def _verified_archive(path:Path,expected:str)->str:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or type(expected) is not str or _SHA256.fullmatch(expected) is None
    ):
        _deny()
    fd=-1
    try:
        parent=path.parent
        owner=parent.lstat()
        if (
            parent.is_symlink() or parent.resolve(strict=True)!=parent
            or not stat.S_ISDIR(owner.st_mode)
            or owner.st_uid!=os.geteuid()
            or stat.S_IMODE(owner.st_mode)&0o077
            or path.is_symlink() or path.resolve(strict=True)!=path
        ):
            _deny()
        before=path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid!=os.geteuid()
            or stat.S_IMODE(before.st_mode)&0o077
            or before.st_nlink!=1
            or not 0<before.st_size<=4*1024**3
        ):
            _deny()
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC
        fd=os.open(path,flags)
        opened=os.fstat(fd)
        identity=lambda s:(
            s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,
            s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns,
        )
        if identity(opened)!=identity(before):
            _deny()
        digest=hashlib.sha256()
        while True:
            chunk=os.read(fd,256*1024)
            if not chunk:
                break
            digest.update(chunk)
        after=os.fstat(fd)
        named=path.lstat()
        owner_after=parent.lstat()
        if (
            identity(before)!=identity(after)
            or identity(before)!=identity(named)
            or identity(owner)!=identity(owner_after)
            or not hmac.compare_digest(digest.hexdigest(),expected)
        ):
            _deny()
        return digest.hexdigest()
    except (OSError,ValueError,TypeError):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def preview_signed_v10_operator_staging(
    *,mode:str,expected_source_commit:str,
    owner_release_policy:OriginalV10SignedFeedOwnerPolicy,
    signed_release_manifest:bytes,detached_release_signature:bytes,
    archive_path:Path,expected_archive_sha256:str,
    normalized_compose_json:bytes,host_evidence_key:bytes,
    legacy_compose_project:str|None=None,
    original_volume_names:dict[str,str]|None=None,
    proposed_new_volume_names:dict[str,str]|None=None,
    original_volume_inspection:list[dict]|None=None,
)->dict[str,Any]:
    """Independently reverify source, archive bytes, signature and volume map.

    Observational only. The original offline DATA+CODE complete staging
    transaction and reliable operator quiescence are NOT executed here.
    """
    if (
        mode not in ("fresh","upgrade") or type(mode) is not str
        or type(expected_source_commit) is not str
        or _SHA1.fullmatch(expected_source_commit) is None
        or type(host_evidence_key) is not bytes
        or len(host_evidence_key)!=32
    ):
        _deny()
    try:
        _normalized_compose(normalized_compose_json)
        independent=_verified_archive(archive_path,expected_archive_sha256)
        signed=verify_original_v10_independent_signed_release(
            manifest_bytes=signed_release_manifest,
            detached_signature=detached_release_signature,
            owner_policy=owner_release_policy,
            explicit_offline_verification=True,
        )
        if (
            signed["source_commit"]!=expected_source_commit
            or signed["archive_sha256"]!=independent
            or signed["detached_ed25519_verified"] is not True
            or signed["production_ready"] is not False
            or signed["live_cutover_authorized"] is not False
            or signed["operator_migration_required"] is not True
        ):
            _deny()
        volume_digest=None
        if mode=="fresh":
            if any(x is not None for x in (
                legacy_compose_project,original_volume_names,
                proposed_new_volume_names,original_volume_inspection,
            )):
                _deny()
        else:
            if (
                legacy_compose_project is None
                or original_volume_names is None
                or proposed_new_volume_names is None
                or original_volume_inspection is None
            ):
                _deny()
            volume=audit_original_v9_compose_volume_mapping(
                project=legacy_compose_project,
                original=original_volume_names,
                planned_new=proposed_new_volume_names,
                inspected=original_volume_inspection,
            )
            if (
                volume.get("original_v9_compose_project_labels_verified") is not True
                or volume.get("distinct_original_data_code_and_venv_volumes") is not True
                or volume.get("planned_v10_and_plugin_volumes_name_disjoint") is not True
                or volume.get("production_ready") is not False
            ):
                _deny()
            volume_digest=volume["original_volume_metadata_digest_sha256"]
        claims={
            "mode":mode,
            "source":expected_source_commit,
            "archive":independent,
            "signed_image":signed["image_ref"],
            "release_version":signed["release_version"],
            "release_sequence":signed["release_sequence"],
            "legacy_volume_digest":volume_digest,
            "candidate":"unreleased-core-owned-runner-child-inert",
        }
        body=json.dumps(
            claims,sort_keys=True,separators=(",",":"),ensure_ascii=True
        ).encode("ascii")
        witness=hmac.new(
            host_evidence_key,b"postmaster.v10.predeployment-observation.v1\0"+body,
            hashlib.sha256,
        ).hexdigest()
        return {
            "kind":"postmaster.v10.preproduction.signed-staging-preview.v1",
            "install_mode":mode,
            "pinned_source_commit":expected_source_commit,
            "signed_release_version":signed["release_version"],
            "signed_image_archive_sha256":independent,
            "original_v9_volumes_verified":mode=="upgrade",
            "fresh_core_mounts_only_new_v10_data":True,
            "legacy_source_mounts_only_separate_offline_profile":True,
            "runner_core_child_topology_declared":True,
            "runner_exact_kernel_parent_pid_live_verified":False,
            "core_mounts_new_v10_data_and_plugin_package_storage":True,
            "guest_direct_core_filesystem_access_production_verified":False,
            "core_parent_runner_two_service_compose_is_inert":True,
            "independent_original_archive_bytes_and_ed25519_verified":True,
            "ephemeral_evidence_hmac_sha256":witness,
            "real_v10_release_published":False,
            "official_publisher_provenance_verified":False,
            "source_data_and_code_migrated":False,
            "operator_host_writers_fenced":False,
            "operator_approved_v9_rollback_verified":False,
            "external_ingress_and_mail_enabled":False,
            "image_reference_in_compose_resolved":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except Exception:
        _deny()


_PREVIEW_REQUIRED=frozenset((
    "mode","expected_source_commit","owner_release_policy",
    "signed_release_manifest","detached_release_signature",
    "archive_path","expected_archive_sha256",
    "normalized_compose_json","host_evidence_key",
))
_PREVIEW_OPTIONAL=frozenset((
    "legacy_compose_project","original_volume_names",
    "proposed_new_volume_names","original_volume_inspection",
))
_STAGE_REQUIRED=frozenset((
    "workspace","job_id","mode","candidate_environment",
    "runtime_uid","admission_host_key",
))
_STAGE_OPTIONAL=frozenset((
    "original_backup","pinned_manifest_sha256","old_environment",
    "no_send_host_key","adoption_host_key","runtime_generation_sha256",
    "scheduler_relative","reliability_relative","native_ninth_staging_only",
))


def verify_original_v10_complete_install_bound_to_signed_preview(
    *,preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    explicit_native_ninth_stage_by_host:bool=False,
)->dict[str,Any]:
    """Bind the REAL, original complete DATA+CODE install readback to image.

    The verifier runs AGAIN over original durable staging and v9 rollback,
    Core-held SMTP WAL and original private configuration; there is no
    acceptance of a caller-supplied "completed=true" JSON certificate.

    This is still NOT operator cutover, public release, or email authority.
    """
    if (
        not isinstance(preview_parameters,dict)
        or not isinstance(offline_install_parameters,dict)
        or not _PREVIEW_REQUIRED.issubset(preview_parameters)
        or set(preview_parameters)-_PREVIEW_REQUIRED-_PREVIEW_OPTIONAL
        or not _STAGE_REQUIRED.issubset(offline_install_parameters)
        or set(offline_install_parameters)-_STAGE_REQUIRED-_STAGE_OPTIONAL
        or preview_parameters["mode"]!=offline_install_parameters["mode"]
        or type(explicit_native_ninth_stage_by_host) is not bool
        or offline_install_parameters.get("native_ninth_staging_only",False)
            is not explicit_native_ninth_stage_by_host
        or (explicit_native_ninth_stage_by_host and preview_parameters["mode"]!="upgrade")
    ):
        _deny()
    try:
        # Exact signed OCI bytes, source commit, actual Compose normalization
        # and host-owned original Docker volume identity first.
        preview=preview_signed_v10_operator_staging(**preview_parameters)
        from v10_original_complete_offline_install_workflow import (
            verify_original_v10_complete_offline_install,
        )
        # Re-read every signed first-party DATA+CODE, original 9 services,
        # encrypted keys, v9 rollback and SMTP FULL-WAL. No status shortcut.
        stage=verify_original_v10_complete_offline_install(
            **offline_install_parameters
        )
        mode=preview["install_mode"]
        held=stage.get("original_pending_mail_in_core_full_wal_held")
        if (
            not isinstance(stage,dict)
            or stage.get("install_mode")!=mode
            or stage.get("production_ready") is not False
            or stage.get("live_cutover_authorized") is not False
            or stage.get("full_v10_daemon_operational") is not False
            or stage.get("automatic_delivery_allowed") is not False
            or stage.get("owner_explicitly_authorized_active_mail") is not False
            or stage.get("smtp_provider_or_scheduler_worker_launched") is not False
            or stage.get("all_original_data_immutable_and_v9_operational") is not True
            or stage.get("fresh_has_zero_phantom_v9_mail") is not (mode=="fresh")
            or type(held) is not int or held<0
        ):
            _deny()
        if mode=="upgrade":
            if (
                stage.get("original_full_v9_data_code_restore_verified") is not True
                or stage.get("original_9_service_and_unknown_secrets_verified") is not (not explicit_native_ninth_stage_by_host)
                or (explicit_native_ninth_stage_by_host and (
                    stage.get("original_native_ninth_stage_verified") is not True
                    or stage.get("native_ninth_runtime_admission_verified") is not False
                ))
                or stage.get("original_external_config_and_crypto_verified") is not True
                or type(stage.get("original_historical_mail_not_requeued")) is not int
                or stage["original_historical_mail_not_requeued"]<0
                or preview["original_v9_volumes_verified"] is not True
            ):
                _deny()
        elif (
            stage.get("original_full_v9_data_code_restore_verified") is not False
            or stage.get("original_9_service_and_unknown_secrets_verified") is not False
            or held!=0
            or preview["original_v9_volumes_verified"] is not False
        ):
            _deny()
        private=preview_parameters["host_evidence_key"]
        # The exact staged-job paths and independently pinned original v9
        # manifest participate ONLY inside an ephemeral HMAC, never raw logs.
        claims={
            "preview_hmac":preview["ephemeral_evidence_hmac_sha256"],
            "stage_workspace":str(offline_install_parameters["workspace"]),
            "stage_job":offline_install_parameters["job_id"],
            "stage_candidate_env":str(offline_install_parameters["candidate_environment"]),
            "stage_original_backup":(
                str(offline_install_parameters["original_backup"])
                if offline_install_parameters.get("original_backup") is not None
                else None
            ),
            "stage_original_manifest":offline_install_parameters.get(
                "pinned_manifest_sha256"
            ),
            "mode":mode,
            "original_mail_held":held,
            "historical_closed_mail_not_requeued":stage.get("original_historical_mail_not_requeued"),
            "rollback_verified":stage["original_full_v9_data_code_restore_verified"],
            "original_secrets_verified":stage["original_external_config_and_crypto_verified"],
        }
        if explicit_native_ninth_stage_by_host:
            claims["native_ninth_staging_receipt"]=stage["structured_data_backup_receipt"]
        body=json.dumps(
            claims,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        ).encode("ascii")
        witness=hmac.new(
            private,
            b"postmaster.v10.preproduction.signed-archive-full-original-install.v1\0"+body,
            hashlib.sha256,
        ).hexdigest()
        result={
            "kind":"postmaster.v10.preproduction.full-offline-install-signed-source.v1",
            "install_mode":mode,
            "pinned_source_commit":preview["pinned_source_commit"],
            "signed_archive_sha256":preview["signed_image_archive_sha256"],
            "full_first_party_offline_transaction_reverified":True,
            "original_v9_data_code_rollback_verified":mode=="upgrade",
            "original_nine_service_and_secret_admission_verified":
                mode=="upgrade" and not explicit_native_ninth_stage_by_host,
            "original_smtp_core_wal_jobs_held":held,
            "fresh_has_zero_phantom_v9_mail":mode=="fresh",
            "legacy_volume_source_identity_verified":mode=="upgrade",
            "signed_oci_archive_and_compose_verified":True,
            "full_stage_signed_preview_hmac_sha256":witness,
            "source_writers_realtime_fenced":False,
            "new_signed_image_deployed":False,
            "post_restart_smtp_replay_authorized":False,
            "portainer_stack_replaced":False,
            "real_v10_publisher_provenance_verified":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
        if explicit_native_ninth_stage_by_host:
            result["original_native_ninth_signed_stage_verified"]=True
            result["native_ninth_runtime_admission_verified"]=False
        return result
    except Exception:
        _deny()

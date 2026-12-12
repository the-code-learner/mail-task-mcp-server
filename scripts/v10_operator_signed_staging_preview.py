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
_RUNNER="ghcr.io/the-code-learner/postmaster-plugin-runner@sha256:REPLACE_WITH_VERIFIED_RUNNER_IMAGE_DIGEST"
_ENTRY="/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN"
_NAMES={
    "original-v9-data":"REPLACE_WITH_INSPECTED_ACTUAL_MCP_DATA_VOLUME_NAME",
    "original-v9-code":"REPLACE_WITH_INSPECTED_ACTUAL_MCP_CODE_VOLUME_NAME",
    "new-v10-data":"REPLACE_WITH_DISTINCT_NEW_V10_DATA_VOLUME_NAME",
    "plugin-private":"REPLACE_WITH_DISTINCT_NEW_PLUGIN_VOLUME_NAME",
}
_MOUNTS={
    "core":{"new-v10-data":("/v10-data",False)},
    "offline-migration":{
        "original-v9-data":("/original-v9-data",True),
        "original-v9-code":("/original-v9-code",True),
        "new-v10-data":("/v10-data",False),
    },
    "plugin-runner":{"plugin-private":("/plugin-private",False)},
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
        expected_image=_RUNNER if name=="plugin-runner" else _IMAGE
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
            "candidate":"unreleased-three-service-inert",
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
            "runner_mounts_only_plugin_private_data":True,
            "three_service_compose_is_inert":True,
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

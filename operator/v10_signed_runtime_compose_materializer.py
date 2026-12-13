"""Produce a SAFE SINGLE immutable-image Compose preview from REAL signed OCI.

This is the missing archive/OCI digest -> role-aware Docker Compose bridge.
The output is a privately staged, syntactically valid YAML 1.2 document
(JSON canonical subset) but CANNOT start a production Core: both actual
image roles reject service activation pending the approved v9 global writer
quiescence, operator cutover controller and production publisher.

Only original reviewed source-built CI archive+signed release leaf bytes
may populate the candidate image reference. Never use a caller-provided
release status boolean, mutable tag, publisher approval or guest artifact.
No docker, Portainer, release registry, SMTP/IMAP, host v9 SQL or user data.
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

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
)
from v10_signed_image_archive_binding import verify_original_v10_signed_archive_pair
from v10_operator_signed_staging_preview import (
    _normalized_compose,_MOUNTS,_NAMES,_IMAGE,_ENTRY,
)
from v10_operator_volume_map_preview import (
    _names,audit_original_v9_compose_volume_mapping,
)

_SOURCE=re.compile(r"[a-f0-9]{40}\Z")
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_KIND="postmaster.v10.preproduction.signed-single-YAML-runtime-plan.v1"
_RUNTIME="/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"
_PYTHON="/opt/venv/bin/python"
_ALLOWED_SERVICE=frozenset((
    "profiles","image","pull_policy","entrypoint","volumes",
    "network_mode","read_only","init","user","restart",
    "cap_drop","security_opt","ports","environment",
    "secrets","devices","networks","build","extra_hosts",
    "pid","ipc","userns_mode","working_dir","tmpfs",
    "pids_limit","mem_limit","cpus","privileged",
))
_ALLOWED_TOP=frozenset(("name","services","volumes","networks","secrets","configs","x-postmaster-deployment"))


class V10SignedRuntimeComposeDenied(PermissionError):
    """Fixed diagnostic. Never disclose a Docker label/volume or key."""


def _deny()->None:
    raise V10SignedRuntimeComposeDenied(
        "independent signed v10 single-file Compose runtime preview denied"
    )


def _owner_target(path:Path)->None:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.suffix not in (".yaml",".yml")
        or path.is_symlink() or path.exists()
        or path.parent.is_symlink() or not path.parent.is_dir()
        or path.parent.resolve(strict=True)!=path.parent
    ):
        _deny()
    s=path.parent.lstat()
    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode)!=0o700
    ):
        _deny()


def _write_once(path:Path,data:bytes)->None:
    _owner_target(path)
    fd=-1
    try:
        fd=os.open(str(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb",closefd=False) as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        reopened=path.lstat()
        if (
            not stat.S_ISREG(reopened.st_mode)
            or reopened.st_uid!=os.geteuid()
            or stat.S_IMODE(reopened.st_mode)!=0o600
            or reopened.st_nlink!=1
        ):
            _deny()
        chk=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            if not hmac.compare_digest(
                hashlib.sha256(os.read(chk,len(data)+1)).digest(),
                hashlib.sha256(data).digest(),
            ):
                _deny()
        finally:
            os.close(chk)
        parent=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(parent)
        finally: os.close(parent)
    except BaseException:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def materialize_v10_signed_single_yaml_runtime_preview(
    *,mode:str,output:Path,
    expected_source_commit:str,
    source_built_image_archive:Path,
    signed_release_manifest:bytes,
    detached_release_signature:bytes,
    operator_owner_policy:OriginalV10SignedFeedOwnerPolicy,
    inert_normalized_compose_json:bytes,
    planned_new_volume_names:dict[str,str],
    original_v9_compose_project:str|None=None,
    original_v9_volume_names:dict[str,str]|None=None,
    original_v9_docker_volume_inspection:list[dict]|None=None,
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """Inspect actual signed archive and write a nondeployable single-YAML plan.

    The output is review material ONLY, never an installer, Docker command,
    a GitHub Release publisher or permission to replace a Portainer stack.
    No original user-v9 volume or SQL is ever opened.
    """
    try:
        if (
            explicit_offline_preproduction_only is not True
            or os.name!="posix" or os.geteuid()==0
            or type(mode) is not str or mode not in ("fresh","upgrade")
            or type(expected_source_commit) is not str
            or _SOURCE.fullmatch(expected_source_commit) is None
            or not isinstance(operator_owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or not isinstance(source_built_image_archive,Path)
            or not isinstance(output,Path)
            or type(signed_release_manifest) is not bytes
            or type(detached_release_signature) is not bytes
            or type(inert_normalized_compose_json) is not bytes
        ):
            _deny()
        _owner_target(output)
        new_names=_names(planned_new_volume_names,("v10_data","plugin_private"))
        if set(new_names.values()) & set(_NAMES.values()):
            _deny()
        # The release signature, archive SHA256, all OCI layer/config
        # bytes, signed OCI manifest digest and source pin must agree.
        # The legacy independently tested function returns NO authority
        # to run an image, only signed original byte-pair evidence.
        pair=verify_original_v10_signed_archive_pair(
            archive=source_built_image_archive,
            manifest_bytes=signed_release_manifest,
            detached_signature=detached_release_signature,
            owner_policy=operator_owner_policy,
            expected_original_source_sha=expected_source_commit,
            explicit_ci_only=True,
        )
        if (
            pair.get("independent_host_ed25519_signature_verified") is not True
            or pair.get("signed_primary_oci_manifest_digest_verified") is not True
            or pair.get("signed_whole_archive_sha256_verified") is not True
            or pair.get("publisher_registry_provenance_verified") is not False
            or pair.get("production_ready") is not False
        ):
            _deny()
        signed=verify_original_v10_independent_signed_release(
            manifest_bytes=signed_release_manifest,
            detached_signature=detached_release_signature,
            owner_policy=operator_owner_policy,
            explicit_offline_verification=True,
        )
        image=signed["image_ref"]
        if (
            not image.startswith(operator_owner_policy.image_repository+"@sha256:")
            or _DIGEST.fullmatch(image.rsplit("@sha256:",1)[1]) is None
            or signed["source_commit"]!=expected_source_commit
            or signed["production_ready"] is not False
            or signed["live_cutover_authorized"] is not False
        ):
            _deny()
        original=_normalized_compose(inert_normalized_compose_json)
        if (
            set(original)-_ALLOWED_TOP
            or any(set(service)-_ALLOWED_SERVICE
                   for service in original["services"].values())
        ):
            _deny()
        source_names=None
        if mode=="upgrade":
            if (
                original_v9_compose_project is None
                or original_v9_volume_names is None
                or original_v9_docker_volume_inspection is None
            ):
                _deny()
            source_names=_names(
                original_v9_volume_names,("mcp_data","mcp_code","mcp_venv"),
            )
            volume=audit_original_v9_compose_volume_mapping(
                project=original_v9_compose_project,
                original=source_names,
                planned_new=new_names,
                inspected=original_v9_docker_volume_inspection,
            )
            if (
                volume.get("original_v9_compose_project_labels_verified") is not True
                or volume.get("distinct_original_data_code_and_venv_volumes") is not True
                or volume.get("planned_v10_and_plugin_volumes_name_disjoint") is not True
            ):
                _deny()
        elif any(v is not None for v in (
            original_v9_compose_project,original_v9_volume_names,
            original_v9_docker_volume_inspection,
        )):
            _deny()

        # Construct from an audited, inert template, not an unrestricted
        # caller's JSON. All service security properties are retained.
        services={}
        for name in (("core","offline-migration") if mode=="upgrade"
                     else ("core",)):
            previous=original["services"][name]
            service=dict(previous)
            service["image"]=image
            service["entrypoint"]=[
                _PYTHON,_RUNTIME,
                "--core" if name=="core" else "--offline-migration",
            ]
            # Original base's Cmd may default to 'python3': Compose must
            # clear it to guarantee EXACTLY one role argument.
            service["command"]=[]
            if (
                service.get("network_mode")!="none"
                or service.get("user")!="65532:65532"
                or service.get("read_only") is not True
                or service.get("restart")!="no"
                or service.get("pull_policy")!="never"
                or service.get("ports") not in (None,[])
                or service.get("cap_drop")!=["ALL"]
                or service.get("security_opt")!=["no-new-privileges:true"]
            ):
                _deny()
            services[name]=service
        volumes={
            "new-v10-data":{
                "external":True,"name":new_names["v10_data"],
            },
            "plugin-private":{
                "external":True,"name":new_names["plugin_private"],
            },
        }
        if mode=="upgrade":
            volumes.update({
                "original-v9-data":{
                    "external":True,"name":source_names["mcp_data"],
                },
                "original-v9-code":{
                    "external":True,"name":source_names["mcp_code"],
                },
            })
        candidate={
            "name":"postmaster-v10-unreleased-candidate",
            "x-postmaster-deployment":{
                "schema":3,
                "mode":mode,
                "source_commit":expected_source_commit,
                "release_version":signed["release_version"],
                "release_sequence":signed["release_sequence"],
                "exact_OCI_sha256_signed":True,
                "exact_archive_sha256_signed":True,
                "role_entrypoint_source_pinned":True,
                "v9_global_writers_fenced":False,
                "operator_approved_v9_rollback_verified":False,
                "actual_offhost_signer_isolated":False,
                "operator_activation_controller_installed":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            },
            "services":services,
            "volumes":volumes,
        }
        # JSON canonical encoding is valid YAML 1.2, accepted as a
        # single-file Compose config. Do NOT invoke `docker compose up`.
        raw=json.dumps(
            candidate,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")+b"\n"
        if len(raw)>192*1024:
            _deny()
        _write_once(output,raw)
        return {
            "kind":_KIND,
            "mode":mode,
            "single_file_compose_review_materialized":True,
            "whole_source_built_image_ED25519_SHA256_and_OCI_leaf_verified":True,
            "immutable_signed_image_ref":image,
            "image_entrypoint_is_actual_source_runtime_role_router":True,
            "original_v9_volumes_physically_verified":mode=="upgrade",
            "fresh_has_zero_original_v9_mounts":mode=="fresh",
            "legacy_v9_venv_volume_remains_unmounted":True,
            "original_v9_writer_and_Portainer_restart_fence_proved":False,
            "new_volume_nonexistence_proved":False,
            "full_v10_daemon_operational":False,
            "docker_compose_create_or_start_called":False,
            "candidate_yaml_sha256":hashlib.sha256(raw).hexdigest(),
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=(
    "V10SignedRuntimeComposeDenied",
    "materialize_v10_signed_single_yaml_runtime_preview",
)

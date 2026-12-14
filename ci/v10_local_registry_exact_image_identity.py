#!/usr/bin/env python3
"""Verify REAL Docker Registry v2 push/readback of the genuine v10 image.

This is a constrained CI-only transport witness between a Docker-save
image and a SEPARATELY hashed Docker/OCI registry distribution manifest.
The Docker-save primary OCI leaf is NOT assumed to be the registry digest:
upload may change compression/manifest bytes. A trusted release publisher
must sign the exact registry digest independently after reading the remote
registry, AND retain the separately signed source-built archive/OCI leaf.

No GHCR, credentials, Docker socket, production image or Portainer here.
Actual HTTP readback is permitted only from an ephemeral 127.0.0.1 registry
on the GitHub Actions runner. This module never starts/stops containers.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any

_SHA256=re.compile(r"sha256:[0-9a-f]{64}\Z")
_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_REPO="postmaster-v10-local-ci-only"
_TAG="oci-rehearsal"
_HOST="127.0.0.1"
_PORT=50417
_MIMES=frozenset((
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
))
_INDEX_MIMES=frozenset((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
))
_CONFIG_MIMES=frozenset((
    "application/vnd.docker.container.image.v1+json",
    "application/vnd.oci.image.config.v1+json",
))
_LAYER_MIMES=frozenset((
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+zstd",
))
_ENTRY=(
    "/opt/venv/bin/python",
    "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
)
_FORBIDDEN_ENV=frozenset((
    "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
    "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    "GHCR_TOKEN","GITHUB_TOKEN","GITHUB_PAT","PORTAINER_API_TOKEN",
    "DOCKER_HOST","AWS_SECRET_ACCESS_KEY","GOOGLE_APPLICATION_CREDENTIALS",
))
_DENIED="v10 synthetic loopback registry identity verification refused"
_MAX_MANIFEST=1024*1024
_MAX_CONFIG=1024*1024
_REGISTRY_PHASE="no-registry-readback"


class V10RealRegistryIdentityDenied(PermissionError):
    """Fixed redacted denial, never log registry blob, original secrets."""


def _deny()->None:
    raise V10RealRegistryIdentityDenied(_DENIED)


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for k,v in pairs:
        if k in result:
            _deny()
        result[k]=v
    return result


def _obj(raw:bytes,limit:int)->dict:
    if type(raw) is not bytes or not 1<=len(raw)<=limit:
        _deny()
    try:
        result=json.loads(raw,object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: _deny())
    except (ValueError,TypeError,UnicodeError):
        _deny()
    if type(result) is not dict:
        _deny()
    return result


def audit_original_v10_exact_remote_registry_manifest(
    *,manifest_bytes:bytes,config_bytes:bytes,
    remote_docker_content_digest:str,expected_original_image_id:str,
    expected_source_commit:str,docker_inspect_repository_digest:str,
    remote_root_manifest_sha256:str|None=None,
    remote_index_authenticated:bool=False,
    remote_in_toto_attestation_verified:bool=False,
    pinned_original_rootfs_diff_ids:list[str]|None=None,
    pinned_original_runtime_config:dict[str,Any]|None=None,
    explicit_preproduction_ci_only:bool=False,
)->dict[str,Any]:
    """Pure fail-closed verification; requires full real raw registry bytes.

    Enforces the registry digest separately from the original local config
    SHA / Docker Image ID and independently pinned source commit.
    This proves content identity, NOT the registry publisher identity.
    """
    if (
        explicit_preproduction_ci_only is not True
        or type(remote_docker_content_digest) is not str
        or _SHA256.fullmatch(remote_docker_content_digest) is None
        or type(expected_original_image_id) is not str
        or _SHA256.fullmatch(expected_original_image_id) is None
        or type(expected_source_commit) is not str
        or _SHA1.fullmatch(expected_source_commit) is None
        or type(docker_inspect_repository_digest) is not str
        or (
            remote_root_manifest_sha256 is not None
            and (
                type(remote_root_manifest_sha256) is not str
                or _SHA256.fullmatch(remote_root_manifest_sha256) is None
            )
        )
        or type(remote_index_authenticated) is not bool
        or type(remote_in_toto_attestation_verified) is not bool
        or (
            remote_root_manifest_sha256 is None
            and remote_index_authenticated
        )
        or (
            remote_root_manifest_sha256 is not None
            and remote_root_manifest_sha256!=remote_docker_content_digest
            and not remote_index_authenticated
        )
        or (remote_in_toto_attestation_verified
            and not remote_index_authenticated)
        or docker_inspect_repository_digest!=(
            f"{_HOST}:{_PORT}/{_REPO}@"
            + (remote_root_manifest_sha256
               if remote_root_manifest_sha256 is not None
               else remote_docker_content_digest)
        )
    ):
        _deny()
    digest="sha256:"+hashlib.sha256(manifest_bytes).hexdigest() if (
        type(manifest_bytes) is bytes
    ) else ""
    if not hmac.compare_digest(digest,remote_docker_content_digest):
        _deny()
    manifest=_obj(manifest_bytes,_MAX_MANIFEST)
    if (
        set(manifest)-{"schemaVersion","mediaType","config","layers","annotations"}
        or manifest.get("schemaVersion")!=2
        or manifest.get("mediaType") not in _MIMES
        or type(manifest.get("config")) is not dict
        or type(manifest.get("layers")) is not list
        or not 1<=len(manifest["layers"])<=256
        or not set(manifest["config"])<={
            "mediaType","digest","size","annotations"
        }
        or manifest["config"].get("mediaType") not in _CONFIG_MIMES
        or type(manifest["config"].get("digest")) is not str
        or _SHA256.fullmatch(manifest["config"]["digest"]) is None
        or type(manifest["config"].get("size")) is not int
        or manifest["config"]["size"]!=len(config_bytes)
        or (
            "annotations" in manifest and
            type(manifest["annotations"]) is not dict
        )
    ):
        _deny()
    layers=[]
    for layer in manifest["layers"]:
        if (
            type(layer) is not dict
            or set(layer)-{"mediaType","digest","size","annotations"}
            or layer.get("mediaType") not in _LAYER_MIMES
            or type(layer.get("digest")) is not str
            or _SHA256.fullmatch(layer["digest"]) is None
            or type(layer.get("size")) is not int
            or not 1<=layer["size"]<=8*1024**3
            or ("annotations" in layer and type(layer["annotations"]) is not dict)
        ):
            _deny()
        layers.append(layer["digest"])
    if len(set(layers))!=len(layers):
        _deny()
    actual_config_id="sha256:"+hashlib.sha256(config_bytes).hexdigest() if (
        type(config_bytes) is bytes
    ) else ""
    if not hmac.compare_digest(
        actual_config_id,manifest["config"]["digest"]
    ):
        _deny()
    config=_obj(config_bytes,_MAX_CONFIG)
    runtime=config.get("config")
    rootfs=config.get("rootfs")
    if (
        config.get("os")!="linux"
        or config.get("architecture")!="amd64"
        or type(runtime) is not dict
        or runtime.get("User")!="65532:65532"
        or runtime.get("Entrypoint")!=list(_ENTRY)
        or runtime.get("WorkingDir")!="/opt/postmaster"
        or runtime.get("Cmd") not in (None,[],["python3"])
        or runtime.get("ExposedPorts") not in (None,{})
        or runtime.get("Volumes") not in (None,{})
        or runtime.get("OnBuild") not in (None,[])
        or type(rootfs) is not dict
        or rootfs.get("type")!="layers"
        or type(rootfs.get("diff_ids")) is not list
        or len(rootfs["diff_ids"])!=len(layers)
        or any(type(d) is not str or _SHA256.fullmatch(d) is None
               for d in rootfs["diff_ids"])
        or type(runtime.get("Labels")) is not dict
    ):
        _deny()
    remote_config_reencoded=actual_config_id!=expected_original_image_id
    if remote_config_reencoded or (
        pinned_original_rootfs_diff_ids is not None
        or pinned_original_runtime_config is not None
    ):
        # Some Docker Engine OCI registry paths materialize a different
        # JSON config than the verified source-built local Docker-save
        # Image ID. Never waive the ORIGINAL ID match based on labels
        # alone: demand an independently host-pinned ORDERED complete
        # rootfs diffID chain and all executable/security-sensitive
        # config parameters. The remote digest is authenticated separately.
        if (
            type(pinned_original_rootfs_diff_ids) is not list
            or type(pinned_original_runtime_config) is not dict
            or not 1<=len(pinned_original_rootfs_diff_ids)<=256
            or any(
                type(item) is not str
                or _SHA256.fullmatch(item) is None
                for item in pinned_original_rootfs_diff_ids
            )
            or rootfs["diff_ids"]!=pinned_original_rootfs_diff_ids
            or len(rootfs["diff_ids"])!=len(layers)
        ):
            _deny()
        # Full original core execution contract: any change in
        # command, environment, labels, shell, healthcheck, exposed
        # ports, volumes or OS identity remains a hard refusal.
        required=("User","Entrypoint","Cmd","WorkingDir",
                  "Env","Labels")
        optional=("ExposedPorts","Volumes","OnBuild",
                  "StopSignal","Healthcheck","Shell")
        if (
            any(
                runtime.get(field)!=pinned_original_runtime_config.get(field)
                for field in required
            )
            or any(
                runtime.get(field) not in (None,[],{})
                if pinned_original_runtime_config.get(field) in (None,[],{})
                else runtime.get(field)!=pinned_original_runtime_config.get(field)
                for field in optional
            )
        ):
            _deny()
    labels=runtime["Labels"]
    if (
        labels.get("org.opencontainers.image.revision")
            !=expected_source_commit
        or labels.get("com.postmaster.runtime.status")
            !="PREPRODUCTION-NOT-DEPLOYABLE"
        or labels.get("com.postmaster.runtime.distribution")
            !="NO-AUTO-UPDATE"
        or labels.get("com.postmaster.runtime.cutover")!="DENIED"
    ):
        _deny()
    env=runtime.get("Env")
    if (
        type(env) is not list or not 1<=len(env)<=100
        or any(
            type(item) is not str or "=" not in item
            or item.partition("=")[0] in _FORBIDDEN_ENV
            for item in env
        )
        or "POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner"
            not in env
    ):
        _deny()
    # Do NOT compare the manifest's remote registry digest with the
    # original archive's OCI leaf. Those are different representation
    # layers; equality is neither guaranteed nor the relevant trust proof.
    return {
        "kind":"postmaster.v10.preproduction.real-loopback-registry-manifest.v1",
        "original_git_commit_sha":expected_source_commit,
        "remote_repository_manifest_sha256":(
            remote_root_manifest_sha256
            if remote_root_manifest_sha256 is not None
            else remote_docker_content_digest
        ),
        "remote_runnable_child_manifest_sha256":remote_docker_content_digest,
        "remote_top_manifest_index_authenticated":remote_index_authenticated,
        "remote_nonrunnable_in_toto_attestation_authenticated":
            remote_in_toto_attestation_verified,
        "exact_original_docker_image_config_sha256":
            expected_original_image_id,
        "actual_remote_registry_manifest_content_sha256_verified":True,
        "actual_remote_registry_config_blob_sha256_verified":True,
        "original_source_built_image_config_id_equal_remote_config":
            not remote_config_reencoded,
        "original_host_pinned_complete_rootfs_diffids_match_remote":(
            type(pinned_original_rootfs_diff_ids) is list
            and rootfs["diff_ids"]==pinned_original_rootfs_diff_ids
        ),
        "original_host_pinned_runtime_config_matches_remote":(
            type(pinned_original_runtime_config) is dict
        ),
        "registry_config_rematerialization_explicitly_detected":
            remote_config_reencoded,
        "actual_remote_registry_config_sha256":actual_config_id,
        "full_remote_registry_layer_descriptor_integrity_verified":True,
        "original_uid65532_runtime_entrypoint_and_source_sha_bound":True,
        "remote_registry_digest_distinct_from_archive_OCI_leaf_in_contract":True,
        "original_archive_full_TAR_and_OCI_leaf_must_be_verified_separately":True,
        "actual_GHCR_publisher_identity_proven":False,
        "actual_offhost_registry_artifact_published":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


class _DenyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        _deny()


def _read_local(url:str,max_bytes:int)->tuple[bytes,Any]:
    request=urllib.request.Request(
        url,headers={
            "Accept":", ".join(sorted(_MIMES|_INDEX_MIMES)),
            "User-Agent":"postmaster-v10-local-registry-ci-only",
        },
    )
    opener=urllib.request.build_opener(
        urllib.request.ProxyHandler({}),_DenyRedirect(),
    )
    with opener.open(request,timeout=12) as response:
        if response.status!=200:
            _deny()
        content=response.read(max_bytes+1)
        if len(content)>max_bytes:
            _deny()
        return content,response.headers


def run_only_ephemeral_local_registry_readback(
    *,original_image_id:str,source_commit:str,
    docker_inspect_repository_digest:str,
    pinned_original_rootfs_diff_ids:list[str]|None=None,
    pinned_original_runtime_config:dict[str,Any]|None=None,
    explicit_ci_only:bool=False,
)->dict[str,Any]:
    global _REGISTRY_PHASE
    _REGISTRY_PHASE="context-preflight"
    if (
        explicit_ci_only is not True
        or os.environ.get("GITHUB_ACTIONS")!="true"
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or os.geteuid()==0 or sys.platform!="linux"
        or os.environ.get("RUNNER_OS")!="Linux"
        or any(os.environ.get(k) for k in (
            "GHCR_TOKEN","GITHUB_TOKEN","GITHUB_PAT",
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "PORTAINER_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()
    base=f"http://{_HOST}:{_PORT}/v2/{_REPO}"
    try:
        _REGISTRY_PHASE="root-tag-read"
        manifest,headers=_read_local(
            base+f"/manifests/{_TAG}",_MAX_MANIFEST,
        )
        remote=headers.get("Docker-Content-Digest")
        root_digest="sha256:"+hashlib.sha256(manifest).hexdigest()
        if remote is not None and remote!=root_digest:
            _deny()
        # Independently re-GET the EXACT top-level immutable digest
        # whether or not the registry supplied the optional SHA header.
        _REGISTRY_PHASE="immutable-top-root-read"
        pinned,pinned_headers=_read_local(
            base+"/manifests/"+root_digest,_MAX_MANIFEST,
        )
        if (
            pinned!=manifest
            or pinned_headers.get("Docker-Content-Digest")
                not in (None,root_digest)
            or docker_inspect_repository_digest!=(
                f"{_HOST}:{_PORT}/{_REPO}@"+root_digest
            )
        ):
            _deny()
        # Docker/BuildKit may publish an INDEX containing exactly one
        # runnable linux/amd64 image and a cryptographically linked
        # nonrunnable in-toto attestation. Do not equate any of these
        # distribution digests to the signed original OCI TAR leaf.
        from v10_local_registry_index_attestation import (
            select_original_v10_runnable_from_remote_index,
        )
        def get_manifest(digest:str)->bytes:
            if type(digest) is not str or _SHA256.fullmatch(digest) is None:
                _deny()
            body,h=_read_local(
                base+"/manifests/"+digest,_MAX_MANIFEST,
            )
            if h.get("Docker-Content-Digest") not in (None,digest):
                _deny()
            return body
        def get_blob(digest:str)->bytes:
            if type(digest) is not str or _SHA256.fullmatch(digest) is None:
                _deny()
            body,h=_read_local(
                base+"/blobs/"+digest,2*1024*1024,
            )
            if (
                h.get("Docker-Content-Digest") not in (None,digest)
                or h.get("Content-Type","").startswith("text/html")
            ):
                _deny()
            return body
        _REGISTRY_PHASE="select-single-runnable-and-attestation"
        selected=select_original_v10_runnable_from_remote_index(
            root_bytes=manifest,root_digest=root_digest,
            expected_original_docker_image_id=original_image_id,
            fetch_manifest=get_manifest,fetch_blob=get_blob,
            allow_registry_config_reencoding=(
                type(pinned_original_rootfs_diff_ids) is list
                and type(pinned_original_runtime_config) is dict
            ),
        )
        _REGISTRY_PHASE="bind-single-runnable-config-SHA"
        runnable=_obj(selected.runnable_manifest_bytes,_MAX_MANIFEST)
        config_ref=runnable.get("config")
        if (
            type(config_ref) is not dict
            or type(config_ref.get("digest")) is not str
            or _SHA256.fullmatch(config_ref["digest"]) is None
        ):
            _deny()
        _REGISTRY_PHASE="remote-config-blob"
        config=get_blob(config_ref["digest"])
        _REGISTRY_PHASE="compare-original-runnable-config-and-runtime"
        return audit_original_v10_exact_remote_registry_manifest(
            manifest_bytes=selected.runnable_manifest_bytes,
            config_bytes=config,
            remote_docker_content_digest=selected.runnable_digest,
            remote_root_manifest_sha256=root_digest,
            remote_index_authenticated=selected.index_authenticated,
            remote_in_toto_attestation_verified=(
                selected.original_in_toto_attestation_verified
            ),
            pinned_original_rootfs_diff_ids=pinned_original_rootfs_diff_ids,
            pinned_original_runtime_config=pinned_original_runtime_config,
            expected_original_image_id=original_image_id,
            expected_source_commit=source_commit,
            docker_inspect_repository_digest=docker_inspect_repository_digest,
            explicit_preproduction_ci_only=True,
        )
    except (OSError,ValueError,TypeError,urllib.error.URLError):
        _deny()


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description="local CI registry evidence only")
    parser.add_argument("--original-image-id",required=True)
    parser.add_argument("--source-commit",required=True)
    parser.add_argument("--docker-repo-digest",required=True)
    parser.add_argument("--explicit-ci-only",action="store_true")
    args=parser.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        receipt=run_only_ephemeral_local_registry_readback(
            original_image_id=args.original_image_id,
            source_commit=args.source_commit,
            docker_inspect_repository_digest=args.docker_repo_digest,
            explicit_ci_only=args.explicit_ci_only,
        )
        print(json.dumps(receipt,sort_keys=True))
        return 0
    except BaseException:
        print(_DENIED,file=sys.stderr)
        return 72


if __name__=="__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Actual ephemeral Docker Registry v2 push/readback/pinned pull on GHA only.

This HOST process never runs inside Core or a plugin. It only owns a
disposable loopback registry, Docker tag and Docker volume created in CI.
No GHCR upload, v9 machine/volume, Portainer, SMTP, plugin or release feed.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request

from v10_local_registry_exact_image_identity import (
    run_only_ephemeral_local_registry_readback,
    V10RealRegistryIdentityDenied,
)
import v10_local_registry_exact_image_identity as _registry_auditor
import v10_local_registry_index_attestation as _index_auditor
from v10_local_registry_pulled_identity import (
    verify_original_v10_docker_pulled_registry_identity,
)

_DENY="original v10 isolated host real registry rehearsal denied"
_PHASE="CI-host-context"
_IMAGE="postmaster-v10-local-ci-only:smoke"
_REGISTRY="registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
_REPO="127.0.0.1:50417/postmaster-v10-local-ci-only"
_TAG=_REPO+":oci-rehearsal"
_CI_PORT="127.0.0.1:50417:5000"
_COMMIT=re.compile(r"[0-9a-f]{40}\Z")
_SHA=re.compile(r"sha256:[0-9a-f]{64}\Z")
_CID=re.compile(r"[0-9a-f]{64}\Z")
_RUN=re.compile(r"[1-9][0-9]{0,17}\Z")


def _deny()->None:
    raise PermissionError(_DENY)


def _call(*args:str,timeout:int=40,output:bool=False)->str:
    if (
        len(args)<2 or args[0] not in ("docker","git")
        or any(type(a) is not str or not a or len(a)>1024 for a in args)
    ):
        _deny()
    result=subprocess.run(
        args,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if output else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,check=False,close_fds=True,
        timeout=timeout,
    )
    if result.returncode!=0:
        _deny()
    if not output:
        return ""
    if len(result.stdout)>16384:
        _deny()
    return result.stdout.decode("utf-8").strip()


def _try_call(*args:str)->None:
    try:
        _call(*args,timeout=15)
    except BaseException:
        pass


def _head_remote()->str:
    global _PHASE
    """GET tag, hash raw remote manifest, GET by THAT digest, compare bytes.

    Do not trust an optional registry HEAD digest header or infer a Docker
    distribution digest from the original signed Docker-save OCI leaf.
    """
    base=("http://127.0.0.1:50417/v2/postmaster-v10-local-ci-only/"
          "manifests/")
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            _deny()
    opener=urllib.request.build_opener(
        urllib.request.ProxyHandler({}),_NoRedirect(),
    )
    def get(ref:str)->tuple[bytes,str|None]:
        req=urllib.request.Request(
            base+ref,headers={"Accept":(
                "application/vnd.oci.image.index.v1+json, "
                "application/vnd.docker.distribution.manifest.list.v2+json, "
                "application/vnd.docker.distribution.manifest.v2+json, "
                "application/vnd.oci.image.manifest.v1+json"
            )},
        )
        with opener.open(req,timeout=15) as result:
            if result.status!=200:
                _deny()
            body=result.read(1048577)
            header=result.headers.get("Docker-Content-Digest")
        if not 1<=len(body)<=1048576:
            _deny()
        return body,header
    _PHASE="registry-v2-GET-tag-manifest"
    body,optional_header=get("oci-rehearsal")
    _PHASE="registry-v2-tag-manifest-header-vs-raw-sha"
    digest="sha256:"+hashlib.sha256(body).hexdigest()
    if optional_header is not None and optional_header!=digest:
        _deny()
    _PHASE="registry-v2-GET-immutable-manifest-address"
    pinned,independent_header=get(digest)
    _PHASE="registry-v2-immutable-manifest-byte-equality"
    if pinned!=body or (
        independent_header is not None and independent_header!=digest
    ):
        _deny()
    return digest

def _ready()->None:
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(60):
        try:
            with opener.open("http://127.0.0.1:50417/v2/",timeout=2) as res:
                if res.status==200:
                    return
        except BaseException:
            pass
        time.sleep(.2)
    _deny()


def rehearse_original_real_OCI_registry(*,explicit_ci_only:bool=False)->dict:
    global _PHASE
    _PHASE="CI-host-context"
    if (
        explicit_ci_only is not True
        or os.name!="posix" or os.geteuid()==0 or os.getegid()==0
        or os.environ.get("RUNNER_OS")!="Linux"
        or os.environ.get("GITHUB_ACTIONS")!="true"
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or _RUN.fullmatch(os.environ.get("GITHUB_RUN_ID","")) is None
        or Path("/data").exists()
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
            "GHCR_TOKEN","GITHUB_TOKEN","GITHUB_PAT","PORTAINER_API_TOKEN",
        ))
    ):
        _deny()
    run_id=os.environ["GITHUB_RUN_ID"]
    volume="v10-temporary-local-registry-"+run_id
    name="v10-source-registry-"+run_id
    cid=""
    volume_created=False
    try:
        _PHASE="original-image-source-revision"
        source=_call("git","rev-parse","HEAD",output=True)
        if _COMMIT.fullmatch(source) is None:
            _deny()
        image_id=_call(
            "docker","image","inspect",_IMAGE,
            "--format","{{.Id}}",output=True,
        )
        if _SHA.fullmatch(image_id) is None:
            _deny()
        if (
            _call("docker","image","inspect",_IMAGE,
                  "--format","{{.Config.User}}",output=True)
                !="65532:65532"
            or _call("docker","image","inspect",_IMAGE,
                     "--format","{{index .Config.Labels \"org.opencontainers.image.revision\"}}",
                     output=True)!=source
            or _call("docker","image","inspect",_IMAGE,
                     "--format","{{index .Config.Labels \"com.postmaster.runtime.distribution\"}}",
                     output=True)!="NO-AUTO-UPDATE"
        ):
            _deny()
        # Bind the actual original source-built image *before* pushing.
        # Docker OCI image-index push may change the encoded config SHA,
        # but may NEVER change any uncompressed layer or runnable
        # configuration. Full ordered rootfs SHA + execution contract
        # independently pinned from the already-signed physical image.
        local_rootfs=json.loads(_call(
            "docker","image","inspect",_IMAGE,
            "--format","{{json .RootFS.Layers}}",output=True,
        ))
        local_runtime=json.loads(_call(
            "docker","image","inspect",_IMAGE,
            "--format","{{json .Config}}",output=True,
        ))
        if (
            type(local_rootfs) is not list
            or not 1<=len(local_rootfs)<=256
            or any(type(d) is not str or _SHA.fullmatch(d) is None
                   for d in local_rootfs)
            or type(local_runtime) is not dict
        ):
            _deny()
        # This is the EXACT Docker-save TAR verified, deleted and reimported
        # by the preceding original physical OCI CI step. No image build,
        # new source inputs or mutable base tags may intervene here.
        _PHASE="pinned-ephemeral-registry-pull"
        _call("docker","pull","--quiet",_REGISTRY,timeout=180)
        if _call("docker","image","inspect",_REGISTRY,
                 "--format","{{.Os}}/{{.Architecture}}",output=True)!="linux/amd64":
            _deny()
        _PHASE="temporary-registry-volume-and-container"
        _call("docker","volume","create","--label",
              "postmaster.v10.ci-run-id="+run_id,"--name",volume)
        volume_created=True
        cid=_call(
            "docker","run","--detach","--rm","--pull=never",
            "--name",name,
            "--network","bridge","--publish",_CI_PORT,
            "--read-only","--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=64","--memory=768m",
            "--tmpfs","/tmp:rw,nosuid,nodev,size=33554432,mode=1777",
            "--mount","type=volume,source="+volume+",target=/var/lib/registry",
            _REGISTRY,timeout=45,output=True,
        )
        if _CID.fullmatch(cid) is None:
            _deny()
        if (
            _call("docker","inspect",cid,"--format",
                  "{{.HostConfig.Privileged}}",output=True)!="false"
            or _call("docker","inspect",cid,"--format",
                     "{{.HostConfig.ReadonlyRootfs}}",output=True)!="true"
        ):
            _deny()
        bindings=json.loads(_call(
            "docker","inspect",cid,"--format",
            "{{json .HostConfig.PortBindings}}",output=True,
        ))
        if bindings!={"5000/tcp":[{
            "HostIp":"127.0.0.1","HostPort":"50417",
        }]}:
            _deny()
        _PHASE="local-only-registry-listener-ready"
        _ready()
        _PHASE="push-reviewed-image-over-real-registry-v2"
        _call("docker","tag",_IMAGE,_TAG)
        _call("docker","push",_TAG,timeout=480)
        _PHASE="read-actual-remote-registry-manifest"
        digest=_head_remote()
        immutable=_REPO+"@"+digest
        _PHASE="verify-remotely-served-config-source-and-manifest"
        try:
            reviewed=run_only_ephemeral_local_registry_readback(
                original_image_id=image_id,source_commit=source,
                docker_inspect_repository_digest=immutable,
                pinned_original_rootfs_diff_ids=local_rootfs,
                pinned_original_runtime_config=local_runtime,
                explicit_ci_only=True,
            )
        except V10RealRegistryIdentityDenied:
            # CI diagnostics are ONLY reviewed constant source-state
            # enums; no opaque registry bytes, digests, secrets, URLs,
            # full paths, Docker names or exception messages.
            safe_states=frozenset((
                "context-preflight","root-tag-read","immutable-top-root-read",
                "select-single-runnable-and-attestation",
                "bind-single-runnable-config-SHA","remote-config-blob",
                "compare-original-runnable-config-and-runtime",
            ))
            state=_registry_auditor._REGISTRY_PHASE
            if state in safe_states:
                _PHASE="registry-"+state
            if state=="select-single-runnable-and-attestation":
                child=_index_auditor._INDEX_PHASE
                index_states=frozenset((
                    "verify-top-digest-and-index-format",
                    "verify-root-direct-or-index-media-and-count",
                    "verify-index-descriptors",
                    "get-verify-manifest-descriptor-child",
                    "classify-original-index-child",
                    "verify-linux-amd64-config-and-layers",
                    "reject-duplicate-runnable-platform",
                    "reject-missing-runnable-config-descriptor",
                    "reject-runnable-config-not-original-source-id",
                    "reject-missing-runnable-rootfs-layers",
                    "verify-attestation-descriptor-annotations",
                    "reject-other-platform-or-foreign-index-child",
                    "runnable-linux-amd64-child-selected",
                    "validate-in-toto-attestation-shape",
                    "verify-in-toto-attestation-blob",
                    "attestation-linked-to-runtime",
                    "verify-one-runnable-and-attestation-source-reference",
                ))
                if child in index_states:
                    _PHASE="registry-index-"+child
            _deny()
        if (
            reviewed.get("actual_remote_registry_manifest_content_sha256_verified")
                is not True
            or reviewed.get("actual_remote_registry_config_blob_sha256_verified")
                is not True
            or reviewed.get("original_host_pinned_complete_rootfs_diffids_match_remote")
                is not True
            or reviewed.get("original_host_pinned_runtime_config_matches_remote")
                is not True
            or reviewed.get("actual_GHCR_publisher_identity_proven") is not False
            or reviewed.get("production_ready") is not False
            or reviewed.get("live_cutover_authorized") is not False
        ):
            _deny()
        # Real temporary OCI registry readback of ORIGINAL reimported
        # source-built Core+Rust now enters ONE independently dual-signed
        # v10 owner-release byte authority boundary. Ephemeral CI signer only.
        _PHASE="actual-registry-root-to-original-two-owner-signatures"
        from v10_local_registry_dual_signature_actual_bytes import (
            verify_original_source_built_dual_signed_registry_push,
        )
        dual_signed=verify_original_source_built_dual_signed_registry_push(
            source_commit=source,
            original_docker_image_id=image_id,
            original_ordered_rootfs_diffids=local_rootfs,
            original_full_runtime_config=local_runtime,
            real_registry_review=reviewed,
            explicit_ephemeral_ci_only=True,
        )
        for field in (
            "actual_ephemeral_loopback_registry_OCI_bytes_verified_against_both_owner_test_signatures",
            "original_verified_Docker_save_archive_and_leaf_retained_in_signed_release",
            "private_atomic_four_file_dual_signature_release_reopened",
            "requested_immutable_image_ref_matches_real_local_registry_namespace_port",
        ):
            if dual_signed.get(field) is not True:
                _deny()
        for field in (
            "actual_external_registry_or_GHCR_publisher_verified",
            "real_operator_signing_key_used",
            "production_ready","live_cutover_authorized",
        ):
            if dual_signed.get(field) is not False:
                _deny()
        # The mutable tag is deliberately removed before a real Docker
        # pull of the exact REMOTE, not locally invented, manifest digest.
        _call("docker","image","rm",_TAG)
        _PHASE="remote-immutable-digest-pull"
        _call("docker","pull",immutable,timeout=480)
        _PHASE="verify-pulled-authenticated-repo-digest-and-OCI-graph"
        pulled_id=_call("docker","image","inspect",immutable,
                        "--format","{{.Id}}",output=True)
        pulled_repo_digests=json.loads(_call(
            "docker","image","inspect",immutable,
            "--format","{{json .RepoDigests}}",output=True,
        ))
        _PHASE="verify-pulled-ordered-uncompressed-layer-chain"
        pulled_rootfs=json.loads(_call(
            "docker","image","inspect",immutable,
            "--format","{{json .RootFS.Layers}}",output=True,
        ))
        _PHASE="verify-pulled-complete-execution-contract"
        pulled_runtime=json.loads(_call(
            "docker","image","inspect",immutable,
            "--format","{{json .Config}}",output=True,
        ))
        _PHASE="verify-pulled-registry-ref-and-full-original-runtime"
        pulled_proof=verify_original_v10_docker_pulled_registry_identity(
            pulled_id=pulled_id,
            pulled_repo_digests=pulled_repo_digests,
            pulled_rootfs_diff_ids=pulled_rootfs,
            pulled_runtime=pulled_runtime,
            source_image_id=image_id,
            source_rootfs_diff_ids=local_rootfs,
            source_runtime=local_runtime,
            verified_remote_top_digest=reviewed[
                "remote_repository_manifest_sha256"
            ],
            verified_remote_runnable_digest=reviewed[
                "remote_runnable_child_manifest_sha256"
            ],
            verified_remote_config_digest=reviewed[
                "actual_remote_registry_config_sha256"
            ],
            explicit_preproduction_only=True,
        )
        if any(pulled_proof.get(key) is not True for key in (
            "actual_docker_pull_by_immutable_registry_repo_digest_verified",
            "actual_local_docker_image_id_member_of_verified_OCI_graph",
            "actual_pulled_all_uncompressed_source_rootfs_diffids_match",
            "actual_pulled_full_first_party_runtime_contract_match",
        )):
            _deny()
        _PHASE="verify-original-source-id-and-provenance-after-pull"
        if (
            _call("docker","image","inspect",immutable,
                  "--format","{{.Config.User}}",output=True)!="65532:65532"
            or _call("docker","image","inspect",immutable,
                     "--format","{{index .Config.Labels \"org.opencontainers.image.revision\"}}",
                     output=True)!=source
            or _call("docker","image","inspect",_IMAGE,
                     "--format","{{.Id}}",output=True)!=image_id
        ):
            _deny()
        return {
            **reviewed,
            "actual_disposable_docker_registry_push_get_and_digest_pull":True,
            **dual_signed,
            "original_pulled_index_config_id_semantics_verified":True,
            "original_pulled_RepoDigest_equals_verified_index_root":True,
            "original_complete_Docker_save_archive_verified_before_registry":True,
            "same_original_source_built_rust_core_image_after_remote_pull":True,
            "original_complete_uncompressed_rootfs_diffid_chain_kept":True,
            "original_executable_runtime_config_kept":True,
            "docker_push_may_reencode_config_SHA_without_rootfs_change":True,
            "real_external_registry_or_GHCR_published":False,
            "automatic_image_switch_performed":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    finally:
        _try_call("docker","image","rm",_TAG)
        if cid and _CID.fullmatch(cid):
            _try_call("docker","rm","--force",cid)
        if volume_created:
            _try_call("docker","volume","rm","--force",volume)


def main(argv:list[str]|None=None)->int:
    try:
        if (sys.argv[1:] if argv is None else argv)!=["--ci"]:
            _deny()
        print(json.dumps(
            rehearse_original_real_OCI_registry(explicit_ci_only=True),
            sort_keys=True,
        ),flush=True)
        return 0
    except BaseException:
        print(_DENY+" at "+_PHASE,file=sys.stderr)
        return 73


if __name__=="__main__":
    raise SystemExit(main())

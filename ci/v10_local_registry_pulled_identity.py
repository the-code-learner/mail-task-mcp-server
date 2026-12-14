"""Verify the ACTUALLY PULLED registry image without confusing Docker IDs.

Docker classic graphdriver: image inspect .Id is config SHA256.
Docker containerd store: .Id may identify OCI image index or manifest.
The only accepted content-ID values are exact signed/readback-audited
root/index, runnable child, config blob or original source image ID.
The immutable *RepoDigest*, ALL ordered uncompressed diffIDs and the
original first-party runnable config must ALSO match. No digest aliasing
is accepted as a substitute for complete runtime identity.

No Docker access, network, filesystem writes, installed v9 or providers.
"""
from __future__ import annotations

import hmac
from typing import Any
from v10_local_registry_exact_image_identity import _SHA256

_DENIED="v10 original pulled digest and source runtime identity denied"
_REPO="127.0.0.1:50417/postmaster-v10-local-ci-only"


class V10PulledOCIIdentityDenied(PermissionError):
    pass


def _deny()->None:
    raise V10PulledOCIIdentityDenied(_DENIED)


def verify_original_v10_docker_pulled_registry_identity(
    *,
    pulled_id:str,
    pulled_repo_digests:list[str],
    pulled_rootfs_diff_ids:list[str],
    pulled_runtime:dict[str,Any],
    source_image_id:str,
    source_rootfs_diff_ids:list[str],
    source_runtime:dict[str,Any],
    verified_remote_top_digest:str,
    verified_remote_runnable_digest:str,
    verified_remote_config_digest:str,
    explicit_preproduction_only:bool=False,
)->dict[str,Any]:
    """Fail closed: bound remote RepoDigest PLUS exact original runtime.

    Source image ID is not treated as an always-config digest: on a
    content-addressed containerd store it may denote the top index.
    The raw registry config bytes were already verified separately,
    and their executable configuration checked against the source.
    """
    ids=(
        pulled_id,source_image_id,verified_remote_top_digest,
        verified_remote_runnable_digest,verified_remote_config_digest,
    )
    if (
        explicit_preproduction_only is not True
        or any(type(i) is not str or _SHA256.fullmatch(i) is None
               for i in ids)
        or type(pulled_repo_digests) is not list
        or not 1<=len(pulled_repo_digests)<=20
        or any(type(i) is not str or len(i)>200
               for i in pulled_repo_digests)
        or len(pulled_repo_digests)!=len(set(pulled_repo_digests))
        or type(pulled_rootfs_diff_ids) is not list
        or type(source_rootfs_diff_ids) is not list
        or not 1<=len(source_rootfs_diff_ids)<=256
        or any(type(i) is not str or _SHA256.fullmatch(i) is None
               for i in source_rootfs_diff_ids)
        or type(pulled_runtime) is not dict
        or type(source_runtime) is not dict
    ):
        _deny()
    expected=_REPO+"@"+verified_remote_top_digest
    if expected not in pulled_repo_digests:
        _deny()
    # .Id is a local store identity and may select an INDEX or CHILD
    # instead of a CONFIG, but NEVER an unknown digest outside the
    # independently verified original+remote graph.
    if not any(hmac.compare_digest(pulled_id,valid) for valid in ids[1:]):
        _deny()
    if pulled_rootfs_diff_ids!=source_rootfs_diff_ids:
        _deny()
    fields=(
        "User","Entrypoint","Cmd","WorkingDir","Env","Labels",
        "ExposedPorts","Volumes","OnBuild","StopSignal",
        "Healthcheck","Shell","ArgsEscaped","NetworkDisabled",
        "Hostname","Domainname","MacAddress","AttachStdin",
        "AttachStdout","AttachStderr","Tty","OpenStdin","StdinOnce",
    )
    for field in fields:
        if pulled_runtime.get(field)!=source_runtime.get(field):
            _deny()
    if (
        pulled_runtime.get("User")!="65532:65532"
        or pulled_runtime.get("Entrypoint")!=[
            "/opt/venv/bin/python",
            "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
        ]
        or pulled_runtime.get("Cmd") not in (None,[],["python3"])
        or pulled_runtime.get("WorkingDir")!="/opt/postmaster"
        or pulled_runtime.get("ExposedPorts") not in (None,{})
        or pulled_runtime.get("Volumes") not in (None,{})
        or type(pulled_runtime.get("Labels")) is not dict
        or pulled_runtime["Labels"].get("com.postmaster.runtime.status")
            !="PREPRODUCTION-NOT-DEPLOYABLE"
        or pulled_runtime["Labels"].get("com.postmaster.runtime.cutover")
            !="DENIED"
        or pulled_runtime["Labels"].get("com.postmaster.runtime.distribution")
            !="NO-AUTO-UPDATE"
    ):
        _deny()
    return {
        "kind":"postmaster.v10.preproduction.actual-pulled-OCI-runtime-identity.v1",
        "actual_docker_pull_by_immutable_registry_repo_digest_verified":True,
        "actual_local_docker_image_id_member_of_verified_OCI_graph":True,
        "actual_pulled_all_uncompressed_source_rootfs_diffids_match":True,
        "actual_pulled_full_first_party_runtime_contract_match":True,
        "original_v9_restarted_or_wrote":False,
        "actual_GHCR_publisher_identity_proven":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=(
    "V10PulledOCIIdentityDenied",
    "verify_original_v10_docker_pulled_registry_identity",
)

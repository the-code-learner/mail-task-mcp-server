"""Independent READ-ONLY live Portainer CE observation after HMAC crash journal.

This is NOT a resume, retry, rollback controller, health probe, operator
signature verifier or production service. It only compares an independently
pinned, physically HMAC-verified *previous process* journal against the
CURRENT stack inventory of a fresh CI-only TLS Portainer CE origin. All
HTTP operations are GET. Source secrets/Compose/paths are never returned.

A missing candidate in a Portainer stack list is NOT proof that a Docker
container is physically absent, the old v9 database is frozen, or an
earlier POST/DELETE had no side effect. Every outcome is MANUAL REVIEW.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path
import stat
from typing import Any

from v10_portainer_isolated_stack_rehearsal import (
    _LocalPortainer,_NAME,_SHA,_private_bytes,
)
from v10_portainer_isolated_journal_recovery import (
    verify_original_v10_portainer_one_use_crash_journal,
)

_DENIAL="v10 isolated previous Portainer crash live read-only observation denied"
_KIND="postmaster.v10.preproduction.portainer-live-get-only-manual-review.v1"

class V10OriginalPortainerLiveReadOnlyDenied(PermissionError):
    """Fixed refusal; don't expose a real original stack or API key."""


def _deny()->None:
    raise V10OriginalPortainerLiveReadOnlyDenied(_DENIAL)


def _filtered_ids(rows:list[dict[str,Any]],*,old_id:int,
                  old_name:str,candidate_name:str,
                  candidate_id:int|None,endpoint:int)->tuple[bool,int|None]:
    """Bounded, duplicate-free projection of untrusted Portainer response."""
    if type(rows) is not list or not 1<=len(rows)<=1000:
        _deny()
    seen=set()
    original_found=False
    candidate_found=None
    for row in rows:
        if (
            type(row) is not dict
            or type(row.get("Id")) is not int
            or not 1<=row["Id"]<=2**31-1
            or row["Id"] in seen
            or type(row.get("Name")) is not str
            or not _NAME.fullmatch(row["Name"])
            or type(row.get("EndpointId")) is not int
        ):
            _deny()
        seen.add(row["Id"])
        id=row["Id"]
        name=row["Name"]
        eid=row["EndpointId"]
        if id==old_id or name==old_name:
            if (
                id!=old_id or name!=old_name or eid!=endpoint
                or original_found
            ):
                _deny()
            original_found=True
        if id==candidate_id or name==candidate_name:
            if (
                id==old_id or name!=candidate_name or eid!=endpoint
                or candidate_found is not None
                or (candidate_id is not None and candidate_id!=id)
            ):
                _deny()
            candidate_found=id
    if not original_found:
        _deny()
    return original_found,candidate_found



def _docker_engine_ci_snapshot(
    client:_LocalPortainer,*,old_name:str,candidate_name:str,
    expected_candidate_image_id:str,candidate_visible:bool,
    expected_candidate_terminal_exit_code:int|None=None,
)->tuple[tuple[str,str,str],tuple[str,str,str]|None]:
    """Bounded Portainer-proxied actual Docker GET; NO runtime health grant.

    The CE inventory and container inspect are distinct external reads,
    not an atomic Docker snapshot. All labels, hashes and current state
    are untrusted; the caller checks a second projection after Portainer
    stack readback. This is intentionally a *one-container CI fixture*
    contract, not a verifier for a real multi-service customer v9 stack.
    """
    base=f"/api/endpoints/{client.endpoint}/docker/containers"
    _,rows=client.request("GET",base+"/json?all=1")
    if type(rows) is not list or not 1<=len(rows)<=1000:
        _deny()
    found={old_name:[],candidate_name:[]}
    seen_ids=set()
    for row in rows:
        if type(row) is not dict:
            _deny()
        labels=row.get("Labels")
        if type(labels) is not dict:
            _deny()
        project=labels.get("com.docker.compose.project")
        if project not in found:
            continue
        id=row.get("Id")
        img=row.get("ImageID")
        state=row.get("State")
        if (
            type(id) is not str
            or re.fullmatch(r"[a-f0-9]{64}",id) is None
            or id in seen_ids
            or type(img) is not str
            or re.fullmatch(r"sha256:[a-f0-9]{64}",img) is None
            or state not in ("running","exited")
        ):
            _deny()
        seen_ids.add(id)
        found[project].append((id,img,state))
    if (
        len(found[old_name])!=1
        or len(found[candidate_name])!=int(candidate_visible)
    ):
        _deny()
    for project,records in found.items():
        for id,img,state in records:
            _,details=client.request("GET",base+"/"+id+"/json")
            if (
                type(details) is not dict
                or details.get("Id")!=id
                or details.get("Image")!=img
                or type(details.get("Config")) is not dict
                or type(details.get("HostConfig")) is not dict
                or type(details.get("State")) is not dict
                or details["Config"].get("Labels",{}).get(
                    "com.docker.compose.project",
                )!=project
                or details["State"].get("Status")!=state
                or details["State"].get("Running") is not (state=="running")
                or (project==candidate_name
                    and expected_candidate_terminal_exit_code is not None
                    and (
                        state!="exited"
                        or type(details["State"].get("ExitCode")) is not int
                        or details["State"]["ExitCode"]!=
                            expected_candidate_terminal_exit_code
                        or details["State"].get("Restarting") is not False
                        or details["State"].get("OOMKilled") is not False
                    ))
                or type(details.get("RestartCount")) is not int
                or details["RestartCount"]!=0
            ):
                _deny()
            host=details["HostConfig"]
            if (
                host.get("NetworkMode")!="none"
                or host.get("ReadonlyRootfs") is not True
                or host.get("Privileged") is not False
                or type(host.get("RestartPolicy")) is not dict
                or host["RestartPolicy"].get("Name") not in ("no","")
            ):
                _deny()
            if project==old_name:
                if state!="running":
                    _deny()
            elif (
                img!=expected_candidate_image_id
                or details.get("Mounts") not in ([],None)
                or host.get("Binds") not in ([],None)
                or host.get("PortBindings") not in ({},None)
            ):
                _deny()
    return found[old_name][0],(
        found[candidate_name][0] if candidate_visible else None
    )

def review_original_v10_portainer_live_crash_status_get_only(
    *,
    exclusive_journal_root:Path,
    journal_hmac_key:bytes,
    expected_original_v9_stack_id:int,
    expected_original_v9_stack_name:str,
    expected_endpoint_id:int,
    independently_pinned_v9_metadata_sha256:str,
    independently_pinned_v9_compose_sha256:str,
    independently_pinned_signed_candidate_yaml_sha256:str,
    independently_pinned_operator_approval_sha256:str,
    independently_pinned_new_candidate_name:str,
    independently_pinned_private_tls_CA_sha256:str,
    independently_pinned_candidate_docker_image_id:str,
    owner_private_tls_CA:Path,
    owner_private_api_key_file:Path,
    localhost_portainer_port:int,
    explicit_offline_preproduction_only:bool=False,
    independently_pinned_candidate_terminal_exit_code:int|None=None,
)->dict[str,Any]:
    """HMAC journal FIRST, then real pinned TLS GETs only, no Docker.

    A read-only session never grants an operator a new attempt to CREATE,
    DELETE, start Core, inspect mail or resume a timeout. It *never*
    returns a success/healthy/cutover/remote-absence certificate.
    """
    try:
        if (
            explicit_offline_preproduction_only is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("GITHUB_ACTIONS")!="true"
            or os.environ.get("RUNNER_OS")!="Linux"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_OPERATOR_CI_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PORTAINER_CE_REAL_CI")!="1"
            or Path("/data").exists()
            or any(os.getenv(v) for v in (
                "PORTAINER_API_TOKEN","PORTAINER_API_KEY","GITHUB_TOKEN",
                "GHCR_TOKEN","SMTP_HOST","IMAP_HOST","MAIL_PASSWORD",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
            or type(expected_original_v9_stack_name) is not str
            or not _NAME.fullmatch(expected_original_v9_stack_name)
            or type(independently_pinned_private_tls_CA_sha256) is not str
            or _SHA.fullmatch(independently_pinned_private_tls_CA_sha256) is None
            or (
                independently_pinned_candidate_terminal_exit_code is not None
                and (
                    type(independently_pinned_candidate_terminal_exit_code)
                        is not int
                    or independently_pinned_candidate_terminal_exit_code
                        not in (0,71)
                )
            )
            or type(independently_pinned_candidate_docker_image_id) is not str
            or re.fullmatch(
                r"sha256:[a-f0-9]{64}",
                independently_pinned_candidate_docker_image_id,
            ) is None
            or type(localhost_portainer_port) is not int
            or not 1<=localhost_portainer_port<=65535
            or not isinstance(owner_private_tls_CA,Path)
            or not isinstance(owner_private_api_key_file,Path)
            or owner_private_tls_CA==owner_private_api_key_file
            or not isinstance(exclusive_journal_root,Path)
            or owner_private_tls_CA.is_relative_to(exclusive_journal_root)
            or owner_private_api_key_file.is_relative_to(exclusive_journal_root)
        ):
            _deny()
        # Abort BEFORE ANY remote request on missing/tampered/foreign HMAC
        # evidence, foreign independent operator approval digest, wrong
        # original v9 identity or untrusted candidate Compose.
        prior=verify_original_v10_portainer_one_use_crash_journal(
            exclusive_journal_root=exclusive_journal_root,
            journal_hmac_key=journal_hmac_key,
            expected_original_v9_stack_id=expected_original_v9_stack_id,
            expected_endpoint_id=expected_endpoint_id,
            independently_pinned_v9_metadata_sha256=
                independently_pinned_v9_metadata_sha256,
            independently_pinned_v9_compose_sha256=
                independently_pinned_v9_compose_sha256,
            independently_pinned_signed_candidate_yaml_sha256=
                independently_pinned_signed_candidate_yaml_sha256,
            independently_pinned_operator_approval_sha256=
                independently_pinned_operator_approval_sha256,
            independently_pinned_new_candidate_name=
                independently_pinned_new_candidate_name,
            explicit_offline_preproduction_only=True,
        )
        expected_pair=(independently_pinned_v9_metadata_sha256,
                       independently_pinned_v9_compose_sha256)
        if (
            prior.get("hmac_chained_one_use_journal_physically_verified")
                is not True
            or prior.get("resume_create_or_delete_automatically_authorized")
                is not False
            or prior.get("production_ready") is not False
            or prior.get("live_cutover_authorized") is not False
        ):
            _deny()
        tls_bytes=_private_bytes(owner_private_tls_CA,max_bytes=16*1024)
        if not hmac.compare_digest(
            hashlib.sha256(tls_bytes).hexdigest(),
            independently_pinned_private_tls_CA_sha256,
        ):
            _deny()
        key=_private_bytes(owner_private_api_key_file,max_bytes=160)
        # Client supports explicit mutating operations but THIS observer
        # never invokes them: GET /stacks + GET /id + GET /id/file ONLY.
        client=_LocalPortainer(
            port=localhost_portainer_port,
            ca_file=owner_private_tls_CA,
            api_key=key,
            endpoint=expected_endpoint_id,
            protected_original_v9_stack_id=expected_original_v9_stack_id,
        )
        old_before=client.original(
            expected_original_v9_stack_id,
            expected_original_v9_stack_name,
        )
        if old_before!=expected_pair:
            _deny()
        _,rows=client.request("GET","/api/stacks")
        known=prior["durably_journaled_new_candidate_stack_id"]
        old_seen,candidate_id=_filtered_ids(
            rows,old_id=expected_original_v9_stack_id,
            old_name=expected_original_v9_stack_name,
            candidate_name=independently_pinned_new_candidate_name,
            candidate_id=known,
            endpoint=expected_endpoint_id,
        )
        if not old_seen:
            _deny()
        present=candidate_id is not None
        if present:
            _,record=client.request(
                "GET",f"/api/stacks/{candidate_id}",
            )
            _,body=client.request(
                "GET",f"/api/stacks/{candidate_id}/file",
            )
            if (
                type(record) is not dict
                or record.get("Id")!=candidate_id
                or record.get("Name")!=independently_pinned_new_candidate_name
                or record.get("EndpointId")!=expected_endpoint_id
                or record.get("Type")!=2
                or type(body) is not dict
                or type(body.get("StackFileContent")) is not str
                or not hmac.compare_digest(
                    hashlib.sha256(body["StackFileContent"].encode(
                        "utf-8","strict",
                    )).hexdigest(),
                    independently_pinned_signed_candidate_yaml_sha256,
                )
            ):
                _deny()
        docker_before=_docker_engine_ci_snapshot(
            client,old_name=expected_original_v9_stack_name,
            candidate_name=independently_pinned_new_candidate_name,
            expected_candidate_image_id=independently_pinned_candidate_docker_image_id,
            candidate_visible=present,
            expected_candidate_terminal_exit_code=
                independently_pinned_candidate_terminal_exit_code,
        )
        # Second read detects obvious v9 mutations and candidate
        # modifications during the GET-only observation interval. It
        # does NOT provide an atomic remote snapshot.
        old_after=client.original(
            expected_original_v9_stack_id,
            expected_original_v9_stack_name,
        )
        _,later=client.request("GET","/api/stacks")
        _,still_id=_filtered_ids(
            later,old_id=expected_original_v9_stack_id,
            old_name=expected_original_v9_stack_name,
            candidate_name=independently_pinned_new_candidate_name,
            candidate_id=known,
            endpoint=expected_endpoint_id,
        )
        if old_after!=expected_pair or still_id!=candidate_id:
            _deny()
        docker_after=_docker_engine_ci_snapshot(
            client,old_name=expected_original_v9_stack_name,
            candidate_name=independently_pinned_new_candidate_name,
            expected_candidate_image_id=independently_pinned_candidate_docker_image_id,
            candidate_visible=present,
            expected_candidate_terminal_exit_code=
                independently_pinned_candidate_terminal_exit_code,
        )
        if docker_before!=docker_after:
            _deny()
        if client._create_attempted or client._delete_attempted:
            _deny()
        phase=prior["previous_process_journal_stage"]
        classification=(
            "candidate_visible_signed_yaml_manual_review_only"
            if present else
            "candidate_not_listed_but_docker_absence_unproven_manual_only"
        )
        return {
            "kind":_KIND,
            "prior_journal_hmac_original_source_and_operator_digest_verified":True,
            "previous_process_journal_stage":phase,
            "durably_journaled_candidate_id_known":known is not None,
            "previous_process_create_may_have_happened":
                prior["candidate_creation_might_have_occurred"],
            "previous_process_delete_may_have_happened":
                prior["candidate_delete_might_have_occurred"],
            "current_original_v9_portainer_metadata_and_compose_verified":True,
            "current_original_v9_docker_container_running_verified":True,
            "current_original_v9_docker_get_only_snapshot_not_atomic":True,
            "current_candidate_docker_image_SHA_verified_if_visible":present,
            "original_candidate_terminal_exit_0_or_71_verified_if_visible":
                present and independently_pinned_candidate_terminal_exit_code
                    is not None,
            "original_candidate_terminal_exit_code_health_not_claimed":True,
            "current_candidate_docker_state_not_a_Core_health_certificate":True,
            "current_docker_engine_proxy_GET_only_two_snapshots_verified":True,
            "actual_disposable_Portainer_CE_GET_over_pinned_TLS_verified":True,
            "current_candidate_stack_visible_by_exact_name_and_id":present,
            "current_candidate_signed_compose_verified_if_visible":present,
            "current_candidate_not_listed_is_not_proof_of_no_external_effects":True,
            "current_candidate_docker_container_absence_verified":False,
            "current_candidate_container_not_listed_in_two_engine_snapshots":
                not present,
            "independent_external_operator_signature_reverified_now":False,
            "previous_portainer_mutating_request_auto_replayed":False,
            "new_portainer_mutating_request_executed_by_this_observer":False,
            "operator_manual_review_required":True,
            "review_classification":classification,
            "resume_create_or_delete_automatically_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=(
    "V10OriginalPortainerLiveReadOnlyDenied",
    "review_original_v10_portainer_live_crash_status_get_only",
)

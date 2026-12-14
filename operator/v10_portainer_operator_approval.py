"""Independent Ed25519 operator confirmation of ONE inert Portainer CI transaction.

This is NOT consent to alter a real Portainer, deploy a release, send mail,
activate Core/Runner or touch original v9. It only permits the separate
nonroot CI host's already signed/verified isolated candidate creation
AND deletion via ephemeral localhost TLS. The release signer, source HMAC
and this externally provisioned operator-signing identity are distinct.

The verifier can NEVER sign; the operator signing key is not mounted into
Core, Runner, this module, a plugin, Portainer Compose or HTTP connection.
No environment-based approval or shared "verified":true argument accepted.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_portainer_isolated_stack_rehearsal import (
    _canonical, _json, _private_bytes, _NAME, _SHA,
)

_APPROVAL="postmaster.v10.preproduction.external-owner-isolated-portainer-approval.v1"
_SIGNED_DOMAIN=b"postmaster.v10.external-operator-portainer-approval.v1\x00"
_HEX=re.compile(r"[0-9a-f]{64}\Z")
_ALLOWED=frozenset((
    "schema","decision","original_install_mode",
    "original_handoff_receipt_hmac_sha256",
    "original_v9_metadata_sha256","original_v9_compose_sha256",
    "candidate_immutable_compose_sha256",
    "candidate_immutable_image_ref_sha256",
    "candidate_stack_name","original_v9_stack_id",
    "portainer_endpoint_id","local_tls_ca_sha256","local_tls_port",
    "one_use_job_name","production_ready","live_cutover_authorized",
))
_DECISION="APPROVE_ONE_INERT_CI_CREATE_VERIFY_DELETE_ONLY"


class V10ExternalOperatorApprovalDenied(PermissionError):
    """Fixed redacted rejection; never exposes the approval or signer path."""


def _deny()->None:
    raise V10ExternalOperatorApprovalDenied(
        "v10 external operator isolated Portainer approval refused"
    )


def original_v10_operator_approval_claim(
    *,receipt:dict[str,Any],
    existing_v9_sha256:tuple[str,str],
    original_v9_stack_id:int,
    endpoint_id:int,
    local_tls_CA_sha256:str,
    local_tls_port:int,
    candidate_name:str,
    one_use_job_name:str,
)->dict[str,Any]:
    """Deterministic, private *preview*, not a grant or runtime action."""
    try:
        if (
            type(receipt) is not dict
            or receipt.get("production_ready") is not False
            or receipt.get("live_cutover_authorized") is not False
            or receipt.get("operator_v9_restart_and_global_writer_fence_proved") is not False
            or receipt.get("one_use_offline_first_party_install") is not True
            or receipt.get("signed_actual_OCI_leaf_and_full_archive_verified") is not True
            or receipt.get("mode") not in ("fresh","upgrade")
            or type(existing_v9_sha256) is not tuple
            or len(existing_v9_sha256)!=2
            or any(type(x) is not str or _SHA.fullmatch(x) is None for x in existing_v9_sha256)
            or any(
                type(x) is not str or _SHA.fullmatch(x) is None
                for x in (
                    receipt.get("hmac_sha256"),
                    receipt.get("single_immutable_image_compose_sha256"),
                    local_tls_CA_sha256,
                )
            )
            or type(receipt.get("immutable_signed_OCI_image_ref")) is not str
            or "@sha256:" not in receipt["immutable_signed_OCI_image_ref"]
            or type(original_v9_stack_id) is not int
            or not 1<=original_v9_stack_id<=2**31-1
            or type(endpoint_id) is not int
            or not 1<=endpoint_id<=2**31-1
            or type(local_tls_port) is not int
            or not 1<=local_tls_port<=65535
            or type(candidate_name) is not str
            or not _NAME.fullmatch(candidate_name)
            or not candidate_name.startswith("postmaster-v10-ci-")
            or type(one_use_job_name) is not str
            or not one_use_job_name.startswith("postmaster-v10-portainer-ci-")
            or len(one_use_job_name)>120
            or re.fullmatch(r"[a-zA-Z0-9_-]+",one_use_job_name) is None
        ):
            _deny()
        claim={
            "schema":_APPROVAL,
            "decision":_DECISION,
            "original_install_mode":receipt["mode"],
            "original_handoff_receipt_hmac_sha256":receipt["hmac_sha256"],
            "original_v9_metadata_sha256":existing_v9_sha256[0],
            "original_v9_compose_sha256":existing_v9_sha256[1],
            "candidate_immutable_compose_sha256":
                receipt["single_immutable_image_compose_sha256"],
            "candidate_immutable_image_ref_sha256":hashlib.sha256(
                receipt["immutable_signed_OCI_image_ref"].encode("ascii")
            ).hexdigest(),
            "candidate_stack_name":candidate_name,
            "original_v9_stack_id":original_v9_stack_id,
            "portainer_endpoint_id":endpoint_id,
            "local_tls_ca_sha256":local_tls_CA_sha256,
            "local_tls_port":local_tls_port,
            "one_use_job_name":one_use_job_name,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
        if set(claim)!=_ALLOWED or len(_canonical(claim))>2048:
            _deny()
        return claim
    except BaseException:
        _deny()


def verify_original_v10_external_operator_approval(
    *,expected_claim:dict[str,Any],
    operator_public_key_file:Path,
    signed_operator_approval_file:Path,
    independently_pinned_operator_public_key_sha256:str,
)->dict[str,Any]:
    """Check independent signer signature over EXACT source+Portainer job.

    Caller must independently provision the trusted 32-byte public-key
    pin out of band. Accepting a caller-controlled pin in production
    would be unsafe; this module is strictly CI-only and cannot
    authorize a production action even if the signature is valid.
    """
    try:
        if (
            type(expected_claim) is not dict
            or set(expected_claim)!=_ALLOWED
            or expected_claim.get("schema")!=_APPROVAL
            or expected_claim.get("decision")!=_DECISION
            or expected_claim.get("production_ready") is not False
            or expected_claim.get("live_cutover_authorized") is not False
            or type(independently_pinned_operator_public_key_sha256) is not str
            or _HEX.fullmatch(independently_pinned_operator_public_key_sha256) is None
        ):
            _deny()
        public=_private_bytes(operator_public_key_file,max_bytes=32)
        if (
            len(public)!=32
            or not hmac.compare_digest(
                hashlib.sha256(public).hexdigest(),
                independently_pinned_operator_public_key_sha256,
            )
        ):
            _deny()
        signed=_private_bytes(signed_operator_approval_file,max_bytes=4096)
        payload=_json(signed)
        if (
            type(payload) is not dict
            or set(payload)!={"claim","signature_ed25519_base64"}
            or type(payload["claim"]) is not dict
            or payload["claim"]!=expected_claim
            or type(payload["signature_ed25519_base64"]) is not str
            or len(payload["signature_ed25519_base64"])>100
            or _canonical(payload)!=signed
        ):
            _deny()
        encoded=payload["signature_ed25519_base64"]
        signature=base64.b64decode(encoded,validate=True)
        if len(signature)!=64 or base64.b64encode(signature).decode("ascii")!=encoded:
            _deny()
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature,
            _SIGNED_DOMAIN+_canonical(expected_claim),
        )
        return {
            "kind":_APPROVAL,
            "external_operator_detached_ed25519_signature_verified":True,
            "source_receipt_and_original_v9_current_hashes_pinned":True,
            "exact_one_use_loopback_tls_controller_and_new_stack_bound":True,
            "operator_approval_record_sha256":hashlib.sha256(signed).hexdigest(),
            "cryptographic_authorization_scope":
                "inert-isolated-portainer-ci-create-read-delete-only",
            "operator_real_world_identity_verified":False,
            "operator_key_independent_real_host_provisioning_verified":False,
            "automatic_replay_allowed":False,
            "live_cutover_authorized":False,
            "production_ready":False,
        }
    except BaseException:
        _deny()


__all__=(
    "V10ExternalOperatorApprovalDenied",
    "original_v10_operator_approval_claim",
    "verify_original_v10_external_operator_approval",
)

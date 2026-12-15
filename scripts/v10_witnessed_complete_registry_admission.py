"""Read-only preproduction installer admission from the witnessed v10 feed.

No caller-provided signed release bytes or mutable tag. Authenticate the
current private four-file release and independent monotonic HEAD first,
then verify the complete registry material by the existing HTTPS verifier.
Recheck both authorities after streaming, including all artifact hashes.
This is evidence at observation time, NOT permission to pull or start.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from postmaster.core_v10_owner_signed_https_full_layer_readback import (
    verify_v10_owner_signed_https_complete_image_layers,
)
from v10_local_dual_signed_distribution_publisher import (
    _FILES,_MAX,_owner_dir,_read_private,_verify_pair,
)
from v10_witnessed_release_feed import (
    _client,_lease,_pointer,_parity,_receipt,
)

_DENIAL="v10 witnessed complete registry admission denied"
_HASHES=("manifest_sha256","signature_sha256","link_sha256","link_signature_sha256")


def _deny():
    raise PermissionError(_DENIAL) from None


def _artifacts(*,root,owner,pointer):
    folder=root/owner.channel/pointer["release_dir"]
    _owner_dir(folder)
    if {p.name for p in folder.iterdir()}!=set(_FILES):
        _deny()
    raw=tuple(_read_private(folder/n,lim) for n,lim in zip(_FILES,_MAX))
    if any(hashlib.sha256(data).hexdigest()!=pointer[field] for data,field in zip(raw,_HASHES)):
        _deny()
    return raw


def verify_witnessed_complete_registry_admission(
    *,private_root:Path,owner_policy,remote,
    independently_pinned_source_commit:str,
    independently_pinned_archive_sha256:str,
    independently_pinned_local_oci_leaf_sha256:str,
    independently_pinned_original_store_id_sha256:str,
    independently_pinned_rootfs_diffids:list[str],
    independently_pinned_original_runtime_config:dict,
    ci_loopback_ca_file:Path|None=None,
    explicit_ci_loopback_only:bool=False,
    explicit_preproduction_readonly_only:bool=False,
):
    try:
        if explicit_preproduction_readonly_only is not True:
            _deny()
        _client(remote,owner_policy)
        pins=dict(independently_pinned_source_commit=independently_pinned_source_commit,
            independently_pinned_archive_sha256=independently_pinned_archive_sha256,
            independently_pinned_local_oci_leaf_sha256=independently_pinned_local_oci_leaf_sha256,
            independently_pinned_original_store_id_sha256=independently_pinned_original_store_id_sha256,
            independently_pinned_rootfs_diffids=independently_pinned_rootfs_diffids)
        with _lease(private_root):
            pointer=_pointer(private_root,owner_policy,pins)
            if pointer is None:
                _deny()
            before=_parity(remote,pointer)
            v1,v1sig,v2,v2sig=_artifacts(root=private_root,owner=owner_policy,pointer=pointer)
            record=_verify_pair(v1=v1,v1sig=v1sig,v2=v2,v2sig=v2sig,owner=owner_policy,pins=pins)
            if record["release_sequence"]!=pointer["sequence"] or record["release_version"]!=pointer["version"]:
                _deny()
            # No registry network access until local signatures, independent
            # source pins and fresh signed remote HEAD have all succeeded.
            material=verify_v10_owner_signed_https_complete_image_layers(
                v1_manifest_bytes=v1,v1_detached_signature=v1sig,
                v2_link_manifest_bytes=v2,v2_detached_signature=v2sig,
                owner_policy=owner_policy,**pins,
                independently_pinned_original_runtime_config=independently_pinned_original_runtime_config,
                ci_loopback_ca_file=ci_loopback_ca_file,
                explicit_ci_loopback_only=explicit_ci_loopback_only,
                explicit_preproduction_readonly_only=True)
            if (material.get("signed_source_runtime_and_registry_metadata_reverified_over_TLS") is not True
                or material.get("all_OCI_layers_full_compressed_digest_verified_over_TLS") is not True
                or material.get("all_OCI_layers_full_uncompressed_original_diffIDs_verified") is not True
                or material.get("layer_count")!=len(independently_pinned_rootfs_diffids)
                or material.get("production_ready") is not False
                or material.get("live_cutover_authorized") is not False):
                _deny()
            # The remote witness and local publisher are distinct from the
            # registry. A release changed during streaming is not admitted.
            if (_pointer(private_root,owner_policy,pins)!=pointer
                or _artifacts(root=private_root,owner=owner_policy,pointer=pointer)!=(v1,v1sig,v2,v2sig)
                or _parity(remote,pointer)!=before):
                _deny()
            return {**_receipt(record,before),**material,
                    "witnessed_current_release_and_complete_registry_material_verified":True,
                    "same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream":True,
                    "registry_bytes_saved_or_installed":False,
                    "automatic_install_or_activation_authorized":False,
                    "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()

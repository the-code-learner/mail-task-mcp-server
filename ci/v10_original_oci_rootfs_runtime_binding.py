"""Verify ACTUAL signed Docker-save rootfs bytes equal the running Core/Rust.

The existing full OCI Ed25519/TAR/manifest verifier authenticates an immutable
archive, but an independent source-backed Core+Runner TLS test alone does NOT
prove the service binary and exact first-party Python modules are those same
archive bytes. This bridge follows the archived ordered Docker layers and
computes the final regular-file bytes WITHOUT extracting them to disk.

It deliberately refuses unresolved whiteouts, link/ancestor alias, duplicate
same-layer identities and unbounded/unrecognized layouts. Signed publisher
identity, global v9 writer fencing and production activation remain FALSE.
No Docker socket, shell, network or filesystem mutation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import tarfile
from typing import Any

from v10_offline_image_archive_gate import (
    audit_original_offline_image_archive,
    V10OfflineImageArchiveDenied,
)

_D40=re.compile(r"[0-9a-f]{40}\Z")
_D64=re.compile(r"[0-9a-f]{64}\Z")
_MAX_LAYERS=256
_MAX_TARGET_BYTES=300*1024*1024
_MAX_LAYER_ENTRIES=500_000
_REL={
    "rust_runner":"opt/postmaster/bin/postmaster-plugin-runner",
    "linux_fence":"opt/postmaster/bin/postmaster-v10-linux-fence",
    "source_commit":"opt/postmaster/ci/SOURCE_COMMIT",
    "entrypoint":"opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
    "core_supervisor":"opt/postmaster/src/postmaster/core_v10_runner_supervisor.py",
    "original_core_boot":"opt/postmaster/scripts/v10_original_single_host_core_runner_boot.py",
    "signed_live_admission":"opt/postmaster/scripts/v10_original_signed_install_live_host_admission.py",
    "fresh_upgrade_boot":"opt/postmaster/scripts/v10_both_modes_original_host_boot.py",
}
# Explicit allowlist used by the build context AND the signed layer audit.
# No Portainer client, deployment controller or operator signing key is baked.
PACKAGED_OWNER_MODULES=(
    "v10_both_modes_receipt_bound_core_runner_host.py",
    "v10_original_receipt_bound_core_runner_host.py",
    "v10_offline_handoff_cli.py",
    "v10_single_offline_handoff_bundle.py",
    "v10_signed_runtime_compose_materializer.py",
    "v10_fresh_native_bootstrap_files.py",
    "v10_upgrade_native_bootstrap_files.py",
    "v10_owner_file_bound_core_activation.py",
    "v10_owner_file_first_party_runtime_profile.py",
    "v10_owner_file_clean_profile_state.py",
    "v10_owner_file_remote_head_files.py",
    "v10_owner_file_fresh_service_cli.py",
    "v10_owner_file_upgrade_service_cli.py",
    "v10_owner_packaged_runtime_image.py",
)
_OWNER_REL={
    **{"owner_"+name.removesuffix(".py"):"opt/postmaster/operator/"+name
       for name in PACKAGED_OWNER_MODULES},
    "rootfs_verifier":"opt/postmaster/ci/v10_original_oci_rootfs_runtime_binding.py",
    "archive_gate":"opt/postmaster/ci/v10_offline_image_archive_gate.py",
    "signed_archive_pair":"opt/postmaster/ci/v10_signed_image_archive_binding.py",
}
_RUNTIME_ROOT=Path("/opt/postmaster")


class V10OriginalOCIImageRuntimeBindingDenied(PermissionError):
    """Fixed refusal without archive paths, member contents or secrets."""


def _deny()->None:
    raise V10OriginalOCIImageRuntimeBindingDenied(
        "v10 signed archive-to-running-Core-and-Rust binary identity denied"
    )


def _digest_stream(stream:Any,maximum:int)->tuple[str,int]:
    sha=hashlib.sha256()
    size=0
    while part:=stream.read(1024*1024):
        size+=len(part)
        if size>maximum:
            _deny()
        sha.update(part)
    return sha.hexdigest(),size


def _normal_member(raw:str)->str:
    if (
        type(raw) is not str or len(raw)>4096 or not raw or
        "\x00" in raw or "\\" in raw or "\r" in raw or "\n" in raw
        or raw.startswith("/") or "//" in raw
    ):
        _deny()
    # Docker whiteout and OCI layer tar writers commonly prefix ./.
    candidate=raw
    while candidate.startswith("./"):
        candidate=candidate[2:]
    if not candidate or candidate==".":
        _deny()
    p=PurePosixPath(candidate.rstrip("/"))
    if not p.parts or any(x in (".","..") for x in p.parts):
        _deny()
    return p.as_posix()


def _is_relevant(path:str,targets=None)->bool:
    for target in (_REL.values() if targets is None else targets):
        if target==path or target.startswith(path+"/"):
            return True
    return False


def _whiteout_intersects(path:str,targets=None)->bool:
    """Any whiteout that could invalidate our original runtime identities."""
    base=PurePosixPath(path)
    name=base.name
    if name==".wh..wh..opq":
        ancestor=base.parent.as_posix()
        return any(
            t==ancestor or t.startswith(ancestor+"/")
            for t in (_REL.values() if targets is None else targets)
        )
    if name.startswith(".wh."):
        removed=(base.parent/name[4:]).as_posix()
        return _is_relevant(removed,targets)
    return False


def _current_rootfs_digests(
    *, archive:Path,require_packaged_owner_runtime:bool=False,
)->dict[str,tuple[str,int,int,int,int]]:
    """One read-only streaming walk over ORDERED, independently audited layers.

    Never extract to /tmp. Do not accept an archive path/manifest-supplied
    source SHA as publisher identity. Layer ordering comes from the already
    fully validated Docker-save manifest and its OCI SHA-addressed graph.
    """
    targets=frozenset({**_REL,**(_OWNER_REL if require_packaged_owner_runtime else {})}.values())
    state:dict[str,tuple[str,int,int,int,int]]={}
    try:
        with tarfile.open(archive,mode="r:") as outer:
            manifest_member=outer.getmember("manifest.json")
            if not manifest_member.isfile() or manifest_member.size>128*1024:
                _deny()
            part=outer.extractfile(manifest_member)
            if part is None:
                _deny()
            manifest=json.loads(part.read())
            if type(manifest) is not list or len(manifest)!=1:
                _deny()
            layers=manifest[0].get("Layers")
            if (
                type(layers) is not list
                or not 1<=len(layers)<=_MAX_LAYERS
                or len(set(layers))!=len(layers)
            ):
                _deny()
            for layer in layers:
                if type(layer) is not str:
                    _deny()
                layer_member=outer.getmember(layer)
                if not layer_member.isfile():
                    _deny()
                source=outer.extractfile(layer_member)
                if source is None:
                    _deny()
                # r|* also accepts compressed older Docker layer exports,
                # but never writes/extracts any member. Decompression bytes
                # are bounded by member counter and selected payload size.
                with tarfile.open(fileobj=source,mode="r|*") as nested:
                    seen:set[str]=set()
                    for i,member in enumerate(nested):
                        if i>=_MAX_LAYER_ENTRIES:
                            _deny()
                        # A harmless root-directory tar record is common
                        # in older Docker layer writers; never treat it as
                        # a writable alias or a file identity.
                        if member.name in (".","./"):
                            if not member.isdir():
                                _deny()
                            continue
                        path=_normal_member(member.name)
                        # Avoid accepting a hardlink/symlink for any component
                        # of a selected path. In particular a malicious
                        # /opt/postmaster parent alias is not followed.
                        if _is_relevant(path,targets):
                            if member.issym() or member.islnk():
                                _deny()
                            if path in targets:
                                if path in seen or not member.isfile():
                                    _deny()
                                if (
                                    not 1<=member.size<=_MAX_TARGET_BYTES
                                    or member.uid!=65532 or member.gid!=65532
                                ):
                                    _deny()
                                fileobj=nested.extractfile(member)
                                if fileobj is None:
                                    _deny()
                                digest,length=_digest_stream(
                                    fileobj,_MAX_TARGET_BYTES,
                                )
                                if length!=member.size:
                                    _deny()
                                state[path]=(
                                    digest,length,member.uid,member.gid,
                                    stat.S_IMODE(member.mode),
                                )
                                seen.add(path)
                            elif not member.isdir():
                                _deny()
                        elif _whiteout_intersects(path,targets):
                            _deny()
    except (OSError,ValueError,TypeError,KeyError,tarfile.TarError,OverflowError):
        _deny()
    if set(state)!=targets:
        _deny()
    return state


def prove_actual_signed_image_matches_running_core_and_rust(
    *,archive:Path,expected_archive_sha256:str,
    expected_source_sha:str, expected_runnable_oci_manifest_sha256:str,
    explicit_preproduction_only:bool=False,require_packaged_owner_runtime:bool=False,
)->dict[str,Any]:
    """Prove image layer final bytes = actual source-built Core and Runner.

    This is ONLY available inside the original source-built OCI with the
    independently exported host-owned readonly archive as /mnt input.
    """
    try:
        if (
            explicit_preproduction_only is not True
            or type(require_packaged_owner_runtime) is not bool
            or os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_REAL_IMAGE_ARCHIVE")
                !="/mnt/v10-real-source-oci/image.oci.tar"
            or not isinstance(archive,Path)
            or str(archive)!="/mnt/v10-real-source-oci/image.oci.tar"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists() or Path("/var/run/docker.sock").exists()
            or type(expected_archive_sha256) is not str
            or _D64.fullmatch(expected_archive_sha256) is None
            or type(expected_source_sha) is not str
            or _D40.fullmatch(expected_source_sha) is None
            or type(expected_runnable_oci_manifest_sha256) is not str
            or _D64.fullmatch(expected_runnable_oci_manifest_sha256) is None
        ):
            _deny()
        verified=audit_original_offline_image_archive(
            archive=archive,
            expected_archive_sha256=expected_archive_sha256,
            expected_source_sha=expected_source_sha,
            explicit_development_opt_in=True,
        )
        if (
            verified.get("actual_oci_image_manifest_sha256")
                !=expected_runnable_oci_manifest_sha256
            or verified.get("modern_oci_layout_digests_verified") is not True
            or verified.get("archive_sha256_verified") is not True
            or verified.get("production_ready") is not False
        ):
            _deny()
        selected={**_REL,**(_OWNER_REL if require_packaged_owner_runtime else {})}
        state=_current_rootfs_digests(archive=archive,require_packaged_owner_runtime=require_packaged_owner_runtime)
        if state[_REL["source_commit"]][1] not in (
            len(expected_source_sha),len(expected_source_sha)+1,
        ):
            _deny()
        value=(_RUNTIME_ROOT/"ci"/"SOURCE_COMMIT").read_bytes()
        if value not in (
            expected_source_sha.encode("ascii"),
            (expected_source_sha+"\n").encode("ascii"),
        ):
            _deny()
        for key,path in selected.items():
            current=Path("/"+path)
            if (
                current.is_symlink() or not current.is_file()
                or current.lstat().st_uid!=65532
                or current.lstat().st_gid!=65532
                or not stat.S_ISREG(current.lstat().st_mode)
                or stat.S_IMODE(current.lstat().st_mode)!=state[path][4]
            ):
                _deny()
            with current.open("rb") as runtime_stream:
                digest,length=_digest_stream(
                    runtime_stream,_MAX_TARGET_BYTES,
                )
            if (
                not hmac.compare_digest(digest,state[path][0])
                or length!=state[path][1]
            ):
                _deny()
        return {
            "kind":"postmaster.v10.preproduction.signed-oci-rootfs-running-core-rust-byte-binding.v1",
            "source_commit":expected_source_sha,
            "signed_archive_sha256":expected_archive_sha256,
            "verified_runnable_oci_leaf_sha256":expected_runnable_oci_manifest_sha256,
            "original_real_rust_wasmtime_binary_matches_signed_image":True,
            "linux_fence_binary_matches_signed_image":True,
            "runtime_entrypoint_and_source_commit_match_signed_image":True,
            "original_signed_core_and_both_install_modes_source_match_signed_image":True,
            "rootfs_link_whiteout_and_overlay_aliases_refused":True,
            "runtime_identical_file_count":len(selected),
            "packaged_owner_runtime_modules_match_signed_image":require_packaged_owner_runtime,
            "publisher_registry_provenance_verified":False,
            "real_v9_global_writer_fence_proved":False,
            "live_cutover_authorized":False,
            "production_ready":False,
        }
    except BaseException:
        _deny()


__all__=(
    "V10OriginalOCIImageRuntimeBindingDenied",
    "prove_actual_signed_image_matches_running_core_and_rust",
)

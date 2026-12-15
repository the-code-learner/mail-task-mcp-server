#!/usr/bin/env python3
"""Runnable one-use v10 OFFLINE install + signed OCI/Compose HMAC operator CLI.

This is a narrow file-backed adapter to the original first-party install and
signed handoff verifier, not a second installer, a deployment controller,
a Docker command or an authorization to replace live v9/Portainer.

All trust anchors and 32-byte host secrets are files in independently owned
0700 directories, not command-line arguments/environment JSON; no secrets,
source paths or mail data enter the stdout response.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
from typing import Any

from postmaster.core_v10_signed_release_feed import OriginalV10SignedFeedOwnerPolicy
from v10_single_offline_handoff_bundle import (
    assemble_v10_one_use_signed_offline_handoff_bundle,
    verify_v10_one_use_signed_offline_handoff_bundle,
)

_SCHEMA = "postmaster.v10.preproduction.owner-file-backed-offline-handoff.v1"
_DENIAL = "v10 owner-file-backed offline handoff refused; no deployment"
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_COMMIT = re.compile(r"[a-f0-9]{40}\Z")
_KNOWN_SOURCE = frozenset((
    "commit", "archive", "archive_sha256", "release_manifest_file",
    "release_signature_file", "release_public_key_file",
    "release_source_repository", "release_image_repository",
    "release_channel", "release_sequence_floor", "release_previous_version",
    "normalized_compose_file", "operator_hmac_key_file",
    "planned_new_volume_names", "legacy_compose_project",
    "original_volume_names", "original_volume_inspection_file",
))
_SOURCE_REQUIRED = _KNOWN_SOURCE - frozenset((
    "release_previous_version", "legacy_compose_project",
    "original_volume_names", "original_volume_inspection_file",
))
_STAGE_REQUIRED = frozenset((
    "workspace", "job_id", "candidate_environment_file",
    "admission_host_key_file",
))
_STAGE_UPGRADE = frozenset((
    "original_backup", "pinned_manifest_sha256", "old_environment_file",
    "no_send_host_key_file", "adoption_host_key_file",
    "runtime_generation_sha256",
))
_STAGE_OPTIONAL = frozenset(("scheduler_relative", "reliability_relative"))


class V10OwnerOfflineIntentDenied(PermissionError):
    """Fixed diagnostic. Never render trusted file paths, keys or metadata."""


def _deny() -> None:
    raise V10OwnerOfflineIntentDenied(_DENIAL)


def _require_ci() -> None:
    if (
        os.name != "posix" or os.geteuid() != 65532
        or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
        or os.environ.get("POSTMASTER_V10_OPERATOR_CI_ONLY") != "1"
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _, n in socket.if_nameindex()} != {"lo"}
        or not Path("/opt/postmaster/bin/postmaster-plugin-runner").is_file()
        or any(os.environ.get(k) for k in (
            "MAIL_PASSWORD", "MAIL_EMAIL", "SMTP_HOST", "IMAP_HOST",
            "CLOUDFLARE_API_TOKEN", "CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()


# Only the explicit baked owner-lab CLI may enter this task-local scope.
# No environment switch, CI impersonation or public API opt-in.
_OWNER_LAB_SCOPE=ContextVar("v10_owner_lab_scope",default=None)


def _require_owner_context():
    scope=_OWNER_LAB_SCOPE.get()
    if scope is None:
        _require_ci()
        return None
    pid,mode,intent,key,intent_sha,key_sha,backup_sha=scope
    if (
        pid!=os.getpid() or os.geteuid()!=65532 or os.getpid()<=1
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or any(k in os.environ for k in ("GITHUB_ACTIONS","GITHUB_RUN_ID",
                "POSTMASTER_V10_OPERATOR_CI_ONLY","RUNNER_OS"))
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or any(os.environ.get(k) for k in ("MAIL_PASSWORD","MAIL_EMAIL",
                "SMTP_HOST","IMAP_HOST","CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET"))
        or hashlib.sha256(_private_bytes(str(intent),limit=8192)).hexdigest()!=intent_sha
        or hashlib.sha256(_private_bytes(str(key),limit=32,exact=32)).hexdigest()!=key_sha
    ):
        _deny()
    return scope


def _load_owner_runtime_intent_by_host(*,intent_file,trusted_release_root_file,
                                       explicit_preproduction_only=False):
    scope=_require_owner_context()
    if scope is None:
        return load_private_install_intent_by_host(intent_file=intent_file,
            trusted_release_root_file=trusted_release_root_file,
            explicit_preproduction_only=explicit_preproduction_only)
    _,mode,intent,key,intent_sha,key_sha,backup_sha=scope
    if intent_file!=intent or trusted_release_root_file!=key:
        _deny()
    loaded=_load_private_install_intent(intent_file=intent_file,
        trusted_release_root_file=trusted_release_root_file,
        explicit_preproduction_only=explicit_preproduction_only)
    raw,preview,stage,_,_,_=loaded
    if (hashlib.sha256(raw).hexdigest()!=intent_sha or preview["mode"]!=mode
        or stage["mode"]!=mode
        or hashlib.sha256(preview["owner_release_policy"].public_ed25519_key).hexdigest()!=key_sha
        or stage.get("pinned_manifest_sha256")!=backup_sha):
        _deny()
    return loaded


def _owner_lab_claim():
    scope=_require_owner_context()
    if scope is None:
        return {}
    _,mode,_,_,intent_sha,key_sha,backup_sha=scope
    return {"isolated_operator_lab_context_sha256":hashlib.sha256(
        json.dumps({"mode":mode,"intent":intent_sha,"release_key":key_sha,
                    "backup_manifest":backup_sha},sort_keys=True,
                    separators=(",",":")).encode("ascii")).hexdigest()}


@contextmanager
def _admit_owner_core_lab(*,mode,intent_file,trusted_release_root_file,
                          expected_intent_sha256,expected_release_key_sha256,
                          explicit_isolated_operator_lab,
                          expected_backup_manifest_sha256=None,
                          explicit_detached_v9_backup_copy=False):
    if _OWNER_LAB_SCOPE.get() is not None:
        _deny()
    result=_operator_offline_lab_from_private_intent(
        action="verify",mode=mode,intent_file=intent_file,
        trusted_release_root_file=trusted_release_root_file,
        expected_intent_sha256=expected_intent_sha256,
        expected_release_key_sha256=expected_release_key_sha256,
        explicit_isolated_operator_lab=explicit_isolated_operator_lab,
        expected_backup_manifest_sha256=expected_backup_manifest_sha256,
        explicit_detached_v9_backup_copy=explicit_detached_v9_backup_copy)
    if (result.get("one_use_compose_receipt_verified") is not True
        or result.get("packaged_owner_runtime_image_bytes_verified") is not True
        or result.get("production_ready") is not False
        or result.get("live_cutover_authorized") is not False):
        _deny()
    token=_OWNER_LAB_SCOPE.set((os.getpid(),mode,intent_file,
        trusted_release_root_file,expected_intent_sha256,
        expected_release_key_sha256,expected_backup_manifest_sha256))
    try:
        _require_owner_context()
        yield
    finally:
        _OWNER_LAB_SCOPE.reset(token)


def _path(raw: Any) -> Path:
    if (
        type(raw) is not str or not raw or len(raw) > 1024
        or "\x00" in raw or "\n" in raw or "\r" in raw
    ):
        _deny()
    p = Path(raw)
    if not p.is_absolute() or ".." in p.parts or "." in p.parts:
        _deny()
    return p


def _private_bytes(raw_path: Any, *, limit: int, exact: int | None = None) -> bytes:
    path = _path(raw_path)
    fd = -1
    try:
        if path.is_symlink() or path.parent.is_symlink():
            _deny()
        directory = path.parent.lstat()
        if (
            path.parent.resolve(strict=True) != path.parent
            or not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != 65532
            or stat.S_IMODE(directory.st_mode) != 0o700
        ):
            _deny()
        before = path.lstat()
        marker = lambda s: (
            s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_ctime_ns, s.st_mtime_ns,
        )
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 65532
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or not 1 <= before.st_size <= limit
            or (exact is not None and before.st_size != exact)
        ):
            _deny()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        if marker(os.fstat(fd)) != marker(before):
            _deny()
        body = os.read(fd, limit + 1)
        if (
            len(body) != before.st_size
            or marker(os.fstat(fd)) != marker(before)
            or marker(path.lstat()) != marker(before)
            or marker(path.parent.lstat()) != marker(directory)
        ):
            _deny()
        return body
    except BaseException:
        _deny()
    finally:
        if fd >= 0:
            os.close(fd)


def _json_unique(raw: bytes) -> Any:
    def pairs(rows: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in rows:
            if k in out:
                _deny()
            out[k] = v
        return out
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=lambda _: _deny(),
        )
    except BaseException:
        _deny()


def _values(raw_path: Any, *, size: int) -> Any:
    return _json_unique(_private_bytes(raw_path, limit=size))


def _keys_only(obj: Any, mandatory: frozenset[str], allowed: frozenset[str]) -> None:
    if type(obj) is not dict or not mandatory.issubset(obj) or set(obj) - allowed:
        _deny()


def _mode_intent(
    intent: dict[str, Any], *, independently_pinned_release_key: bytes,
) -> tuple[dict, dict, dict, Path, Path]:
    _keys_only(intent, frozenset(("schema", "mode", "source", "installation", "outputs")),
               frozenset(("schema", "mode", "source", "installation", "outputs")))
    if intent["schema"] != _SCHEMA or intent["mode"] not in ("fresh", "upgrade"):
        _deny()
    mode = intent["mode"]
    source = intent["source"]
    stage = intent["installation"]
    outputs = intent["outputs"]
    _keys_only(source, _SOURCE_REQUIRED, _KNOWN_SOURCE)
    permitted_stage = _STAGE_REQUIRED | _STAGE_OPTIONAL | (
        _STAGE_UPGRADE if mode == "upgrade" else frozenset()
    )
    _keys_only(
        stage, _STAGE_REQUIRED | (_STAGE_UPGRADE if mode == "upgrade" else frozenset()),
        permitted_stage,
    )
    _keys_only(outputs, frozenset(("compose", "receipt")),
               frozenset(("compose", "receipt")))
    if (
        type(source["commit"]) is not str or _COMMIT.fullmatch(source["commit"]) is None
        or type(source["archive_sha256"]) is not str
        or _SHA.fullmatch(source["archive_sha256"]) is None
        or source["release_source_repository"] != "the-code-learner/mail-task-mcp-server"
        or type(source["release_image_repository"]) is not str
        or not source["release_image_repository"]
        or type(source["release_channel"]) is not str
        or source["release_channel"] not in ("stable", "beta")
        or type(source["release_sequence_floor"]) is not int
        or source["release_sequence_floor"] < 0
        or type(source["planned_new_volume_names"]) is not dict
        or set(source["planned_new_volume_names"]) != {"v10_data", "plugin_private"}
        or any(type(v) is not str or not v for v in
               source["planned_new_volume_names"].values())
    ):
        _deny()
    if "release_previous_version" in source and source["release_previous_version"] is not None:
        if type(source["release_previous_version"]) is not str:
            _deny()
    if mode == "fresh":
        if any(k in source for k in (
            "legacy_compose_project", "original_volume_names",
            "original_volume_inspection_file",
        )):
            _deny()
    else:
        if not {"legacy_compose_project", "original_volume_names",
                "original_volume_inspection_file"}.issubset(source):
            _deny()
        if (
            type(source["legacy_compose_project"]) is not str
            or type(source["original_volume_names"]) is not dict
            or set(source["original_volume_names"]) != {
                "mcp_data", "mcp_code", "mcp_venv",
            }
        ):
            _deny()
    # The intent's key is untrusted until compared to the separate
    # operator-pinned trust root supplied outside the intent file.
    supplied_key = _private_bytes(
        source["release_public_key_file"], limit=32, exact=32,
    )
    if (
        type(independently_pinned_release_key) is not bytes
        or len(independently_pinned_release_key) != 32
        or not hmac.compare_digest(supplied_key, independently_pinned_release_key)
    ):
        _deny()
    release = OriginalV10SignedFeedOwnerPolicy(
        public_ed25519_key=independently_pinned_release_key,
        source_repository=source["release_source_repository"],
        image_repository=source["release_image_repository"],
        channel=source["release_channel"],
        sequence_floor=source["release_sequence_floor"],
        previous_version=source.get("release_previous_version"),
    )
    preview = dict(
        mode=mode,
        expected_source_commit=source["commit"],
        owner_release_policy=release,
        signed_release_manifest=_private_bytes(
            source["release_manifest_file"], limit=4096,
        ),
        detached_release_signature=_private_bytes(
            source["release_signature_file"], limit=64, exact=64,
        ),
        archive_path=_path(source["archive"]),
        expected_archive_sha256=source["archive_sha256"],
        normalized_compose_json=_private_bytes(
            source["normalized_compose_file"], limit=192*1024,
        ),
        host_evidence_key=_private_bytes(
            source["operator_hmac_key_file"], limit=32, exact=32,
        ),
    )
    if mode == "upgrade":
        volume = _values(source["original_volume_inspection_file"], size=128*1024)
        if type(volume) is not list or len(volume) != 3:
            _deny()
        preview.update(
            legacy_compose_project=source["legacy_compose_project"],
            original_volume_names=source["original_volume_names"],
            proposed_new_volume_names=source["planned_new_volume_names"],
            original_volume_inspection=volume,
        )
    admission = dict(
        workspace=_path(stage["workspace"]),
        job_id=stage["job_id"],
        mode=mode,
        candidate_environment=_path(stage["candidate_environment_file"]),
        runtime_uid=65532,
        admission_host_key=_private_bytes(
            stage["admission_host_key_file"], limit=32, exact=32,
        ),
    )
    for optional in _STAGE_OPTIONAL:
        if optional in stage:
            admission[optional] = stage[optional]
    if mode == "upgrade":
        for key in ("pinned_manifest_sha256", "runtime_generation_sha256"):
            if type(stage[key]) is not str or _SHA.fullmatch(stage[key]) is None:
                _deny()
        admission.update(
            original_backup=_path(stage["original_backup"]),
            pinned_manifest_sha256=stage["pinned_manifest_sha256"],
            old_environment=_path(stage["old_environment_file"]),
            no_send_host_key=_private_bytes(
                stage["no_send_host_key_file"], limit=32, exact=32,
            ),
            adoption_host_key=_private_bytes(
                stage["adoption_host_key_file"], limit=32, exact=32,
            ),
            runtime_generation_sha256=stage["runtime_generation_sha256"],
        )
    compose = _path(outputs["compose"])
    receipt = _path(outputs["receipt"])
    if compose.parent != receipt.parent or compose == receipt:
        _deny()
    # The authority bundle and all small trust inputs must not occupy
    # mutable candidate state or output paths. The downstream installer
    # enforces all original DATA/CODE and inode/rollback constraints.
    inputs = [
        source["release_public_key_file"], source["release_manifest_file"],
        source["release_signature_file"], source["normalized_compose_file"],
        source["operator_hmac_key_file"], stage["admission_host_key_file"],
    ]
    if mode == "upgrade":
        inputs.extend([
            source["original_volume_inspection_file"],
            stage["no_send_host_key_file"], stage["adoption_host_key_file"],
        ])
    if len(set(inputs)) != len(inputs) or any(
        _path(p) in (compose, receipt) or
        _path(p).is_relative_to(admission["workspace"]) for p in inputs
    ):
        _deny()
    return preview, admission, source["planned_new_volume_names"], compose, receipt


def load_private_install_intent_by_host(
    *, intent_file: Path, trusted_release_root_file: Path,
    explicit_preproduction_only: bool = False,
) -> tuple[bytes, dict, dict, dict, Path, Path]:
    """Read the exact existing owner intent, never assemble or start Core.

    Return raw intent bytes and the original typed arguments to a trusted
    host adapter, not to an MCP/HTTP request or public stdout.
    """
    _require_ci()
    return _load_private_install_intent(
        intent_file=intent_file,trusted_release_root_file=trusted_release_root_file,
        explicit_preproduction_only=explicit_preproduction_only,
    )


def _load_private_install_intent(
    *,intent_file:Path,trusted_release_root_file:Path,
    explicit_preproduction_only:bool=False,
):
    # Private loader: the CI and operator lab entrypoints separately
    # establish their execution context before invoking it.
    try:
        if explicit_preproduction_only is not True:
            _deny()
        pinned_root = _path(str(trusted_release_root_file))
        intent_path = _path(str(intent_file))
        if (
            pinned_root == intent_path
            or pinned_root.is_relative_to(intent_path.parent)
        ):
            _deny()
        pinned_pub = _private_bytes(str(pinned_root), limit=32, exact=32)
        raw_intent = _private_bytes(str(intent_path), limit=8192)
        intent = _json_unique(raw_intent)
        preview, stage, planned, compose, receipt = _mode_intent(
            intent, independently_pinned_release_key=pinned_pub,
        )
        if (
            pinned_root in (compose, receipt)
            or pinned_root.is_relative_to(stage["workspace"])
            or intent_path in (compose, receipt)
            or intent_path.is_relative_to(stage["workspace"])
        ):
            _deny()
        # Detect replacement while loading the independently pinned inputs.
        if (
            not hmac.compare_digest(
                _private_bytes(str(intent_path), limit=8192),raw_intent
            )
            or not hmac.compare_digest(
                _private_bytes(str(pinned_root), limit=32, exact=32),pinned_pub
            )
        ):
            _deny()
        return raw_intent, preview, stage, planned, compose, receipt
    except BaseException:
        _deny()


def operator_from_private_intent(
    *, intent_file: Path, trusted_release_root_file: Path,
    action: str, explicit_preproduction_only: bool = False,
) -> dict[str, Any]:
    """Run actual original one-use assembler or restart-safe readonly verifier."""
    try:
        if action not in ("assemble", "verify"):
            _deny()
        raw, preview, stage, planned, compose, receipt = load_private_install_intent_by_host(
            intent_file=intent_file,trusted_release_root_file=trusted_release_root_file,
            explicit_preproduction_only=explicit_preproduction_only,
        )
        return _run_loaded_install(raw,preview,stage,planned,compose,receipt,action)
    except BaseException:
        _deny()


def _run_loaded_install(raw,preview,stage,planned,compose,receipt,action):
    try:
        if action not in ("assemble","verify"):
            _deny()
        intent = _json_unique(raw)
        runner = (
            assemble_v10_one_use_signed_offline_handoff_bundle
            if action == "assemble" else
            verify_v10_one_use_signed_offline_handoff_bundle
        )
        result = runner(
            preview_parameters=preview,
            offline_install_parameters=stage,
            planned_new_volume_names=planned,
            output_compose=compose,
            output_receipt=receipt,
            explicit_offline_preproduction_only=True,
        )
        if (
            type(result) is not dict
            or result.get("mode") != intent["mode"]
            or result.get("signed_actual_OCI_leaf_and_full_archive_verified") is not True
            or result.get("one_use_offline_first_party_install") is not True
            or result.get("original_v9_rollback_verified") is not (intent["mode"]=="upgrade")
            or result.get("production_ready") is not False
            or result.get("live_cutover_authorized") is not False
            or result.get("actual_Core_Rust_lifetime_started") is not False
            or result.get("operator_v9_restart_and_global_writer_fence_proved") is not False
        ):
            _deny()
        # No HMAC, input/output path, volume name, original SQL,
        # encrypted mail secret, recipient, or SMTP content is logged.
        return {
            "kind": _SCHEMA,
            "action": action,
            "mode": intent["mode"],
            "original_first_party_transaction_verified": True,
            "signed_source_and_real_oci_verified": True,
            "one_use_compose_receipt_verified": True,
            "original_v9_rollback_verified": intent["mode"] == "upgrade",
            "runtime_started": False,
            "mail_replayed": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }
    except BaseException:
        _deny()



def _detached_backup_identity(*,stage,preview,expected_manifest_sha256):
    """Private V3 copy only; not proof of quiescence of the real v9 host."""
    from v10_state_transition import _validate_backup
    backup=stage["original_backup"]
    if (type(expected_manifest_sha256) is not str
        or _SHA.fullmatch(expected_manifest_sha256) is None
        or not hmac.compare_digest(stage["pinned_manifest_sha256"],expected_manifest_sha256)
        or not backup.is_absolute() or backup.resolve(strict=True)!=backup
        or not backup.is_relative_to(Path("/tmp")) or backup==Path("/tmp")
        or backup==stage["workspace"] or backup in stage["workspace"].parents
        or stage["workspace"] in backup.parents):
        _deny()
    before=backup.lstat()
    if (not stat.S_ISDIR(before.st_mode) or before.st_uid!=65532
        or stat.S_IMODE(before.st_mode)!=0o700
        or {p.name for p in backup.iterdir()}!={"data","code","postmaster-v9-backup-manifest.json"}):
        _deny()
    # Do not let the input claim a real original Docker volume mount as
    # a detached backup. No descendant mount overlays or alias paths.
    for volume in preview["original_volume_inspection"]:
        if type(volume) is not dict or type(volume.get("Mountpoint")) is not str:
            _deny()
        live=_path(volume["Mountpoint"])
        if live==backup or live in backup.parents or backup in live.parents:
            _deny()
    raw=Path("/proc/self/mountinfo").read_bytes()
    if not raw or len(raw)>2*1024*1024:
        _deny()
    for line in raw.decode("ascii").splitlines():
        fields=line.partition(" - ")[0].split()
        if len(fields)<6:
            _deny()
        mount=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4]))
        if backup in mount.parents:
            _deny()
    manifest=_private_bytes(str(backup/"postmaster-v9-backup-manifest.json"),limit=16*1024*1024)
    if not hmac.compare_digest(hashlib.sha256(manifest).hexdigest(),expected_manifest_sha256):
        _deny()
    _validate_backup(backup,expected_manifest_sha256)
    after=backup.lstat()
    identity=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_ctime_ns,s.st_mtime_ns)
    if (identity(before)!=identity(after)
        or _private_bytes(str(backup/"postmaster-v9-backup-manifest.json"),limit=16*1024*1024)!=manifest):
        _deny()
    return identity(after),bool(os.statvfs(backup).f_flag & os.ST_RDONLY)


def _operator_offline_lab_from_private_intent(
    *,intent_file:Path,trusted_release_root_file:Path,action:str,
    expected_intent_sha256:str,expected_release_key_sha256:str,
    explicit_isolated_operator_lab:bool=False,mode:str,
    expected_backup_manifest_sha256:str|None=None,
    explicit_detached_v9_backup_copy:bool=False,
)->dict[str,Any]:
    """Owner-pinned offline staging of fresh state or a detached V3 copy."""
    try:
        if (
            explicit_isolated_operator_lab is not True
            or mode not in ("fresh","upgrade")
            or (mode=="fresh" and (expected_backup_manifest_sha256 is not None
                                  or explicit_detached_v9_backup_copy is not False))
            or (mode=="upgrade" and (explicit_detached_v9_backup_copy is not True
                or type(expected_backup_manifest_sha256) is not str
                or _SHA.fullmatch(expected_backup_manifest_sha256) is None))
            or action not in ("assemble","verify")
            or any(type(v) is not str or _SHA.fullmatch(v) is None for v in
                   (expected_intent_sha256,expected_release_key_sha256))
            or os.name!="posix" or os.geteuid()!=65532 or os.getpid()<=1
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or any(k in os.environ for k in ("GITHUB_ACTIONS","GITHUB_RUN_ID",
                    "POSTMASTER_V10_OPERATOR_CI_ONLY","RUNNER_OS"))
            or Path("/data").exists() or Path("/var/run/docker.sock").exists()
            or {n for _,n in socket.if_nameindex()}!={"lo"}
            or any(os.environ.get(k) for k in ("MAIL_PASSWORD","MAIL_EMAIL",
                   "SMTP_HOST","IMAP_HOST","CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET"))
        ):
            _deny()
        from v10_owner_packaged_runtime_image import (
            _require_baked_owner_runtime,_ARCHIVE,
        )
        from postmaster.core_v10_signed_release_feed import (
            verify_original_v10_independent_signed_release,
        )
        from v10_original_oci_rootfs_runtime_binding import (
            prove_actual_signed_image_matches_running_core_and_rust,
        )
        _require_baked_owner_runtime()
        if (not os.statvfs(_ARCHIVE.parent).f_flag & os.ST_RDONLY
            or not _ARCHIVE.is_file()):
            _deny()
        key=_private_bytes(str(trusted_release_root_file),limit=32,exact=32)
        raw=_private_bytes(str(intent_file),limit=8192)
        if (not hmac.compare_digest(hashlib.sha256(key).hexdigest(),expected_release_key_sha256)
            or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_intent_sha256)):
            _deny()
        if _json_unique(raw).get("mode")!=mode:
            _deny()
        loaded=_load_private_install_intent(intent_file=intent_file,
            trusted_release_root_file=trusted_release_root_file,explicit_preproduction_only=True)
        checked,preview,stage,planned,compose,receipt=loaded
        policy=preview["owner_release_policy"]
        source=Path("/opt/postmaster/ci/SOURCE_COMMIT").read_text(encoding="ascii").strip()
        if (not hmac.compare_digest(checked,raw)
            or not hmac.compare_digest(policy.public_ed25519_key,key)
            or preview["mode"]!=mode or stage["mode"]!=mode
            or preview["archive_path"]!=_ARCHIVE
            or preview["expected_source_commit"]!=source
            or policy.source_repository!="the-code-learner/mail-task-mcp-server"
            or policy.image_repository!="ghcr.io/the-code-learner/postmaster-v10"
            or policy.channel!="beta"):
            _deny()
        signed=verify_original_v10_independent_signed_release(
            manifest_bytes=preview["signed_release_manifest"],
            detached_signature=preview["detached_release_signature"],
            owner_policy=policy,explicit_offline_verification=True)
        if (signed["release_version"]!="v10.0.0-beta.1"
            or signed["source_commit"]!=source
            or signed["archive_sha256"]!=preview["expected_archive_sha256"]
            or signed["production_ready"] is not False):
            _deny()
        backup_identity=None
        if mode=="upgrade":
            backup_identity=_detached_backup_identity(stage=stage,preview=preview,
                expected_manifest_sha256=expected_backup_manifest_sha256)
        proof=prove_actual_signed_image_matches_running_core_and_rust(
            archive=_ARCHIVE,expected_archive_sha256=signed["archive_sha256"],
            expected_source_sha=source,
            expected_runnable_oci_manifest_sha256=signed["image_ref"].rsplit("@sha256:",1)[1],
            explicit_preproduction_only=True,require_packaged_owner_runtime=True)
        if (proof.get("packaged_owner_runtime_modules_match_signed_image") is not True
            or proof.get("production_ready") is not False
            or proof.get("live_cutover_authorized") is not False
            or _private_bytes(str(intent_file),limit=8192)!=raw
            or _private_bytes(str(trusted_release_root_file),limit=32,exact=32)!=key):
            _deny()
        if mode=="upgrade" and _detached_backup_identity(stage=stage,preview=preview,
                expected_manifest_sha256=expected_backup_manifest_sha256)!=backup_identity:
            _deny()
        result=_run_loaded_install(*loaded,action)
        if mode=="upgrade" and _detached_backup_identity(stage=stage,preview=preview,
                expected_manifest_sha256=expected_backup_manifest_sha256)!=backup_identity:
            _deny()
        return {**result,
            "kind":"postmaster.v10.preproduction.explicit-owner-offline-"+mode+"-lab.v1",
            "operator_intent_and_release_key_pins_verified":True,
            "packaged_owner_runtime_image_bytes_verified":True,
            "ci_identity_required_or_spoofed":False,
            "original_v9_data_loaded":False,
            "detached_v9_backup_copy_verified":mode=="upgrade",
            "independent_backup_manifest_pin_verified":mode=="upgrade",
            "backup_copy_mount_observed_readonly":backup_identity[1] if backup_identity else False,
            "real_v9_global_writer_fence_proved":False,
            "independent_registry_publisher_provenance_verified":False}
    except BaseException:
        _deny()


def operator_fresh_lab_from_private_intent(**parameters):
    return _operator_offline_lab_from_private_intent(mode="fresh",**parameters)


def operator_fresh_lab_main(argv:list[str])->int:
    return _operator_offline_lab_main(argv,mode="fresh")


def operator_upgrade_lab_main(argv:list[str])->int:
    return _operator_offline_lab_main(argv,mode="upgrade")


def _operator_offline_lab_main(argv:list[str],*,mode:str)->int:
    try:
        parser=_Parser(add_help=False,allow_abbrev=False,exit_on_error=False)
        parser.add_argument("--intent-file",required=True,type=Path)
        parser.add_argument("--trusted-release-public-key-file",required=True,type=Path)
        parser.add_argument("--expected-intent-sha256",required=True)
        parser.add_argument("--expected-release-key-sha256",required=True)
        parser.add_argument("--action",required=True,choices=("assemble","verify"))
        parser.add_argument("--explicit-isolated-operator-lab",action="store_true")
        if mode=="upgrade":
            parser.add_argument("--expected-backup-manifest-sha256",required=True)
            parser.add_argument("--explicit-detached-v9-backup-copy",action="store_true")
        args=vars(parser.parse_args(argv))
        args["trusted_release_root_file"]=args.pop("trusted_release_public_key_file")
        report=_operator_offline_lab_from_private_intent(mode=mode,**args)
        print(json.dumps(report,sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except BaseException:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        _deny()


def main(argv: list[str] | None = None) -> int:
    try:
        parser = _Parser(add_help=False, exit_on_error=False)
        parser.add_argument("--intent-file", required=True, type=Path)
        parser.add_argument("--trusted-release-public-key-file", required=True, type=Path)
        parser.add_argument("--action", required=True, choices=("assemble", "verify"))
        parser.add_argument("--explicit-preproduction-only", action="store_true")
        args = parser.parse_args(sys.argv[1:] if argv is None else argv)
        report = operator_from_private_intent(
            intent_file=args.intent_file,
            trusted_release_root_file=args.trusted_release_public_key_file,
            action=args.action,
            explicit_preproduction_only=args.explicit_preproduction_only,
        )
        print(json.dumps(report, sort_keys=True, separators=(",",":")), flush=True)
        return 0
    except BaseException:
        print(_DENIAL, file=sys.stderr, flush=True)
        return 71


if __name__ == "__main__":
    raise SystemExit(main())

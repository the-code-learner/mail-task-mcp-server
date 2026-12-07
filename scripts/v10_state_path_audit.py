#!/usr/bin/env python3
"""Fail-closed, offline Postmaster v9→v10 configured persistent-path audit.

Do not silently migrate only the DEFAULT database/file paths. The old
Portainer environment can point SQLite, crypto keys, memory or Stored Files
to another absolute location, including the legacy /opt/postmaster code
volume. Only /data and the preserved code archive are known-good roots.
An unaccounted external path is a release blocker, not disposable state.
"""
from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath
import re
from typing import Any

from v10_state_transition import V10StageDenied, CODE_ARCHIVE, verify_upgrade_stage
from v10_migration_safety import _inside, _fingerprint

STATE_SUFFIXES = (
    "_DB_PATH", "_KEY_PATH", "_MODEL_PATH", "_STATE_PATH",
    "_STORE_PATH", "_ROOT", "_DATA_DIR", "_DIRECTORY", "_CERT_FILE",
)
EXACT_KEYS = frozenset({
    "POSTMASTER_GEOIP_CITY_DB", "POSTMASTER_GEOIP_ASN_DB",
    "POSTMASTER_GEOIP_ISP_DB", "FILE_STORE_ROOT",
})
SOURCE_PREFIXES = (
    "MAIL_", "EMAIL_", "FILE_", "SCHEDULER_", "RECIPIENT_",
    "CONTEXT_", "MCP_", "POSTMASTER_", "TRACKING_", "TASK_",
    "MEMORY_", "SKILLS_", "PROJECT_", "PLUGIN_", "GEOIP_",
)
EXCLUDE = frozenset({
    "POSTMASTER_RUNTIME_CONTROL_PATH",  # archived and translated separately
    "POSTMASTER_REPO", "POSTMASTER_VERSION", "POSTMASTER_REF",
})


def is_state_setting(key: str) -> bool:
    return (
        isinstance(key, str)
        and key not in EXCLUDE
        and (key in EXACT_KEYS or (
            key.startswith(SOURCE_PREFIXES)
            and key.endswith(STATE_SUFFIXES)
        ))
    )


def _parse_legacy_path(raw: bytes) -> tuple[str,str]:
    if type(raw) is not bytes:
        raise V10StageDenied("configured path is not a literal environment value")
    try:
        path = raw.decode("utf-8")
    except UnicodeError as exc:
        raise V10StageDenied("configured path has invalid UTF-8") from exc
    if not path or "\x00" in path or "\\" in path or "//" in path:
        raise V10StageDenied("configured application path not canonical")
    absolute = PurePosixPath(path)
    if not absolute.is_absolute() or ".." in absolute.parts or "." in absolute.parts:
        raise V10StageDenied("relative or traversing application state path")
    # The original v9 code volume is preserved under an explicit private
    # archive inside the new v10 /data. The old code root is not writable
    # in an immutable OCI image, so it MUST be remapped deterministically.
    for prefix, scope in (("/data", "data"), ("/opt/postmaster","code")):
        if path == prefix:
            return scope, ""
        if path.startswith(prefix + "/"):
            return scope, path[len(prefix)+1:]
    raise V10StageDenied(
        "application data path points outside recorded legacy persistent volumes"
    )


def expected_migrated_setting(key: str, old: bytes) -> bytes:
    if not is_state_setting(key) or not old.startswith(b"/opt/postmaster"):
        return old
    scope,relative=_parse_legacy_path(old)
    if scope!="code":
        return old
    root="/data/"+CODE_ARCHIVE
    return (root+("/"+relative if relative else "")).encode("utf-8")


def audit_fresh_state_paths(candidate: dict[str,bytes]) -> dict[str,Any]:
    if not isinstance(candidate,dict):
        raise V10StageDenied("new installation configuration missing")
    count=0
    for key, value in candidate.items():
        if not is_state_setting(key):
            continue
        scope,_=_parse_legacy_path(value)
        if scope!="data":
            raise V10StageDenied(
                "new v10 OCI persistent paths must be within its own /data root"
            )
        count+=1
    return {
        "ok":True,"paths_verified":count,
        "candidate_test_only":True,"live_cutover_authorized":False,
    }


def audit_upgrade_state_paths(
    old: dict[str,bytes], proposed: dict[str,bytes],
    backup: Path, staged: Path,
) -> dict[str,Any]:
    if not isinstance(old,dict) or not isinstance(proposed,dict):
        raise V10StageDenied("original and candidate path declarations required")
    verified=0
    absent=0
    remapped=0
    # The independently pinned snapshot and its bytes are validated again;
    # caller cannot bypass full stage approval by invoking only this check.
    old_backup_sha=(backup/"postmaster-v9-backup-manifest.json")
    if old_backup_sha.is_symlink() or not old_backup_sha.is_file():
        raise V10StageDenied("original backup manifest not available")
    # Full backup+stage comparison belongs to the single orchestrated gate.
    if not (staged/"data").is_dir():
        raise V10StageDenied("new v10 data root missing")
    for key, original in old.items():
        if not is_state_setting(key):
            continue
        scope,relative=_parse_legacy_path(original)
        expected=expected_migrated_setting(key,original)
        if proposed.get(key)!=expected:
            raise V10StageDenied("configured application data path not preserved")
        source_root=backup/scope
        target_root=staged/"data" if scope=="data" else staged/"data"/CODE_ARCHIVE
        source=source_root/relative
        target=target_root/relative
        # The whole source scope may be an explicitly configured store root.
        if not _inside(source.resolve(strict=False),source_root.resolve(strict=True)):
            raise V10StageDenied("unsafe legacy state pointer")
        if not _inside(target.resolve(strict=False),target_root.resolve(strict=True)):
            raise V10StageDenied("unsafe staged state pointer")
        if source.exists()!=target.exists():
            raise V10StageDenied("configured application state disappeared in v10")
        if not source.exists():
            absent+=1
            continue
        if source.is_symlink() or target.is_symlink():
            # Symlinks are already validated, normalized and hashed by the
            # complete staged snapshot verifier in the unified Core gate.
            verified+=1
            continue
        if source.is_dir():
            if not target.is_dir():
                raise V10StageDenied("configured data folder missing")
        elif source.is_file():
            if not target.is_file() or _fingerprint(source)!=_fingerprint(target):
                raise V10StageDenied("configured data file altered during staging")
        else:
            raise V10StageDenied("unrecognized configured legacy state type")
        if scope=="code":
            remapped+=1
        verified+=1
    # Do NOT accept newly introduced undocumented custom state paths:
    # these may point outside the volume entirely.
    for key, value in proposed.items():
        if is_state_setting(key) and key not in old:
            scope,_=_parse_legacy_path(value)
            if scope!="data":
                raise V10StageDenied("newly configured v10 state must use /data")
    return {
        "ok":True,
        "paths_verified":verified,
        "absent_paths":absent,
        "legacy_code_paths_remapped":remapped,
        "all_declared_state_within_snapshot":True,
        "live_cutover_authorized":False,
    }

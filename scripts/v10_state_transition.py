#!/usr/bin/env python3
"""Offline v10 fresh-install or lossless v9-volume migration STAGING ONLY.

Neither option deploys, upgrades, starts Postmaster, changes Docker/Portainer
nor writes to any old v9 volume. The existing v9 backup from PR #131 is the
only accepted source of upgraded user data. The entire v9 data root AND code
root are preserved in a newly created, disjoint staged v10 data directory.

No end-to-end migration guarantee is claimed until external Portainer secrets,
application-level identities, encryption key decryptability and pending email
job idempotency are reconciled on the separate candidate v10 deployment.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
from typing import Any

from v10_migration_safety import (
    MigrationSafetyError, _fingerprint, _inside, inventory, verify_backup,
    _xattr_inventory,
)

MARKER = ".postmaster-v10-state.json"
ARCHIVE = ".postmaster-v10-migration"
CODE_ARCHIVE = ARCHIVE + "/legacy-code"
PREFERENCES = ARCHIVE + "/legacy-release-preference.json"
# Optional, exact post-stage ORIGINAL Core first-install completion receipt.
# verify_fresh checks ONLY structure and secrecy; independent signed/HMAC
# Core installer must authenticate the content and owner before use.
FRESH_COMPLETE_ADMISSION = "v10-offline-complete-admission"
FRESH_COMPLETE_RECEIPT = "complete.v1.json"
FORMAT_VERSION = 1
_SHA_RE = re.compile(r"[a-f0-9]{64}")


class V10StageDenied(MigrationSafetyError):
    """Fail closed: existing data must never be overwritten by a stage."""


def _safe_destination(destination: Path, forbidden: tuple[Path, ...]) -> Path:
    if not destination.is_absolute():
        raise V10StageDenied("absolute new v10 staging destination required")
    # Reject symlinks in existing parents BEFORE resolve() so they cannot
    # redirect a supposedly new directory into a running v9 volume.
    path = destination
    while True:
        if path.is_symlink():
            raise V10StageDenied("staging path contains a symbolic link")
        if path == path.parent:
            break
        path = path.parent
    target = destination.resolve(strict=False)
    if target.exists() or not target.parent.is_dir():
        raise V10StageDenied("new staging directory must not already exist")
    for raw in (*forbidden, Path("/data"), Path("/opt/postmaster"), Path("/opt/venv")):
        if not raw.is_absolute():
            raise V10StageDenied("protected volume path must be absolute")
        protected = raw.resolve(strict=False)
        if _inside(target, protected) or _inside(protected, target):
            raise V10StageDenied("staging destination overlaps protected storage")
    return target


def _write_private_json(path: Path, value: dict[str, Any]) -> None:
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True, indent=2)
        handle.write("\n")
    path.chmod(0o600)


def _read_private_stage_intent(path: Path) -> dict[str, Any]:
    """Read the exact private stage marker from one pinned no-follow inode.

    Reject symlinks, hardlinks, concurrent truncation/replacement, unsafe
    owner/mode, missing files and incomplete crash writes. Neither a forged
    fresh marker nor an interrupted upgrade is authorization for cutover.
    """
    fd = None
    try:
        meta = path.lstat()
        if (
            not stat.S_ISREG(meta.st_mode)
            or not 1 <= meta.st_size <= 8192
            or stat.S_IMODE(meta.st_mode) != 0o600
            or meta.st_nlink != 1
        ):
            raise V10StageDenied("incomplete private v10 state intent")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        identity = lambda st: (
            st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
        )
        if identity(opened) != identity(meta):
            raise V10StageDenied("incomplete private v10 state intent")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(8193)
            closed = os.fstat(stream.fileno())
        if (
            len(raw) != opened.st_size
            or identity(closed) != identity(opened)
            or identity(path.lstat()) != identity(opened)
        ):
            raise V10StageDenied("incomplete private v10 state intent")
        values = json.loads(raw)
        if type(values) is not dict:
            raise V10StageDenied("incomplete private v10 state intent")
        return values
    except (OSError, ValueError, UnicodeError, TypeError, RecursionError) as exc:
        raise V10StageDenied("incomplete private v10 state intent") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _require_manifest_hash(value: str | None) -> str:
    if type(value) is not str or not _SHA_RE.fullmatch(value):
        raise V10StageDenied("external pinned SHA256 of backup manifest required")
    return value


def _validate_backup(backup: Path, expected_sha256: str) -> dict[str, Any]:
    expected = _require_manifest_hash(expected_sha256)
    if backup.is_symlink() or not backup.is_dir():
        raise V10StageDenied("original offline snapshot unavailable")
    manifest = backup / "postmaster-v9-backup-manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise V10StageDenied("untrusted backup manifest")
    digest, _ = _fingerprint(manifest)
    if digest != expected:
        raise V10StageDenied("original backup manifest does not match external pinned digest")
    verify_backup(backup)
    metadata = json.loads(manifest.read_text(encoding="utf-8"))
    records = metadata.get("backup_manifest")
    if (
        metadata.get("format_version") != 3
        or not isinstance(records, list)
        or metadata.get("source_scopes") != ["code", "data"]
        or not {r.get("scope") for r in records}.issubset({"data", "code"})
        # Require meaningful old user data, so an accidental NEW/EMPTY
        # volume is not silently treated as a successful v9 upgrade.
        or not any(r.get("scope") == "data" for r in records)
        or (backup / "data").is_symlink()
        or (backup / "code").is_symlink()
    ):
        raise V10StageDenied("complete v9 data AND code snapshot required")
    return metadata


def _legacy_preferences(backup_code: Path) -> dict[str, Any]:
    original = backup_code / ".postmaster-runtime-control.json"
    if not original.exists():
        return {
            "release_channel": "stable",
            "source": "not-recorded",
            "needs_operator_confirmation": True,
            "legacy_version_selector_applied_to_v10": False,
        }
    if original.is_symlink() or not original.is_file():
        raise V10StageDenied("legacy runtime settings are not a regular file")
    try:
        raw = json.loads(original.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise V10StageDenied("legacy runtime preference cannot be parsed") from exc
    if not isinstance(raw, dict):
        raise V10StageDenied("legacy runtime preference invalid")
    channel = raw.get("release_channel", "stable")
    if channel not in ("stable", "stable_beta"):
        raise V10StageDenied("unsupported saved release channel must be reviewed")
    return {
        "release_channel": channel,
        "source": "v9-code-volume",
        "needs_operator_confirmation": True,
        # A pin to v9 or its transport alias MUST NOT select the v10 OCI tag.
        # The original bytes remain in the full legacy-code archive.
        "legacy_version_selector_applied_to_v10": False,
    }


def _stage_marker(mode: str, *, backup_sha256: str | None) -> dict[str, Any]:
    return {
        "format_version": FORMAT_VERSION,
        "install_mode": mode,
        "state": "STAGED_NOT_ACTIVATED",
        "backup_manifest_sha256": backup_sha256,
        "origin_complete_v9_data_and_code_preserved": mode == "upgrade",
        "legacy_release_pin_reused": False,
        "external_stack_secrets_reconciled": False,
        "application_restore_test_passed": False,
        "authorized_for_live_cutover": False,
    }


def prepare_fresh(destination: Path, *, protected: tuple[Path, ...] = ()) -> dict:
    """Brand new installation: no migration, no version-9 data required."""
    dest = _safe_destination(destination, protected)
    try:
        # Atomic POSIX O_EXCL-style mkdir is the final cross-process fence:
        # another process may create the destination after the preflight.
        # Such a collision must be an expected denied stage, never an
        # unhandled FileExistsError or a reused/overwritten path.
        dest.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise V10StageDenied(
            "fresh destination already claimed by another staging process"
        ) from exc
    try:
        data = dest / "data"
        data.mkdir(mode=0o700)
        _write_private_json(data / MARKER, _stage_marker("fresh", backup_sha256=None))
        verify_fresh(dest)
        return {
            "ok": True, "install_mode": "fresh",
            "staged_data_exists": True, "activation_allowed": False,
        }
    except Exception as exc:
        raise V10StageDenied(
            "fresh staging failed; incomplete target preserved for inspection, not deployment"
        ) from exc


def _list_directories(root: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for folder, dirs, _ in os.walk(root, followlinks=False):
        for name in dirs:
            path = Path(folder) / name
            if path.is_symlink():
                continue
            result[path.relative_to(root).as_posix()] = stat.S_IMODE(path.stat().st_mode)
    return result


def _normalize_staged_record(item: dict[str, Any]) -> tuple[tuple[str, str], dict[str, Any]] | None:
    path = item["path"]
    if path == MARKER or path == PREFERENCES:
        return None
    if path.startswith(CODE_ARCHIVE + "/"):
        scope, rel = "code", path[len(CODE_ARCHIVE) + 1:]
    elif path.startswith(ARCHIVE + "/") or path == ARCHIVE:
        raise V10StageDenied("unexpected file in reserved v10 archive")
    else:
        scope, rel = "data", path
    record = dict(item)
    record["scope"] = scope
    record["path"] = rel
    if record["kind"] == "symlink" and scope == "code":
        prefix = CODE_ARCHIVE + "/"
        linked = record.get("link_target", "")
        if not linked.startswith(prefix):
            raise V10StageDenied("legacy code symlink escaped its archive")
        record["link_target"] = linked[len(prefix):]
        # The relocated link text is relative to the archived code root.
        # Symlink fingerprints are SHA256 of normalized target paths,
        # not target file bytes. Recompute the virtual original digest.
        record["sha256"] = hashlib.sha256(
            record["link_target"].encode("utf-8")
        ).hexdigest()
    return (scope, rel), record


def _compare_backup_records(backup_records: list[dict], stage_data: Path) -> int:
    actual, _ = inventory({"data": stage_data})
    expected: dict[tuple[str, str], dict] = {}
    for record in backup_records:
        scope, rel = record["scope"], record["path"]
        if scope not in {"code", "data"} or (scope, rel) in expected:
            raise V10StageDenied("ambiguous original v9 backup records")
        expected[(scope, rel)] = record
    observed: dict[tuple[str, str], dict] = {}
    for record in actual:
        pair = _normalize_staged_record(record)
        if pair is None:
            continue
        key, value = pair
        if key in observed:
            raise V10StageDenied("duplicate or colliding staged file")
        observed[key] = value
    if expected.keys() != observed.keys():
        raise V10StageDenied("migration did not preserve complete file identities")
    fields = (
        "kind", "bytes", "sha256", "mode", "link_target",
        "sqlite_user_version", "table_count", "integrity", "logical_sha256",
    )
    for key, original in expected.items():
        migrated = observed[key]
        if any(original.get(field) != migrated.get(field) for field in fields):
            raise V10StageDenied("staged v9 content/integrity differs from verified backup")
    return len(expected)


def verify_fresh(destination: Path) -> dict:
    """Fail closed: only a private, wholly empty, unactivated fresh stage.

    Fresh must not be mistaken for an upgrade, and a symlinked root or
    foreign SQLite/secret file must NEVER be silently adopted as fresh.
    """
    if not isinstance(destination, Path) or not destination.is_absolute():
        raise V10StageDenied("absolute fresh staging root required")
    current = destination
    while True:
        if current.is_symlink():
            raise V10StageDenied("fresh staging root contains a symbolic link")
        if current == current.parent:
            break
        current = current.parent
    try:
        dest = destination.resolve(strict=True)
        data = dest / "data"
        original = dest.lstat()
        directory = data.lstat()
        if (
            not stat.S_ISDIR(original.st_mode)
            or not stat.S_ISDIR(directory.st_mode)
            or stat.S_IMODE(original.st_mode) != 0o700
            or stat.S_IMODE(directory.st_mode) != 0o700
            or original.st_uid != directory.st_uid
            or original.st_uid != os.geteuid()
        ):
            raise V10StageDenied("fresh state root is not private")
        marker = data / MARKER
        if marker.lstat().st_uid != original.st_uid:
            raise V10StageDenied("fresh marker has an unrelated owner")
        # Preserve the reviewed fresh-vs-upgrade source contract while
        # the caller separately pins the marker owner above.
        values = _read_private_stage_intent(data / MARKER)
        if values != _stage_marker("fresh", backup_sha256=None):
            raise V10StageDenied("fresh install intent/activation gate mutated")
        # No legacy SQLite, encryption key, code tree, WAL sidecar,
        # migration archive or third-party artifact may be adopted.
        if set(data.iterdir()) != {marker}:
            raise V10StageDenied("fresh installation contains foreign or existing state")
        others = set(dest.iterdir()) - {data}
        if others:
            # The original complete offline installer writes one HMAC-
            # authenticated no-mail completion receipt OUTSIDE data/,
            # AFTER the initial first-install staging. Its distinct
            # high-level verifier checks the actual HMAC and sources.
            # No other directory or user data is accepted at this level.
            completion = dest / FRESH_COMPLETE_ADMISSION
            if others != {completion}:
                raise V10StageDenied("fresh stage contains unexpected first-install files")
            directory_meta = completion.lstat()
            if (
                not stat.S_ISDIR(directory_meta.st_mode)
                or stat.S_IMODE(directory_meta.st_mode) != 0o700
                or directory_meta.st_uid != original.st_uid
                or set(completion.iterdir()) != {completion / FRESH_COMPLETE_RECEIPT}
            ):
                raise V10StageDenied("fresh completion receipt directory not private")
            receipt = (completion / FRESH_COMPLETE_RECEIPT).lstat()
            if (
                not stat.S_ISREG(receipt.st_mode)
                or receipt.st_uid != original.st_uid
                or stat.S_IMODE(receipt.st_mode) != 0o600
                or receipt.st_nlink != 1
                or not 1 <= receipt.st_size <= 8192
            ):
                raise V10StageDenied("fresh completion receipt not private")
            # This is NOT a valid authenticated receipt determination.
            # No transport, plugin, worker or activation can follow from
            # this low-level stage structure alone.

    except OSError as exc:
        raise V10StageDenied("fresh state root unavailable") from exc
    return {"ok": True, "install_mode": "fresh", "activation_allowed": False}


def stage_verified_upgrade(
    backup: Path, destination: Path, *,
    expected_manifest_sha256: str, protected: tuple[Path, ...] = (),
) -> dict:
    """NEVER runs against current v9 roots, only verified offline snapshots."""
    metadata = _validate_backup(backup, expected_manifest_sha256)
    dest = _safe_destination(destination, (*protected, backup))
    source_data = backup / "data"
    source_code = backup / "code"
    if (source_data / MARKER).exists() or (source_data / ARCHIVE).exists():
        raise V10StageDenied("reserved v10 migration namespace occupied by old data")
    prefs = _legacy_preferences(source_code)
    try:
        # The existence preflight is advisory under two real writers:
        # only this atomic new directory creation claims the destination.
        dest.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise V10StageDenied(
            "upgrade destination already claimed by another staging process"
        ) from exc
    try:
        data = dest / "data"
        shutil.copytree(source_data, data, symlinks=True, copy_function=shutil.copy2)
        archive = data / ARCHIVE
        archive.mkdir(mode=0o700)
        shutil.copytree(
            source_code, archive / "legacy-code",
            symlinks=True, copy_function=shutil.copy2,
        )
        _write_private_json(data / PREFERENCES, prefs)
        _write_private_json(
            data / MARKER,
            _stage_marker("upgrade", backup_sha256=expected_manifest_sha256),
        )
        result = verify_upgrade_stage(
            backup, dest, expected_manifest_sha256=expected_manifest_sha256,
        )
        return result
    except Exception as exc:
        # Never destroy potentially recoverable staging data, nor claim ready.
        raise V10StageDenied(
            "migration staging failed; incomplete new destination must not be used"
        ) from exc


def verify_upgrade_stage(
    backup: Path, destination: Path, *, expected_manifest_sha256: str,
) -> dict:
    metadata = _validate_backup(backup, expected_manifest_sha256)
    dest = destination.resolve(strict=True)
    data = dest / "data"
    if (not data.is_dir() or data.is_symlink()
        or (data / MARKER).is_symlink()
        or (data / ARCHIVE).is_symlink()
        or (data / CODE_ARCHIVE).is_symlink()):
        raise V10StageDenied("prepared v10 data root or original code archive unavailable")
    record = _read_private_stage_intent(data / MARKER)
    if record != _stage_marker("upgrade", backup_sha256=expected_manifest_sha256):
        raise V10StageDenied("v10 migration intent/backup identity changed")
    preferences = _read_private_stage_intent(data / PREFERENCES)
    if preferences != _legacy_preferences(backup / "code"):
        raise V10StageDenied("v9 release preferences not faithfully preserved")
    backed_up = metadata["backup_manifest"]
    copied_files = _compare_backup_records(backed_up, data)
    # Copytree preserves EMPTY folders and their access mode too; file-only
    # manifests are insufficient for truly complete volume preservation.
    for scope, source, target in (
        ("data", backup / "data", data),
        ("code", backup / "code", data / CODE_ARCHIVE),
    ):
        original_dirs = _list_directories(source)
        staged_dirs = _list_directories(target)
        if scope == "data":
            staged_dirs = {
                rel: mode for rel, mode in staged_dirs.items()
                if rel != ARCHIVE and not rel.startswith(ARCHIVE + "/")
            }
        if original_dirs != staged_dirs:
            raise V10StageDenied("original empty directories or permissions were lost")
    original_xattrs=metadata.get("backup_user_xattrs")
    if not isinstance(original_xattrs,list):
        raise V10StageDenied("original volume extended attributes not inventoried")
    data_xattrs=[
        item for item in _xattr_inventory({"data":data})
        if item["path"]!=ARCHIVE
        and not item["path"].startswith(ARCHIVE+"/")
    ]
    code_xattrs=_xattr_inventory({"code":data/CODE_ARCHIVE})
    if sorted(data_xattrs+code_xattrs,key=lambda r:(r["scope"],r["path"]))!=original_xattrs:
        raise V10StageDenied("original user xattrs lost or altered during v10 staging")
    # The file inventory protects content; verify secret file mode separately.
    for item in backed_up:
        if item["kind"] == "symlink":
            continue
        relative = PurePosixPath(item["path"])
        if relative.is_absolute() or ".." in relative.parts or "." in relative.parts:
            raise V10StageDenied("unsafe original snapshot path")
        root = data if item["scope"] == "data" else data / CODE_ARCHIVE
        if item["path"].lower().endswith((".key", ".pem", ".p12", ".pfx")):
            before = (backup / item["scope"] / item["path"]).stat().st_mode
            after = (root / item["path"]).stat().st_mode
            if stat.S_IMODE(before) != stat.S_IMODE(after):
                raise V10StageDenied("secret file permissions changed during migration")
    return {
        "ok": True, "install_mode": "upgrade",
        "verified_original_files": copied_files,
        "verified_sqlite_databases": metadata["backup_counts"]["sqlite_databases"],
        "entire_original_code_archived": True,
        "release_channel_preserved_for_v10_review": True,
        "external_stack_secrets_reconciled": False,
        "application_restore_test_passed": False,
        "activation_allowed": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare-fresh", type=Path)
    mode.add_argument("--stage-upgrade", type=Path)
    mode.add_argument("--verify-stage", type=Path)
    parser.add_argument("--backup", type=Path)
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument(
        "--protect-root", action="append", type=Path, default=[],
        help="additional live v9 path that must NEVER overlap new stage",
    )
    args = parser.parse_args(argv)
    try:
        if args.prepare_fresh is not None:
            if args.backup or args.expected_manifest_sha256:
                raise V10StageDenied("fresh installation cannot consume a v9 backup")
            result = prepare_fresh(
                args.prepare_fresh, protected=tuple(args.protect_root),
            )
        elif args.stage_upgrade is not None:
            if args.backup is None:
                raise V10StageDenied("upgrade requires existing verified backup")
            result = stage_verified_upgrade(
                args.backup, args.stage_upgrade,
                expected_manifest_sha256=_require_manifest_hash(
                    args.expected_manifest_sha256,
                ),
                protected=tuple(args.protect_root),
            )
        else:
            if args.backup is None:
                result = verify_fresh(args.verify_stage)
            else:
                result = verify_upgrade_stage(
                    args.backup, args.verify_stage,
                    expected_manifest_sha256=_require_manifest_hash(
                        args.expected_manifest_sha256,
                    ),
                )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (MigrationSafetyError, OSError, ValueError, TypeError, KeyError) as exc:
        # Deliberately never print real paths, filenames, token/key contents.
        print(json.dumps({
            "ok": False, "error_type": type(exc).__name__,
            "message": "v10 preparation refused; existing Postmaster data untouched",
        }, sort_keys=True))
        return 2


if __name__ == "__main__":
    sys.exit(main())

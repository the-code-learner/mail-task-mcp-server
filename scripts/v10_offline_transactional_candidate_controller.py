"""Original v10 OFFLINE install + v9 restore transaction, disposable staging only.

This controller is a *real filesystem transaction journal* for the original
source-pinned v9 DATA + CODE snapshot, not an operator installer or release
cutover. The only possible output is a never-activated disjoint staging root
and a separate verified v9 rollback clone. It uses existing source-backed
migration/restore functions, not a second lossy copy implementation.

The journal is append-only, exclusive-created, mode 0600, fsynced and never
auto-recovered after a crash. A crash or tampered step must be quarantined
and independently audited. No path supplied by a guest or MCP request.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
from typing import Any

from v10_state_transition import (
    V10StageDenied, _validate_backup, prepare_fresh, stage_verified_upgrade,
    verify_fresh, verify_upgrade_stage,
)
from v10_v9_restore_rehearsal import (
    rehearse_v9_restore, verify_v9_restore_rehearsal,
)


_ID = re.compile(r"[a-z][a-z0-9-]{0,39}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_CI_PREFIX = "postmaster-v10-offline-ci-"
_INTENT = "intent.v1.json"
_DONE = "verified.v1.json"
_JOURNAL = ("claim.v1.json", "stage.v1.json", "rollback.v1.json")


class V10OfflineInstallControllerDenied(RuntimeError):
    """Fixed refusal; never print backup paths, files, keys or content."""


def _deny() -> None:
    raise V10OfflineInstallControllerDenied(
        "original v10 offline install/restore transaction denied"
    )


def _owner_dir(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        _deny()
    m = path.stat()
    if (
        m.st_uid != os.geteuid()
        or not stat.S_ISDIR(m.st_mode)
        or stat.S_IMODE(m.st_mode) != 0o700
    ):
        _deny()


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_once(path: Path, content: dict[str, Any]) -> None:
    raw = (json.dumps(content, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(raw) > 2048:
        _deny()
    fd = None
    try:
        fd = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _sync_directory(path.parent)
    except (OSError, ValueError, TypeError):
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def _read_once(path: Path) -> dict[str, Any]:
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        meta = os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != os.geteuid()
            or stat.S_IMODE(meta.st_mode) != 0o600
            or not 1 <= meta.st_size <= 2048
        ):
            _deny()
        with os.fdopen(fd, "rb") as stream:
            fd = None
            payload = stream.read(2049)
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    _deny()
                obj[key] = value
            return obj
        decoded = json.loads(payload, object_pairs_hook=unique)
        if type(decoded) is not dict:
            _deny()
        return decoded
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError):
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def _dev_only() -> None:
    if (
        os.name != "posix" or os.geteuid() == 0
        or os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
        or not hasattr(os, "O_NOFOLLOW")
        or {n for _, n in socket.if_nameindex()} != {"lo"}
        or Path("/data").exists()
        or Path("/var/run/docker.sock").exists()
        or any(os.getenv(k) for k in (
            "SMTP_HOST", "IMAP_HOST", "MAIL_PASSWORD", "MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN", "CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()


def _verify_workspace(workspace: Path) -> Path:
    _dev_only()
    if (
        not isinstance(workspace, Path)
        or not workspace.is_absolute()
        or workspace.parent != Path("/tmp")
        or not workspace.name.startswith(_CI_PREFIX)
    ):
        _deny()
    _owner_dir(workspace)
    return workspace


def _validated_job_name(name: str) -> str:
    if type(name) is not str or _ID.fullmatch(name) is None:
        _deny()
    return name


def _target(workspace: Path, job: str) -> Path:
    root = _verify_workspace(workspace)
    return root / _validated_job_name(job)


def _valid_original_backup(
    backup: Path, digest: str, workspace: Path,
) -> None:
    if (
        not isinstance(backup, Path)
        or not backup.is_absolute()
        or type(digest) is not str
        or _SHA.fullmatch(digest) is None
        or workspace == backup
        or workspace in backup.parents
        or backup in workspace.parents
        or backup.is_symlink()
    ):
        _deny()
    try:
        _validate_backup(backup, digest)
    except Exception:
        # The source checker may raise one of several original denial
        # classes. Never leak its private source filenames or exception text.
        _deny()


def _safe_job(root: Path) -> None:
    _owner_dir(root)
    if root.parent.is_symlink():
        _deny()
    for entry in root.iterdir():
        if entry.is_symlink() or entry.name not in {
            _INTENT, _DONE, *_JOURNAL, "candidate-v10", "rollback-v9",
        }:
            _deny()


def _fresh_or_upgrade_stage(
    job: Path, mode: str, backup: Path | None, digest: str | None,
) -> dict:
    stage = job / "candidate-v10"
    if mode == "fresh":
        return prepare_fresh(stage, protected=())
    if backup is None or digest is None:
        _deny()
    return stage_verified_upgrade(
        backup, stage, expected_manifest_sha256=digest,
        protected=(backup,),
    )


def _verified_receipt(
    job: Path, mode: str, backup: Path | None, digest: str | None,
) -> dict:
    stage = job / "candidate-v10"
    if mode == "fresh":
        stage_result = verify_fresh(stage)
        if (job / "rollback-v9").exists():
            _deny()
        rollback = False
    else:
        if backup is None or digest is None:
            _deny()
        stage_result = verify_upgrade_stage(
            backup, stage, expected_manifest_sha256=digest,
        )
        rollback_result = verify_v9_restore_rehearsal(
            backup, job / "rollback-v9", expected_manifest_sha256=digest,
        )
        rollback = rollback_result["ok"] is True
    if (
        stage_result["ok"] is not True
        or stage_result["install_mode"] != mode
        or stage_result["activation_allowed"] is not False
        or (mode == "upgrade" and not rollback)
    ):
        _deny()
    return {
        "kind": "postmaster.v10.preproduction.offline-transaction-v1",
        "install_mode": mode,
        "verified_stage": True,
        "original_v9_data_and_code_restore_verified": rollback,
        "original_source_backup_externally_pinned": mode == "upgrade",
        "live_v9_volume_or_portainer_modified": False,
        "original_smtp_or_scheduler_workers_launched": False,
        "full_v10_daemon_operational": False,
        "production_ready": False,
        "live_cutover_authorized": False,
    }


def _expected_journal(mode: str, digest: str | None) -> dict:
    return {"schema": 1, "mode": mode, "backup_manifest_sha256": digest}


def begin_offline_transaction(
    workspace: Path, job_id: str, *, mode: str,
    original_backup: Path | None = None,
    pinned_manifest_sha256: str | None = None,
) -> dict:
    """One-use transaction: never retries, resumes, deletes or cuts over.

    With 'upgrade' it requires one verified immutable external v9 snapshot
    and restores original data+code to a disjoint rollback rehearsal root.
    'fresh' refuses any legacy backup, avoiding mixed-install origins.
    """
    job = _target(workspace, job_id)
    if type(mode) is not str or mode not in ("fresh", "upgrade"):
        _deny()
    if mode == "fresh":
        if original_backup is not None or pinned_manifest_sha256 is not None:
            _deny()
        digest = None
    else:
        if original_backup is None or pinned_manifest_sha256 is None:
            _deny()
        _valid_original_backup(original_backup, pinned_manifest_sha256, workspace)
        digest = pinned_manifest_sha256
    try:
        # Atomic exclusive mkdir is the cross-process one-winner admission.
        job.mkdir(mode=0o700)
    except FileExistsError:
        _deny()
    _sync_directory(workspace)
    # From here, ANY failure leaves an intentionally non-reusable quarantined
    # job. Even another host process cannot silently continue the transaction.
    try:
        _safe_job(job)
        claim = _expected_journal(mode, digest)
        _write_once(job / _INTENT, claim)
        _write_once(job / _JOURNAL[0], {"checkpoint": "claim", **claim})
        stage = _fresh_or_upgrade_stage(job, mode, original_backup, digest)
        if stage["ok"] is not True:
            _deny()
        _write_once(job / _JOURNAL[1], {"checkpoint": "stage", **claim})
        if mode == "upgrade":
            result = rehearse_v9_restore(
                original_backup, job / "rollback-v9",
                expected_manifest_sha256=digest,
                protected=(job / "candidate-v10",),
            )
            if result["ok"] is not True:
                _deny()
        _write_once(job / _JOURNAL[2], {"checkpoint": "rollback", **claim})
        receipt = _verified_receipt(job, mode, original_backup, digest)
        _write_once(job / _DONE, receipt)
        return receipt
    except Exception:
        # A failed or killed job is never silently rolled back in place:
        # its partial contents remain forensic quarantine in CI only.
        _deny()


def _verify_offline_transaction_inner(
    workspace: Path, job_id: str, *, mode: str,
    original_backup: Path | None = None,
    pinned_manifest_sha256: str | None = None,
) -> dict:
    """Re-open durable record and reverify *all* source bytes and restore.

    Absence of even one checkpoint (including after a SIGKILL) denies any
    readiness claims. A valid marker is not a trusted signature by itself:
    actual original v9 backup and staged/restore file contents are rechecked.
    """
    job = _target(workspace, job_id)
    if not job.exists():
        _deny()
    _safe_job(job)
    if mode not in ("fresh", "upgrade") or type(mode) is not str:
        _deny()
    if mode == "fresh":
        if original_backup is not None or pinned_manifest_sha256 is not None:
            _deny()
        digest = None
    else:
        if original_backup is None or pinned_manifest_sha256 is None:
            _deny()
        _valid_original_backup(original_backup, pinned_manifest_sha256, workspace)
        digest = pinned_manifest_sha256
    claim = _expected_journal(mode, digest)
    if _read_once(job / _INTENT) != claim:
        _deny()
    for name, phase in zip(_JOURNAL, ("claim", "stage", "rollback")):
        if _read_once(job / name) != {"checkpoint": phase, **claim}:
            _deny()
    receipt = _verified_receipt(job, mode, original_backup, digest)
    if _read_once(job / _DONE) != receipt:
        _deny()
    return receipt


def verify_offline_transaction(
    workspace: Path, job_id: str, *, mode: str,
    original_backup: Path | None = None,
    pinned_manifest_sha256: str | None = None,
) -> dict:
    """One uniformly redacted and fail-closed readback admission surface."""
    try:
        return _verify_offline_transaction_inner(
            workspace, job_id, mode=mode,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
    except Exception:
        _deny()

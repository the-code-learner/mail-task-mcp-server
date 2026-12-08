#!/usr/bin/env python3
"""Read-only admission for v10 settings + File Store on a frozen staged copy.

Never points the caller at a live Portainer volume, never opens a writer
connection or imports v9 runtime. Intended as an additional v10 pre-cutover
gate, NOT a stand-alone authorization for migration.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
from urllib.parse import quote

# Repo-local pure registry metadata is the canonical typed allowlist. No
# import of postmaster.runtime / scheduler / FileStore (their constructors write).
_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
from postmaster.system_settings_v10 import CORE_SETTINGS, SettingsError, _normalize  # noqa: E402


class V10SettingsAuditDenied(RuntimeError):
    """Staged settings are not eligible for activation."""


def _db_readonly(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise V10SettingsAuditDenied("settings snapshot is missing, untrusted or linked")
    if path.with_name(path.name + "-wal").exists():
        raise V10SettingsAuditDenied("settings WAL must be checkpointed in offline snapshot")
    uri = "file:" + quote(str(path.resolve(strict=True)), safe="/") + "?mode=ro&immutable=1"
    db = sqlite3.connect(uri, uri=True, timeout=3)
    db.execute("PRAGMA query_only=ON")
    return db


def _hash_file(path: Path) -> str:
    hash_value = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            hash_value.update(chunk)
    return hash_value.hexdigest()


def audit_settings_database(
    data_root: Path, *, settings_db_path: Path | None = None,
) -> dict:
    """Verify typed overrides, monotonic audit and no hidden/unsafe settings."""
    path = settings_db_path if settings_db_path is not None else (
        data_root / "postmaster-system-settings-v10.db"
    )
    if path.is_symlink():
        raise V10SettingsAuditDenied("settings database symlink not accepted")
    if not path.exists():
        return {
            "system_settings_present": False,
            "system_settings_revision": 0,
            "system_settings_overrides_verified": 0,
            "system_settings_audit_events_verified": 0,
            "system_settings_restart_admissions_verified": 0,
        }
    before = _hash_file(path)
    try:
        with _db_readonly(path) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise V10SettingsAuditDenied("settings SQLite integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise V10SettingsAuditDenied("settings foreign key check failed")
            actual = {
                row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            needed = {
                "system_setting_overrides", "system_setting_meta",
                "system_setting_audit",
            }
            if not needed <= actual:
                raise V10SettingsAuditDenied("settings registry schema incomplete")
            rows = db.execute(
                "SELECT id,revision FROM system_setting_meta"
            ).fetchall()
            if len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not int:
                raise V10SettingsAuditDenied("invalid settings revision authority")
            revision = rows[0][1]
            if revision < 0:
                raise V10SettingsAuditDenied("negative settings revision")
            found = db.execute(
                "SELECT key,value FROM system_setting_overrides ORDER BY key"
            ).fetchall()
            for key, value in found:
                spec = CORE_SETTINGS.get(key)
                if (spec is None or spec.secret or spec.mode == "bootstrap"
                        or type(value) is not str):
                    raise V10SettingsAuditDenied("unreviewed or protected setting persisted")
                try:
                    if _normalize(spec, value) != value:
                        raise V10SettingsAuditDenied("noncanonical settings override")
                except SettingsError as exc:
                    raise V10SettingsAuditDenied("invalid settings override") from exc
            history = db.execute(
                """SELECT id,revision,actor,action,key,previous_source,new_source,value_sha256
                FROM system_setting_audit ORDER BY id"""
            ).fetchall()
            if revision == 0 and history:
                raise V10SettingsAuditDenied("audit events without revision")
            distinct = []
            previous_id = 0
            for event_id, changed, actor, action, key, old, new, value_digest in history:
                if (type(event_id) is not int or event_id <= previous_id
                        or type(changed) is not int or changed < 1
                        or not actor or type(actor) is not str or len(actor) > 200
                        or action not in {"set", "reset"}
                        or key not in CORE_SETTINGS
                        or CORE_SETTINGS[key].secret
                        or CORE_SETTINGS[key].mode == "bootstrap"
                        or old not in {"default", "environment", "webgui"}
                        or new not in {"default", "environment", "webgui"}
                        or (action == "set" and new != "webgui")
                        or (action == "set" and not isinstance(value_digest, str))
                        or (action == "set" and not re.fullmatch(r"[a-f0-9]{64}", value_digest))
                        or (action == "reset" and old != "webgui")
                        or (action == "reset" and value_digest != "")):
                    raise V10SettingsAuditDenied("settings audit chain inconsistent")
                if not distinct or distinct[-1] != changed:
                    distinct.append(changed)
                previous_id = event_id
            if distinct != list(range(1, revision + 1)):
                raise V10SettingsAuditDenied("settings revision history truncated or reordered")
            last_action: dict[str, tuple[str, str]] = {}
            for _, _, _, action, key, _, _, value_digest in history:
                last_action[key] = (action, value_digest)
            if {k for k, (action, _) in last_action.items() if action == "set"} != {
                row[0] for row in found
            }:
                raise V10SettingsAuditDenied("settings current state disagrees with audit")
            for key, value in found:
                expected_digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
                if last_action[key][1] != expected_digest:
                    raise V10SettingsAuditDenied(
                        "saved override disagrees with its revision audit digest"
                    )
            # v10 restart admissions are host-only, single-use state.
            # Verify their physical schema and every row on an immutable
            # offline snapshot. Older settings DBs legitimately lack them.
            admitted = 0
            if "system_setting_restart_admissions" in actual:
                columns = list(db.execute(
                    "PRAGMA table_info(system_setting_restart_admissions)"
                ))
                expected = [
                    ("nonce_sha256", "TEXT", 1),
                    ("instance_id", "TEXT", 0),
                    ("settings_revision", "INTEGER", 0),
                    ("admitted_at", "INTEGER", 0),
                ]
                if [
                    (row[1], str(row[2]).upper(), row[5]) for row in columns
                ] != expected or any(
                    row[3] != 1 for row in columns[1:]
                ):
                    raise V10SettingsAuditDenied("invalid restart admission table schema")
                admissions = db.execute(
                    """SELECT nonce_sha256,instance_id,settings_revision,admitted_at
                       FROM system_setting_restart_admissions ORDER BY nonce_sha256"""
                ).fetchall()
                for nonce_digest, instance, admitted_revision, admitted_at in admissions:
                    if (
                        type(nonce_digest) is not str
                        or not re.fullmatch(r"[a-f0-9]{64}", nonce_digest)
                        or type(instance) is not str
                        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", instance)
                        or type(admitted_revision) is not int
                        or not 0 <= admitted_revision <= revision
                        or type(admitted_at) is not int or admitted_at <= 0
                    ):
                        raise V10SettingsAuditDenied("invalid durable restart admission")
                admitted = len(admissions)
        if _hash_file(path) != before:
            raise V10SettingsAuditDenied("settings snapshot drifted during read")
        return {
            "system_settings_present": True,
            "system_settings_revision": revision,
            "system_settings_overrides_verified": len(found),
            "system_settings_audit_events_verified": len(history),
            "system_settings_restart_admissions_verified": admitted,
        }
    except (sqlite3.Error, OSError, ValueError, UnicodeError, TypeError) as exc:
        raise V10SettingsAuditDenied("settings database read-only verification failed") from exc


def audit_file_store_resumability(
    data_root: Path, *, file_db_path: Path | None = None,
    file_root: Path | None = None,
) -> dict:
    """Reject unresolved writes/GC at default OR configured v10 file roots."""
    db_path = file_db_path if file_db_path is not None else data_root / "files.db"
    store_root = file_root if file_root is not None else data_root / "files"
    incoming = store_root / "blobs" / ".incoming"
    if incoming.is_symlink():
        raise V10SettingsAuditDenied("unsafe incoming staging directory")
    if incoming.exists():
        if not incoming.is_dir() or any(incoming.iterdir()):
            raise V10SettingsAuditDenied(
                "staged uploads must be quiescent and cleaned before cutover"
            )
    if db_path.is_symlink():
        raise V10SettingsAuditDenied("File Store metadata symlink")
    if not db_path.exists():
        return {"file_store_uploads_quiescent": True, "file_store_pending_gc": 0}
    try:
        with _db_readonly(db_path) as db:
            tables = {
                row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            for table in ("file_store_reservations", "file_store_pending_gc"):
                if table not in tables:
                    continue
                count = int(db.execute(
                    "SELECT COUNT(*) FROM " + table
                ).fetchone()[0])
                if count:
                    raise V10SettingsAuditDenied(
                        "unfinished v10 File Store upload/GC state"
                    )
        return {"file_store_uploads_quiescent": True, "file_store_pending_gc": 0}
    except (sqlite3.Error, OSError, ValueError, TypeError) as exc:
        raise V10SettingsAuditDenied("File Store quiescence could not be verified") from exc


def audit_v10_settings_stage(data_root: Path) -> dict:
    if not isinstance(data_root, Path) or data_root.is_symlink() or not data_root.is_dir():
        raise V10SettingsAuditDenied("offline staged data directory required")
    if (data_root / "postmaster-system-settings-v10.db").is_symlink():
        raise V10SettingsAuditDenied("unsafe settings origin")
    return {
        **audit_settings_database(data_root),
        **audit_file_store_resumability(data_root),
        "config_safe_for_live_cutover_alone": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline-staged-data", required=True, type=Path)
    parser.add_argument("--acknowledge-frozen-copy", action="store_true")
    args = parser.parse_args(argv)
    try:
        if not args.acknowledge_frozen_copy:
            raise V10SettingsAuditDenied("explicit offline staging confirmation required")
        result = audit_v10_settings_stage(args.offline_staged_data)
        print(json.dumps({"ok": True, **result}, sort_keys=True))
        return 0
    except (V10SettingsAuditDenied, OSError, ValueError, TypeError) as exc:
        print(json.dumps({
            "ok": False, "error_type": type(exc).__name__,
            "message": "v10 settings File Store stage not eligible for cutover",
        }, sort_keys=True))
        return 2


if __name__ == "__main__":
    sys.exit(main())

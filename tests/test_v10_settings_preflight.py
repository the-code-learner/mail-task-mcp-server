from __future__ import annotations

import hashlib
import io
import os
import shutil
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.file_store import FileStore
from v10_settings_preflight import (
    V10SettingsAuditDenied, audit_settings_database,
    audit_file_store_resumability, audit_v10_settings_stage, main,
)


class V10SettingsPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / "staged-data"
        self.data.mkdir()
        self.snapshot_index = 0

    def _offline_copy(self) -> Path:
        """Mirror v10's WAL-aware snapshot: never audit a live SQLite writer."""
        self.snapshot_index += 1
        frozen = self.root / ("offline-" + str(self.snapshot_index))
        shutil.copytree(
            self.data, frozen,
            ignore=shutil.ignore_patterns("*.db", "*-wal", "*-shm"),
        )
        for path in self.data.rglob("*.db"):
            relative = path.relative_to(self.data)
            target = frozen / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(path)) as original:
                with closing(sqlite3.connect(target)) as snapshot:
                    original.backup(snapshot)
        return frozen

    def _settings(self):
        return SystemSettingsV10(
            str(self.data / "postmaster-system-settings-v10.db"),
            environment={"FILE_STORE_MAX_BYTES": "1048576"},
        )

    def _files(self):
        return FileStore(
            db_path=str(self.data / "files.db"),
            root=str(self.data / "files"),
            max_bytes=2048, max_total_bytes=4096,
        )

    def test_empty_fresh_stage_does_not_create_any_database(self):
        result = audit_v10_settings_stage(self.data)
        self.assertFalse(result["system_settings_present"])
        self.assertEqual(result["system_settings_revision"], 0)
        self.assertTrue(result["file_store_uploads_quiescent"])
        self.assertFalse(result["config_safe_for_live_cutover_alone"])
        self.assertEqual(list(self.data.iterdir()), [])

    def test_real_valid_registered_overrides_audit_and_legacy_files_are_preserved(self):
        settings = self._settings()
        settings.update({
            "FILE_STORE_MAX_BYTES": "52428800",
            "FILE_STORE_MAX_FILES": "2000",
        }, actor="admin", expected_revision=0)
        settings.update(
            {"FILE_STORE_MAX_BYTES": "1048576"},
            actor="admin", expected_revision=1,
        )
        settings.reset(["FILE_STORE_MAX_FILES"], actor="admin", expected_revision=2)
        files = self._files()
        files.save_bytes(owner_id="alice", filename="notes.txt", data=b"legacy")
        for db in self.data.glob("*.db"):
            with sqlite3.connect(db) as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        before = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.data.glob("*.db")
        }
        report = audit_v10_settings_stage(self._offline_copy())
        self.assertEqual(report["system_settings_revision"], 3)
        self.assertEqual(report["system_settings_overrides_verified"], 1)
        self.assertEqual(report["system_settings_audit_events_verified"], 4)
        self.assertTrue(report["file_store_uploads_quiescent"])
        for p in self.data.glob("*.db"):
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), before[p.name])
        self.assertEqual(files.status()["files"], 1)
        self.assertEqual(files.raw_bytes(
            files.list_files(owner_id="alice")[0]["id"]
        )[1], b"legacy")

    def test_sqlite_missing_audit_last_action_or_invalid_value_denied(self):
        settings = self._settings()
        settings.update({"FILE_STORE_MAX_BYTES": "2048"},
                        actor="admin", expected_revision=0)
        path = self.data / "postmaster-system-settings-v10.db"
        with sqlite3.connect(path) as db:
            db.execute("UPDATE system_setting_overrides SET value='bogus'")
        with self.assertRaises(V10SettingsAuditDenied):
            audit_settings_database(self._offline_copy())
        with sqlite3.connect(path) as db:
            db.execute("UPDATE system_setting_overrides SET value='2048'")
            db.execute("DELETE FROM system_setting_audit")
        with self.assertRaises(V10SettingsAuditDenied):
            audit_settings_database(self._offline_copy())

    def test_even_canonical_tampering_fails_revision_value_digest(self):
        settings = self._settings()
        settings.update(
            {"FILE_STORE_MAX_BYTES": "2048"},
            actor="admin", expected_revision=0,
        )
        self.assertEqual(audit_settings_database(self._offline_copy())["system_settings_revision"], 1)
        with sqlite3.connect(self.data / "postmaster-system-settings-v10.db") as db:
            db.execute(
                "UPDATE system_setting_overrides SET value='4096' "
                "WHERE key='FILE_STORE_MAX_BYTES'"
            )
        # Both values are valid and within range; the immutable historical
        # value digest must still refuse this unreviewed mutation.
        with self.assertRaisesRegex(V10SettingsAuditDenied, "digest"):
            audit_settings_database(self._offline_copy())

    def test_unreviewed_protected_secret_and_unknown_plugin_overrides_denied(self):
        settings = self._settings()
        path = self.data / "postmaster-system-settings-v10.db"
        for key in ("MAIL_PASSWORD", "MCP_PORT", "PLUGIN_FAKE_PRIVILEGED"):
            with self.subTest(key=key):
                with sqlite3.connect(path) as db:
                    db.execute(
                        "INSERT OR REPLACE INTO system_setting_overrides(key,value,updated_at) "
                        "VALUES (?,?,?)", (key, "1234", "test"),
                    )
                with self.assertRaises(V10SettingsAuditDenied):
                    audit_settings_database(self._offline_copy())
                with sqlite3.connect(path) as db:
                    db.execute("DELETE FROM system_setting_overrides WHERE key=?", (key,))

    def test_incomplete_upload_or_pending_gc_prevents_cutover(self):
        files = self._files()
        with sqlite3.connect(files.db_path) as db:
            db.execute(
                "INSERT INTO file_store_reservations"
                "(token,file_id,size_bytes,created_epoch,sha256) VALUES (?,?,?,?,?)",
                ("a" * 32, "file-future", 300, 123, ""),
            )
        with self.assertRaises(V10SettingsAuditDenied):
            audit_file_store_resumability(self._offline_copy())
        with sqlite3.connect(files.db_path) as db:
            db.execute("DELETE FROM file_store_reservations")
            db.execute(
                "INSERT INTO file_store_pending_gc(sha256,created_epoch) VALUES (?,?)",
                ("a" * 64, 10),
            )
        with self.assertRaises(V10SettingsAuditDenied):
            audit_file_store_resumability(self._offline_copy())
        with sqlite3.connect(files.db_path) as db:
            db.execute("DELETE FROM file_store_pending_gc")
        files.incoming_root.joinpath("a" * 32).write_bytes(b"partial bytes")
        with self.assertRaises(V10SettingsAuditDenied):
            audit_file_store_resumability(self._offline_copy())
        files.incoming_root.joinpath("a" * 32).unlink()
        self.assertTrue(audit_file_store_resumability(self._offline_copy())["file_store_uploads_quiescent"])

    def test_symlink_stage_database_refused(self):
        real = self.root / "real.db"
        with sqlite3.connect(real) as db:
            db.execute("CREATE TABLE unrelated(a INTEGER)")
        if not hasattr(os, "symlink"):
            self.skipTest("symlink not available")
        (self.data / "postmaster-system-settings-v10.db").symlink_to(real)
        with self.assertRaises(V10SettingsAuditDenied):
            audit_v10_settings_stage(self.data)

    def test_staged_cli_requires_explicit_offline_confirmation(self):
        self.assertEqual(main(["--offline-staged-data", str(self.data)]), 2)
        self.assertEqual(main([
            "--offline-staged-data", str(self.data),
            "--acknowledge-frozen-copy",
        ]), 0)

    def test_old_v9_file_store_without_new_tables_still_passes(self):
        with sqlite3.connect(self.data / "files.db") as db:
            db.execute("CREATE TABLE stored_files(id TEXT PRIMARY KEY, sha256 TEXT)")
        self.assertTrue(audit_v10_settings_stage(self._offline_copy())["file_store_uploads_quiescent"])


if __name__ == "__main__":
    unittest.main()

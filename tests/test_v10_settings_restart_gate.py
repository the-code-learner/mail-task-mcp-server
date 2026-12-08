"""Disposable SQLite restart acceptance. No server, network or process launch."""
from dataclasses import replace
from contextlib import closing
import sys
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from v10_settings_preflight import V10SettingsAuditDenied, audit_settings_database

from postmaster.system_settings_restart_v10 import (
    RestartAdmissionDenied, SystemSettingsRestartGateV10,
)
from postmaster.system_settings_v10 import SystemSettingsV10


class RestartGateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = str(Path(temp.name) / "settings.db")
        self.base = {
            "PATH": "/usr/bin", "MAIL_PASSWORD": "no-log-secret-value",
            "MCP_HOST": "0.0.0.0", "CONTEXT_CHUNK_CHARS": "1200",
        }
        self.registry = SystemSettingsV10(self.path, environment=self.base)
        self.gate = SystemSettingsRestartGateV10(
            registry=self.registry, host_key=b"x" * 32, instance_id="isolated-10"
        )

    def test_allowed_restart_is_secret_free_and_single_use(self):
        self.registry.update(
            {"SCHEDULER_POLL_SECONDS": "21", "FILE_STORE_MAX_FILES": "900"},
            actor="admin", expected_revision=0,
        )
        ticket = self.gate.prepare(self.base)
        self.assertEqual(ticket.restart_keys, ("SCHEDULER_POLL_SECONDS",))
        self.assertNotIn("no-log-secret-value", repr(ticket))
        before, process = dict(self.base), dict(os.environ)
        with self.gate.admit(ticket, self.base, authorized_by_host=True) as child:
            self.assertEqual(child["SCHEDULER_POLL_SECONDS"], "21")
            self.assertNotIn("FILE_STORE_MAX_FILES", child)
            self.assertEqual(child["MAIL_PASSWORD"], before["MAIL_PASSWORD"])
            with self.assertRaises(TypeError):
                child["SCHEDULER_POLL_SECONDS"] = "33"
        self.assertEqual(before, self.base)
        self.assertEqual(process, dict(os.environ))
        with self.assertRaisesRegex(RestartAdmissionDenied, "consumed"):
            with self.gate.admit(ticket, self.base, authorized_by_host=True):
                pass

    def test_approval_and_failed_spawn_roll_back_nonce(self):
        ticket = self.gate.prepare(self.base)
        with self.assertRaisesRegex(RestartAdmissionDenied, "approval"):
            with self.gate.admit(ticket, self.base):
                pass
        with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
            with self.gate.admit(ticket, self.base, authorized_by_host=True):
                raise RuntimeError("synthetic failure")
        with self.gate.admit(ticket, self.base, authorized_by_host=True):
            pass

    def test_revision_and_reset_invalidate_stale_tickets(self):
        ticket = self.gate.prepare(self.base)
        self.registry.update(
            {"SCHEDULER_POLL_SECONDS": 30}, actor="admin", expected_revision=0
        )
        with self.assertRaisesRegex(RestartAdmissionDenied, "stale"):
            with self.gate.admit(ticket, self.base, authorized_by_host=True):
                pass
        ticket2 = self.gate.prepare(self.base)
        with self.gate.admit(ticket2, self.base, authorized_by_host=True) as env:
            self.assertEqual(env["SCHEDULER_POLL_SECONDS"], "30")
        self.registry.reset(["SCHEDULER_POLL_SECONDS"], actor="admin", expected_revision=1)
        ticket3 = self.gate.prepare(self.base)
        self.assertEqual(ticket3.restart_keys, ())
        with self.gate.admit(ticket3, self.base, authorized_by_host=True) as env:
            self.assertNotIn("SCHEDULER_POLL_SECONDS", env)

    def test_base_credentials_tampering_instance_replay_and_ticket_mutation(self):
        ticket = self.gate.prepare(self.base)
        changed = dict(self.base, MAIL_PASSWORD="changed-sensitive-value")
        with self.assertRaises(RestartAdmissionDenied) as err:
            with self.gate.admit(ticket, changed, authorized_by_host=True):
                pass
        self.assertNotIn("changed-sensitive-value", str(err.exception))
        self.assertNotIn("no-log-secret-value", str(err.exception))
        with self.assertRaises(RestartAdmissionDenied):
            with self.gate.admit(
                replace(ticket, restart_keys=("POSTMASTER_REPO",)),
                self.base, authorized_by_host=True,
            ):
                pass
        other = SystemSettingsRestartGateV10(
            registry=self.registry, host_key=b"x" * 32, instance_id="different-10"
        )
        with self.assertRaises(RestartAdmissionDenied):
            with other.admit(ticket, self.base, authorized_by_host=True):
                pass

    def test_expiry_rejected(self):
        ticket = self.gate.prepare(self.base, ttl_seconds=5)
        with patch("postmaster.system_settings_restart_v10.time.time", return_value=time.time() + 10):
            with self.assertRaisesRegex(RestartAdmissionDenied, "expired"):
                with self.gate.admit(ticket, self.base, authorized_by_host=True):
                    pass

    def test_protected_unknown_and_plugin_persisted_overrides_rejected(self):
        for key in ("MAIL_PASSWORD", "MCP_HOST", "UNREVIEWED_UNKNOWN", "PLUGIN_FAKE"):
            with self.subTest(key=key):
                with sqlite3.connect(self.path) as db:
                    db.execute(
                        "INSERT OR REPLACE INTO system_setting_overrides "
                        "(key,value,updated_at) VALUES (?,?,?)", (key, "secret", "now")
                    )
                with self.assertRaises(RestartAdmissionDenied):
                    self.gate.prepare(self.base)
                with sqlite3.connect(self.path) as db:
                    db.execute("DELETE FROM system_setting_overrides WHERE key=?", (key,))

    def test_tampered_override_or_truncated_audit_fails(self):
        self.registry.update(
            {"SCHEDULER_POLL_SECONDS": "20"}, actor="admin", expected_revision=0
        )
        with sqlite3.connect(self.path) as db:
            db.execute(
                "UPDATE system_setting_overrides SET value='21' "
                "WHERE key='SCHEDULER_POLL_SECONDS'"
            )
        with self.assertRaisesRegex(RestartAdmissionDenied, "audit"):
            self.gate.prepare(self.base)
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM system_setting_audit")
        with self.assertRaises(RestartAdmissionDenied):
            self.gate.prepare(self.base)

    def test_cross_setting_invalid_combinations(self):
        self.registry.update(
            {"CONTEXT_CHUNK_OVERLAP": 1500}, actor="admin", expected_revision=0
        )
        with self.assertRaisesRegex(RestartAdmissionDenied, "overlap"):
            self.gate.prepare(self.base)
        self.registry.reset(["CONTEXT_CHUNK_OVERLAP"], actor="admin", expected_revision=1)
        self.registry.update(
            {"CONTEXT_SCOPE_WEIGHT": 0.4}, actor="admin", expected_revision=2
        )
        with self.assertRaisesRegex(RestartAdmissionDenied, "weights"):
            self.gate.prepare(self.base)
        self.registry.reset(["CONTEXT_SCOPE_WEIGHT"], actor="admin", expected_revision=3)
        self.registry.update(
            {"MAX_ATTACHMENT_BYTES": 30_000_000}, actor="admin", expected_revision=4
        )
        with self.assertRaisesRegex(RestartAdmissionDenied, "attachment"):
            self.gate.prepare(self.base)

    def test_invalid_host_environment_not_echoed(self):
        for bad in ({"SECRET": "abc\x00bad"}, {"INVALID=ENV": "value"}, {"SECRET": 3}):
            with self.subTest(bad=tuple(bad)):
                with self.assertRaises(RestartAdmissionDenied) as err:
                    self.gate.prepare(bad)
                self.assertNotIn("abc", str(err.exception))

    def test_sqlite_writer_fence_serializes_spawn_with_changes(self):
        ticket = self.gate.prepare(self.base)
        entered, finished = threading.Event(), threading.Event()
        errors = []

        def writer():
            entered.set()
            try:
                self.registry.update(
                    {"SCHEDULER_POLL_SECONDS": "25"},
                    actor="admin", expected_revision=0,
                )
            except Exception as exc:
                errors.append(exc)
            finally:
                finished.set()

        with self.gate.admit(ticket, self.base, authorized_by_host=True):
            worker = threading.Thread(target=writer, daemon=True)
            worker.start()
            self.assertTrue(entered.wait(2))
            self.assertFalse(finished.wait(0.10))
        worker.join(timeout=5)
        self.assertTrue(finished.is_set())
        self.assertFalse(errors)
        self.assertEqual(self.registry.revision(), 1)


    def _frozen_admission_copy(self):
        target = Path(self.path).parent / "frozen"
        target.mkdir(exist_ok=True)
        copy = target / "settings.db"
        with closing(sqlite3.connect(self.path)) as src:
            with closing(sqlite3.connect(copy)) as dst:
                src.backup(dst)
        return target, copy

    def test_offline_migration_verifies_original_restart_admissions(self):
        self.registry.update(
            {"SCHEDULER_POLL_SECONDS": "26"}, actor="admin", expected_revision=0
        )
        ticket = self.gate.prepare(self.base)
        with self.gate.admit(ticket, self.base, authorized_by_host=True):
            pass
        frozen, db_path = self._frozen_admission_copy()
        verified = audit_settings_database(frozen, settings_db_path=db_path)
        self.assertEqual(verified["system_settings_restart_admissions_verified"], 1)
        self.assertEqual(verified["system_settings_revision"], 1)
        with sqlite3.connect(db_path) as db:
            db.execute("UPDATE system_setting_restart_admissions SET settings_revision=99")
        with self.assertRaises(V10SettingsAuditDenied):
            audit_settings_database(frozen, settings_db_path=db_path)

    def test_offline_migration_rejects_bad_nonce_and_downgraded_schema(self):
        ticket = self.gate.prepare(self.base)
        with self.gate.admit(ticket, self.base, authorized_by_host=True):
            pass
        frozen, db_path = self._frozen_admission_copy()
        with sqlite3.connect(db_path) as db:
            db.execute(
                "UPDATE system_setting_restart_admissions SET nonce_sha256='bad'"
            )
        with self.assertRaises(V10SettingsAuditDenied):
            audit_settings_database(frozen, settings_db_path=db_path)
        with sqlite3.connect(db_path) as db:
            db.execute("DROP TABLE system_setting_restart_admissions")
            db.execute(
                "CREATE TABLE system_setting_restart_admissions ("
                "nonce_sha256 TEXT, instance_id TEXT NOT NULL,"
                "settings_revision INTEGER NOT NULL, admitted_at INTEGER NOT NULL)"
            )
        with self.assertRaises(V10SettingsAuditDenied):
            audit_settings_database(frozen, settings_db_path=db_path)


if __name__ == "__main__":
    unittest.main()

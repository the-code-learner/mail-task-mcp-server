"""v10 custom env state paths: catch unbacked mounts and safe code archive remap."""
from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import json
import sqlite3
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_migration_safety import create_offline_backup
from v10_state_transition import V10StageDenied,stage_verified_upgrade,CODE_ARCHIVE
from v10_external_config_audit import compare_legacy_environment
from v10_state_path_audit import (
    is_state_setting,expected_migrated_setting,audit_upgrade_state_paths,
    audit_fresh_state_paths,
)


class CustomLegacyStatePathAudit(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"data"
        self.code=self.root/"code"
        self.data.mkdir()
        (self.data/"custom").mkdir()
        with sqlite3.connect(self.data/"custom"/"unknown-state.db") as db:
            db.execute("CREATE TABLE verified_history (id INTEGER PRIMARY KEY, note TEXT)")
            db.execute("INSERT INTO verified_history(note) VALUES ('preserved')")
        self.code.mkdir()
        (self.code/"state").mkdir()
        (self.code/"state"/"secrets.key").write_bytes(b"private archived code secret")
        self.backup=self.root/"backup"
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.pinned=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        self.stage=self.root/"staged"
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pinned,
        )
        self.old={
            "TZ":b"Europe/Rome",
            "CONTEXT_DB_PATH":b"/data/custom/unknown-state.db",
            "MAIL_ACCOUNTS_KEY_PATH":b"/opt/postmaster/state/secrets.key",
        }
        self.candidate=dict(self.old)
        self.candidate["MAIL_ACCOUNTS_KEY_PATH"]=(
            "/data/"+CODE_ARCHIVE+"/state/secrets.key"
        ).encode()

    def test_declared_paths_and_complete_remap_verified(self):
        self.assertTrue(is_state_setting("CONTEXT_DB_PATH"))
        self.assertTrue(is_state_setting("MAIL_ACCOUNTS_KEY_PATH"))
        self.assertFalse(is_state_setting("POSTMASTER_RUNTIME_CONTROL_PATH"))
        report=audit_upgrade_state_paths(
            self.old,self.candidate,self.backup,self.stage,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["paths_verified"],2)
        self.assertEqual(report["legacy_code_paths_remapped"],1)
        self.assertEqual(report["absent_paths"],0)
        self.assertFalse(report["live_cutover_authorized"])
        self.assertEqual(
            expected_migrated_setting(
                "MAIL_ACCOUNTS_KEY_PATH",self.old["MAIL_ACCOUNTS_KEY_PATH"],
            ),self.candidate["MAIL_ACCOUNTS_KEY_PATH"],
        )
        self.assertTrue(compare_legacy_environment(
            self.old,self.candidate,
        )["original_stack_config_values_match"])

    def test_path_outside_both_legacy_volumes_denied(self):
        for path in (b"/host/private/passwords.key",b"/opt/venv/secret.db",
                     b"relative/project.db",b"/data/../outside.db",
                     b"/data//another.db",b"/data/dir\\evil.db"):
            old=dict(self.old)
            proposed=dict(self.candidate)
            old["CONTEXT_DB_PATH"]=path
            proposed["CONTEXT_DB_PATH"]=path
            with self.subTest(path=path),self.assertRaises(V10StageDenied):
                audit_upgrade_state_paths(old,proposed,self.backup,self.stage)

    def test_wrong_code_archive_remapping_denied(self):
        proposed=dict(self.candidate)
        proposed["MAIL_ACCOUNTS_KEY_PATH"]=b"/opt/postmaster/state/secrets.key"
        with self.assertRaises(V10StageDenied):
            audit_upgrade_state_paths(self.old,proposed,self.backup,self.stage)

    def test_missing_staged_configured_file_denied(self):
        (self.stage/"data"/"custom"/"unknown-state.db").unlink()
        with self.assertRaises(V10StageDenied):
            audit_upgrade_state_paths(
                self.old,self.candidate,self.backup,self.stage,
            )

    def test_new_install_requires_v10_data_root_paths_only(self):
        self.assertTrue(audit_fresh_state_paths({
            "CONTEXT_DB_PATH":b"/data/new/knowledge.db",
            "FILE_STORE_ROOT":b"/data/files",
        })["ok"])
        for path in (b"/opt/postmaster/state/memories.db",
                     b"/private/data.db",b"relative.db"):
            with self.subTest(path=path),self.assertRaises(V10StageDenied):
                audit_fresh_state_paths({"CONTEXT_DB_PATH":path})

    def test_unknown_new_configured_state_path_outside_data_denied(self):
        proposal=dict(self.candidate)
        proposal["PLUGIN_CACHE_DB_PATH"]=b"/run/secrets/plugin.db"
        with self.assertRaises(V10StageDenied):
            audit_upgrade_state_paths(self.old,proposal,self.backup,self.stage)


if __name__=="__main__":
    unittest.main()

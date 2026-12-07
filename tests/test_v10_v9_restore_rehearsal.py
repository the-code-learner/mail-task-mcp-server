"""v10 preserved-state rollback rehearsal: fully isolated original v9 restore."""
from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_migration_safety import create_offline_backup
from v10_v9_restore_rehearsal import (
    V10RollbackRehearsalDenied,verify_v9_restore_rehearsal,
    rehearse_v9_restore,main,
)


class RollbackOriginalStatePreserved(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"v9-data"
        self.code=self.root/"v9-code"
        self.data.mkdir()
        self.code.mkdir()
        (self.data/"files").mkdir()
        (self.data/"files"/"opaque-blob").write_bytes(b"private account bytes \x00\xff")
        (self.data/"accounts.key").write_bytes(b"opaque original encrypted key")
        (self.data/"accounts.key").chmod(0o600)
        (self.data/"empty-project").mkdir(mode=0o700)
        releases=self.code/"releases"/"v9.8.12-beta.3"
        releases.mkdir(parents=True)
        (releases/"VERSION").write_text("v9.8.12-beta.3")
        (self.code/"current").symlink_to(
            "releases/v9.8.12-beta.3",target_is_directory=True,
        )
        (self.code/".postmaster-runtime-control.json").write_text(json.dumps({
            "selector":"latest","release_channel":"stable_beta",
        }))
        with sqlite3.connect(self.data/"scheduler.db") as db:
            db.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, payload BLOB)")
            db.execute("INSERT INTO jobs VALUES (?,?)",(
                "pending-mail",b"\x00queued SMTP",
            ))
        (self.data/"scheduler.db").chmod(0o600)
        self.backup=self.root/"original-snapshot"
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.sha=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        self.restored=self.root/"rehearsed-v9"

    def test_full_two_volume_rollback_restores_jobs_files_keys_and_symlinks(self):
        result=rehearse_v9_restore(
            self.backup,self.restored,expected_manifest_sha256=self.sha,
            protected=(self.data,self.code),
        )
        self.assertTrue(result["original_v9_data_and_code_roots_restored"])
        self.assertFalse(result["live_rollback_authorized"])
        self.assertEqual(result["offline_recovery_sqlite_databases_verified"],1)
        self.assertEqual((self.restored/"data"/"files"/"opaque-blob").read_bytes(),
                         (self.data/"files"/"opaque-blob").read_bytes())
        self.assertEqual((self.restored/"data"/"accounts.key").read_bytes(),
                         (self.data/"accounts.key").read_bytes())
        self.assertEqual(
            (self.restored/"data"/"accounts.key").stat().st_mode&0o777,0o600,
        )
        self.assertEqual(
            (self.restored/"data"/"scheduler.db").stat().st_mode&0o777,0o600,
        )
        self.assertTrue((self.restored/"data"/"empty-project").is_dir())
        self.assertEqual(
            (self.restored/"code"/"current"/"VERSION").read_text(),
            "v9.8.12-beta.3",
        )
        with sqlite3.connect(self.restored/"data"/"scheduler.db") as db:
            self.assertEqual(db.execute("SELECT id,payload FROM jobs").fetchone(),
                             ("pending-mail",b"\x00queued SMTP"))
        self.assertTrue(verify_v9_restore_rehearsal(
            self.backup,self.restored,
            expected_manifest_sha256=self.sha,
        )["ok"])

    def test_rollback_copy_rejects_writable_original_or_existing_destination(self):
        for target in (
            self.data,
            self.data/"sub-restore",
            self.code/"sub-restore",
            self.backup/"sub-restore",
        ):
            with self.subTest(target=target),self.assertRaises(
                V10RollbackRehearsalDenied
            ):
                rehearse_v9_restore(
                    self.backup,target,expected_manifest_sha256=self.sha,
                    protected=(self.data,self.code),
                )
        self.restored.mkdir()
        with self.assertRaises(V10RollbackRehearsalDenied):
            rehearse_v9_restore(
                self.backup,self.restored,
                expected_manifest_sha256=self.sha,
            )

    def test_offline_restored_file_tampering_is_denied(self):
        rehearse_v9_restore(
            self.backup,self.restored,expected_manifest_sha256=self.sha,
        )
        (self.restored/"data"/"files"/"opaque-blob").write_bytes(b"missing")
        with self.assertRaises(V10RollbackRehearsalDenied):
            verify_v9_restore_rehearsal(
                self.backup,self.restored,
                expected_manifest_sha256=self.sha,
            )

    def test_rehearsal_rejects_sqlite_mode_drift_and_missing_code_scope(self):
        rehearse_v9_restore(
            self.backup,self.restored,expected_manifest_sha256=self.sha,
        )
        (self.restored/"data"/"scheduler.db").chmod(0o644)
        with self.assertRaises(V10RollbackRehearsalDenied):
            verify_v9_restore_rehearsal(
                self.backup,self.restored,expected_manifest_sha256=self.sha,
            )
        (self.restored/"data"/"scheduler.db").chmod(0o600)
        import shutil
        shutil.rmtree(self.restored/"code")
        with self.assertRaises(V10RollbackRehearsalDenied):
            verify_v9_restore_rehearsal(
                self.backup,self.restored,expected_manifest_sha256=self.sha,
            )

    def test_rehearsal_exposes_no_account_or_file_identity(self):
        output=StringIO()
        with redirect_stdout(output):
            code=main([
                "--rehearse-restore",str(self.restored),
                "--backup",str(self.backup),
                "--expected-manifest-sha256",self.sha,
                "--protect-root",str(self.data),
                "--protect-root",str(self.code),
            ])
        self.assertEqual(code,0)
        printed=output.getvalue()
        self.assertNotIn(str(self.root),printed)
        self.assertNotIn("private account bytes",printed)
        self.assertNotIn("pending-mail",printed)
        self.assertIn('"live_rollback_authorized": false',printed)


if __name__=="__main__":
    unittest.main()

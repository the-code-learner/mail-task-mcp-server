"""Read-only actual Fernet + Stored File + SQLite + nonroot UID pre-cutover test."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
from io import StringIO
from pathlib import Path
import json
import os
import sqlite3
import sys
import tempfile
import unittest

from cryptography.fernet import Fernet

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade, prepare_fresh
from v10_cutover_audit import (
    V10DataAuditDenied, audit_upgrade, audit_fresh, audit_encrypted_accounts,
    audit_stored_files, audit_runtime_identity, semantic_sqlite_digest, main,
)


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "nonroot hosted Linux runtime UID test")
class CompleteVolumePreflight(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"old-data"
        self.code=self.root/"old-code"
        self.data.mkdir(mode=0o700)
        self.code.mkdir(mode=0o700)
        key=Fernet.generate_key()
        (self.data/"mail-accounts.key").write_bytes(key)
        (self.data/"mail-accounts.key").chmod(0o600)
        self.mail_password="fixture-must-never-be-printed"
        with sqlite3.connect(self.data/"mail-accounts.db") as db:
            db.execute("""CREATE TABLE mail_accounts (
                id TEXT PRIMARY KEY, imap_password_enc TEXT NOT NULL,
                smtp_password_enc TEXT NOT NULL
            )""")
            db.execute(
                "INSERT INTO mail_accounts VALUES (?,?,?)",
                ("account-1",Fernet(key).encrypt(self.mail_password.encode()).decode(),
                 Fernet(key).encrypt(b"smtp fixture").decode()),
            )
        (self.data/"files"/"blobs").mkdir(parents=True)
        blob=b"test stored file may contain private content"
        digest=hashlib.sha256(blob).hexdigest()
        file=self.data/"files"/"blobs"/digest[:2]/digest[2:]
        file.parent.mkdir()
        file.write_bytes(blob)
        with sqlite3.connect(self.data/"files.db") as db:
            db.execute("""CREATE TABLE stored_files (
                id TEXT PRIMARY KEY, sha256 TEXT, size_bytes INTEGER
            )""")
            db.execute("INSERT INTO stored_files VALUES (?,?,?)",("file-one",digest,len(blob)))
        with sqlite3.connect(self.data/"scheduler.db") as db:
            db.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, state TEXT)")
            db.execute("INSERT INTO tasks VALUES ('waiting','pending')")
            # The positive combined-upgrade fixture must represent a
            # scheduler with the known safe job registry, even if it has
            # zero autonomous email jobs. A 'tasks-only' legacy schema is
            # still preserved, but now correctly REQUIRES an adapter and
            # must fail the full readiness gate (tested separately).
            db.execute(
                "CREATE TABLE jobs ("
                "id TEXT PRIMARY KEY,action_type TEXT,status TEXT,"
                "approval_mode TEXT,schedule_type TEXT,next_run_utc TEXT,"
                "payload_json TEXT)"
            )
            db.execute(
                "CREATE TABLE job_history (id INTEGER PRIMARY KEY,"
                "job_id TEXT,event_type TEXT)"
            )
        (self.code/".postmaster-runtime-control.json").write_text(
            json.dumps({"release_channel":"stable_beta","selector":"latest"}),
        )
        self.backup=self.root/"backup"
        create_offline_backup({"data":self.data,"code":self.code},self.backup,
                              stopped_confirmed=True)
        self.pinned=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        self.stage=self.root/"staging"
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pinned,
            protected=(self.data,self.code),
        )

    def test_application_content_fernet_blob_and_sqlite_are_intact(self):
        result=audit_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pinned,
            runtime_uid=os.getuid(),
        )
        self.assertTrue(result["sqlite_full_content_matches"])
        self.assertEqual(result["sqlite_databases"],3)
        self.assertEqual(result["encrypted_account_tokens_verified"],2)
        self.assertEqual(result["stored_files_verified"],1)
        self.assertTrue(result["nonroot_runtime_posix_owner_access_verified"])
        self.assertTrue(result["requires_external_stack_environment_reconciliation"])
        self.assertFalse(result["authorized_for_live_cutover"])
        self.assertNotIn(self.mail_password,json.dumps(result))

    def test_wrong_fernet_key_rejected_even_with_intact_sqlite(self):
        data=self.stage/"data"
        wrong=Fernet.generate_key()
        (data/"mail-accounts.key").write_bytes(wrong)
        with self.assertRaises(V10DataAuditDenied):
            audit_encrypted_accounts(data)

    def test_blob_missing_or_altered_fails_before_deployment(self):
        data=self.stage/"data"
        blob=next((data/"files"/"blobs").glob("*/*"))
        blob.write_bytes(b"evil")
        with self.assertRaises(V10DataAuditDenied):
            audit_stored_files(data)

    def test_sqlite_logical_digest_does_not_ignore_row_mutation(self):
        source=self.backup/"data"/"scheduler.db"
        stage_db=self.stage/"data"/"scheduler.db"
        self.assertEqual(semantic_sqlite_digest(source),semantic_sqlite_digest(stage_db))
        with sqlite3.connect(stage_db) as conn:
            conn.execute("UPDATE tasks SET state='cancelled' WHERE id='waiting'")
        self.assertNotEqual(semantic_sqlite_digest(source),semantic_sqlite_digest(stage_db))

    def test_wrong_target_oci_uid_denied_without_chown(self):
        with self.assertRaises(V10DataAuditDenied):
            audit_runtime_identity(self.stage/"data",runtime_uid=os.getuid()+20000)
        with self.assertRaises(V10DataAuditDenied):
            audit_runtime_identity(self.stage/"data",runtime_uid=0)

    def test_cli_never_prints_filenames_keys_or_password(self):
        output=StringIO()
        with redirect_stdout(output):
            rc=main([
                "--audit-upgrade",str(self.stage),"--backup",str(self.backup),
                "--expected-manifest-sha256",self.pinned,
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,0)
        self.assertNotIn(self.mail_password,output.getvalue())
        self.assertNotIn("mail-accounts",output.getvalue())
        self.assertNotIn(str(self.root),output.getvalue())

    def test_new_install_requires_no_legacy_keys_and_denies_unsafe_uid(self):
        fresh=self.root/"fresh"
        prepare_fresh(fresh,protected=(self.data,self.code))
        result=audit_fresh(fresh,runtime_uid=os.getuid())
        self.assertTrue(result["ok"])
        self.assertEqual(result["install_mode"],"fresh")
        self.assertFalse(result["authorized_for_live_cutover"])
        with self.assertRaises(V10DataAuditDenied):
            audit_fresh(fresh,runtime_uid=os.getuid()+10001)


if __name__=="__main__":
    unittest.main()

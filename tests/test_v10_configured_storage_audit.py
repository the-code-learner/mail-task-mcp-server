"""Actual custom Postmaster encrypted mail keys and Stored File blob regression."""
from __future__ import annotations

from cryptography.fernet import Fernet
import hashlib
import os
import shutil
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_configured_storage_audit import (
    audit_configured_application_stores, _mail_account_tokens,
    _stored_file_references, _analytics_key, LEGACY_DEFAULTS,
    load_exact_original_tracking_hmac_key,
)
from v10_cutover_audit import V10DataAuditDenied
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade
from postmaster.system_settings_v10 import SystemSettingsV10


class RealCustomStorePreservation(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"data"
        self.code=self.root/"code"
        self.data.mkdir()
        self.code.mkdir()
        account=self.data/"credentials"/"mailbox.sqlite3"
        account.parent.mkdir()
        key=Fernet.generate_key()
        (account.parent/"user-mail.key").write_bytes(key)
        (account.parent/"user-mail.key").chmod(0o600)
        with sqlite3.connect(account) as db:
            db.execute("""CREATE TABLE mail_accounts (
                id TEXT PRIMARY KEY, imap_password_enc TEXT NOT NULL,
                smtp_password_enc TEXT NOT NULL
            )""")
            db.execute(
                "INSERT INTO mail_accounts VALUES(?,?,?)",
                ("id-A",Fernet(key).encrypt(b"private IMAP password").decode(),
                 Fernet(key).encrypt(b"private SMTP password").decode()),
            )
        store=self.data/"user-uploads"
        store.mkdir()
        blob=b"customer original bytes plus special chars \x00\xff"
        digest=hashlib.sha256(blob).hexdigest()
        stored=store/"blobs"/digest[:2]/digest[2:]
        stored.parent.mkdir(parents=True)
        stored.write_bytes(blob)
        files_db=self.data/"custom-state"/"documents.sqlite"
        files_db.parent.mkdir()
        with sqlite3.connect(files_db) as db:
            db.execute("""CREATE TABLE stored_files (
                id TEXT PRIMARY KEY, owner_id TEXT, project_id TEXT,
                sha256 TEXT, size_bytes INTEGER
            )""")
            db.execute(
                "INSERT INTO stored_files VALUES(?,?,?,?,?)",
                ("original-file-id","owner-1","project-1",digest,len(blob)),
            )
        analytics_db=self.data/"tracking"/"tracking.sqlite3"
        analytics_db.parent.mkdir()
        with sqlite3.connect(analytics_db) as db:
            db.execute("CREATE TABLE tracking_campaigns (id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO tracking_campaigns VALUES ('keep-id')")
        (analytics_db.parent/"hmac.key").write_bytes(os.urandom(48))
        self.backup=self.root/"backup"
        create_offline_backup({"data":self.data,"code":self.code},
                              self.backup,stopped_confirmed=True)
        self.pin=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        self.stage=self.root/"stage"
        stage_verified_upgrade(self.backup,self.stage,expected_manifest_sha256=self.pin)
        self.old={
            "TZ":b"Europe/Rome",
            "MAIL_ACCOUNTS_DB_PATH":b"/data/credentials/mailbox.sqlite3",
            "MAIL_ACCOUNTS_KEY_PATH":b"/data/credentials/user-mail.key",
            "FILE_STORE_DB_PATH":b"/data/custom-state/documents.sqlite",
            "FILE_STORE_ROOT":b"/data/user-uploads",
            "EMAIL_ANALYTICS_DB_PATH":b"/data/tracking/tracking.sqlite3",
            "EMAIL_ANALYTICS_KEY_PATH":b"/data/tracking/hmac.key",
        }
        self.candidate=dict(self.old)
        self.snapshot_index=0

    def _offline_copy(self):
        """Freeze changes in the staging fixture into a WAL-aware second copy."""
        self.snapshot_index+=1
        newroot=self.root/("offline-configured-"+str(self.snapshot_index))
        original=self.stage/"data"
        shutil.copytree(
            original,newroot,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                "*.db", "*.sqlite", "*.sqlite3", "*-wal", "*-shm",
            ),
        )
        for path in original.rglob("*"):
            if path.suffix not in (".db",".sqlite",".sqlite3") or not path.is_file():
                continue
            relative=path.relative_to(original)
            target=newroot/relative
            target.parent.mkdir(parents=True,exist_ok=True)
            with closing(sqlite3.connect(path)) as source:
                with closing(sqlite3.connect(target)) as target_db:
                    source.backup(target_db)
        return newroot

    def verify(self):
        return audit_configured_application_stores(
            self.old,self.candidate,self._offline_copy(),
        )

    def test_all_custom_stores_are_decodable_and_blobs_match(self):
        r=self.verify()
        self.assertTrue(r["ok"])
        self.assertEqual(r["configured_account_password_tokens_verified"],2)
        self.assertEqual(r["configured_stored_file_references_verified"],1)
        self.assertTrue(r["configured_analytics_key_verified"])
        self.assertFalse(r["live_cutover_authorized"])

    def test_custom_v10_settings_db_path_is_verified_from_private_config(self):
        custom=self.stage/"data"/"operator-settings"/"registry.db"
        settings=SystemSettingsV10(
            str(custom),environment={"FILE_STORE_MAX_BYTES":"1048576"},
        )
        settings.update({
            "FILE_STORE_MAX_BYTES":"52428800",
        },actor="host-admin",expected_revision=0)
        self.candidate["POSTMASTER_SETTINGS_DB_PATH"]=(
            b"/data/operator-settings/registry.db"
        )
        result=self.verify()
        self.assertTrue(result["configured_system_settings_present"])
        self.assertEqual(result["configured_system_settings_revision"],1)
        with sqlite3.connect(custom) as db:
            db.execute(
                "UPDATE system_setting_overrides SET value='1048576'"
            )
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_custom_settings_path_cannot_skip_default_registry(self):
        settings=SystemSettingsV10(
            str(self.stage/"data"/"postmaster-system-settings-v10.db"),
        )
        settings.update({
            "FILE_STORE_MAX_BYTES":"2048",
        },actor="host-admin",expected_revision=0)
        self.candidate["POSTMASTER_SETTINGS_DB_PATH"]=(
            b"/data/not-present/settings.db"
        )
        with self.assertRaises(V10DataAuditDenied):
            self.verify()
        self.candidate["POSTMASTER_SETTINGS_DB_PATH"]=(
            b"/tmp/outside-the-staged-volume.db"
        )
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_custom_file_store_inflight_reservation_rejects_migration(self):
        path=self.stage/"data"/"custom-state"/"documents.sqlite"
        with sqlite3.connect(path) as db:
            db.execute(
                "CREATE TABLE file_store_reservations"
                "(token TEXT PRIMARY KEY, size_bytes INTEGER)"
            )
            db.execute("INSERT INTO file_store_reservations VALUES ('old',32)")
        with self.assertRaises(V10DataAuditDenied):
            self.verify()
        with sqlite3.connect(path) as db:
            db.execute("DELETE FROM file_store_reservations")
            db.execute(
                "CREATE TABLE file_store_pending_gc(sha256 TEXT PRIMARY KEY)"
            )
            db.execute("INSERT INTO file_store_pending_gc VALUES ('unresolved')")
        with self.assertRaises(V10DataAuditDenied):
            self.verify()
        with sqlite3.connect(path) as db:
            db.execute("DELETE FROM file_store_pending_gc")
        staged=self.stage/"data"/"user-uploads"/"blobs"/".incoming"
        staged.mkdir()
        (staged/"partial-upload").write_bytes(b"unfinished private file")
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_real_v9_underscore_defaults_work_with_key_path_only_override(self):
        # The real v9 MailAccountStore defaults to mail_accounts.db, NOT
        # mail-accounts.db. An override of only the KEY must not hide rows.
        staged=self.stage/"data"
        original=Fernet.generate_key()
        (staged/"alternate-original.key").write_bytes(original)
        with sqlite3.connect(staged/"mail_accounts.db") as db:
            db.execute("CREATE TABLE mail_accounts ("
                       "id TEXT PRIMARY KEY, imap_password_enc TEXT,"
                       "smtp_password_enc TEXT)")
            db.execute("INSERT INTO mail_accounts VALUES (?,?,?)",(
                "account-id",
                Fernet(original).encrypt(b"imap secret").decode(),
                Fernet(original).encrypt(b"smtp secret").decode(),
            ))
        old={"MAIL_ACCOUNTS_KEY_PATH":b"/data/alternate-original.key"}
        result=audit_configured_application_stores(old,dict(old),staged)
        self.assertTrue(result["configured_account_store_present"])
        self.assertEqual(result["configured_account_password_tokens_verified"],2)
        (staged/"alternate-original.key").write_bytes(Fernet.generate_key())
        with self.assertRaises(V10DataAuditDenied):
            audit_configured_application_stores(old,dict(old),staged)

    def test_real_v9_underscore_tracking_default_works_with_key_override(self):
        staged=self.stage/"data"
        with sqlite3.connect(staged/"email_analytics.db") as db:
            db.execute("CREATE TABLE tracking_campaigns (id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO tracking_campaigns VALUES ('original-tracked-id')")
        (staged/"alternate-tracking.key").write_bytes(os.urandom(48))
        old={"EMAIL_ANALYTICS_KEY_PATH":b"/data/alternate-tracking.key"}
        self.assertTrue(audit_configured_application_stores(
            old,dict(old),staged
        )["configured_analytics_key_verified"])
        (staged/"alternate-tracking.key").unlink()
        with self.assertRaises(V10DataAuditDenied):
            audit_configured_application_stores(old,dict(old),staged)

    def test_custom_path_cannot_skip_a_present_original_default_database(self):
        staged=self.stage/"data"
        with sqlite3.connect(staged/"mail_accounts.db") as db:
            db.execute("CREATE TABLE mail_accounts (id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO mail_accounts VALUES ('cannot-disappear')")
        old={"MAIL_ACCOUNTS_DB_PATH":b"/data/none-specified.sqlite"}
        with self.assertRaises(V10DataAuditDenied):
            audit_configured_application_stores(old,dict(old),staged)

    def test_wrong_custom_mail_key_even_with_intact_db_is_denied(self):
        (self.stage/"data"/"credentials"/"user-mail.key").write_bytes(
            Fernet.generate_key()
        )
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_missing_custom_blob_makes_upgrade_fail(self):
        blobs=list((self.stage/"data"/"user-uploads"/"blobs").glob("*/*"))
        self.assertEqual(len(blobs),1)
        blobs[0].unlink()
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_modified_custom_blob_and_metadata_detected(self):
        blob=next((self.stage/"data"/"user-uploads"/"blobs").glob("*/*"))
        blob.write_bytes(b"corrupted")
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_raw_binary_v9_tracking_hmac_key_preserves_whitespace_edges(self):
        path=self.stage/"data"/"tracking"/"hmac.key"
        # Exactly 32 bytes including a valid leading TAB and trailing LF.
        # The previous .strip() could falsely deny it or CHANGE the key.
        original=b"\t"+b"Q"*30+b"\n"
        self.assertEqual(len(original),32)
        path.write_bytes(original)
        self.assertTrue(self.verify()["configured_analytics_key_verified"])
        self.assertEqual(load_exact_original_tracking_hmac_key(path),original)
        self.assertNotEqual(original.strip(),original)
        path.write_bytes(b"Q"*31)
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_missing_custom_analytics_key_is_denied(self):
        (self.stage/"data"/"tracking"/"hmac.key").unlink()
        with self.assertRaises(V10DataAuditDenied):
            self.verify()

    def test_changed_custom_root_cannot_be_substituted(self):
        wrong=dict(self.candidate)
        wrong["FILE_STORE_ROOT"]=b"/data/somewhere-else"
        with self.assertRaises(V10DataAuditDenied):
            audit_configured_application_stores(
                self.old,wrong,self.stage/"data",
            )


if __name__=="__main__":
    unittest.main()

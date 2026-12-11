"""12 real Linux PrivacyProxy and ContactBook source SQLite regressions.

All contacts, encryption keys, secrets and proxy origins are synthetic.
No real user DATA, installed v9, SMTP/IMAP/network or privacy fetches.
"""
from __future__ import annotations

import gc
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.contacts_v984 import ContactBook
from postmaster.email_privacy_v963 import PrivacyProxyStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10PrivacyContactOwnedSQLiteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-privacy-contacts-sqlite-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.contact_db=self.root/"contacts.db"
        self.proxy_db=self.root/"proxy.db"
        self.proxy_key=self.root/"proxy.key"
        self.contacts=ContactBook(str(self.contact_db))
        self.privacy=PrivacyProxyStore(
            db_path=str(self.proxy_db),key_path=str(self.proxy_key),
        )

    def sha(self,path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def db_fds(self,path):
        ino=path.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                meta=fd.stat()
            except FileNotFoundError:
                continue
            count+=(ino.st_dev,ino.st_ino)==(meta.st_dev,meta.st_ino)
        return count

    def assert_closed(self):
        self.assertEqual(self.db_fds(self.contact_db),0)
        self.assertEqual(self.db_fds(self.proxy_db),0)

    def save_contact(self):
        return self.contacts.save(
            email="Synthetic <synthetic@example.test>",
            name="Synthetic",owner_id="project-group",
            project_id="synthetic-project",source_account_id="synthetic-account",
        )

    def configure_privacy(self):
        return self.privacy.configure(
            worker_url="https://synthetic.example.test",
            secret="synthetic-ci-secret-only-012345678901234567890",
            enabled=True,tracking_obfuscation=False,
        )

    def test_schema_initialization_closes_both_sqlite_source_handles(self):
        self.assertTrue(self.proxy_key.is_file())
        self.assert_closed()

    def test_both_owned_sqlite_contexts_close_after_transaction(self):
        for store,fn in (
            (self.contacts,self.contacts._conn),
            (self.privacy,self.privacy._connect),
        ):
            with fn() as conn:
                self.assertIsInstance(conn,OwnedSQLiteConnection)
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        self.assert_closed()

    def test_both_readonly_connections_reject_mutations(self):
        for fn in (self.contacts._conn,self.privacy._connect):
            with fn(read_only=True) as conn:
                self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
                with self.assertRaises(sqlite3.OperationalError):
                    conn.execute("CREATE TABLE forbidden_source_write(x INTEGER)")
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        self.assert_closed()

    def test_absent_original_file_is_never_created_by_read_audit(self):
        for obj,attr,fn in (
            (self.contacts,"db_path","_conn"),
            (self.privacy,"db_path","_connect"),
        ):
            old=obj.db_path
            missing=self.root/("absent-"+type(obj).__name__+".db")
            obj.db_path=str(missing)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    getattr(obj,fn)(read_only=True)
                self.assertFalse(missing.exists())
            finally:
                obj.db_path=old
        self.assert_closed()

    def test_contact_save_never_authorizes_recipient(self):
        response=self.save_contact()
        self.assertFalse(response["recipient_authorized"])
        with patch.object(self.contacts,"_conn",wraps=self.contacts._conn) as opened:
            listing=self.contacts.list(owner_id="project-group")
        self.assertEqual(listing["count"],1)
        self.assertEqual(listing["contacts"][0]["email"],"synthetic@example.test")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assert_closed()

    def test_contact_ignored_status_map_remains_query_only(self):
        self.save_contact()
        self.contacts.set_ignored(email="synthetic@example.test",ignored=True)
        with patch.object(self.contacts,"_conn",wraps=self.contacts._conn) as opened:
            states=self.contacts.status_map()
        self.assertEqual(states["synthetic@example.test"],"ignored")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assert_closed()

    def test_privacy_secret_encrypted_and_status_never_reveals_secret(self):
        status=self.configure_privacy()
        self.assertTrue(status["configured"])
        self.assertTrue(status["enabled"])
        self.assertNotIn("synthetic-ci-secret-only",repr(status))
        self.assertNotIn("synthetic-ci-secret-only",self.proxy_db.read_bytes().decode("latin-1"))
        with patch.object(self.privacy,"_connect",wraps=self.privacy._connect) as opened:
            reread=self.privacy.status()
        self.assertTrue(reread["secret_configured"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assert_closed()

    def test_internal_secret_reader_retains_decrypt_and_query_only(self):
        self.configure_privacy()
        with patch.object(self.privacy,"_connect",wraps=self.privacy._connect) as opened:
            secret=self.privacy._secret()
        self.assertEqual(secret,"synthetic-ci-secret-only-012345678901234567890")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assert_closed()

    def test_decoy_events_remain_private_and_readonly(self):
        self.privacy.record_decoy_event(
            account_id="synthetic",mailbox="INBOX",uid="123",
            url_hash="synthetic-hash",domain="example.test",
            http_status=200,response_bytes=0,
        )
        with patch.object(self.privacy,"_connect",wraps=self.privacy._connect) as opened:
            result=self.privacy.decoy_events(
                account_id="synthetic",mailbox="INBOX",uid="123",
            )
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]["url_hash"],"synthetic-hash")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assert_closed()

    def test_onboarding_state_read_does_not_mutate_original(self):
        self.privacy.set_onboarding("privacy_proxy_offer","dismissed")
        with patch.object(self.privacy,"_connect",wraps=self.privacy._connect) as opened:
            result=self.privacy.onboarding(account_count=1)
        self.assertTrue(result["privacy_proxy_offer_dismissed"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assert_closed()

    def test_metadata_audits_preserve_main_sha_with_other_real_wal_writer(self):
        self.save_contact()
        self.configure_privacy()
        for db,reader in (
            (self.contact_db,lambda:(
                self.contacts.list(),self.contacts.status_map(),
            )),
            (self.proxy_db,lambda:(
                self.privacy.status(),self.privacy._secret(),
                self.privacy.decoy_events(
                    account_id="synthetic",mailbox="INBOX",uid="123",
                ),self.privacy.onboarding(account_count=0),
            )),
        ):
            writer=sqlite3.connect(db,timeout=5)
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
                writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
                writer.commit()
                self.assertTrue(db.with_name(db.name+"-wal").is_file())
                baseline=self.sha(db)
                for _ in range(6):
                    reader()
                self.assertEqual(self.sha(db),baseline)
                self.assertTrue(db.with_name(db.name+"-wal").is_file())
            finally:
                writer.close()
        self.assert_closed()

    def test_no_deferred_sqlite_checkpoint_after_gc_source_pin(self):
        self.save_contact()
        self.configure_privacy()
        self.contacts.list()
        self.privacy.status()
        self.assert_closed()
        before=(self.sha(self.contact_db),self.sha(self.proxy_db))
        sidecars=tuple(
            (self.root/name).exists()
            for name in (
                "contacts.db-wal","contacts.db-shm",
                "proxy.db-wal","proxy.db-shm",
            )
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(
            (self.sha(self.contact_db),self.sha(self.proxy_db)),before,
        )
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in (
                "contacts.db-wal","contacts.db-shm",
                "proxy.db-wal","proxy.db-shm",
            )
        ))
        self.assert_closed()


if __name__=="__main__":
    unittest.main()

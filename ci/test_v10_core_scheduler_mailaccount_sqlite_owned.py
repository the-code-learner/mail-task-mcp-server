"""16 mandatory real SQLite scheduler + encrypted-mail-account lifecycle tests.

Never touches operator v9 data/keys, host service supervisors, SMTP,
IMAP or network. A temporary synthetic Fernet key is generated only
within the read-only, networkless OCI /tmp scratch volume.
"""
from __future__ import annotations

import gc
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.account_store import MailAccountStore
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10SchedulerMailAccountSQLiteOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-scheduler-mail-account-owned-sqlite-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.sched_db=self.root/"scheduler.db"
        self.account_db=self.root/"mail_accounts.db"
        self.key=self.root/"mail_accounts.key"
        self.scheduler=SchedulerEngine(SchedulerSettings(
            db_path=str(self.sched_db),
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
            allow_automatic_email_jobs=False,
        ))
        # Explicit environment scrub: never import any real account
        # credential or installed legacy v9 configuration into fixture.
        with patch.dict(os.environ,{},clear=True):
            self.accounts=MailAccountStore(
                db_path=str(self.account_db),key_path=str(self.key),
            )

    def sha(self,path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def db_fds(self,path):
        target=path.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                info=fd.stat()
            except FileNotFoundError:
                continue
            count+=(info.st_dev,info.st_ino)==(target.st_dev,target.st_ino)
        return count

    def save_synthetic_account(self):
        return self.accounts.save_account(
            account_id="synthetic",label="Synthetic",
            email_address="synthetic@example.test",
            imap_host="imap.example.test",imap_port=993,
            imap_security="ssl",imap_username="synthetic@example.test",
            imap_password="synthetic-test-secret-only",
            smtp_host="smtp.example.test",smtp_port=465,
            smtp_security="ssl",smtp_username="synthetic@example.test",
            smtp_password="synthetic-test-secret-only",
            sent_mailbox="Sent",draft_mailbox="Drafts",
            inbox_mailbox="INBOX",junk_mailbox="Junk",
            enabled=True,make_default=True,
        )

    def test_scheduler_init_source_closed(self):
        self.assertTrue(self.sched_db.is_file())
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_account_init_source_closed_and_synthetic_key_only(self):
        self.assertTrue(self.key.is_file())
        self.assertEqual(self.db_fds(self.account_db),0)
        self.assertEqual(self.accounts.list_accounts(),[])

    def test_two_stores_share_owned_sqlite_context_type(self):
        with self.scheduler._connect() as scheduler:
            self.assertIsInstance(scheduler,OwnedSQLiteConnection)
        with self.accounts._connect() as accounts:
            self.assertIsInstance(accounts,OwnedSQLiteConnection)
        self.assertEqual(self.db_fds(self.sched_db),0)
        self.assertEqual(self.db_fds(self.account_db),0)

    def test_scheduler_read_only_denies_sql_and_closes(self):
        with self.scheduler._connect(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("INSERT INTO owners VALUES('hostile','x','now')")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_account_read_only_denies_sql_and_closes(self):
        with self.accounts._connect(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE forbidden_source_write(x INTEGER)")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(self.account_db),0)

    def test_scheduler_owner_persistence_after_wal_transaction(self):
        self.assertTrue(self.scheduler.create_owner("synthetic-owner","Synthetic")["ok"])
        self.assertIn("synthetic-owner",{
            row["id"] for row in self.scheduler.list_owners()
        })
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_scheduler_status_is_query_only(self):
        with patch.object(self.scheduler,"_connect",wraps=self.scheduler._connect) as opened:
            status=self.scheduler.status()
        self.assertTrue(status["registry_only"])
        self.assertFalse(status["worker_alive"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_scheduler_job_history_and_due_lists_query_only(self):
        with patch.object(self.scheduler,"_connect",wraps=self.scheduler._connect) as opened:
            self.assertEqual(self.scheduler.list_due_jobs(),[])
            self.assertEqual(self.scheduler.list_jobs(),[])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_account_save_encrypted_and_read_reopens_without_leaks(self):
        self.save_synthetic_account()
        public=self.accounts.get_account("synthetic")
        self.assertNotIn("imap_password",public)
        self.assertNotIn("smtp_password",public)
        self.assertNotIn("imap_password_enc",public)
        self.assertNotIn("smtp_password_enc",public)
        self.assertEqual(self.db_fds(self.account_db),0)
        with patch.dict(os.environ,{},clear=True):
            reread=MailAccountStore(
                db_path=str(self.account_db),key_path=str(self.key),
            )
        self.assertEqual(reread.resolve_id(),"synthetic")
        self.assertEqual(reread.get_account("synthetic")["email_address"],"synthetic@example.test")
        self.assertEqual(self.db_fds(self.account_db),0)

    def test_account_listing_and_lookup_never_write_or_expose_secrets(self):
        self.save_synthetic_account()
        with patch.object(self.accounts,"_connect",wraps=self.accounts._connect) as opened:
            rows=self.accounts.list_accounts()
            self.assertEqual(self.accounts.resolve_id(),"synthetic")
            profile=self.accounts.get_account("synthetic")
        self.assertEqual(len(rows),1)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        for value in (rows,profile):
            self.assertNotIn("synthetic-test-secret-only",repr(value))
            self.assertNotIn("smtp_password_enc",repr(value))
        self.assertEqual(self.db_fds(self.account_db),0)

    def test_scheduler_rollback_closes_without_partial_owner(self):
        with self.assertRaisesRegex(RuntimeError,"synthetic abort"):
            with self.scheduler._connect() as conn:
                conn.execute(
                    "INSERT INTO owners(id,display_name,created_at)"
                    " VALUES('synthetic-rolled-back','abort','now')"
                )
                raise RuntimeError("synthetic abort")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertNotIn("synthetic-rolled-back",{
            row["id"] for row in self.scheduler.list_owners()
        })
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_account_rollback_closes_without_partial_row(self):
        with self.assertRaisesRegex(RuntimeError,"synthetic abort"):
            with self.accounts._connect() as conn:
                conn.execute(
                    "INSERT INTO mail_accounts_meta(key,value)"
                    " VALUES('synthetic-aborted','yes')"
                )
                raise RuntimeError("synthetic abort")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        with self.accounts._connect(read_only=True) as conn2:
            self.assertIsNone(conn2.execute(
                "SELECT 1 FROM mail_accounts_meta WHERE key='synthetic-aborted'"
            ).fetchone())
        self.assertEqual(self.db_fds(self.account_db),0)

    def test_scheduler_readers_do_not_checkpoint_other_unfinished_wal(self):
        writer=sqlite3.connect(self.sched_db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"scheduler.db-wal").is_file())
            baseline=self.sha(self.sched_db)
            for _ in range(5):
                self.scheduler.status()
                self.scheduler.list_owners()
                self.scheduler.list_projects()
                self.scheduler.list_execution_profiles()
                self.scheduler.list_due_jobs()
                self.scheduler.list_jobs()
            self.assertEqual(self.sha(self.sched_db),baseline)
            self.assertTrue((self.root/"scheduler.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(self.sched_db),0)

    def test_account_readers_do_not_checkpoint_other_unfinished_wal(self):
        self.save_synthetic_account()
        writer=sqlite3.connect(self.account_db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            baseline=self.sha(self.account_db)
            for _ in range(5):
                self.accounts.list_accounts()
                self.accounts.resolve_id()
                self.accounts.get_account("synthetic")
                self.accounts.amp_status("synthetic")
            self.assertEqual(self.sha(self.account_db),baseline)
            self.assertTrue((self.root/"mail_accounts.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(self.account_db),0)

    def test_no_deferred_sqlite_checkpoint_on_gc_after_source_freeze(self):
        self.scheduler.create_owner("synthetic-owner","Synthetic")
        self.save_synthetic_account()
        self.scheduler.status()
        self.accounts.get_account("synthetic")
        self.assertEqual(self.db_fds(self.sched_db),0)
        self.assertEqual(self.db_fds(self.account_db),0)
        before=(self.sha(self.sched_db),self.sha(self.account_db))
        sidecars=tuple(
            (self.root/name).exists()
            for name in (
                "scheduler.db-wal","scheduler.db-shm",
                "mail_accounts.db-wal","mail_accounts.db-shm",
            )
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(
            (self.sha(self.sched_db),self.sha(self.account_db)),before
        )
        self.assertEqual(tuple(
            (self.root/name).exists()
            for name in (
                "scheduler.db-wal","scheduler.db-shm",
                "mail_accounts.db-wal","mail_accounts.db-shm",
            )
        ),sidecars)

    def test_start_registry_never_launches_smtp_or_scheduled_mail(self):
        self.assertIsNone(self.scheduler.start())
        self.assertIsNone(self.scheduler._thread)
        self.assertEqual(self.db_fds(self.sched_db),0)


if __name__=="__main__":
    unittest.main()

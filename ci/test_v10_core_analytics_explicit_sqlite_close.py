"""15 real Linux analytics SQLite owned-close, source WAL and tracking tests.

Only synthetic private test databases. There are no SMTP calls,
real recipients, persisted credentials, installed v9 data or activation.
"""
from __future__ import annotations

import gc
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from postmaster.delivery_reliability import ReliabilityStore
from postmaster.email_analytics import EmailAnalyticsStore,AnalyticsError
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10OriginalAnalyticsOwnedSqliteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-core-analytics-source-sqlite-",
        )
        self.addCleanup(self.temp.cleanup)
        original_url=os.environ.get("PUBLIC_EMAIL_BASE_URL")
        os.environ["PUBLIC_EMAIL_BASE_URL"]="https://synthetic.example.test"
        def restore_url():
            if original_url is None:
                os.environ.pop("PUBLIC_EMAIL_BASE_URL",None)
            else:
                os.environ["PUBLIC_EMAIL_BASE_URL"]=original_url
        self.addCleanup(restore_url)
        self.root=Path(self.temp.name)
        self.db=self.root/"analytics.db"
        self.key=self.root/"analytics.key"
        self.analytics=EmailAnalyticsStore(
            db_path=str(self.db),key_path=str(self.key),
        )

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        identity=self.db.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                meta=fd.stat()
            except FileNotFoundError:
                continue
            if (meta.st_dev,meta.st_ino)==(identity.st_dev,identity.st_ino):
                count+=1
        return count

    def campaign(self):
        return self.analytics.create_campaign(
            account_id="synthetic-account",
            sender="synthetic-sender@example.test",
            subject="synthetic-only",
            track_opens=False,amp_used=False,
        )

    def delivery(self):
        c=self.campaign()
        return self.analytics.create_delivery(
            campaign_id=c["id"],account_id="synthetic-account",
            recipient="synthetic-recipient@example.test",
            recipient_role="to",
        )

    def test_constructor_schema_handle_is_closed(self):
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.db_fds(),0)

    def test_reliability_and_analytics_share_owned_connection_type(self):
        with self.analytics._connect() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
        with ReliabilityStore(str(self.db))._connect() as conn2:
            self.assertIsInstance(conn2,OwnedSQLiteConnection)
        self.assertEqual(self.db_fds(),0)

    def test_explicit_writer_close_after_commit(self):
        with self.analytics._connect() as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0],"wal")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_exception_rolls_back_and_closes(self):
        with self.assertRaisesRegex(RuntimeError,"synthetic abort"):
            with self.analytics._connect() as conn:
                conn.execute(
                    "INSERT INTO tracking_campaigns"
                    "(id,account_id,sender,subject,created_at,track_opens,amp_used)"
                    " VALUES('synthetic-abort','a','a','x','now',0,0)"
                )
                raise RuntimeError("synthetic abort")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)
        with self.analytics._connect(read_only=True) as db:
            row=db.execute(
                "SELECT 1 FROM tracking_campaigns WHERE id='synthetic-abort'"
            ).fetchone()
        self.assertIsNone(row)

    def test_early_return_closes_owned_connection(self):
        def work():
            with self.analytics._connect() as conn:
                return conn,conn.execute("SELECT 1").fetchone()[0]
        handle,value=work()
        self.assertEqual(value,1)
        with self.assertRaises(sqlite3.ProgrammingError):
            handle.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_readonly_connection_rejects_mutation_and_closes(self):
        with self.analytics._connect(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE forbidden_source_write(x INTEGER)")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_readonly_on_missing_db_denied_without_creating_file(self):
        previous=self.analytics.db_path
        missing=self.root/"not-yet-created.db"
        self.analytics.db_path=str(missing)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.analytics._connect(read_only=True)
            self.assertFalse(missing.exists())
        finally:
            self.analytics.db_path=previous

    def test_create_campaign_and_early_existing_campaign_return_closes(self):
        created=self.campaign()
        self.assertTrue(created["id"])
        same=self.analytics.create_campaign(
            account_id="synthetic-account",
            sender="synthetic-sender@example.test",
            subject="synthetic-only",track_opens=False,amp_used=False,
            campaign_id=created["id"],
        )
        self.assertEqual(same["id"],created["id"])
        self.assertEqual(self.db_fds(),0)

    def test_tracking_delivery_mark_sent_readonly_result_preserved(self):
        delivery=self.delivery()
        result=self.analytics.mark_sent(delivery["id"],"<synthetic@invalid.test>")
        self.assertEqual(result["id"],delivery["id"])
        self.assertEqual(result["message_id"],"<synthetic@invalid.test>")
        self.assertEqual(self.db_fds(),0)

    def test_open_event_never_requires_real_network_or_smtp(self):
        delivery=self.delivery()
        result=self.analytics.record_open(
            delivery["tracking_token"],user_agent="synthetic",
            client_ip="127.0.0.1",
        )
        self.assertIsInstance(result,dict)
        self.assertEqual(self.db_fds(),0)
        self.assertGreaterEqual(len(self.analytics.list_open_events()),1)

    def test_readonly_listing_masks_tracking_bearer_tokens(self):
        item=self.delivery()
        rows=self.analytics.list_deliveries(limit=50)
        self.assertEqual(len(rows),1)
        self.assertNotIn("tracking_token",rows[0])
        self.assertNotIn("amp_token",rows[0])
        self.assertNotIn(item["tracking_token"],repr(rows))
        self.assertEqual(self.db_fds(),0)

    def test_readonly_paths_do_not_checkpoint_second_writer_open_wal(self):
        campaign=self.campaign()
        item=self.analytics.create_delivery(
            campaign_id=campaign["id"],account_id="synthetic-account",
            recipient="synthetic@example.test",recipient_role="to",
        )
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"analytics.db-wal").is_file())
            baseline=self.sha()
            self.analytics.get_campaign(campaign["id"])
            self.analytics.get_delivery(item["id"])
            self.analytics.get_delivery_by_tracking_token(item["tracking_token"])
            self.analytics.get_delivery_by_amp_token(item["amp_token"])
            self.analytics.list_campaigns()
            self.analytics.list_deliveries()
            self.analytics.list_open_events()
            self.analytics.status()
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"analytics.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_original_source_stable_after_analytics_writes_and_gc(self):
        item=self.delivery()
        self.analytics.mark_sent(item["id"],"<synthetic@example.test>")
        self.assertEqual(self.db_fds(),0)
        before=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in ("analytics.db-wal","analytics.db-shm")
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),before)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in ("analytics.db-wal","analytics.db-shm")
        ))

    def test_shared_sqlite_analytics_reliability_persists_suppression(self):
        self.campaign()
        reliability=ReliabilityStore(str(self.db))
        row=reliability.suppress(
            "synthetic.suppressed@example.test",reason="manual",
        )
        self.assertTrue(row["active"])
        self.assertEqual(self.analytics.status()["ok"],True)
        reread=ReliabilityStore(str(self.db))
        self.assertTrue(
            reread.get_suppression("synthetic.suppressed@example.test")["active"]
        )
        self.assertEqual(self.db_fds(),0)

    def test_no_stale_reader_after_repeated_tracking_reads(self):
        item=self.delivery()
        for _ in range(15):
            self.analytics.get_delivery(item["id"])
            self.analytics.get_delivery_by_tracking_token(item["tracking_token"])
            self.analytics.status()
            self.assertEqual(self.db_fds(),0)


if __name__=="__main__":
    unittest.main()

"""14 mandatory actual Linux MailboxCache SQLite WAL lifecycle regressions.

All messages, account IDs, mailboxes and remote resources are synthetic
offline fixtures. Never uses IMAP/SMTP, real v9 DATA, or provider URLs.
"""
from __future__ import annotations

import gc
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.mailbox_cache_v963 import MailboxCacheStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10MailboxCacheSQLiteOwnerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-mailbox-cache-wal-owned-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"mailbox_cache.db"
        self.store=MailboxCacheStore(db_path=str(self.db))

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        stat=self.db.stat()
        opened=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                info=fd.stat()
            except FileNotFoundError:
                continue
            opened+=(info.st_dev,info.st_ino)==(stat.st_dev,stat.st_ino)
        return opened

    def seed_header(self,uid="123",account="synthetic",mailbox="INBOX",flags=None):
        self.store.upsert_header(
            account_id=account,mailbox=mailbox,uid=str(uid),
            uidvalidity=1,
            row={
                "message_id":f"<synthetic-{uid}@example.test>",
                "subject":"Synthetic offline message",
                "from":"Synthetic <synthetic@example.test>",
                "to":"Local <local@example.test>",
            },
            flags=flags or [],size_bytes=128,
            header_bytes=b"Subject: Synthetic offline message\r\n\r\n",
        )

    def test_constructor_retires_schema_sqlite_fd(self):
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.db_fds(),0)

    def test_shared_sqlite_owned_context_closes_after_commit(self):
        with self.store._connect() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
            self.assertGreater(self.db_fds(),0)
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_readonly_cache_view_rejects_mutation(self):
        with self.store._connect(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE forbidden_source_write(value INTEGER)")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_missing_original_cache_readonly_does_not_create_database(self):
        before=self.store.db_path
        missing=self.root/"absent-v9-mailbox-cache.db"
        self.store.db_path=str(missing)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.store._connect(read_only=True)
            self.assertFalse(missing.exists())
        finally:
            self.store.db_path=before

    def test_rollback_closes_without_partial_mailbox(self):
        with self.assertRaisesRegex(RuntimeError,"abort synthetic"):
            with self.store._connect() as conn:
                conn.execute(
                    "INSERT INTO mailbox_cache_mailboxes"
                    "(account_id,name,role) VALUES('synthetic','Transient','other')"
                )
                raise RuntimeError("abort synthetic")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.store.list_mailboxes("synthetic"),[])
        self.assertEqual(self.db_fds(),0)

    def test_replace_mailboxes_preserves_sorting_and_uses_query_only_reader(self):
        self.store.replace_mailboxes(
            "synthetic",
            [{"name":"Sent","role":"sent"},{"name":"INBOX","role":"received"}],
            synced_at="2026-01-01T00:00:00+00:00",
        )
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            rows=self.store.list_mailboxes("synthetic")
        self.assertEqual([x["name"] for x in rows],["INBOX","Sent"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_reset_mailbox_state_query_only_and_keeps_uidvalidity(self):
        self.store.reset_mailbox("synthetic","INBOX",100)
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            state=self.store.state("synthetic","INBOX")
        self.assertEqual(state["uidvalidity"],100)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_cached_uids_readonly_after_real_header_write(self):
        self.seed_header("123")
        self.seed_header("124")
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            uids=self.store.cached_uids("synthetic","INBOX")
        self.assertEqual(uids,{123,124})
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_paginated_unread_filter_does_not_write(self):
        self.seed_header("123")
        self.seed_header("124",flags=[r"\Seen"])
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            result=self.store.query_messages(
                account_id="synthetic",mailbox="INBOX",
                unread_only=True, since_days=-1,
            )
        self.assertEqual(result["total"],1)
        self.assertEqual(result["messages"][0]["uid"],"123")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_cross_account_select_respects_allowed_pairs(self):
        self.seed_header("123",account="synthetic-a")
        self.seed_header("124",account="synthetic-b")
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            result=self.store.query_messages_across_accounts(
                account_mailboxes=[("synthetic-a","INBOX")],since_days=-1,
            )
        self.assertEqual(result["total"],1)
        self.assertEqual(result["messages"][0]["account_id"],"synthetic-a")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_get_message_and_raw_bytes_queries_retire_fd(self):
        self.seed_header()
        with self.store._connect() as writer:
            writer.execute(
                "UPDATE mailbox_cache_messages SET raw_bytes=? "
                "WHERE account_id='synthetic' AND mailbox='INBOX' AND uid='123'",
                (b"Subject: synthetic\r\n\r\nbody",),
            )
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            message=self.store.get_message("synthetic","INBOX","123")
            raw=self.store.raw_message("synthetic","INBOX","123")
        self.assertEqual(message["uid"],"123")
        self.assertEqual(raw,b"Subject: synthetic\r\n\r\nbody")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_remote_resource_cache_lookup_does_not_mutate_source(self):
        with self.store._connect() as writer:
            writer.execute(
                "INSERT INTO mailbox_cache_remote_resources("
                "cache_key,account_id,mailbox,uid,url,url_hash,fetched_at)"
                " VALUES('synthetic-only','synthetic','INBOX','123',"
                "'https://example.test/no-fetch','deadbeef','now')"
            )
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            result=self.store.get_resource("synthetic-only")
        self.assertEqual(result["account_id"],"synthetic")
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_readonly_cache_scan_preserves_main_sha_while_wal_writer_lives(self):
        self.seed_header()
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"mailbox_cache.db-wal").is_file())
            baseline=self.sha()
            for _ in range(5):
                self.store.list_mailboxes("synthetic")
                self.store.state("synthetic","INBOX")
                self.store.cached_uids("synthetic","INBOX")
                self.store.query_messages(
                    account_id="synthetic",mailbox="INBOX",since_days=-1,
                )
                self.store.get_message("synthetic","INBOX","123")
                self.store.raw_message("synthetic","INBOX","123")
                self.store.get_resource("absent")
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"mailbox_cache.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_gc_after_cache_source_pin_cannot_checkpoint_late_owner(self):
        self.seed_header()
        self.store.list_mailboxes("synthetic")
        self.store.query_messages(
            account_id="synthetic",mailbox="INBOX",since_days=-1,
        )
        self.assertEqual(self.db_fds(),0)
        main_before=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in ("mailbox_cache.db-wal","mailbox_cache.db-shm")
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),main_before)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in ("mailbox_cache.db-wal","mailbox_cache.db-shm")
        ))


if __name__=="__main__":
    unittest.main()

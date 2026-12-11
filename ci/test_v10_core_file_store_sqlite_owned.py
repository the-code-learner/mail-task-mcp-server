"""18 mandatory real SQLite and blob FileStore v10 safety regressions.

Disposable Linux scratch DATA only. No installed v9 source, operator
credentials, network, SMTP, Portainer, release activation or external
provider. The physical main database hash is intentionally strict.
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

from postmaster.file_store import FileStore, FileStoreError
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10CoreFileStoreSQLiteOwnerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-core-file-store-wal-owned-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"files.db"
        self.store=FileStore(
            db_path=str(self.db),root=str(self.root/"files"),
            max_bytes=4096,max_total_bytes=16384,
            max_files=24,text_max_chars=1000,
        )

    def save(self, *, name="synthetic.txt", text="synthetic-only-content", tags=None):
        return self.store.save_text(
            owner_id="synthetic-owner",project_id="synthetic-project",
            filename=name,content=text,tags=tags,
        )

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        target=self.db.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                info=fd.stat()
            except FileNotFoundError:
                continue
            count+=(info.st_dev,info.st_ino)==(target.st_dev,target.st_ino)
        return count

    def test_schema_initialization_leaves_no_sqlite_fd(self):
        self.assertTrue(self.db.is_file())
        self.assertTrue((self.root/"files"/"blobs").is_dir())
        self.assertEqual(self.db_fds(),0)

    def test_shared_owned_connection_is_actual_sqlite(self):
        with self.store._conn() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
            self.assertEqual(
                conn.execute("PRAGMA journal_mode").fetchone()[0],"wal",
            )
            self.assertGreater(self.db_fds(),0)
        self.assertEqual(self.db_fds(),0)
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_readonly_connection_denies_metadata_inserts(self):
        with self.store._conn(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE forbidden_source_write(value INTEGER)")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_missing_database_readonly_cannot_create_new_source(self):
        previous=self.store.db_path
        missing=self.root/"absent-v9-source.db"
        self.store.db_path=str(missing)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.store._conn(read_only=True)
            self.assertFalse(missing.exists())
        finally:
            self.store.db_path=previous
        self.assertEqual(self.db_fds(),0)

    def test_successful_write_transaction_closes_before_return(self):
        with self.store._conn() as conn:
            conn.execute(
                "INSERT INTO file_store_pending_gc(sha256,created_epoch)"
                " VALUES('synthetic-gc-only',1)"
            )
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        with self.store._conn(read_only=True) as reader:
            self.assertEqual(reader.execute(
                "SELECT COUNT(*) FROM file_store_pending_gc"
            ).fetchone()[0],1)
        self.assertEqual(self.db_fds(),0)

    def test_exception_rolls_back_and_closes_original_db(self):
        with self.assertRaisesRegex(RuntimeError,"synthetic aborted"):
            with self.store._conn() as conn:
                conn.execute(
                    "INSERT INTO file_store_pending_gc(sha256,created_epoch)"
                    " VALUES('synthetic-aborted',1)"
                )
                raise RuntimeError("synthetic aborted")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        with self.store._conn(read_only=True) as reader:
            self.assertIsNone(reader.execute(
                "SELECT 1 FROM file_store_pending_gc "
                "WHERE sha256='synthetic-aborted'"
            ).fetchone())
        self.assertEqual(self.db_fds(),0)

    def test_early_return_from_reader_closes_connection(self):
        def read():
            with self.store._conn(read_only=True) as conn:
                return conn,conn.execute(
                    "SELECT COUNT(*) FROM stored_files"
                ).fetchone()[0]
        handle,count=read()
        self.assertEqual(count,0)
        with self.assertRaises(sqlite3.ProgrammingError):
            handle.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_get_info_is_query_only(self):
        saved=self.save()
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            info=self.store.get_info(saved["id"])
        self.assertEqual(info["id"],saved["id"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_plain_file_listing_returns_inside_query_only_context(self):
        self.save(tags=["safe"])
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            files=self.store.list_files(
                owner_id="synthetic-owner",project_id="synthetic-project",
            )
        self.assertEqual(len(files),1)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_tag_filtered_early_page_return_closes_cursor_and_fd(self):
        for i in range(8):
            self.save(name=f"synthetic-{i}.txt",tags=["safe"])
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            rows=self.store.list_files(
                owner_id="synthetic-owner",tag="safe",limit=2,
            )
        self.assertEqual(len(rows),2)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_file_status_is_query_only_and_preserves_quotas(self):
        saved=self.save(text="1234")
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            status=self.store.status()
        self.assertEqual(status["files"],1)
        self.assertEqual(status["logical_bytes"],4)
        self.assertEqual(status["unique_blobs"],1)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_recover_pending_gc_inventory_is_read_only(self):
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            self.store._recover_pending_gc()
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_readonly_lists_preserve_raw_sha_while_second_wal_writer_lives(self):
        saved=self.save(tags=["synthetic"])
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"files.db-wal").is_file())
            baseline=self.sha()
            for _ in range(6):
                self.store.get_info(saved["id"])
                self.store.list_files(owner_id="synthetic-owner")
                self.store.list_files(owner_id="synthetic-owner",tag="synthetic")
                self.store.status()
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"files.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_no_deferred_last_wal_checkpoint_after_gc_source_pin(self):
        saved=self.save()
        self.assertEqual(self.store.get_info(saved["id"])["id"],saved["id"])
        self.assertEqual(self.db_fds(),0)
        original=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in ("files.db-wal","files.db-shm")
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),original)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in ("files.db-wal","files.db-shm")
        ))
        self.assertEqual(self.db_fds(),0)

    def test_two_identical_blobs_remain_single_durable_digest(self):
        first=self.save(name="first.txt",text="same")
        second=self.save(name="second.txt",text="same")
        self.assertEqual(first["sha256"],second["sha256"])
        self.assertEqual(self.store.status()["unique_blobs"],1)
        self.assertEqual(self.store.get_info(first["id"])["sha256"],first["sha256"])
        self.assertEqual(self.db_fds(),0)

    def test_delete_one_deduplicated_reference_keeps_blob(self):
        first=self.save(name="first.txt",text="same")
        second=self.save(name="second.txt",text="same")
        result=self.store.delete(first["id"])
        self.assertFalse(result["blob_deleted"])
        self.assertEqual(self.store.read_text(second["id"])["text"],"same")
        self.assertEqual(self.db_fds(),0)

    def test_last_reference_delete_commits_pending_gc_and_reclaims_blob(self):
        saved=self.save()
        result=self.store.delete(saved["id"])
        self.assertTrue(result["blob_deleted"])
        self.assertEqual(self.store.status()["files"],0)
        with self.store._conn(read_only=True) as reader:
            self.assertEqual(
                reader.execute(
                    "SELECT COUNT(*) FROM file_store_pending_gc"
                ).fetchone()[0],0,
            )
        self.assertEqual(self.db_fds(),0)

    def test_failed_delete_precondition_does_not_change_source_or_blob(self):
        saved=self.save()
        baseline=self.sha()
        with self.assertRaises(FileStoreError):
            self.store.delete(
                saved["id"],expected_sha256="0"*64,
            )
        self.assertEqual(self.sha(),baseline)
        self.assertEqual(self.store.get_info(saved["id"])["id"],saved["id"])
        self.assertEqual(self.store.read_text(saved["id"])["text"],"synthetic-only-content")
        self.assertEqual(self.db_fds(),0)


if __name__=="__main__":
    unittest.main()

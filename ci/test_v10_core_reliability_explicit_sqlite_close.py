"""Nine real SQLite ReliabilityStore transaction+close lifecycle regressions.

Critical v10 original-source migration condition: every Core-owned
analytics.db WAL handle must CLOSE before DATA is pinned immutable,
not merely commit and become collectible at an arbitrary later time.
Only synthetic temporary sqlite databases, no v9 operator source.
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


class OriginalCoreReliabilityOwnedSqliteHandleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-reliability-sqlite-explicit-close-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"analytics.db"
        self.store=ReliabilityStore(db_path=str(self.db))

    def open_original_source_file_handles(self):
        info=self.db.stat()
        result=[]
        for path in Path("/proc/self/fd").iterdir():
            try:
                meta=path.stat()
            except FileNotFoundError:
                continue
            if (info.st_dev,info.st_ino)==(meta.st_dev,meta.st_ino):
                result.append(path.name)
        return result

    def raw(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def test_constructor_retires_original_schema_sqlite_fd(self):
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_connection_stays_usable_inside_owned_transaction(self):
        with self.store._connect() as conn:
            self.assertIsInstance(conn,sqlite3.Connection)
            self.assertIsNotNone(
                conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
            )
            self.assertTrue(self.open_original_source_file_handles())
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_successful_transaction_closes_actual_original_connection(self):
        with self.store._connect() as conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode").fetchone()[0],"wal"
            )
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_early_return_from_context_closes_connection(self):
        observed=[]
        def run():
            with self.store._connect() as conn:
                observed.append(conn)
                return conn.execute("SELECT 1").fetchone()[0]
        self.assertEqual(run(),1)
        with self.assertRaises(sqlite3.ProgrammingError):
            observed[0].execute("SELECT 1")
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_exception_rolls_back_and_closes(self):
        with self.store._connect() as conn:
            conn.execute("CREATE TABLE synthetic_rollback (id INTEGER)")
        observed=[]
        with self.assertRaisesRegex(RuntimeError,"abort synthetic commit"):
            with self.store._connect() as conn:
                observed.append(conn)
                conn.execute("INSERT INTO synthetic_rollback VALUES(1)")
                raise RuntimeError("abort synthetic commit")
        with self.assertRaises(sqlite3.ProgrammingError):
            observed[0].execute("SELECT 1")
        with self.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM synthetic_rollback").fetchone()[0],0
            )
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_suppress_and_reopen_still_preserves_original_rows(self):
        result=self.store.suppress(
            "synthetic.suppressed@example.test",reason="manual",source="test",
        )
        self.assertTrue(result["ok"])
        self.assertEqual(self.open_original_source_file_handles(),[])
        another=ReliabilityStore(db_path=str(self.db))
        row=another.get_suppression("synthetic.suppressed@example.test")
        self.assertIsNotNone(row)
        self.assertTrue(row["active"])
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_multiple_read_methods_retire_read_handles(self):
        self.store.list_suppressions(active_only=True)
        self.assertEqual(self.open_original_source_file_handles(),[])
        self.store.operation_sent("synthetic-unseen")
        self.assertEqual(self.open_original_source_file_handles(),[])
        self.store.list_attempts(limit=3)
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_no_deferred_last_connection_checkpoint_after_gc(self):
        self.store.suppress("synthetic.row@example.test",reason="manual")
        self.store.get_suppression("synthetic.row@example.test")
        self.assertEqual(self.open_original_source_file_handles(),[])
        before=self.raw()
        wal=self.root/"analytics.db-wal"
        shm=self.root/"analytics.db-shm"
        before_sidecars=(wal.exists(),shm.exists())
        for _ in range(3):
            gc.collect()
        self.assertEqual(self.raw(),before)
        self.assertEqual((wal.exists(),shm.exists()),before_sidecars)
        self.assertEqual(self.open_original_source_file_handles(),[])

    def test_many_original_reliability_store_writes_leave_no_open_fd(self):
        for i in range(20):
            self.store.suppress(
                f"synthetic-{i}@example.test",
                reason="manual",source="synthetic-migration",
            )
            self.assertEqual(self.open_original_source_file_handles(),[])
        self.assertEqual(
            len(self.store.list_suppressions(active_only=True,limit=50)),20
        )
        self.assertEqual(self.open_original_source_file_handles(),[])


if __name__=="__main__":
    unittest.main()

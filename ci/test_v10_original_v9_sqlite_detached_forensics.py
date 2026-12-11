"""Independent detached SQLite forensic probe tests. No live v9 data."""
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from v10_original_v9_sqlite_prequiescence_forensics import (
    OriginalSqliteForensicsDenied,
    original_sqlite_witness_delta,
    synthetic_original_sqlite_witness,
)


class DetachedOriginalSqliteForensicsTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-sqlite-forensics-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"analytics.db"
        connection=sqlite3.connect(self.db)
        connection.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, detail TEXT)")
        connection.execute("INSERT INTO sample VALUES (1,'synthetic-only')")
        connection.commit()
        connection.close()

    def witness(self):
        return synthetic_original_sqlite_witness(self.root)

    def test_detached_snapshot_repeatable(self):
        a,b=self.witness(),self.witness()
        self.assertEqual(a["analytics_logical_sha256"],b["analytics_logical_sha256"])
        self.assertEqual(a["physical"]["analytics.db"]["sha256"],
                         b["physical"]["analytics.db"]["sha256"])

    def test_source_has_no_unexpected_sqlite_sidecar(self):
        result=self.witness()
        self.assertFalse(result["physical"]["analytics.db-wal"]["present"])
        self.assertFalse(result["physical"]["analytics.db-shm"]["present"])

    def test_sql_logical_change_detected(self):
        before=self.witness()
        with sqlite3.connect(self.db) as database:
            database.execute("UPDATE sample SET detail='modified' WHERE id=1")
        delta=original_sqlite_witness_delta(before,self.witness())
        self.assertFalse(delta["analytics_logically_equal"])
        self.assertNotEqual(delta["analytics_before_raw_sha256"],
                            delta["analytics_after_raw_sha256"])

    def test_metadata_only_drift_not_mislabeled_as_logical_change(self):
        before=self.witness()
        old=self.db.stat()
        os.utime(self.db,ns=(old.st_atime_ns,old.st_mtime_ns+2_000_000_000))
        delta=original_sqlite_witness_delta(before,self.witness())
        self.assertTrue(delta["analytics_logically_equal"])
        self.assertEqual(delta["changed_files"],["analytics.db"])
        self.assertEqual(delta["analytics_before_raw_sha256"],
                         delta["analytics_after_raw_sha256"])
        self.assertFalse(delta["analytics_shm_raw_changed"])
        self.assertIsNone(delta["analytics_wal_before_raw_sha256"])
        self.assertIsNone(delta["analytics_wal_after_raw_sha256"])

    def test_symlink_db_rejected_not_followed(self):
        original=self.root/"renamed-original"
        os.replace(self.db,original)
        self.db.symlink_to(original)
        with self.assertRaises(OriginalSqliteForensicsDenied):
            self.witness()

    def test_hardlinked_db_rejected(self):
        os.link(self.db,self.root/"alias.db")
        with self.assertRaises(OriginalSqliteForensicsDenied):
            self.witness()

    def test_only_detached_copy_is_opened_by_sqlite(self):
        real_connect=sqlite3.connect
        calls=[]
        def checked(database_path,*args,**kwargs):
            calls.append(database_path)
            self.assertNotIn(str(self.root),str(database_path))
            return real_connect(database_path,*args,**kwargs)
        with mock.patch(
            "v10_original_v9_sqlite_prequiescence_forensics.sqlite3.connect",
            side_effect=checked,
        ):
            self.witness()
        self.assertEqual(len(calls),1)
        self.assertIn("v10-original-sqlite-detached-",str(calls[0]))


if __name__=="__main__":
    unittest.main()

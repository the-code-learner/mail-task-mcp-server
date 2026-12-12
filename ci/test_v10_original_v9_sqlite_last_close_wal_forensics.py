"""SQLite WAL final-close raw drift: real minimal #405 forensic regression.

No original user data, credentials, background workers, SMTP or TLS.
Actual SQLite uncheckpointed WAL pages are written only into a fresh
temporary analytics.db in a disposable test directory. Before/after SQL
semantic digests use private copies, never SQLite against a frozen
original. This reproduces a possible raw-page-drift mechanism without
claiming it caused the prior TLS+fork regression.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from v10_original_v9_inotify_source_guard import (
    OriginalSourceInotifyWatch,OriginalSourceWatchDenied,
)
from v10_original_v9_sqlite_prequiescence_forensics import (
    synthetic_original_sqlite_witness,original_sqlite_witness_delta,
)


class OriginalV9SqliteLastCloseWalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-original-last-close-wal-",
        )
        self.addCleanup(self.temp.cleanup)
        self.data=Path(self.temp.name)/"data"
        self.data.mkdir()
        self.source=self.data/"analytics.db"
        self.connection=sqlite3.connect(self.source,timeout=2,
                                        isolation_level=None)
        self.addCleanup(self._close)
        journal=self.connection.execute("PRAGMA journal_mode=WAL").fetchone()
        self.assertEqual(journal,("wal",))
        self.connection.execute("PRAGMA wal_autocheckpoint=0")
        self.connection.execute(
            "CREATE TABLE synthetic_mail_events("
            "event_id INTEGER PRIMARY KEY, message TEXT NOT NULL)"
        )
        self.connection.execute(
            "INSERT INTO synthetic_mail_events VALUES(1,'synthetic-only')"
        )
        self.assertTrue((self.data/"analytics.db-wal").is_file())
        self.assertTrue((self.data/"analytics.db-shm").is_file())
        self.before=synthetic_original_sqlite_witness(self.data)

    def _close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection=None

    def snapshot(self):
        return synthetic_original_sqlite_witness(self.data)

    def sha(self):
        return hashlib.sha256(self.source.read_bytes()).hexdigest()

    def test_uncheckpointed_source_db_is_logically_consistent_in_detached_snapshot(self):
        self.assertTrue(self.before["physical"]["analytics.db-wal"]["present"])
        self.assertTrue(self.before["physical"]["analytics.db-shm"]["present"])
        self.assertEqual(len(self.before["analytics_logical_sha256"]),64)
        self.assertEqual(self.before["physical"]["analytics.db"]["sha256"],self.sha())

    def test_last_connection_close_changes_raw_db_without_changing_sql_rows(self):
        self._close()
        after=self.snapshot()
        delta=original_sqlite_witness_delta(self.before,after)
        self.assertNotEqual(
            delta["analytics_before_raw_sha256"],
            delta["analytics_after_raw_sha256"],
            "SQLite WAL last-close checkpoint should change physical main-db pages",
        )
        self.assertTrue(delta["analytics_logically_equal"])
        self.assertFalse(delta["analytics_wal_after"])
        self.assertFalse(delta["analytics_shm_after"])
        self.assertEqual(after["physical"]["analytics.db"]["sha256"],self.sha())

    def test_actual_inotify_watch_denies_checkpoint_on_last_connection_close(self):
        with OriginalSourceInotifyWatch((self.data,)) as watcher:
            watcher.assert_quiet()
            self._close()
            with self.assertRaises(OriginalSourceWatchDenied):
                watcher.assert_quiet()
        delta=original_sqlite_witness_delta(self.before,self.snapshot())
        self.assertTrue(delta["analytics_logically_equal"])
        self.assertNotEqual(
            delta["analytics_before_raw_sha256"],
            delta["analytics_after_raw_sha256"],
        )

    def test_separate_exec_without_original_path_and_close_fds_keeps_wal(self):
        with OriginalSourceInotifyWatch((self.data,)) as watcher:
            first=self.snapshot()
            child=subprocess.run(
                [sys.executable,"-c",
                 "import os; assert os.getpid()>0; print('isolated')"],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,timeout=5,text=True,
                close_fds=True,env={"PATH":"/usr/bin:/bin"},
            )
            self.assertEqual(child.returncode,0)
            watcher.assert_quiet()
            second=self.snapshot()
            watcher.assert_quiet()
            self.assertEqual(
                first["physical"]["analytics.db"]["sha256"],
                second["physical"]["analytics.db"]["sha256"],
            )
            self.assertEqual(
                first["analytics_logical_sha256"],
                second["analytics_logical_sha256"],
            )
            self.assertTrue(second["physical"]["analytics.db-wal"]["present"])

    def test_original_connection_still_open_during_two_detached_hashes(self):
        first=self.snapshot()
        second=self.snapshot()
        self.assertEqual(
            first["physical"]["analytics.db"]["sha256"],
            second["physical"]["analytics.db"]["sha256"],
        )
        self.assertEqual(
            first["analytics_logical_sha256"],
            second["analytics_logical_sha256"],
        )
        self.assertIsNotNone(self.connection)

    def test_final_wal_checkpoint_keeps_all_original_synthetic_rows(self):
        self._close()
        detached=self.snapshot()
        self.assertEqual(
            self.before["analytics_logical_sha256"],
            detached["analytics_logical_sha256"],
        )
        # The source connection is closed and source file is now stable:
        # only a fresh private tempfile copy may be queried for data.
        with tempfile.TemporaryDirectory(
            prefix="v10-last-close-rows-check-",
        ) as directory:
            copy=Path(directory)/"analytics.db"
            copy.write_bytes(self.source.read_bytes())
            with sqlite3.connect(f"file:{copy}?mode=ro",uri=True) as db:
                rows=db.execute(
                    "SELECT event_id,message FROM synthetic_mail_events"
                ).fetchall()
            self.assertEqual(rows,[(1,"synthetic-only")])


if __name__=="__main__":
    unittest.main()

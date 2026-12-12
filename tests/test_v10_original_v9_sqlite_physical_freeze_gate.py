"""16 zero-skip actual Linux O_NOFOLLOW v9 SQL physical freeze probes.

No fixture from a live operator or production database. The source
module must not open even a read-only sqlite3 connection, because
SQLite can checkpoint its WAL as a reader closes. Only original
owned regular file descriptors are inspected.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import sqlite3
import tempfile
import unittest

from v10_original_v9_sqlite_physical_freeze_gate import (
    OriginalV9SQLitePhysicalFreezeDenied,
    OriginalV9SQLitePhysicalFreezeGateV10,
)


class OriginalV9SQLitePhysicalFreezeTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot original Linux v9 physical freeze mandatory")
        tmp=tempfile.TemporaryDirectory(prefix="v10-original-v9-sqlite-freeze-")
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        os.chmod(self.root,0o700)
        self.analytics=self.root/"analytics.db"
        self.scheduler=self.root/"scheduler.db"
        with sqlite3.connect(str(self.analytics)) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE analytics (id INTEGER PRIMARY KEY,score INTEGER)")
            db.execute("INSERT INTO analytics VALUES (1,17)")
        with sqlite3.connect(str(self.scheduler)) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY,status TEXT)")
            db.execute("INSERT INTO jobs VALUES ('original','scheduled')")
        self.analytics.chmod(0o600)
        self.scheduler.chmod(0o600)
        self.key=os.urandom(32)

    def pin(self,**changes):
        settings={
            "original_v9_data_root":self.root,
            "independent_host_hmac_key":self.key,
            "explicit_original_writers_stopped":True,
            "explicit_core_development_review_only":True,
        }
        settings.update(changes)
        return OriginalV9SQLitePhysicalFreezeGateV10(**settings)

    def test_exact_two_original_sqlite_files_remain_same_bytes_without_opening_sqlite(self):
        old=(
            hashlib.sha256(self.analytics.read_bytes()).digest(),
            hashlib.sha256(self.scheduler.read_bytes()).digest(),
        )
        guard=self.pin()
        for _ in range(5):
            out=guard.audit_exact_original_source_without_sqlite_by_host()
            self.assertEqual(out.original_database_count,2)
            self.assertEqual(out.original_sidecar_count,0)
            self.assertTrue(out.readonly_fd_only)
            self.assertFalse(out.legacy_source_changed)
            self.assertFalse(out.automatic_retry_allowed)
            self.assertFalse(out.smtp_or_worker_authorized)
            self.assertFalse(out.production_ready)
        new=(
            hashlib.sha256(self.analytics.read_bytes()).digest(),
            hashlib.sha256(self.scheduler.read_bytes()).digest(),
        )
        self.assertEqual(new,old)

    def test_modified_original_sqlite_page_bytes_deny_even_when_valid_sqlite(self):
        guard=self.pin()
        with sqlite3.connect(self.analytics) as db:
            db.execute("UPDATE analytics SET score=18 WHERE id=1")
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_replaced_same_content_original_inode_denied(self):
        guard=self.pin()
        clone=self.root/"different-inode"
        clone.write_bytes(self.analytics.read_bytes())
        clone.chmod(0o600)
        os.replace(clone,self.analytics)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_mode_change_without_any_row_change_denied(self):
        guard=self.pin()
        self.scheduler.chmod(0o640)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_new_original_sqlite_database_after_freeze_refused(self):
        guard=self.pin()
        (self.root/"another.db").write_bytes(b"synthetic extra database")
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_removed_original_database_after_freeze_refused(self):
        guard=self.pin()
        self.scheduler.unlink()
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_original_sqlite_wal_sidecar_added_after_freeze_refused(self):
        guard=self.pin()
        (self.root/"analytics.db-wal").write_bytes(b"synthetic WAL")
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_existing_original_sqlite_wal_is_sealed_without_opening_database(self):
        wal=self.root/"analytics.db-wal"
        wal.write_bytes(b"synthetic WAL contents")
        wal.chmod(0o600)
        guard=self.pin()
        receipt=guard.audit_exact_original_source_without_sqlite_by_host()
        self.assertEqual(receipt.original_sidecar_count,1)
        wal.unlink()
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            guard.audit_exact_original_source_without_sqlite_by_host()

    def test_orphan_original_sqlite_sidecar_refused_at_source_pin(self):
        (self.root/"missing.sqlite3-shm").write_bytes(b"orphan SHM")
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin()

    def test_symlinked_source_sqlite_file_refused(self):
        self.scheduler.unlink()
        self.scheduler.symlink_to(self.analytics)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin()

    def test_hardlinked_original_file_refused(self):
        os.link(self.analytics,self.root/"hardlinked-analytics")
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin()

    def test_symlinked_root_original_data_directory_refused(self):
        alternate=self.root.parent/"other-source-link"
        alternate.symlink_to(self.root,target_is_directory=True)
        self.addCleanup(alternate.unlink)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin(original_v9_data_root=alternate)

    def test_untrusted_root_or_wrong_owner_development_opt_in_refused(self):
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin(explicit_original_writers_stopped=False)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin(explicit_core_development_review_only=False)
        # Existing v9 directories may legitimately be 0755; do NOT
        # rewrite original modes. 0777 is unsafe because outsiders can
        # replace SQLite files during read-only recovery.
        self.root.chmod(0o755)
        self.pin().audit_exact_original_source_without_sqlite_by_host()
        self.root.chmod(0o777)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin()

    def test_weak_hmac_key_and_missing_path_refuse_without_leak(self):
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin(independent_host_hmac_key=b"A"*16)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.pin(original_v9_data_root=self.root/"absent")

    def test_forked_process_cannot_reuse_source_freeze_authority(self):
        guard=self.pin()
        pid=os.fork()
        if pid==0:
            try:
                guard.audit_exact_original_source_without_sqlite_by_host()
            except OriginalV9SQLitePhysicalFreezeDenied:
                os._exit(0)
            os._exit(91)
        got,status=os.waitpid(pid,0)
        self.assertEqual(got,pid)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),0)
        guard.audit_exact_original_source_without_sqlite_by_host()

    def test_source_freeze_gate_has_no_sqlite_module_or_write_api(self):
        path=(
            Path(__file__).resolve().parents[1]/
            "scripts/v10_original_v9_sqlite_physical_freeze_gate.py"
        )
        code=path.read_text()
        for forbidden in (
            "import sqlite3","sqlite3.connect(","os.O_CREAT","os.O_WRONLY",
            "os.O_RDWR","os.unlink(", "send_email(", "process_once(",
            "postmaster_plugin_","subprocess.Popen",
        ):
            self.assertNotIn(forbidden,code)
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (self.analytics,self.scheduler)}
        self.pin().audit_exact_original_source_without_sqlite_by_host()
        after={p.name:hashlib.sha256(p.read_bytes()).hexdigest()
               for p in (self.analytics,self.scheduler)}
        self.assertEqual(before,after)


if __name__=="__main__":
    unittest.main()

"""Real UID65532 Linux #405 last SQLite connection close and transient writer.

No mocks: actual sqlite3 WAL, separate os.exec process, kernel inotify,
procfs read-write inode inventory, raw page hashes, last SQLite close.
Never opens a SQLite connection in the source verifier itself.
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

from v10_original_v9_last_writer_stable_window import (
    verify_original_synthetic_last_writer_freeze_window as verify,
    OriginalV9LastWriterWindowDenied,
)


class RealOriginalLastWriterStableWindowTests(unittest.TestCase):
    def setUp(self):
        if (
            sys.platform!="linux" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real Linux nonroot original v9 synthetic test required")
        d=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-last-close-ci-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.data=self.root/"data"
        self.code=self.root/"code"
        self.data.mkdir(mode=0o700)
        self.code.mkdir(mode=0o700)
        self.db=self.data/"analytics.db"
        con=sqlite3.connect(self.db)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute("CREATE TABLE deliveries(id INTEGER PRIMARY KEY, detail TEXT)")
        con.execute(
            "INSERT INTO deliveries(detail) VALUES (?)",
            ("synthetic-only, no recipient or real provider",),
        )
        con.commit()
        con.close()
        (self.data/"secret.key").write_bytes(b"synthetic-not-an-actual-account-key")
        (self.data/"secret.key").chmod(0o600)
        (self.code/"version").write_bytes(b"synthetic-original-v9-source-code")
        self.before=hashlib.sha256(self.db.read_bytes()).digest()

    def gate(self,fn=lambda:None,**extra):
        value={
            "original_v9_data_root":self.data,
            "original_v9_code_root":self.code,
            "nonmutating_oci_readonly_action":fn,
            "explicit_offline_preproduction_only":True,
        }
        value.update(extra)
        return verify(**value)

    def test_actual_last_wal_close_before_window_makes_stable_raw_pages(self):
        # The real SQLite final close/checkpoint has ALREADY completed.
        row=self.gate()
        self.assertTrue(row[
            "all_original_v9_DATA_CODE_file_inodes_and_physical_bytes_unchanged"
        ])
        self.assertTrue(row[
            "real_kernel_inotify_monitored_during_complete_window"
        ])
        self.assertFalse(row["original_v9_writer_lifecycle_and_docker_restart_fenced"])
        self.assertFalse(row["production_ready"])
        self.assertFalse(row["live_cutover_authorized"])
        self.assertEqual(self.before,hashlib.sha256(self.db.read_bytes()).digest())

    def test_existing_original_sqlite_writable_fd_denied_by_kernel_proc_scan(self):
        con=sqlite3.connect(self.db)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("SELECT COUNT(*) FROM deliveries").fetchone()
            with self.assertRaises(OriginalV9LastWriterWindowDenied):
                self.gate()
        finally:
            con.close()

    def test_last_SQLite_close_inside_window_still_denied_even_if_no_open_fd_after(self):
        def late_last_close():
            con=sqlite3.connect(self.db)
            try:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("INSERT INTO deliveries(detail) VALUES ('late-original')")
                con.commit()
            finally:
                con.close()
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(late_last_close)

    def test_transient_writer_opens_and_closes_between_two_proc_scans_denied(self):
        def closed_writer():
            child=subprocess.run([
                sys.executable,"-c",
                "import os,sys; p=sys.argv[1]; "
                "fd=os.open(p,os.O_WRONLY|os.O_APPEND); "
                "os.write(fd,b'synthetic-write'); os.close(fd)",
                str(self.code/"version"),
            ],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
               stderr=subprocess.DEVNULL,close_fds=True,timeout=10)
            self.assertEqual(child.returncode,0)
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(closed_writer)

    def test_actual_independent_exec_readonly_does_not_checkpoint_or_modify_wal(self):
        def detached_reader():
            child=subprocess.run([
                sys.executable,"-c",
                "import hashlib,os,sys; p=sys.argv[1]; "
                "f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW); "
                "data=os.read(f,1048576); os.close(f); "
                "assert len(hashlib.sha256(data).digest())==32",
                str(self.db),
            ],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
               stderr=subprocess.DEVNULL,close_fds=True,timeout=10)
            self.assertEqual(child.returncode,0)
        row=self.gate(detached_reader)
        self.assertTrue(row[
            "all_original_v9_DATA_CODE_file_inodes_and_physical_bytes_unchanged"
        ])
        self.assertEqual(self.before,hashlib.sha256(self.db.read_bytes()).digest())

    def test_hardlink_create_unlink_between_scans_denied_despite_same_bytes(self):
        external=self.root/"synthetic-external-inode-alias"
        def transient_alias():
            os.link(self.db,external)
            external.unlink()
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(transient_alias)
        self.assertFalse(external.exists())
        self.assertEqual(self.before,hashlib.sha256(self.db.read_bytes()).digest())

    def test_reject_source_symlink_and_permissive_wrong_owner_mode(self):
        alias=self.root/"alias-data"
        alias.symlink_to(self.data,target_is_directory=True)
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(original_v9_data_root=alias)
        self.data.chmod(0o755)
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate()

    def test_refuse_arbitrary_host_directories_and_missing_operator_optin(self):
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(explicit_offline_preproduction_only=False)
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(original_v9_data_root=Path("/tmp"))
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(nonmutating_oci_readonly_action=lambda:True)

    def test_original_code_rename_then_put_back_denied_before_any_cutover(self):
        file=self.code/"version"
        alias=self.code/"original-source-version"
        def swap():
            file.rename(alias)
            alias.rename(file)
        with self.assertRaises(OriginalV9LastWriterWindowDenied):
            self.gate(swap)
        self.assertTrue(file.is_file())

    def test_readonly_code_and_sqlite_file_hashes_stable_with_multiple_execs(self):
        def two_reader_execs():
            for _ in range(2):
                out=subprocess.run([
                    sys.executable,"-c",
                    "from pathlib import Path; import sys; "
                    "assert Path(sys.argv[1]).read_bytes().startswith(b'synthetic')",
                    str(self.code/"version"),
                ],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,close_fds=True,timeout=10)
                self.assertEqual(out.returncode,0)
        self.gate(two_reader_execs)
        self.assertEqual(self.before,hashlib.sha256(self.db.read_bytes()).digest())


if __name__=="__main__":
    unittest.main()

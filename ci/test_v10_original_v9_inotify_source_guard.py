"""18 mandatory actual Linux inotify source-watch no-gap regressions."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from v10_original_v9_inotify_source_guard import (
    OriginalSourceInotifyWatch,OriginalSourceWatchDenied,
)


@unittest.skipUnless(sys.platform=="linux","mandatory CI runs on Linux")
class OriginalV9InotifySourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-original-watch-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"data"
        self.code=self.root/"code"
        self.data.mkdir()
        self.code.mkdir()
        self.source=self.data/"analytics.db"
        self.source.write_bytes(b"synthetic-original-sqlite-bytes"*10)
        self.module=self.code/"module.py"
        self.module.write_text("synthetic-v9-module")

    def guard(self):
        return OriginalSourceInotifyWatch((self.data,self.code))

    def test_idle_sources_remain_quiet(self):
        with self.guard() as w:
            w.assert_quiet()

    def test_reads_of_originals_do_not_raise_mutation(self):
        with self.guard() as w:
            with self.source.open("rb") as stream:
                self.assertTrue(stream.read(4))
            w.assert_quiet()

    def test_same_bytes_writable_fd_refuses(self):
        with self.guard() as w:
            with self.source.open("r+b") as stream:
                stream.seek(0)
                stream.write(b"synthetic")
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_creating_then_deleting_file_still_refuses(self):
        with self.guard() as w:
            p=self.data/"temporary-hidden.sqlite"
            p.write_bytes(b"x")
            p.unlink()
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_metadata_mode_change_refuses(self):
        with self.guard() as w:
            self.source.chmod(0o600)
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_rename_and_rename_back_refuses(self):
        with self.guard() as w:
            p=self.data/"remapped.db"
            self.source.rename(p)
            p.rename(self.source)
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_new_and_deleted_directory_refuses(self):
        with self.guard() as w:
            p=self.data/"temporary-dir"
            p.mkdir()
            p.rmdir()
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_code_tree_mutation_refuses(self):
        with self.guard() as w:
            self.module.write_text("synthetic-code-updated")
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_close_write_fd_without_modify_refuses(self):
        with self.guard() as w:
            fd=os.open(self.source,os.O_RDWR)
            os.close(fd)
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_source_root_symlink_is_denied(self):
        alias=self.root/"alias-data"
        alias.symlink_to(self.data,target_is_directory=True)
        with self.assertRaises(OriginalSourceWatchDenied):
            with OriginalSourceInotifyWatch((alias,self.code)):
                pass

    def test_unlinked_source_file_refuses(self):
        with self.guard() as w:
            self.source.unlink()
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_closed_watch_cannot_be_reused(self):
        watcher=self.guard()
        with watcher:
            watcher.assert_quiet()
        with self.assertRaises(OriginalSourceWatchDenied):
            watcher.assert_quiet()

    def test_symlink_creation_and_removal_refuses(self):
        with self.guard() as w:
            alias=self.data/"transient-link"
            alias.symlink_to(self.source)
            alias.unlink()
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_external_symlink_alias_write_caught_by_inode_watch(self):
        external=self.root/"outside-alias"
        external.symlink_to(self.source)
        with self.guard() as w:
            with external.open("r+b") as stream:
                stream.write(b"synthetic")
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()

    def test_late_independent_native_writer_exit_does_not_hide_event(self):
        with self.guard() as w:
            completed=subprocess.run(
                [sys.executable,"-c",
                 "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                 "f=p.open('r+b'); f.write(b'synthetic'); f.close()",
                 str(self.source)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,timeout=5,
            )
            self.assertEqual(completed.returncode,0)
            with self.assertRaises(OriginalSourceWatchDenied):
                w.assert_quiet()


    def test_external_hardlink_creation_to_watched_inode_refuses(self):
        external=self.root/"outside-link"
        with self.guard() as watcher:
            os.link(self.source,external,follow_symlinks=False)
            self.assertEqual(self.source.stat().st_nlink,2)
            self.assertEqual(external.stat().st_ino,self.source.stat().st_ino)
            with self.assertRaises(OriginalSourceWatchDenied):
                watcher.assert_quiet()

    def test_external_hardlink_create_unlink_never_becomes_quiet(self):
        external=self.root/"invisible-between-inventories"
        raw=self.source.read_bytes()
        inode=self.source.stat().st_ino
        with self.guard() as watcher:
            os.link(self.source,external,follow_symlinks=False)
            external.unlink()
            self.assertEqual(self.source.stat().st_nlink,1)
            self.assertEqual(self.source.stat().st_ino,inode)
            self.assertEqual(self.source.read_bytes(),raw)
            with self.assertRaises(OriginalSourceWatchDenied):
                watcher.assert_quiet()

    def test_exited_native_process_outside_hardlink_is_still_seen(self):
        external=self.root/"exited-process-alias"
        with self.guard() as watcher:
            completed=subprocess.run(
                [sys.executable,"-c",
                 "import os,sys; os.link(sys.argv[1],sys.argv[2]); "
                 "os.unlink(sys.argv[2])",
                 str(self.source),str(external)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,close_fds=True,timeout=5,
            )
            self.assertEqual(completed.returncode,0)
            self.assertFalse(external.exists())
            self.assertEqual(self.source.stat().st_nlink,1)
            with self.assertRaises(OriginalSourceWatchDenied):
                watcher.assert_quiet()


if __name__=="__main__":
    unittest.main()

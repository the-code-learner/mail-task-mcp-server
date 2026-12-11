"""13 real-kernel native original source FD+MAP_SHARED negative cases."""
from __future__ import annotations

import mmap
import os
from pathlib import Path
import tempfile
import unittest

from v10_original_v9_native_host_procfs_admission import (
    OriginalNativeWriterDenied,native_original_writers,
    require_no_native_original_writers,
)


class NativeOriginalProcfsTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-native-writer-")
        self.addCleanup(self.temp.cleanup)
        home=Path(self.temp.name)
        self.data=home/"original-data"
        self.code=home/"original-code"
        self.data.mkdir()
        self.code.mkdir()
        self.file=self.data/"analytics.db"
        self.file.write_bytes(b"synthetic-original-v9"*300)
        (self.code/"module.py").write_text("synthetic-v9-only")
        self.pids=(os.getpid(),)

    def owners(self):
        return native_original_writers((self.data,self.code),pids=self.pids)

    def test_idle_process_has_no_original_source_writer(self):
        self.assertEqual(self.owners(),())

    def test_readonly_file_fd_does_not_count_as_writer(self):
        fd=os.open(self.file,os.O_RDONLY)
        try:
            self.assertEqual(self.owners(),())
        finally:
            os.close(fd)

    def test_rw_file_descriptor_is_writer(self):
        fd=os.open(self.file,os.O_RDWR)
        try:
            self.assertEqual(self.owners(),self.pids)
            with self.assertRaises(OriginalNativeWriterDenied):
                require_no_native_original_writers((self.data,self.code),pids=self.pids)
        finally:
            os.close(fd)

    def test_write_only_file_descriptor_is_writer(self):
        fd=os.open(self.file,os.O_WRONLY)
        try:
            self.assertEqual(self.owners(),self.pids)
        finally:
            os.close(fd)

    def test_readonly_original_directory_fd_can_create_with_openat(self):
        fd=os.open(self.data,os.O_RDONLY|os.O_DIRECTORY)
        try:
            self.assertEqual(self.owners(),self.pids)
        finally:
            os.close(fd)

    def test_code_tree_rw_fd_is_writer(self):
        fd=os.open(self.code/"module.py",os.O_RDWR)
        try:
            self.assertEqual(self.owners(),self.pids)
        finally:
            os.close(fd)

    def test_shared_writable_mmap_persists_after_fd_close(self):
        fd=os.open(self.file,os.O_RDWR)
        mapping=mmap.mmap(fd,0,flags=mmap.MAP_SHARED,
                          prot=mmap.PROT_READ|mmap.PROT_WRITE)
        os.close(fd)
        try:
            self.assertEqual(self.owners(),self.pids)
        finally:
            mapping.close()

    def test_private_writable_mmap_is_not_shared_writer(self):
        fd=os.open(self.file,os.O_RDONLY)
        mapping=mmap.mmap(fd,0,flags=mmap.MAP_PRIVATE,
                          prot=mmap.PROT_READ|mmap.PROT_WRITE)
        os.close(fd)
        try:
            self.assertEqual(self.owners(),())
        finally:
            mapping.close()

    def test_external_symlink_alias_fd_matches_original_inode(self):
        alias=self.data.parent/"hidden-original-alias"
        alias.symlink_to(self.file)
        fd=os.open(alias,os.O_RDWR)
        try:
            self.assertEqual(self.owners(),self.pids)
        finally:
            os.close(fd)

    def test_disjoint_writable_fd_does_not_block(self):
        external=self.data.parent/"unrelated"
        external.write_bytes(b"unrelated")
        fd=os.open(external,os.O_RDWR)
        try:
            self.assertEqual(self.owners(),())
        finally:
            os.close(fd)

    def test_symlink_root_is_rejected(self):
        alias=self.data.parent/"alias-dir"
        alias.symlink_to(self.data,target_is_directory=True)
        with self.assertRaises(OriginalNativeWriterDenied):
            native_original_writers((alias,self.code),pids=self.pids)

    def test_invalid_pid_scope_denied(self):
        with self.assertRaises(OriginalNativeWriterDenied):
            native_original_writers((self.data,self.code),pids=(0,))

    def test_duplicate_pid_scope_denied(self):
        with self.assertRaises(OriginalNativeWriterDenied):
            native_original_writers(
                (self.data,self.code),pids=(os.getpid(),os.getpid()),
            )


if __name__=="__main__":
    unittest.main()

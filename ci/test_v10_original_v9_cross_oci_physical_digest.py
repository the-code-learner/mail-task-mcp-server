"""Negative integrity tests for original v9 DATA+CODE preproduction digest.

Only disposable tempfile bytes; no Docker, source databases or credentials.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest


class PhysicalOriginalDigestTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-digest-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.file=self.root/"original.db"
        self.file.write_bytes(b"synthetic-original-v9")
        self.file.chmod(0o600)

    def test_unmodified_source_is_repeatable(self):
        self.assertEqual(_entry_digest(self.root),_entry_digest(self.root))

    def test_byte_change_changes_witness(self):
        before=_entry_digest(self.root)
        self.file.write_bytes(b"synthetic-original-vX")
        self.assertNotEqual(before,_entry_digest(self.root))

    def test_identical_bytes_replaced_inode_changes_witness(self):
        before=_entry_digest(self.root)
        replacement=self.root/"replacement"
        replacement.write_bytes(self.file.read_bytes())
        replacement.chmod(0o600)
        os.replace(replacement,self.file)
        self.assertNotEqual(before,_entry_digest(self.root))

    def test_metadata_only_mode_change_changes_witness(self):
        before=_entry_digest(self.root)
        self.file.chmod(0o400)
        self.assertNotEqual(before,_entry_digest(self.root))

    def test_hardlinked_original_file_is_rejected(self):
        os.link(self.file,self.root/"alias.db")
        with self.assertRaises(RuntimeError):
            _entry_digest(self.root)

    def test_symlink_content_cannot_be_read_as_regular_file(self):
        outside=self.root.parent/"not-present-v10-test-target"
        self.file.unlink()
        self.file.symlink_to(outside)
        # Broken symlinks are inventoried as links, not followed/opened.
        digest,count=_entry_digest(self.root)
        self.assertEqual(count,2)
        self.assertEqual(len(digest),64)


if __name__=="__main__":
    unittest.main()

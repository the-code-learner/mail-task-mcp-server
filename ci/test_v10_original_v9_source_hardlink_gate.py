"""Actual Linux metadata-only hardlink-alias refusal; no Docker or live v9."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import v10_original_v9_source_hardlink_gate as gate
import v10_original_v9_docker_writer_inventory as inventory
from v10_original_v9_source_hardlink_gate import (
    OriginalV9HardlinkSourceDenied, audit_original_single_link_trees,
)


class OriginalV9SourceHardlinkGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v10-hardlink-isolated-")
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        self.data = self.home / "original-data"
        self.code = self.home / "original-code"
        self.data.mkdir()
        self.code.mkdir()
        (self.data / "analytics.db").write_bytes(b"synthetic sqlite bytes only")
        (self.code / "original.py").write_text("# fixture\n")

    def audit(self, *roots):
        return audit_original_single_link_trees(tuple(roots or (self.data, self.code)))

    def denied(self, *roots):
        with self.assertRaisesRegex(
            OriginalV9HardlinkSourceDenied, "inode-link admission denied"
        ) as caught:
            self.audit(*roots)
        self.assertNotIn(str(self.home), str(caught.exception))

    def test_two_disposable_original_trees_are_admitted_without_mutation(self):
        old = [(p, p.stat().st_mtime_ns, p.stat().st_ctime_ns,
                p.stat().st_ino, p.read_bytes())
               for p in (self.data / "analytics.db", self.code / "original.py")]
        one = self.audit()
        two = self.audit()
        self.assertEqual(one, two)
        self.assertEqual(one["original_regular_files"], 2)
        self.assertEqual(len(one["inode_link_inventory_sha256"]), 64)
        self.assertFalse(one["production_ready"])
        for p, mtime, ctime, ino, raw in old:
            self.assertEqual((p.stat().st_mtime_ns, p.stat().st_ctime_ns,
                              p.stat().st_ino, p.read_bytes()),
                             (mtime, ctime, ino, raw))

    def test_outside_hardlink_to_original_sqlite_denied_with_no_container(self):
        alias = self.home / "unrelated-docker-volume-source"
        os.link(self.data / "analytics.db", alias)
        self.assertEqual(alias.stat().st_ino, (self.data / "analytics.db").stat().st_ino)
        self.denied()

    def test_outside_directory_with_hardlinked_original_file_denied(self):
        outside = self.home / "innocent-looking-volume"
        outside.mkdir()
        os.link(self.data / "analytics.db", outside / "sidecar")
        self.denied()

    def test_code_hardlink_denied_not_only_sqlite_names(self):
        os.link(self.code / "original.py", self.home / "alternate-code")
        self.denied()

    def test_inner_hardlink_to_same_file_denied(self):
        (self.data / "inside").mkdir()
        os.link(self.data / "analytics.db", self.data / "inside" / "other")
        self.denied()

    def test_separate_independent_copy_is_not_a_hardlink(self):
        (self.home / "unrelated-copy").write_bytes((self.data / "analytics.db").read_bytes())
        self.assertEqual(self.audit()["original_regular_files"], 2)

    def test_unrelated_file_inside_original_increases_bounded_count(self):
        (self.data / "messages").mkdir()
        (self.data / "messages" / "original.txt").write_text("unrelated fixture")
        self.assertEqual(self.audit()["original_regular_files"], 3)

    def test_symlinked_source_file_denied(self):
        (self.data / "alias.db").symlink_to(self.data / "analytics.db")
        self.denied()

    def test_symlinked_source_subdirectory_denied(self):
        (self.data / "code-alias").symlink_to(self.code, target_is_directory=True)
        self.denied()

    def test_fifo_source_denied_without_open_or_block(self):
        os.mkfifo(self.data / "named.pipe")
        self.denied()

    def test_source_root_symlink_denied(self):
        shortcut = self.home / "fake-root"
        shortcut.symlink_to(self.data, target_is_directory=True)
        self.denied(shortcut, self.code)

    def test_duplicate_source_roots_denied(self):
        self.denied(self.data, self.data)

    def test_empty_source_is_not_sufficient(self):
        (self.data / "analytics.db").unlink()
        (self.code / "original.py").unlink()
        self.denied()

    def test_nonabsolute_or_bad_root_denied(self):
        self.denied(Path("relative"), self.code)
        with self.assertRaises(OriginalV9HardlinkSourceDenied):
            audit_original_single_link_trees([])

    def test_changed_directory_metadata_mid_scan_denied(self):
        # Force the second lstat of the canonical data root to report a
        # different directory ctime, without altering any fixture bytes.
        original = Path.lstat
        calls = {str(self.data): 0}
        def changed(path):
            st = original(path)
            if str(path) == str(self.data):
                calls[str(self.data)] += 1
                if calls[str(self.data)] >= 2:
                    class Changed:
                        def __getattr__(self, attr):
                            return st.st_ctime_ns + 1 if attr == "st_ctime_ns" else getattr(st, attr)
                    return Changed()
            return st
        with mock.patch.object(Path, "lstat", changed):
            self.denied()


    def mutate_between_walks(self, mutation):
        original = gate._scan_once
        count = 0
        def interpose(roots):
            nonlocal count
            count += 1
            result = original(roots)
            if count == 1:
                mutation()
            return result
        with mock.patch.object(gate, "_scan_once", side_effect=interpose):
            self.denied()
        self.assertEqual(count, 2)

    def test_same_bytes_different_inode_between_walks_denied(self):
        def replace():
            source = self.data / "analytics.db"
            replacement = self.home / "replacement"
            replacement.write_bytes(source.read_bytes())
            os.replace(replacement, source)
        self.mutate_between_walks(replace)

    def test_changed_file_mode_between_walks_denied(self):
        self.mutate_between_walks(
            lambda: (self.data / "analytics.db").chmod(0o600)
        )

    def test_hardlink_created_after_first_walk_denied(self):
        self.mutate_between_walks(
            lambda: os.link(
                self.data / "analytics.db", self.home / "late-hardlink"
            )
        )

    def test_same_payload_rewrite_changes_metadata_between_walks(self):
        def rewrite():
            path = self.data / "analytics.db"
            path.write_bytes(path.read_bytes())
        self.mutate_between_walks(rewrite)

    def test_nested_directory_inode_replaced_between_walks_denied(self):
        nested = self.data / "nested"
        nested.mkdir()
        (nested / "one").write_text("fixture")
        def replace():
            old = self.home / "renamed-out-of-tree"
            nested.rename(old)
            nested.mkdir()
            (nested / "one").write_text("fixture")
        self.mutate_between_walks(replace)

    def test_original_root_symlink_denied_before_docker_process_scan(self):
        alias = self.home / "root-alias"
        alias.symlink_to(self.data, target_is_directory=True)
        with mock.patch.object(inventory.os, "geteuid", return_value=0), \
             mock.patch.object(inventory, "_docker",
                               side_effect=AssertionError("no Docker expected")):
            with self.assertRaises(inventory.OriginalWriterInventoryDenied):
                inventory.inspect_running_writer_mounts((alias, self.code))

    def test_original_file_hardlink_denied_before_docker_process_scan(self):
        os.link(self.data / "analytics.db", self.home / "external-volume")
        with mock.patch.object(inventory.os, "geteuid", return_value=0), \
             mock.patch.object(inventory, "_docker",
                               side_effect=AssertionError("no Docker expected")):
            with self.assertRaises(inventory.OriginalWriterInventoryDenied):
                inventory.inspect_running_writer_mounts((self.data, self.code))


if __name__ == "__main__":
    unittest.main()

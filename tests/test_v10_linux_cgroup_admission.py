"""Fail-closed cgroup v2 admission tests; no host cgroup mutation."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from postmaster.plugin_linux_cgroup_v10 import (
    CoreCgroupBudget, CoreLinuxCgroupV2Admission, _is_cgroup2_mount,
)
from postmaster.plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


class LinuxCgroupV2AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.gate = CoreLinuxCgroupV2Admission(delegated_root=self.root)

    def test_default_is_not_fake_cgroup_and_fails_closed(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.admit_before_wasm(child_pid=os.getpid(), token="a"*24)
        self.assertEqual(list(self.root.glob("signed-*")), [])

    def test_mountinfo_requires_actual_cgroup2_mount(self):
        self.assertFalse(_is_cgroup2_mount(self.root,
            f"41 29 0:44 / {self.root} rw - tmpfs tmpfs rw"))
        self.assertTrue(_is_cgroup2_mount(self.root,
            f"41 29 0:44 / {self.root} rw - cgroup2 cgroup rw"))
        self.assertFalse(_is_cgroup2_mount(self.root,
            "41 29 0:44 / /not-a-parent rw - cgroup2 cgroup rw"))

    def test_budget_rejects_unbounded_or_negative_values(self):
        for kwargs in (
            {"memory_max_bytes": 0},
            {"memory_max_bytes": 1 << 60},
            {"pids_max": 0},
            {"pids_max": 100000},
            {"cpu_quota_us": -1},
            {"cpu_period_us": 0},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                CoreCgroupBudget(**kwargs)

    def test_rejects_invalid_pid_and_predictable_directory_name(self):
        for pid, token in ((0,"a"*24),(1,"a"*24),
                           (os.getpid(),"invalid"),
                           (os.getpid(),"../etc/passwd"),
                           (os.getpid(),"A"*24)):
            with self.assertRaises(SignedWasmPackageDenied):
                self.gate.admit_before_wasm(child_pid=pid,token=token)
        self.assertFalse(list(self.root.glob("signed-*")))

    def test_real_gate_checks_mount_and_owner_before_mutating(self):
        with mock.patch.object(self.gate,"_verify_root",
                               side_effect=SignedWasmPackageDenied("no delegation")):
            with self.assertRaises(SignedWasmPackageDenied):
                self.gate.admit_before_wasm(child_pid=os.getpid(),token="a"*24)
        self.assertFalse(list(self.root.glob("signed-*")))

    def test_simulated_delegated_cgroup_writes_budgets_before_pid(self):
        # Only a synthetic temp filesystem: no claim of kernel enforcement.
        # The real path calls _verify_root and checks the live v2 mount.
        with mock.patch.object(self.gate, "_verify_root"):
            directory=self.gate.admit_before_wasm(
                child_pid=os.getpid(),token="a"*24)
        self.assertEqual((directory/"memory.max").read_text(),
                         str(self.gate.budget.memory_max_bytes))
        self.assertEqual((directory/"pids.max").read_text(),
                         str(self.gate.budget.pids_max))
        self.assertEqual((directory/"cpu.max").read_text(),
                         "50000 100000")
        self.assertEqual((directory/"cgroup.procs").read_text(),
                         str(os.getpid()))
        with mock.patch.object(self.gate,"_verify_root"):
            self.assertTrue(self.gate.kill_by_host(directory))
            self.assertEqual((directory/"cgroup.kill").read_text(),"1")
            self.assertFalse(self.gate.retire_by_host(directory))
            (directory/"cgroup.procs").write_text("")
            # In a synthetic filesystem, pseudo files are ordinary files;
            # their presence prevents rmdir, unlike real cgroupfs.
            self.assertFalse(self.gate.retire_by_host(directory))

    def test_replay_duplicate_token_does_not_attach_other_pid(self):
        with mock.patch.object(self.gate,"_verify_root"):
            self.gate.admit_before_wasm(
                child_pid=os.getpid(),token="b"*24)
            with self.assertRaises(SignedWasmPackageDenied):
                self.gate.admit_before_wasm(
                    child_pid=os.getpid(),token="b"*24)

    def test_kill_rejects_foreign_and_untracked_cgroup(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.kill_by_host(self.root/("signed-" + "a"*24))
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.kill_by_host(self.root/"elsewhere")

    def test_cleanup_rejects_foreign_or_parent_paths(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.retire_by_host(self.root)
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.retire_by_host(self.root/"elsewhere")
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.retire_by_host(self.root/"signed-../../")

    def test_launcher_writes_guest_bytes_only_after_admission(self):
        path=Path(__file__).parents[1]/"src/postmaster/plugin_signed_wasm_installer_v10.py"
        src=path.read_text()
        block=src[src.index("        cgroup_directory = None"):src.index("            proc.stdin.close()")]
        self.assertLess(block.index("admit_before_wasm("),
                        block.index("proc.stdin.write(verified.component_bytes)"))
        self.assertIn("kill_by_host(self.cgroup_directory)",src)
        self.assertIn("abort_admission_by_host(",src)
        self.assertIn("retire_by_host(self.cgroup_directory)",src)
        self.assertIn('env = {"POSTMASTER_V10_DEV_ONLY":"1", "LANG":"C.UTF-8"}',src)
        self.assertNotIn("dict(os.environ, POSTMASTER_V10_DEV_ONLY",src)


if __name__ == "__main__":
    unittest.main()

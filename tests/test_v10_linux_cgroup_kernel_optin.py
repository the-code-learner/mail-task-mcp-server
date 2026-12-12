"""Opt-in real Linux cgroup v2 kernel acceptance test.

Requires a nonroot *predelegated* cgroup root configured by the test operator.
Never attempts to mount, chown, sudo or alter a host controller hierarchy.
Skipped by default; synthetic tests always run in CI separately.
"""
from __future__ import annotations

import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import unittest

from postmaster.plugin_linux_cgroup_v10 import (
    CoreLinuxCgroupV2Admission, CoreCgroupBudget,
)


CGROUP_ROOT = os.environ.get("POSTMASTER_V10_TEST_DELEGATED_CGROUP", "")


@unittest.skipUnless(
    sys.platform.startswith("linux") and CGROUP_ROOT and os.getuid() != 0,
    "requires explicit nonroot predelegated cgroup v2 root; never auto-delegates",
)
class RealLinuxCgroupKernelTests(unittest.TestCase):
    def test_exact_kernel_membership_and_bounded_controls(self):
        # Trusted child cannot run untrusted bytes: it only reads stdin.
        gate = CoreLinuxCgroupV2Admission(
            delegated_root=Path(CGROUP_ROOT),
            budget=CoreCgroupBudget(
                memory_max_bytes=128 * 1024 * 1024,
                pids_max=8, cpu_quota_us=25_000, cpu_period_us=100_000,
            ),
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
        group = None
        try:
            self.assertIsNone(proc.poll())
            group = gate.admit_before_wasm(
                child_pid=proc.pid, token=secrets.token_hex(12),
            )
            self.assertEqual((group/"memory.max").read_text().strip(),
                             str(128 * 1024 * 1024))
            self.assertEqual((group/"pids.max").read_text().strip(),"8")
            self.assertEqual((group/"cpu.max").read_text().strip(),
                             "25000 100000")
            self.assertIn(str(proc.pid),
                          (group/"cgroup.procs").read_text().split())
            # Independent kernel process membership view from /proc.
            entries = Path(f"/proc/{proc.pid}/cgroup").read_text()
            self.assertIn(group.name,entries)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL)
            proc.wait(timeout=5)
            if proc.stdin is not None:
                proc.stdin.close()
            if group is not None:
                self.assertTrue(gate.kill_by_host(group))
                self.assertTrue(gate.retire_by_host(group))


    def test_abort_of_real_admitted_pid_after_reap_cleans_kernel_cgroup(self):
        token=secrets.token_hex(12)
        gate=CoreLinuxCgroupV2Admission(
            delegated_root=Path(CGROUP_ROOT),
            budget=CoreCgroupBudget(
                memory_max_bytes=128*1024*1024,pids_max=8,
                cpu_quota_us=25_000,cpu_period_us=100_000,
            ),
        )
        proc=subprocess.Popen(
            [sys.executable,"-c","import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,start_new_session=True,
        )
        try:
            directory=gate.admit_before_wasm(child_pid=proc.pid,token=token)
            self.assertTrue(directory.is_dir())
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL)
            proc.wait(timeout=5)
            if proc.stdin is not None:
                proc.stdin.close()
        self.assertTrue(gate.abort_admission_by_host(token=token))
        self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main()

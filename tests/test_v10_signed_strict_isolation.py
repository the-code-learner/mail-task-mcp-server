"""Strict v10 signed Runner isolation gate and kernel evidence regressions.

Ordinary GitHub Actions need not have safely delegated cgroup v2 or userns;
they always verify invalid configurations fail closed without modifying host.
"""
from __future__ import annotations

import os
from pathlib import Path
import unittest

from postmaster.plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
from postmaster.plugin_signed_wasm_installer_v10 import CoreSignedExternalRunnerLauncher
from postmaster.plugin_signed_runner_isolation_v10 import (
    validate_proc_status, validate_unified_cgroup_membership,
)
from postmaster.plugin_signed_wasm_package_v10 import SignedWasmPackageDenied

PID=max(2,os.getpid())
UID=max(1,os.getuid())
GID=os.getgid()
GROUP="signed-"+"a"*24


def status(*,parent=PID,uid=UID,gid=GID,nnp=1,seccomp=2):
    return (
        "Name:\tpostmaster-plugin-runner\n"
        f"PPid:\t{parent}\n"
        f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
        f"NoNewPrivs:\t{nnp}\n"
        f"Seccomp:\t{seccomp}\n"
    )


class StrictSignedRunnerKernelPolicy(unittest.TestCase):
    def make_launcher(self,**kwargs):
        return CoreSignedExternalRunnerLauncher(
            runner_binary=Path("/nonexistent/runner"),
            private_socket_dir=Path("/nonexistent/owned-ipc"),**kwargs,
        )

    def test_strict_requires_every_host_only_boundary(self):
        cgroup=CoreLinuxCgroupV2Admission(
            delegated_root=Path("/nonexistent/strict-delegation")
        )
        for params in (
            {},
            {"require_landlock":True,"require_network_namespace":True},
            {"cgroup_admission":cgroup,"require_landlock":True},
            {"cgroup_admission":cgroup,"require_network_namespace":True},
        ):
            with self.subTest(params=params):
                with self.assertRaises(SignedWasmPackageDenied):
                    self.make_launcher(require_strict_isolation=True,**params)
        for value in ("1",1,None):
            with self.subTest(value=value),self.assertRaises(TypeError):
                self.make_launcher(require_strict_isolation=value)
        strict=self.make_launcher(
            require_strict_isolation=True,require_landlock=True,
            require_network_namespace=True,cgroup_admission=cgroup,
        )
        self.assertTrue(strict._strict_isolation)
        self.assertIs(strict._cgroup_admission,cgroup)
        self.assertFalse(self.make_launcher()._strict_isolation)

    def test_invalid_delegation_fails_before_runner_spawn(self):
        cgroup=CoreLinuxCgroupV2Admission(
            delegated_root=Path("/nonexistent/strict-delegation")
        )
        with self.assertRaises(SignedWasmPackageDenied):
            cgroup._verify_root()

    def test_kernel_status_accepts_only_original_core_and_seccomp_bpf(self):
        validate_proc_status(status(),expected_parent=PID,
                             expected_uid=UID,expected_gid=GID)
        for raw in (
            status(parent=PID+1),status(uid=UID+1),status(gid=GID+1),
            status(nnp=0),status(seccomp=0),status(seccomp=1),
            status()+"Seccomp:\t2\n",
            status().replace("NoNewPrivs:\t1\n",""),
            status().replace(f"PPid:\t{PID}",f"PPid:\t0{PID}"),
            status().replace(f"Uid:\t{UID}\t{UID}\t{UID}\t{UID}",
                             f"Uid:\t{UID}"),
            status().replace("Seccomp:\t2","Seccomp:\t3"),
        ):
            with self.subTest(raw=raw[-110:]):
                with self.assertRaises(SignedWasmPackageDenied):
                    validate_proc_status(
                        raw,expected_parent=PID,expected_uid=UID,
                        expected_gid=GID,
                    )

    def test_kernel_cgroup_v2_identity_must_match_exact_private_group(self):
        validate_unified_cgroup_membership(
            f"0::/delegated/{GROUP}\n",directory_name=GROUP,child_pid=PID,
        )
        for raw in (
            "0::/\n","0::/delegated/foreign\n",
            f"0::/delegated/{GROUP}/escape\n",
            f"1:name=systemd:/delegated/{GROUP}\n",
            f"0::/delegated/{GROUP}\n0::/delegated/{GROUP}\n",
            f"0::/delegated/{GROUP}garbage\n",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(SignedWasmPackageDenied):
                    validate_unified_cgroup_membership(
                        raw,directory_name=GROUP,child_pid=PID,
                    )

    def test_strict_kernel_evidence_before_plugin_activation(self):
        core=(Path(__file__).parents[1]/
              "src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        assert "attest_strict_worker_kernel_by_host(" in core
        audit=core.index("attest_strict_worker_kernel_by_host(",core.index("def launch_verified("))
        activation=core.index("return SignedExternalRunnerSession(",audit)
        self.assertLess(audit,activation)
        self.assertLess(core.index("self._cgroup_admission._verify_root()"),
                        core.index("proc = subprocess.Popen("))
        self.assertIn("self._cgroup_admission.admit_before_wasm(",core)
        self.assertNotIn("POSTMASTER_V10_REQUIRE_STRICT",core)


if __name__=="__main__":
    unittest.main()

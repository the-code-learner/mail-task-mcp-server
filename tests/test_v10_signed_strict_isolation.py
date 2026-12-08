"""Strict v10 signed Runner isolation gate and kernel evidence regressions.

Ordinary GitHub Actions need not have safely delegated cgroup v2 or userns;
they always verify invalid configurations fail closed without modifying host.
"""
from __future__ import annotations

import os
from pathlib import Path
import unittest
from unittest.mock import patch

from postmaster.plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
from postmaster.plugin_signed_wasm_installer_v10 import (
    CoreSignedExternalRunnerLauncher, SignedExternalRunnerSession,
)
from postmaster.plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from postmaster.plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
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


class StrictLiveInvocationFence(unittest.TestCase):
    def test_denied_preflight_stops_typed_wit_call_before_socket(self):
        def deny():
            raise SignedWasmPackageDenied("kernel isolation lost")
        client=RunnerMultiServiceClient(
            Path("/nonexistent/postmaster-wit.sock"),expected_runner_uid=1234,
            trusted_core_preflight=deny,
        )
        identity=VerifiedArtifact(
            "com.postmaster.multi-service","inst_strict_test","a"*64,
        )
        with self.assertRaisesRegex(SignedWasmPackageDenied,"isolation lost"):
            client.invoke(
                identity,runner_generation=1,invocation_id="b"*32,
                read_slot=lambda slot: 1,
            )
        with self.assertRaises(TypeError):
            RunnerFlexibleServiceClient(
                Path("/nonexistent/postmaster-wit.sock"),
                expected_runner_uid=1234,trusted_core_preflight=True,
            )

    def test_strict_session_rejects_changed_core_and_unbound_authority(self):
        class FakeProcess:
            pid=12345
            ended=False
            def poll(self):
                return 1 if self.ended else None
        process=FakeProcess()
        cgroup=CoreLinuxCgroupV2Admission(
            delegated_root=Path("/nonexistent/delegation"),
        )
        session=SignedExternalRunnerSession(
            VerifiedArtifact("com.postmaster.multi-service","inst_strict_test","a"*64),
            1,Path("/nonexistent/runner.sock"),1234,process,
            cgroup_directory=Path("/nonexistent/delegation/signed-"+"a"*24),
            cgroup_admission=cgroup,strict_isolation=True,
            original_core_pid=os.getpid()+1,
        )
        # The unbound synthetic fixture may inspect the original kernel
        # policy, but MUST NOT obtain a callable Core data transport.
        with self.assertRaisesRegex(SignedWasmPackageDenied,"original Core"):
            session.assert_strict_kernel_isolation_by_host()
        with self.assertRaises(SurfaceDenied):
            session.client()
        session.original_core_pid=os.getpid()
        with patch(
            "postmaster.plugin_signed_wasm_installer_v10.attest_strict_worker_kernel_by_host"
        ) as audit:
            session.assert_strict_kernel_isolation_by_host()
            audit.assert_called_once()
            # New original host-authority lease is mandatory independently
            # of seccomp/cgroup and a same-UID original Rust process.
            with self.assertRaises(SurfaceDenied):
                session.client()
            with self.assertRaises(SurfaceDenied):
                session.flex_client()
        process.ended=True
        with self.assertRaisesRegex(SignedWasmPackageDenied,"original Core"):
            session.assert_strict_kernel_isolation_by_host()
        session.strict_isolation=False
        self.assertIsNone(session.assert_strict_kernel_isolation_by_host())

    def test_core_client_guards_each_scalar_callback_and_supervisor_poll(self):
        multi=(Path(__file__).parents[1]/
               "src/postmaster/plugin_runner_multiservice_ipc_v10.py").read_text()
        flex=(Path(__file__).parents[1]/
              "src/postmaster/plugin_runner_flex_ipc_v10.py").read_text()
        sup=(Path(__file__).parents[1]/
             "src/postmaster/plugin_signed_runner_supervisor_v10.py").read_text()
        for source in (multi,flex):
            self.assertGreaterEqual(source.count("self._assert_live_core_boundary()"),2)
            self.assertLess(source.index("self._assert_live_core_boundary()",
                            source.index("def invoke")),
                            source.index("with socket.socket(",
                            source.index("def invoke")))
        self.assertIn("install.runner.assert_strict_kernel_isolation_by_host()",sup)
        self.assertIn("except SignedWasmPackageDenied:",sup)


if __name__=="__main__":
    unittest.main()

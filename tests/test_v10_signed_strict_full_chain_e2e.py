"""Opt-in full original v10 OSS signed-WASM strict host-kernel chain.

This is NOT a synthetic strict-profile mock: a compatible predelegated,
nonroot Linux machine must activate all three host security layers together
and execute a real Ed25519-signed Wasmtime WIT guest with original Core
broker grants, PID+UID kernel credentials and live isolation reattestation.

Default GitHub hosted Actions skip the privileged integration; they still
compile this file and run the complete fail-closed synthetic/kernel probes.
No sudo, mount, chmod/chown of host cgroups, daemon, cloud GPU or deployment.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest

from test_v10_signed_external_wasm_installer import (
    PublisherFixture, RealSignedWasmInstallerTests, A,
)
from postmaster.plugin_linux_cgroup_v10 import (
    CoreLinuxCgroupV2Admission, CoreCgroupBudget,
)
from postmaster.plugin_signed_wasm_installer_v10 import (
    CoreSignedExternalRunnerLauncher, CoreSignedWasmInstaller,
)
from postmaster.plugin_signed_runner_isolation_v10 import (
    StrictRunnerKernelEvidence, attest_strict_worker_kernel_by_host,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied

RUNNER=os.environ.get("POSTMASTER_V10_RUNNER_BIN","")
CGROUP_ROOT=os.environ.get("POSTMASTER_V10_TEST_DELEGATED_CGROUP","")
OPTIN=os.environ.get("POSTMASTER_V10_TEST_STRICT_E2E")=="1"
READY=(sys.platform.startswith("linux") and bool(RUNNER)
       and Path(RUNNER).is_file() and hasattr(os,"getuid")
       and os.getuid()!=0 and bool(CGROUP_ROOT))


@unittest.skipUnless(
    OPTIN,
    "requires explicit nonroot predelegated Linux strict E2E opt-in",
)
class StrictSignedWasmRealKernelFullChain(
    PublisherFixture, unittest.IsolatedAsyncioTestCase,
):
    async def asyncSetUp(self):
        if not READY:
            self.fail(
                "explicit strict E2E requested but nonroot Linux Runner or "
                "POSTMASTER_V10_TEST_DELEGATED_CGROUP unavailable: no downgrade"
            )
        await RealSignedWasmInstallerTests.asyncSetUp(self)
        self.admission=CoreLinuxCgroupV2Admission(
            delegated_root=Path(CGROUP_ROOT),
            budget=CoreCgroupBudget(
                memory_max_bytes=1024*1024*1024,
                pids_max=32,
                cpu_quota_us=100_000,
                cpu_period_us=100_000,
            ),
        )
        self.launcher=CoreSignedExternalRunnerLauncher(
            runner_binary=Path(RUNNER),
            private_socket_dir=self.folder,
            cgroup_admission=self.admission,
            require_network_namespace=True,
            require_landlock=True,
            require_strict_isolation=True,
        )
        self.installer=CoreSignedWasmInstaller(
            verifier=self.verifier,launcher=self.launcher,
            authority=self.authority,catalog=self.adapter.catalog,
        )

    async def asyncTearDown(self):
        await RealSignedWasmInstallerTests.asyncTearDown(self)

    async def test_real_signed_guest_requires_grants_and_retains_all_kernel_boundaries(self):
        session=RealSignedWasmInstallerTests.install(self,connections=8)
        self.assertTrue(session.runner.strict_isolation)
        self.assertEqual(session.runner.original_core_pid,os.getpid())
        self.assertIsNone(session.runner.process.poll())
        group=session.runner.cgroup_directory
        self.assertIsNotNone(group)
        self.assertTrue(group.is_dir())
        evidence=attest_strict_worker_kernel_by_host(
            child_pid=session.runner.process.pid,
            core_pid=os.getpid(),core_uid=os.getuid(),core_gid=os.getgid(),
            cgroup_directory=group,cgroup_budget=self.admission.budget,
        )
        self.assertIsInstance(evidence,StrictRunnerKernelEvidence)
        self.assertEqual(evidence.separate_namespaces,
                         ("user","net","ipc","uts"))
        self.assertEqual(evidence.cgroup_name,group.name)
        self.assertEqual(evidence.no_new_privs,1)
        self.assertEqual(evidence.seccomp_mode,2)
        session.runner.assert_strict_kernel_isolation_by_host()

        # The signed artifact has no permission to read Core contacts until
        # two independent host-approved scoped grants are issued.
        with self.assertRaises(SurfaceDenied):
            await RealSignedWasmInstallerTests.evaluate(self)
        RealSignedWasmInstallerTests.approve(self,"list_full")
        RealSignedWasmInstallerTests.approve(self,"priority_view")
        result=await RealSignedWasmInstallerTests.evaluate(self)
        self.assertEqual(result.proposed_scalar,134)
        self.assertEqual(self.contacts.outbox_for(A),[])
        session.runner.assert_strict_kernel_isolation_by_host()

        # The real host must kill, reap and retire precisely its owned cgroup
        # even after a successful signed guest WIT callback.
        session.runner.stop()
        self.assertTrue(session.runner._closed)
        self.assertFalse(group.exists())
        self.assertIsNotNone(session.runner.process.poll())


if __name__=="__main__":
    unittest.main()

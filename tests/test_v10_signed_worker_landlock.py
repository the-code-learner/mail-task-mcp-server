"""Kernel Landlock denial and actual signed Wasmtime WIT IPC in confinement.

Ordinary CI validates default-off, malformed markers and order. The real
kernel tests run only when POSTMASTER_V10_TEST_LANDLOCK=1; workflow enables
this automatically if Linux reports a compatible Landlock ABI >= 3.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postmaster.plugin_signed_wasm_installer_v10 import (
    CoreSignedExternalRunnerLauncher, CoreSignedWasmInstaller,
)

RUNNER=os.environ.get("POSTMASTER_V10_RUNNER_BIN","")
READY=(sys.platform.startswith("linux") and bool(RUNNER) and Path(RUNNER).is_file()
       and hasattr(os,"getuid") and os.getuid()!=0)
KERNEL_OPTIN=os.environ.get("POSTMASTER_V10_TEST_LANDLOCK")=="1"


@unittest.skipUnless(READY,"compiled nonroot Linux signed Rust Runner required")
class LandlockPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.ipc=self.root/"ipc"
        self.ipc.mkdir(mode=0o700)
        self.secret=self.root/"core-secret.db"
        self.secret.write_text("never shared with guest")
        self.secret.chmod(0o600)

    def run_probe(self,marker=None):
        env={"POSTMASTER_V10_DEV_ONLY":"1","LANG":"C.UTF-8"}
        if marker is not None:
            env["POSTMASTER_V10_REQUIRE_LANDLOCK"]=marker
        return subprocess.run(
            [RUNNER,"--landlock-filesystem-probe",
             str(self.ipc),str(self.secret)],
            env=env,stdin=subprocess.DEVNULL,
            capture_output=True,timeout=15,check=False,
        )

    def test_legacy_development_launcher_is_unchanged_without_host_opt_in(self):
        result=self.run_probe()
        self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(result.stdout),{
            "landlock_requested":False,
            "outside_read_denied":False,
            "unix_socket_allowed":True,
            "seccomp_mode":2,
        })

    def test_noncanonical_policy_never_silently_disables_landlock(self):
        for marker in ("0","","on","true","yes","2"):
            with self.subTest(marker=marker):
                result=self.run_probe(marker)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stdout.strip(),b"")

    @unittest.skipUnless(KERNEL_OPTIN,"requires compatible Linux Landlock ABI >= 3")
    def test_real_kernel_blocks_file_read_but_allows_owned_unix_ipc(self):
        result=self.run_probe("1")
        self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(result.stdout),{
            "landlock_requested":True,
            "outside_read_denied":True,
            "unix_socket_allowed":True,
            "seccomp_mode":2,
        })
        self.assertEqual(self.secret.read_text(),"never shared with guest")

    def test_core_option_is_boolean_and_host_only(self):
        with self.assertRaises(TypeError):
            CoreSignedExternalRunnerLauncher(
                runner_binary=Path(RUNNER),private_socket_dir=self.ipc,
                require_landlock="1",
            )
        launcher=CoreSignedExternalRunnerLauncher(
            runner_binary=Path(RUNNER),private_socket_dir=self.ipc,
            require_landlock=True,
        )
        self.assertTrue(launcher._require_landlock)
        self.assertFalse(CoreSignedExternalRunnerLauncher(
            runner_binary=Path(RUNNER),private_socket_dir=self.ipc,
        )._require_landlock)

    def test_kernel_policy_precedes_externally_signed_wasm_bytes(self):
        src=(Path(__file__).parents[1]/"plugin-runner/src/main.rs").read_text()
        start=src.index("fn serve_external_signed_wasm(")
        end=src.index("#[tokio::main",start)
        body=src[start:end]
        self.assertLess(body.index("external_worker_os_limits()?"),
                        body.index("landlock_v10::enforce_if_requested"))
        self.assertLess(body.index("landlock_v10::enforce_if_requested"),
                        body.index("io::stdin()"))
        core=(Path(__file__).parents[1]/
              "src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        self.assertIn('env["POSTMASTER_V10_REQUIRE_LANDLOCK"] = "1"',core)
        self.assertNotIn("dict(os.environ, POSTMASTER_V10_DEV_ONLY",core)


@unittest.skipUnless(READY and KERNEL_OPTIN,
                     "actual signed-WASM Landlock IPC needs opted-in Linux ABI >= 3")
class SignedLandlockWitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from test_v10_signed_external_wasm_installer import RealSignedWasmInstallerTests
        await RealSignedWasmInstallerTests.asyncSetUp(self)
        self.launcher=CoreSignedExternalRunnerLauncher(
            runner_binary=Path(RUNNER),private_socket_dir=self.folder,
            require_landlock=True,
        )
        self.installer=CoreSignedWasmInstaller(
            verifier=self.verifier,launcher=self.launcher,
            authority=self.authority,catalog=self.adapter.catalog,
        )

    async def asyncTearDown(self):
        from test_v10_signed_external_wasm_installer import RealSignedWasmInstallerTests
        await RealSignedWasmInstallerTests.asyncTearDown(self)

    async def test_real_ed25519_signed_wit_component_still_imports_via_broker(self):
        from test_v10_signed_external_wasm_installer import RealSignedWasmInstallerTests
        session=RealSignedWasmInstallerTests.install(self,connections=8)
        self.assertEqual(session.generation,1)
        self.assertIsNone(session.runner.process.poll())
        with self.assertRaises(Exception):
            await RealSignedWasmInstallerTests.evaluate(self)
        RealSignedWasmInstallerTests.approve(self,"list_full")
        RealSignedWasmInstallerTests.approve(self,"priority_view")
        result=await RealSignedWasmInstallerTests.evaluate(self)
        self.assertEqual(result.proposed_scalar,134)
        self.assertEqual(self.contacts.outbox_for(self.artifact if False else
            __import__("test_v10_signed_external_wasm_installer").A),[])


if __name__=="__main__":
    unittest.main()

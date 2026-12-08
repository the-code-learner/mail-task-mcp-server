"""Opt-in real network-namespace isolation for the signed Rust Runner.

The normal CI never asks the OS to unshare a namespace. A host operator may
set POSTMASTER_V10_TEST_USERNS=1 when unprivileged user namespaces are
supported, turning the real kernel test into a strict acceptance gate.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

RUNNER=os.environ.get("POSTMASTER_V10_RUNNER_BIN","")
READY=(sys.platform.startswith("linux") and bool(RUNNER) and Path(RUNNER).is_file())
KERNEL_OPTIN=os.environ.get("POSTMASTER_V10_TEST_USERNS")=="1"


@unittest.skipUnless(READY,"compiled signed Rust Runner on Linux required")
class NamespaceOptInTests(unittest.TestCase):
    def run_probe(self, policy=None):
        env={"POSTMASTER_V10_DEV_ONLY":"1","LANG":"C.UTF-8"}
        if policy is not None:
            env["POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE"]=policy
        return subprocess.run(
            [RUNNER,"--namespace-isolation-probe"],
            stdin=subprocess.DEVNULL, env=env,
            capture_output=True, timeout=15, check=False,
        )

    def test_namespace_never_automatically_entered(self):
        result=self.run_probe()
        self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(result.stdout),{
            "requested":False,
            "user_namespace_isolated":False,
            "network_isolated":False,
            "ipc_namespace_isolated":False,
            "uts_namespace_isolated":False,
            "uid_gid_mapping_checked":False,
            "seccomp_mode":2,
        })

    def test_namespace_policy_rejects_noncanonical_values(self):
        for v in ("0","true","yes",""):
            with self.subTest(v=v):
                result=self.run_probe(v)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stdout.strip(),b"")

    @unittest.skipUnless(KERNEL_OPTIN and os.getuid()!=0,
                         "requires explicit nonroot userns-capable Linux host")
    def test_actual_kernel_network_namespace_is_separate(self):
        result=self.run_probe("1")
        self.assertEqual(result.returncode,0,
                         result.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(result.stdout),{
            "requested":True,
            "user_namespace_isolated":True,
            "network_isolated":True,
            "ipc_namespace_isolated":True,
            "uts_namespace_isolated":True,
            "uid_gid_mapping_checked":True,
            "seccomp_mode":2,
        })

    def test_core_launcher_verifies_namespace_independently(self):
        src=(Path(__file__).parents[1]/
             "src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        self.assertIn('env["POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE"] = "1"',src)
        self.assertIn('os.stat(f"/proc/{proc.pid}/ns/net").st_ino',src)
        self.assertIn('worker_net == host_net',src)
        self.assertLess(src.index("worker_net == host_net"),
                        src.index("return SignedExternalRunnerSession("))


if __name__=="__main__":
    unittest.main()

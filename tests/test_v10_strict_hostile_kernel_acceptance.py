"""Host-only v10 signed Runner strict adversarial Linux acceptance.

No production sandbox attestation. Real test requires an operator-provided,
already delegated cgroup v2 and nonroot Linux Wasmtime binary; otherwise the
real kernel exercise is reported SKIPPED, not verified by a static mock.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest

from postmaster.plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission

RUNNER=os.environ.get("POSTMASTER_V10_RUNNER_BIN","")
CGROUP_ROOT=os.environ.get("POSTMASTER_V10_TEST_STRICT_CGROUP_ROOT","")
COMPILED=(sys.platform.startswith("linux") and bool(RUNNER)
          and Path(RUNNER).is_file())
REAL=bool(COMPILED and CGROUP_ROOT and hasattr(os,"getuid") and os.getuid()!=0)


class StrictHostileLinuxGateTests(unittest.TestCase):
    def test_probe_denies_any_missing_or_malformed_host_marker(self):
        if not COMPILED:
            self.skipTest("compiled Linux signed Rust Runner needed")
        with tempfile.TemporaryDirectory() as dirname:
            root=Path(dirname)
            env={"POSTMASTER_V10_DEV_ONLY":"1","LANG":"C.UTF-8"}
            for invalid in (
                {},{"POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX":"1"},
                {"POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX":"1",
                 "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1"},
                {"POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX":"1",
                 "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1",
                 "POSTMASTER_V10_REQUIRE_LANDLOCK":"0"},
            ):
                with self.subTest(invalid=invalid):
                    r=subprocess.run(
                        [RUNNER,"--strict-adversarial-kernel-probe",
                         str(root),str(root/"a"),str(root/"b"),str(root/"c")],
                        env=env|invalid,stdin=subprocess.DEVNULL,
                        capture_output=True,timeout=15,check=False,
                    )
                    self.assertNotEqual(r.returncode,0)
                    self.assertEqual(r.stdout,b"")

    def test_host_gate_orders_cgroup_barrier_before_linux_boundaries(self):
        root=Path(__file__).parents[1]
        rust=(root/"plugin-runner/src/adversarial_v10.rs").read_text()
        main=(root/"plugin-runner/src/main.rs").read_text()
        checks=[
            "io::stdin().read_exact(&mut go)",
            "super::namespaces_v10::enter_if_requested()",
            "super::external_worker_os_limits()",
            "super::landlock_v10::enforce_if_requested",
            "super::strict_sandbox_v10::enforce_if_requested",
            "core_secret_denied=denied(",
        ]
        for a,b in zip(checks,checks[1:]):
            self.assertLess(rust.index(a),rust.index(b),(a,b))
        self.assertIn("--strict-adversarial-kernel-probe",main)
        for key in (
            "core_secret_read_denied","other_plugin_read_denied",
            "outside_write_denied","proc_environ_denied",
            "proc_mountinfo_denied","unix_ipc_allowed",
            "ipv4_socket_denied","ipv6_socket_denied",
            "direct_connect_denied","process_clone_denied",
            "no_new_privs","seccomp_mode_2","minimal_environment",
        ):
            self.assertIn('"'+key+'"',rust)
        self.assertNotIn(
            "POSTMASTER_V10_TEST_STRICT_CGROUP_ROOT",
            (root/"src/postmaster/plugin_signed_wasm_installer_v10.py").read_text(),
        )

    @unittest.skipUnless(
        REAL,"real hostile Linux gate needs compiled nonroot Runner and explicit "
             "POSTMASTER_V10_TEST_STRICT_CGROUP_ROOT delegated cgroup v2",
    )
    def test_hostile_kernel_denial_after_exact_cgroup_admission(self):
        admission=CoreLinuxCgroupV2Admission(delegated_root=Path(CGROUP_ROOT))
        admission._verify_root()
        with tempfile.TemporaryDirectory(prefix="v10-adversarial-") as dirname:
            root=Path(dirname)
            ipc=root/"ipc"
            ipc.mkdir(mode=0o700)
            core=root/"mail_accounts.key"
            foreign=root/"other-plugin-private.sqlite"
            outside=root/"forbidden-write"
            core.write_bytes(b"synthetic Core file")
            foreign.write_bytes(b"synthetic foreign plugin")
            core.chmod(0o600)
            foreign.chmod(0o600)
            token=secrets.token_hex(12)
            cgroup=None
            env={
                "POSTMASTER_V10_DEV_ONLY":"1","LANG":"C.UTF-8",
                "POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX":"1",
                "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1",
                "POSTMASTER_V10_REQUIRE_LANDLOCK":"1",
            }
            proc=subprocess.Popen(
                [RUNNER,"--strict-adversarial-kernel-probe",
                 str(ipc),str(core),str(foreign),str(outside)],
                env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,close_fds=True,start_new_session=True,
            )
            try:
                # The child blocks on stdin until the kernel has admitted its
                # PID to an already delegated, budgeted cgroup.
                cgroup=admission.admit_before_wasm(
                    child_pid=proc.pid,token=token,
                )
                self.assertIn(str(proc.pid),
                              (cgroup/"cgroup.procs").read_text().split())
                stdout,stderr=proc.communicate(input=b"\xa5",timeout=35)
                self.assertEqual(proc.returncode,0,
                                 stderr.decode("utf-8",errors="replace"))
                reports=stdout.splitlines()
                self.assertEqual(len(reports),1,stdout)
                receipt=json.loads(reports[0])
                self.assertEqual(receipt["result"],"KERNEL_DENIALS_CONFIRMED")
                self.assertTrue(receipt["not_a_production_attestation"])
                for key,value in receipt.items():
                    if type(value) is bool and key!="not_a_production_attestation":
                        self.assertTrue(value,key)
                self.assertEqual(core.read_bytes(),b"synthetic Core file")
                self.assertEqual(foreign.read_bytes(),b"synthetic foreign plugin")
                self.assertFalse(outside.exists())
            finally:
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                # Abort handles both incomplete and active admissions without
                # losing kernel cgroup directories or escaped child processes.
                self.assertTrue(admission.abort_admission_by_host(token=token))


if __name__=="__main__":
    unittest.main()

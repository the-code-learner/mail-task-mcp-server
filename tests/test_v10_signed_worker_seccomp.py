"""Real kernel seccomp policy tests for signed Wasmtime subprocess only.

No test modifies the parent process' seccomp policy. The probe runs as a
separate child of the compiled Rust binary and requires explicit dev opt-in.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

RUNNER = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
HAS_RUNNER = (sys.platform.startswith("linux") and bool(RUNNER)
              and Path(RUNNER).is_file())


@unittest.skipUnless(HAS_RUNNER,"requires compiled Linux Rust v10 signed Runner")
class RealSignedRunnerSeccompTests(unittest.TestCase):
    def test_signed_worker_installs_kernel_filter_and_denies_tcp_exec(self):
        env = {"POSTMASTER_V10_DEV_ONLY": "1", "LANG": "C.UTF-8"}
        result = subprocess.run(
            [RUNNER, "--seccomp-policy-probe"],
            env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        self.assertEqual(len(result.stdout.splitlines()),1)
        outcome = json.loads(result.stdout)
        self.assertEqual(outcome,{
            "seccomp_mode":2,
            "core_parent_signal_denied":True,
            "thread_signal_denied":True,
            "thread_group_signal_denied":True,
            "queued_process_signal_denied":True,
            "queued_thread_signal_denied":True,
            "pidfd_signal_denied":True,
            "ipv4_socket_denied":True,
            "unix_socket_allowed":True,
            "execve_denied":True,
            "process_clone_denied":True,
            "clone3_unavailable":True,
            "io_uring_setup_denied":True,
            "io_uring_enter_denied":True,
            "io_uring_register_denied":True,
            "pidfd_getfd_denied":True,
            "unix_sendto_addressed_denied":True,
            "unix_sendto_unaddressed_allowed":True,
            "unix_sendmsg_denied":True,
            "unix_recvmsg_denied":True,
            "unix_socketpair_denied":True,
        })

    def test_host_test_runner_does_not_inherit_secret_environment(self):
        # The production Core launcher, not this CLI probe, owns filtering.
        src=(Path(__file__).parents[1]/
             "src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        self.assertIn('env = {"POSTMASTER_V10_DEV_ONLY":"1", "LANG":"C.UTF-8"}',src)
        self.assertNotIn("dict(os.environ, POSTMASTER_V10_DEV_ONLY",src)

    def test_signed_worker_applies_filter_before_guest_wasm_read(self):
        path=Path(__file__).parents[1]/"plugin-runner/src/main.rs"
        src=path.read_text()
        block=src[src.index("fn external_worker_os_limits()"):
                  src.index("#[cfg(not(target_os = \"linux\"))]")]
        self.assertLess(block.index("PR_SET_NO_NEW_PRIVS"),
                        block.index("install_signed_worker_filter()"))
        running=src[src.index("fn serve_external_signed_wasm("):
                    src.index("#[tokio::main")]
        self.assertLess(running.index("external_worker_os_limits()?"),
                        running.index("io::stdin()"))


if __name__=="__main__":
    unittest.main()

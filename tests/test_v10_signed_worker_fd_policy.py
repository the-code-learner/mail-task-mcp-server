"""Real signed Rust Runner inherited descriptor admission regression.

Only an isolated child receives the extra descriptor; the Python test process
is never seccomp-constrained. No guest WASM is read in these probes.
"""
from __future__ import annotations

import json
import os
import select
import signal
import time
from pathlib import Path
import subprocess
import sys
import unittest

RUNNER = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
HAS_RUNNER = (
    sys.platform.startswith("linux") and bool(RUNNER)
    and Path(RUNNER).is_file()
)


class StaticInheritedFDContract(unittest.TestCase):
    def test_core_closes_all_other_descriptors_and_cleans_environment(self):
        src = (Path(__file__).parents[1] /
               "src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        self.assertIn("close_fds=True", src)
        self.assertIn("stdin=subprocess.PIPE", src)
        self.assertIn("stdout=subprocess.DEVNULL", src)
        self.assertIn("stderr=subprocess.PIPE", src)
        self.assertIn('env["POSTMASTER_V10_CORE_PARENT_PID"] = str(os.getpid())', src)
        self.assertIn('env = {"POSTMASTER_V10_DEV_ONLY":"1", "LANG":"C.UTF-8"}', src)

    def test_guest_bytes_never_precede_inherited_fd_guard(self):
        src = (Path(__file__).parents[1] /
               "plugin-runner/src/main.rs").read_text()
        running = src[src.index("fn serve_external_signed_wasm("):
                      src.index("#[tokio::main")]
        self.assertLess(
            running.index("fd_guard_v10::require_clean_inherited_fds()?"),
            running.index("io::stdin()"),
        )
        self.assertLess(
            running.index("parent_liveness_v10::arm_core_parent_from_host()?"),
            running.index("fd_guard_v10::require_clean_inherited_fds()?"),
        )
        self.assertLess(
            running.index("parent_liveness_v10::assert_parent_still_armed"),
            running.index("io::stdin()"),
        )


@unittest.skipUnless(HAS_RUNNER, "requires compiled Linux Rust v10 signed Runner")
class RealInheritedFDGuard(unittest.TestCase):
    def _run_probe(self, **kwargs):
        return subprocess.run(
            [RUNNER, "--inherited-fd-policy-probe"],
            env={"POSTMASTER_V10_DEV_ONLY": "1", "LANG": "C.UTF-8"},
            stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15, check=False,
            **kwargs,
        )

    def test_clean_stdio_only_is_accepted(self):
        result = self._run_probe()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(result.stdout), {"inherited_stdio_only": True})

    def test_injected_real_inherited_pipe_is_rejected(self):
        read_fd, write_fd = os.pipe()
        try:
            # pass_fds explicitly defeats normal close_fds inheritance and
            # reproduces a compromised/misconfigured Core launcher.
            result = self._run_probe(pass_fds=(read_fd,))
        finally:
            os.close(read_fd)
            os.close(write_fd)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b'"inherited_stdio_only":true', result.stdout)


@unittest.skipUnless(HAS_RUNNER, "requires actual compiled Linux signed Runner")
class RealCoreParentDeathSignal(unittest.TestCase):
    def _probe(self, marker):
        env = {"POSTMASTER_V10_DEV_ONLY":"1", "LANG":"C.UTF-8"}
        if marker is not None:
            env["POSTMASTER_V10_CORE_PARENT_PID"] = marker
        return subprocess.run(
            [RUNNER, "--parent-death-policy-probe"], env=env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=12,
            check=False,
        )

    def test_exact_host_parent_pid_arms_verified_sigkill(self):
        outcome = self._probe(str(os.getpid()))
        self.assertEqual(outcome.returncode, 0,
                         outcome.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(outcome.stdout), {
            "kernel_parent_death_signal": signal.SIGKILL,
            "parent_pid_checked": True,
        })

    def test_missing_stale_noncanonical_or_forged_pid_is_denied(self):
        for marker in (None, "", "1", "0", str(os.getpid()+1),
                       "0"+str(os.getpid()), "+3", "-5", "other"):
            with self.subTest(marker=marker):
                outcome = self._probe(marker)
                self.assertNotEqual(outcome.returncode, 0)
                self.assertNotIn(b'"parent_pid_checked":true', outcome.stdout)

    def test_kernel_kills_original_runner_when_core_process_exits(self):
        if not Path("/proc/self/stat").is_file():
            self.skipTest("Linux procfs process liveness unavailable")
        # A separate Python Core simulation starts and arms the genuine
        # Rust process; its NORMAL exit must trigger kernel PDEATHSIG.
        # The process is NOT allowed to wait out the Runner's 12 s hold.
        parent_script = (
            "import json,os,select,subprocess,sys\n"
            "env={'POSTMASTER_V10_DEV_ONLY':'1','LANG':'C.UTF-8',"
            "'POSTMASTER_V10_CORE_PARENT_PID':str(os.getpid())}\n"
            "p=subprocess.Popen([sys.argv[1],'--parent-death-hold-probe'],"
            "env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,"
            "stderr=subprocess.DEVNULL)\n"
            "if not select.select([p.stdout],[],[],5)[0]:\n"
            " p.kill();sys.exit(7)\n"
            "data=json.loads(p.stdout.readline())\n"
            "if data != {'armed':True}:\n"
            " p.kill();sys.exit(8)\n"
            "print(json.dumps({'pid':p.pid,'armed':True}),flush=True)\n"
        )
        parent = subprocess.run(
            [sys.executable, "-c", parent_script, RUNNER],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=9,
            check=False,
        )
        self.assertEqual(parent.returncode, 0,
                         parent.stderr.decode(errors="replace"))
        proof = json.loads(parent.stdout)
        self.assertTrue(proof["armed"])
        pid = proof["pid"]
        def terminated():
            try:
                status = Path(f"/proc/{pid}/stat").read_text()
            except FileNotFoundError:
                return True
            return status.rsplit(") ", 1)[-1].startswith(("Z", "X"))
        try:
            until = time.monotonic() + 3
            while time.monotonic() < until and not terminated():
                time.sleep(.025)
            self.assertTrue(terminated(),
                            "signed Runner survived the original Core's exit")
        finally:
            if not terminated():
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


if __name__ == "__main__":
    unittest.main()

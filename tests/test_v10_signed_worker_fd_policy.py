"""Real signed Rust Runner inherited descriptor admission regression.

Only an isolated child receives the extra descriptor; the Python test process
is never seccomp-constrained. No guest WASM is read in these probes.
"""
from __future__ import annotations

import json
import os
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


if __name__ == "__main__":
    unittest.main()

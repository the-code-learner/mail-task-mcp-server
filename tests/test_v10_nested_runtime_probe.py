"""Offline safety and classification tests for the disposable nested-runtime CI."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

PROBE_FILE = Path(__file__).with_name("v10_nested_runtime_probe.py")
spec = importlib.util.spec_from_file_location("nested_runtime_probe", PROBE_FILE)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class NestedRuntimeProbeTests(unittest.TestCase):
    def test_podman_outer_has_no_privileged_host_mounts_or_socket(self):
        for profile in ("baseline", "hardened"):
            with self.subTest(profile=profile):
                argv = mod.podman_base(profile)
                for forbidden in ("--privileged", "--device", "--mount",
                                  "--pid=host", "--network=host", "--runtime=sysbox-runc"):
                    self.assertNotIn(forbidden, argv)
                self.assertNotIn("/var/run/docker.sock", " ".join(argv))
                self.assertIn("10002:10002", argv)
                self.assertIn("bridge", argv)
                if profile == "hardened":
                    for required in ("--read-only", "--cap-drop",
                                     "--security-opt", "no-new-privileges"):
                        self.assertIn(required, argv)

    def test_verdict_does_not_confuse_probe_completion_with_nested_success(self):
        verdict = mod.result("podman-rootless", "baseline",
                             "nested_launch_failed", "kernel_denied_operation")
        self.assertFalse(verdict["nested_containers_verified"])
        self.assertFalse(verdict["privileged_used"])
        self.assertFalse(verdict["host_docker_socket_mounted"])
        self.assertFalse(verdict["host_sysctl_or_runtime_changed"])
        self.assertFalse(verdict["production_data_or_secrets_used"])
        self.assertTrue(mod.result("docker-rootless", "hardened",
                                   "nested_verified", "two_inner_containers")[
                                       "nested_containers_verified"])

    def test_blocker_reasons_are_bounded(self):
        self.assertEqual(mod.diagnostic("cannot clone: Operation not permitted"),
                         "kernel_denied_operation")
        self.assertEqual(mod.diagnostic("unknown or invalid runtime name: sysbox-runc"),
                         "sysbox_runtime_not_registered")
        self.assertLess(len(mod.diagnostic("sensitive-secret-123")), 80)
        self.assertNotIn("sensitive-secret-123", mod.diagnostic("sensitive-secret-123"))

    def test_sysbox_is_rejected_if_host_runtime_not_preinstalled(self):
        denied = subprocess.CompletedProcess(
            ["docker", "run"], 125, "",
            "unknown or invalid runtime name: sysbox-runc")
        with patch.object(mod, "docker_info", return_value={"runc": {}}), \
             patch.object(mod, "command", return_value=denied) as executor:
            verdict = mod.probe_sysbox()
        self.assertEqual(verdict["status"], "host_runtime_missing")
        self.assertFalse(verdict["nested_containers_verified"])
        cmd = executor.call_args.args[0]
        self.assertIn("--runtime=sysbox-runc", cmd)
        self.assertNotIn("--privileged", cmd)

    def test_inner_workload_does_not_inherit_core_storage_or_socket(self):
        for script in (mod.INNER_SENTINEL, mod.INNER_VERIFY):
            self.assertIn("/var/run/docker.sock", script)
            self.assertIn("/data", script)
            self.assertIn("/host", script)
            self.assertIn("/etc/os-release", script)
        self.assertIn("test ! -e /tmp/pm-ci-isolation-marker", mod.INNER_VERIFY)


if __name__ == "__main__":
    unittest.main()

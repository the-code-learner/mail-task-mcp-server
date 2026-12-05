"""Host-side Docker lifecycle controller unit tests, no Docker daemon required."""
from __future__ import annotations
import json
import subprocess
import unittest

from postmaster.plugin_docker_lifecycle_v10 import (
    DockerWorkerController, LifecycleError, WorkerLaunch,
)
from postmaster.plugin_permissions_v10 import PluginIdentity
from postmaster.plugin_supervisor_registry_v10 import WorkerSupervisorRegistry

ID = "sha256:" + "d" * 64
ALPHA = PluginIdentity("com.postmaster.alpha", "a" * 64)
BETA = PluginIdentity("com.postmaster.beta", "b" * 64)


class DockerStub:
    def __init__(self):
        self.commands = []
        self.state = {}
        self.fail_stop = False
        self.bad_stop_state = False

    def __call__(self, argv, **kwargs):
        self.commands.append(argv)
        assert kwargs["timeout"] == 20
        assert kwargs["capture_output"] and kwargs["check"] is False
        op = argv[1]
        if op == "image":
            result = ID
        elif op == "run":
            name = argv[argv.index("--name") + 1]
            self.state[name] = {"Running": True, "Pid": 12345}
            result = "e" * 64
        elif op == "inspect":
            result = json.dumps(self.state[argv[2]])
        elif op == "stop":
            if self.fail_stop:
                return subprocess.CompletedProcess(argv, 1, "", "secret excluded")
            if not self.bad_stop_state:
                self.state[argv[-1]] = {"Running": False, "Pid": 0}
            result = argv[-1]
        elif op == "rm":
            self.state.pop(argv[2], None)
            result = argv[2]
        else:
            raise AssertionError(argv)
        return subprocess.CompletedProcess(argv, 0, result, "")


class LifecycleUnitTests(unittest.TestCase):
    def setUp(self):
        self.stub = DockerStub()
        self.registry = WorkerSupervisorRegistry()
        self.ctl = DockerWorkerController(self.registry, execute=self.stub)

    def test_start_and_verified_stop(self):
        spec = WorkerLaunch("pm-v10-ci-alpha", 10002, ALPHA, ID)
        self.ctl.start(spec)
        self.assertEqual(self.registry.resolve_peer(10002), ALPHA)
        cmd = next(x for x in self.stub.commands if x[1] == "run")
        self.assertIn("--network", cmd)
        self.assertEqual(cmd[cmd.index("--network") + 1], "none")
        self.assertEqual(cmd[cmd.index("--user") + 1], "10002:10002")
        self.assertIn("--read-only", cmd)
        self.assertNotIn("/var/run/docker.sock", cmd)
        self.assertNotIn("/data", cmd)
        self.assertEqual(cmd[-1], ID)
        self.ctl.stop_and_retire(spec.name)
        self.assertIsNone(self.registry.resolve_peer(10002))
        self.assertEqual(self.ctl.managed_names(), ())
        self.assertFalse(any(x in ("prune", "down", "-v", "--volume", "--volumes-from") for row in self.stub.commands for x in row))

    def test_two_workers_are_independent(self):
        self.ctl.start(WorkerLaunch("pm-v10-ci-alpha", 10002, ALPHA, ID))
        self.ctl.start(WorkerLaunch("pm-v10-ci-beta", 10003, BETA, ID))
        self.ctl.stop_and_retire("pm-v10-ci-beta")
        self.assertEqual(self.registry.resolve_peer(10002), ALPHA)
        self.assertIsNone(self.registry.resolve_peer(10003))
        self.ctl.stop_and_retire("pm-v10-ci-alpha")

    def test_failed_stop_keeps_registry_disabled_and_reserved(self):
        self.ctl.start(WorkerLaunch("pm-v10-ci-alpha", 10002, ALPHA, ID))
        self.stub.fail_stop = True
        with self.assertRaises(LifecycleError):
            self.ctl.stop_and_retire("pm-v10-ci-alpha")
        self.assertIsNone(self.registry.resolve_peer(10002))
        with self.assertRaises(ValueError):
            self.registry.register_by_host(uid=10002, identity=BETA)
        self.assertEqual(self.ctl.managed_names(), ("pm-v10-ci-alpha",))

    def test_unverified_exit_never_retires(self):
        self.ctl.start(WorkerLaunch("pm-v10-ci-alpha", 10002, ALPHA, ID))
        self.stub.bad_stop_state = True
        with self.assertRaises(LifecycleError):
            self.ctl.stop_and_retire("pm-v10-ci-alpha")
        self.assertIsNone(self.registry.resolve_peer(10002))
        self.assertEqual(self.ctl.managed_names(), ("pm-v10-ci-alpha",))

    def test_rejects_unpinned_or_invalid_spec(self):
        for image in ("python:latest", "sha256:" + "z" * 64, ""):
            with self.assertRaises(ValueError):
                WorkerLaunch("pm-v10-ci-alpha", 10002, ALPHA, image)
        for name in ("../../host", "alpha", "pm-v10-ci-alpha;rm"):
            with self.assertRaises(ValueError):
                WorkerLaunch(name, 10002, ALPHA, ID)
        with self.assertRaises(ValueError):
            WorkerLaunch("pm-v10-ci-alpha", 0, ALPHA, ID)


if __name__ == "__main__":
    unittest.main()

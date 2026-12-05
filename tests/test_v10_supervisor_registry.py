"""Trusted supervisor registry regression tests (no OS process spawning)."""
import unittest
from postmaster.plugin_permissions_v10 import PluginIdentity
from postmaster.plugin_supervisor_registry_v10 import WorkerSupervisorRegistry

ALPHA = PluginIdentity("com.postmaster.alpha", "a" * 64)
ALPHA_NEW = PluginIdentity("com.postmaster.alpha", "c" * 64)
BETA = PluginIdentity("com.postmaster.beta", "b" * 64)


class WorkerSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.registry = WorkerSupervisorRegistry()

    def test_isolated_unique_worker_identifiers(self):
        self.registry.register_by_host(uid=10002, identity=ALPHA)
        self.registry.register_by_host(uid=10003, identity=BETA)
        self.assertEqual(self.registry.resolve_peer(10002), ALPHA)
        self.assertEqual(self.registry.resolve_peer(10003), BETA)
        self.assertIsNone(self.registry.resolve_peer(10004))

    def test_duplicate_uid_and_plugin_id_rejected(self):
        self.registry.register_by_host(uid=10002, identity=ALPHA)
        with self.assertRaises(ValueError):
            self.registry.register_by_host(uid=10002, identity=BETA)
        with self.assertRaises(ValueError):
            self.registry.register_by_host(uid=10003, identity=ALPHA_NEW)

    def test_disable_blocks_only_one_plugin_and_no_implicit_reenable(self):
        self.registry.register_by_host(uid=10002, identity=ALPHA)
        self.registry.register_by_host(uid=10003, identity=BETA)
        self.assertTrue(self.registry.disable_by_host(BETA.plugin_id))
        self.assertIsNone(self.registry.resolve_peer(10003))
        self.assertEqual(self.registry.resolve_peer(10002), ALPHA)
        self.assertFalse(self.registry.disable_by_host(BETA.plugin_id))
        with self.assertRaises(ValueError):
            self.registry.register_by_host(uid=10003, identity=BETA)

    def test_retirement_requires_disable_and_verified_exit(self):
        self.registry.register_by_host(uid=10002, identity=ALPHA)
        with self.assertRaises(ValueError):
            self.registry.retire_after_exit_by_host(ALPHA.plugin_id, exit_confirmed=True)
        self.registry.disable_by_host(ALPHA.plugin_id)
        with self.assertRaises(ValueError):
            self.registry.retire_after_exit_by_host(ALPHA.plugin_id, exit_confirmed=False)
        self.registry.retire_after_exit_by_host(ALPHA.plugin_id, exit_confirmed=True)
        self.assertIsNone(self.registry.resolve_peer(10002))
        record = self.registry.register_by_host(uid=10002, identity=ALPHA_NEW)
        self.assertEqual(record.identity.artifact_sha256, "c" * 64)
        self.assertEqual(record.generation, 2)

    def test_invalid_uid_rejected(self):
        for uid in (0, -1, 65534, True, 1.0):
            with self.assertRaises((ValueError, TypeError)):
                self.registry.register_by_host(uid=uid, identity=ALPHA)

    def test_snapshot_is_immutable_and_retains_disabled_generation(self):
        record = self.registry.register_by_host(uid=10002, identity=ALPHA)
        self.assertTrue(record.active)
        self.registry.disable_by_host(ALPHA.plugin_id)
        snapshot = self.registry.snapshot_by_host()
        self.assertEqual(len(snapshot), 1)
        self.assertFalse(snapshot[0].active)
        self.assertEqual(snapshot[0].generation, record.generation)


if __name__ == "__main__":
    unittest.main()

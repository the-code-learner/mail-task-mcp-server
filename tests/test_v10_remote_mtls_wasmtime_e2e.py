"""Actual signed Rust/Wasmtime guest using original Core under real mTLS witness.

This is genuine TLS1.3, independently signed admin/owner RSA sessions, five
original Core signed WIT consents, Ed25519 guest and actual provider TLS stub.
The witness listener is in-process *only to test wire correctness*; neither
same-host failover nor reference SQLite proves separate production trust.
"""
from __future__ import annotations

import shutil
import unittest
from unittest.mock import patch

from postmaster.plugin_core_broker_witness_v10 import (
    BrokerWitnessDenied, WitnessedPermissionBroker,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_core_egress_policy_v10 import EgressDenied
from postmaster.plugin_permissions_v10 import PluginPermissionDenied
# Import fixture modules rather than TestCase classes: unittest discovery
# must run only THIS file's three network/Rust regressions here.
import test_v10_remote_mtls_broker_witness as remote_fixture
import test_v10_signed_access_owner_wasmtime_full_chain as signed_fixture
from test_v10_signed_external_wasm_installer import REAL_RUNNER
from test_v10_core_pinned_https import FakeConnection


@unittest.skipUnless(
    REAL_RUNNER, "nonroot Linux compiled Rust Component Model runner needed",
)
class RealTLSWitnessSignedGuestTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        remote = remote_fixture.RealMutualTLSRemoteWitnessTests(
            "test_tls13_two_way_cert_auth_no_ledger_cross_access_or_redirect",
        )
        remote.setUp()
        self.remote = remote
        self.addCleanup(remote.doCleanups)
        signed = signed_fixture.SignedJwtOwnerRealWasmtimeFullChainTests(
            "test_real_four_import_Rust_guest_denied_until_both_owner_ACLs_and_all_five_consents",
        )
        created = []

        def factory(path):
            original = WitnessedPermissionBroker(
                path, witness=remote.client, bootstrap_new=True,
            )
            created.append(original)
            return original

        with patch(
            "test_v10_signed_external_wasm_installer.PermissionBroker",
            new=factory,
        ):
            await signed.asyncSetUp()
        self.signed = signed
        self.addAsyncCleanup(signed.asyncTearDown)
        self.addCleanup(signed.doCleanups)
        self.assertEqual(len(created), 1)
        self.assertIs(signed.base.broker, created[0])
        self.assertGreater(remote.client.read_by_host().sequence, 1)
        self.assertEqual(FakeConnection.events, [])

    @staticmethod
    def _send_count():
        return len([x for x in FakeConnection.events if x[0] == "send"])

    async def test_real_signed_browser_five_grants_and_complete_broker_replay_under_mTLS(self):
        self.signed.grant_owner_management()
        self.signed.grant_all_five()
        result = await self.signed.older.fixture.evaluate()
        self.assertEqual((result.slot_count, result.proposed_scalar), (4, 2297))
        self.assertEqual(self._send_count(), 1)
        before = self.remote.directory / "authentic-pre-revocation.sqlite"
        shutil.copyfile(self.signed.base.broker._path, before)
        older = self.remote.client.read_by_host()
        page = self.signed.revoke_original_owner("contact_1")
        self.assertIn("Previous consent grants revoked: 3", page)
        current = self.remote.client.read_by_host()
        self.assertGreater(current.sequence, older.sequence)
        shutil.copyfile(before, self.signed.base.broker._path)
        with self.assertRaises((
            BrokerWitnessDenied, PluginPermissionDenied,
            SurfaceDenied, EgressDenied,
        )):
            await self.signed.older.fixture.evaluate()
        self.assertEqual(self._send_count(), 1)
        self.assertEqual(self.signed.base.services._leases, {})
        self.assertEqual(self.signed.base.quota.status_by_host().in_flight, 0)
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(
                self.signed.base.broker._path,
                witness=self.remote.client,
            )
        self.assertEqual(self.remote.client.read_by_host(), current)

    async def test_real_signed_guest_no_provider_get_after_tls_witness_outage(self):
        self.signed.grant_owner_management()
        self.signed.grant_all_five()
        self.remote._stop_server()
        with self.assertRaises((
            BrokerWitnessDenied, PluginPermissionDenied,
            SurfaceDenied, EgressDenied,
        )):
            await self.signed.older.fixture.evaluate()
        self.assertEqual(self._send_count(), 0)
        self.assertEqual(self.signed.base.services._leases, {})
        self.assertEqual(self.signed.base.quota.status_by_host().in_flight, 0)

    async def test_original_four_real_WIT_callbacks_but_independent_TLS_dies_pre_receipt(self):
        self.signed.grant_owner_management()
        self.signed.grant_all_five()
        original = self.signed.base.adapter._runner.invoke_signed

        def lose_remote_after_signed_imports(*args, **kwargs):
            proposal = original(*args, **kwargs)
            # All four actual Rust guest callbacks and the one approved
            # Core-owned provider GET have finished before we isolate TLS.
            self.remote._stop_server()
            return proposal

        self.signed.base.adapter._runner.invoke_signed = lose_remote_after_signed_imports
        with self.assertRaises((
            BrokerWitnessDenied, PluginPermissionDenied,
            SurfaceDenied, EgressDenied,
        )):
            await self.signed.older.fixture.evaluate()
        self.assertEqual(self._send_count(), 1)
        self.assertEqual(self.signed.base.services._leases, {})
        self.assertEqual(self.signed.base.quota.status_by_host().in_flight, 0)


if __name__ == "__main__":
    unittest.main()

"""Real signed JWT owner browser -> FIVE grants -> Rust Wasmtime with full broker witness.

This tests original real multi-slot guest with the ACTUAL original CRM/HTTPS
sources on a witnessed PermissionBroker. The remote CAS is a test-only fake;
the test does not claim independent production durability or deployability.
"""
from __future__ import annotations

import shutil
import unittest
from unittest.mock import patch

from postmaster.plugin_core_broker_witness_v10 import (
    BrokerWitnessDenied, WitnessedPermissionBroker,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import PluginPermissionDenied
from postmaster.plugin_core_egress_policy_v10 import EgressDenied
from test_v10_broker_external_snapshot_witness import FakeExternalCAS
from test_v10_signed_access_owner_wasmtime_full_chain import (
    SignedJwtOwnerRealWasmtimeFullChainTests,
)
from test_v10_signed_external_wasm_installer import REAL_RUNNER
from test_v10_core_pinned_https import FakeConnection


@unittest.skipUnless(
    REAL_RUNNER, "nonroot Linux Rust/Wasmtime Component Model runner required",
)
class WitnessedSignedAccessOwnerRealWasmtimeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.witness = FakeExternalCAS()
        self.created = []

        def witnessed_factory(path):
            original = WitnessedPermissionBroker(
                path, witness=self.witness, bootstrap_new=True,
            )
            self.created.append(original)
            return original

        signed = SignedJwtOwnerRealWasmtimeFullChainTests(
            "test_real_four_import_Rust_guest_denied_until_both_owner_ACLs_and_all_five_consents",
        )
        # Replace ONLY the original Core broker created by the original real
        # installer. All signed JWT, WSGI, grants, four actual Wasmtime WIT
        # imports, actual Core CRM/egress and final fences remain unmodified.
        with patch(
            "test_v10_signed_external_wasm_installer.PermissionBroker",
            new=witnessed_factory,
        ):
            await signed.asyncSetUp()
        self.signed = signed
        self.addAsyncCleanup(signed.asyncTearDown)
        self.addCleanup(signed.doCleanups)
        self.assertEqual(len(self.created), 1)
        self.assertIs(signed.base.broker, self.created[0])
        self.assertGreater(self.witness.state.sequence, 1)
        self.assertEqual(FakeConnection.events, [])

    async def test_real_signed_admin_owner_five_grants_and_Rust_guest_replay_denied(self):
        self.signed.grant_owner_management()
        self.signed.grant_all_five()
        result = await self.signed.older.fixture.evaluate()
        self.assertEqual(result.proposed_scalar, 2297)
        self.assertEqual(result.slot_count, 4)
        sent = lambda:len([
            x for x in FakeConnection.events if x[0] == "send"
        ])
        self.assertEqual(sent(), 1)
        before_revoke = self.signed.base.folder / "before-owner-revoke.sqlite"
        shutil.copyfile(self.signed.base.broker._path, before_revoke)
        original_state = self.witness.state
        page = self.signed.revoke_original_owner("contact_1")
        self.assertIn("Previous consent grants revoked: 3", page)
        self.assertGreater(
            self.witness.state.sequence, original_state.sequence,
        )
        # Both signed WebUI grants and full historical broker audits are
        # restored to an AUTHENTIC older copy: remote monotonic CAS did not
        # rewind. Cached signed guest and core services MUST fail closed.
        shutil.copyfile(before_revoke, self.signed.base.broker._path)
        with self.assertRaises((
            BrokerWitnessDenied,PluginPermissionDenied,
            SurfaceDenied,EgressDenied,
        )):
            await self.signed.older.fixture.evaluate()
        self.assertEqual(sent(), 1)
        self.assertEqual(self.signed.base.services._leases, {})
        self.assertEqual(self.signed.base.quota.status_by_host().in_flight, 0)
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(
                self.signed.base.broker._path, witness=self.witness,
            )

    async def test_real_signed_guest_rejected_if_independent_witness_unreachable(self):
        self.signed.grant_owner_management()
        self.signed.grant_all_five()
        self.witness.unavailable = True
        with self.assertRaises((
            BrokerWitnessDenied,PluginPermissionDenied,
            SurfaceDenied,EgressDenied,
        )):
            await self.signed.older.fixture.evaluate()
        self.assertEqual([
            x for x in FakeConnection.events if x[0] == "send"
        ], [])
        self.assertEqual(self.signed.base.services._leases, {})
        self.assertEqual(self.signed.base.quota.status_by_host().in_flight, 0)


if __name__ == "__main__":
    unittest.main()

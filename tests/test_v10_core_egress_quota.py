"""Core-only rate/concurrency scopes around DNS-pinned HTTPS attempts.

No real network calls. Reuses the existing exact Core session/ACL/grant
fixtures and the deterministic HTTPS peer to test reservation lifecycle.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from postmaster.plugin_core_egress_quota_v10 import (
    CoreEgressQuotaGate, CoreEgressQuotaPolicy, EgressQuotaDenied,
)
from postmaster.plugin_core_pinned_https_v10 import CoreHttpsTransportDenied
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from test_v10_core_pinned_https import (
    CorePinnedHttpsTests,FakeConnection,FakeResponse,dns,A,ART,
)


class CoreQuotaGatingTests(unittest.TestCase):
    def setUp(self):
        CorePinnedHttpsTests.setUp(self)
        self.gate=CoreEgressQuotaGate(
            policy=CoreEgressQuotaPolicy(
                max_attempts=2,window_seconds=60,max_inflight=1,
            ),
        )

    def grant(self):
        return CorePinnedHttpsTests.grant(self)

    def lease(self):
        return CorePinnedHttpsTests.lease(self)

    def execute(self,token=None):
        return self.transport.execute_by_host(
            planner=self.planner,
            lease=self.lease() if token is None else token,
            quota_gate=self.gate,
        )

    def test_exact_two_attempts_then_deny_without_dns(self):
        self.grant()
        self.assertEqual(self.execute().status,200)
        self.assertEqual(self.execute().status,200)
        self.assertEqual(self.gate.status_by_host().in_flight,0)
        self.assertEqual(self.gate.status_by_host().tracked_scopes,1)
        self.lookup.reset_mock()
        with self.assertRaises(EgressQuotaDenied):
            self.execute()
        self.lookup.assert_not_called()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),2)

    def test_network_failure_still_consumes_rate_but_releases_inflight(self):
        self.grant()
        FakeConnection.response=FakeResponse(status=503)
        for _ in range(2):
            with self.assertRaises(CoreHttpsTransportDenied):
                self.execute()
            self.assertEqual(self.gate.status_by_host().in_flight,0)
        self.lookup.reset_mock()
        with self.assertRaises(EgressQuotaDenied):
            self.execute()
        self.lookup.assert_not_called()

    def test_dns_blocking_and_revocation_release_concurrent_slot(self):
        self.grant()
        self.lookup.return_value=[dns("127.0.0.1")]
        with self.assertRaises(CoreHttpsTransportDenied):
            self.execute()
        self.assertEqual(self.gate.status_by_host().in_flight,0)
        self.lookup.return_value=[dns()]
        self.assertEqual(self.execute().status,200)

    def test_concurrent_attempt_gate_refuses_excess_without_waiting(self):
        self.grant()
        pending=self.planner._redeem_for_transport_by_host(self.lease())
        p=self.gate.acquire_by_host(pending)
        self.assertEqual(self.gate.status_by_host().in_flight,1)
        with self.assertRaises(EgressQuotaDenied):
            self.gate.acquire_by_host(pending)
        self.assertTrue(self.gate.release_by_host(p))
        self.assertFalse(self.gate.release_by_host(p))
        p2=self.gate.acquire_by_host(pending)
        self.assertTrue(self.gate.release_by_host(p2))
        with self.assertRaises(EgressQuotaDenied):
            self.gate.acquire_by_host(pending)

    def test_different_tenant_install_and_generation_have_separate_counters(self):
        self.grant()
        pending=self.planner._redeem_for_transport_by_host(self.lease())
        scopes=[
            pending,
            replace(pending,caller=TrustedCaller("bob","tenant-b")),
            replace(pending,generation=5),
            replace(pending,artifact=VerifiedArtifact(
                ART.plugin_id,"inst_another123","c"*64,
            )),
        ]
        for scope in scopes:
            p=self.gate.acquire_by_host(scope)
            self.gate.release_by_host(p)
        self.assertEqual(self.gate.status_by_host().tracked_scopes,4)
        # Repeated attempts for the original signed incarnation cannot
        # borrow capacity from any other tenant/installation/generation.
        p=self.gate.acquire_by_host(scopes[0])
        self.gate.release_by_host(p)
        with self.assertRaises(EgressQuotaDenied):
            self.gate.acquire_by_host(scopes[0])
        for scope in scopes[1:]:
            p=self.gate.acquire_by_host(scope)
            self.gate.release_by_host(p)

    def test_monotonic_window_reset_never_relaxes_concurrency_limit(self):
        self.grant()
        p=self.planner._redeem_for_transport_by_host(self.lease())
        with mock.patch(
            "postmaster.plugin_core_egress_quota_v10.time.monotonic",
            return_value=100.0,
        ):
            a=self.gate.acquire_by_host(p)
        with mock.patch(
            "postmaster.plugin_core_egress_quota_v10.time.monotonic",
            return_value=162.0,
        ):
            with self.assertRaises(EgressQuotaDenied):
                # First token is still active; window reset cannot allow
                # another concurrent request until it is released.
                self.gate.acquire_by_host(p)
            self.assertTrue(self.gate.release_by_host(a))
            b=self.gate.acquire_by_host(p)
            self.assertTrue(self.gate.release_by_host(b))

    def test_exact_generation_retirement_does_not_cancel_unrelated_permits(self):
        self.grant()
        pending=self.planner._redeem_for_transport_by_host(self.lease())
        a=self.gate.acquire_by_host(pending)
        b=self.gate.acquire_by_host(replace(pending,generation=5))
        self.assertEqual(self.gate.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=3,
        ),0)
        self.assertEqual(self.gate.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
        ),1)
        self.assertFalse(self.gate.release_by_host(a))
        self.assertTrue(self.gate.release_by_host(b))
        self.assertEqual(self.gate.status_by_host().tracked_scopes,1)

    def test_scope_retire_during_network_must_not_reauthorize_remote_effect(self):
        self.grant()
        pending=self.planner._redeem_for_transport_by_host(self.lease())
        permit=self.gate.acquire_by_host(pending)
        self.gate.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
        )
        self.assertFalse(self.gate.release_by_host(permit))
        # Quotas do not replace the real Core session/grant ledger: only
        # disabling the installation revokes an already authorized lease.
        self.auth.disable_installation_by_host(
            ART,tenant_id="tenant-a",authorized_actor="alice",
            user_confirmed=True,expected_generation=4,
        )
        with self.assertRaises(Exception):
            self.planner._verify_live_transport_by_host(pending)

    def test_invalid_budget_values_cannot_be_chosen_by_plugin(self):
        for kwargs in (
            {"max_attempts":0},{"max_attempts":601},
            {"window_seconds":0},{"window_seconds":9999},
            {"max_inflight":0},{"max_inflight":17},
            {"max_attempts":True},
        ):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                CoreEgressQuotaPolicy(**kwargs)
        with self.assertRaises(TypeError):
            CoreEgressQuotaGate(policy={"max_attempts":9999})
        self.assertEqual(self.gate.status_by_host().in_flight,0)


if __name__=="__main__":
    unittest.main()

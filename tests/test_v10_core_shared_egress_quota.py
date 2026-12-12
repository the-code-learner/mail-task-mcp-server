"""Cross-process SQLite HTTP quota admission and crash-conservative tests.

No real external calls. SQLite is the real kernel-backed file store and
transaction protocol. The shared gate never grants permissions; all actual
Core HTTPS access still requires a redeemed plan plus the session/grant ACL.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import os
import select
import subprocess
import sys
import textwrap
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination, EgressDenied,
)
from postmaster.plugin_core_egress_quota_v10 import (
    CoreEgressQuotaPolicy,EgressQuotaDenied,
)
from postmaster.plugin_core_shared_egress_quota_v10 import (
    CoreSqliteSharedEgressQuotaGate,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from test_v10_core_pinned_https import (
    A,ART,CorePinnedHttpsTests,FakeConnection,FakeResponse,
)

READY=(os.name=="posix" and hasattr(os,"getuid") and os.getuid()!=0)


@unittest.skipUnless(READY,"only unprivileged POSIX Core may own shared quota file")
class SharedSqliteQuotaTests(unittest.TestCase):
    def setUp(self):
        CorePinnedHttpsTests.setUp(self)
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"shared-quotas.sqlite"
        self.policy=CoreEgressQuotaPolicy(
            max_attempts=3,window_seconds=60,max_inflight=1,
        )
        self.gate=self.open_gate()

    def open_gate(self,policy=None):
        return CoreSqliteSharedEgressQuotaGate(
            db_path=self.db,authority=self.auth,
            policy=policy or self.policy,
        )

    def granted_pending(self):
        CorePinnedHttpsTests.grant(self)
        return self.planner._redeem_for_transport_by_host(
            CorePinnedHttpsTests.lease(self),
        )

    def effect(self):
        return self.transport.execute_by_host(
            planner=self.planner,lease=CorePinnedHttpsTests.lease(self),
            quota_gate=self.gate,
        )

    def test_persistent_rate_counts_across_separate_core_instances(self):
        pending=self.granted_pending()
        first=self.open_gate()
        second=self.open_gate()
        for gate in (first,second,self.gate):
            permit=gate.acquire_by_host(pending)
            self.assertTrue(gate.release_by_host(permit))
            self.assertFalse(gate.release_by_host(permit))
        with self.assertRaises(EgressQuotaDenied):
            first.acquire_by_host(pending)
        self.assertEqual(self.gate.status_by_host().in_flight,0)
        self.assertEqual(self.gate.status_by_host().tracked_scopes,1)
        self.assertEqual(self.db.stat().st_mode & 0o777,0o600)

    def test_simultaneous_workers_share_one_inflight_slot(self):
        pending=self.granted_pending()
        workers=[self.open_gate() for _ in range(12)]
        barrier=threading.Barrier(len(workers))
        def one(gate):
            barrier.wait(timeout=5)
            try:
                return gate.acquire_by_host(pending)
            except EgressQuotaDenied:
                return None
        with ThreadPoolExecutor(max_workers=len(workers)) as pool:
            result=list(pool.map(one,workers))
        good=[permit for permit in result if permit is not None]
        self.assertEqual(len(good),1)
        self.assertEqual(self.gate.status_by_host().in_flight,1)
        self.assertTrue(self.gate.release_by_host(good[0]))
        self.assertEqual(self.gate.status_by_host().in_flight,0)

    def test_shared_rate_gate_stops_dns_and_consumes_one_shot_core_lease(self):
        CorePinnedHttpsTests.grant(self)
        self.assertEqual(self.effect().status,200)
        self.assertEqual(self.effect().status,200)
        self.assertEqual(self.effect().status,200)
        self.lookup.reset_mock()
        with self.assertRaises(EgressQuotaDenied):
            self.effect()
        self.lookup.assert_not_called()
        self.assertEqual(len([
            ev for ev in FakeConnection.events if ev[0]=="send"
        ]),3)

    def test_http_failure_releases_shared_slot_but_counts_against_window(self):
        CorePinnedHttpsTests.grant(self)
        FakeConnection.response=FakeResponse(status=503)
        for _ in range(3):
            with self.assertRaises(EgressDenied):
                self.effect()
            self.assertEqual(self.open_gate().status_by_host().in_flight,0)
        self.lookup.reset_mock()
        with self.assertRaises(EgressQuotaDenied):
            self.effect()
        self.lookup.assert_not_called()

    def test_crashed_process_never_automatically_releases_its_permit(self):
        pending=self.granted_pending()
        permit=self.gate.acquire_by_host(pending)
        rebooted=self.open_gate()
        with mock.patch(
            "postmaster.plugin_core_shared_egress_quota_v10.time.time",
            return_value=time.time()+3600,
        ):
            with self.assertRaises(EgressQuotaDenied):
                rebooted.acquire_by_host(pending)
            # Once the simulated clock advances, do not roll it backwards
            # before calling release: the shared clock correctly fails
            # closed on any rollback.
            self.assertFalse(rebooted.release_by_host("f"*32))
            self.assertTrue(rebooted.release_by_host(permit))
        # Reboot does not reduce the concurrency barrier during the idle
        # period even though the sliding window advanced 60+ seconds.
        self.assertEqual(rebooted.status_by_host().in_flight,0)
        self.assertEqual(rebooted.status_by_host().tracked_scopes,1)

    def test_generation_reconciliation_only_after_core_disable_and_approval(self):
        pending=self.granted_pending()
        permit=self.gate.acquire_by_host(pending)
        with self.assertRaises(EgressQuotaDenied):
            self.gate.retire_generation_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                authorized_actor="alice",user_confirmed=True,
            )
        with self.assertRaises(EgressQuotaDenied):
            self.gate.retire_generation_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                authorized_actor="plugin:attacker",user_confirmed=True,
            )
        self.auth.disable_installation_by_host(
            ART,tenant_id="tenant-a",expected_generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        self.assertEqual(self.gate.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            authorized_actor="alice",user_confirmed=True,
        ),1)
        self.assertFalse(self.gate.release_by_host(permit))
        self.assertEqual(self.gate.status_by_host().in_flight,0)
        with sqlite3.connect(self.db) as db:
            audit=db.execute(
                "SELECT retired_permits,actor FROM v10_core_quota_retirement_audit"
            ).fetchall()
        self.assertEqual(audit,[(1,"alice")])

    def test_actual_second_python_process_crash_keeps_exact_slot_reserved(self):
        """Independent interpreter opens SAME SQLite DB; SIGKILL cannot release."""
        pending=self.granted_pending()
        script=textwrap.dedent("""
            import sys
            from pathlib import Path
            from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
            from postmaster.plugin_core_egress_policy_v10 import _Pending,CoreHttpsDestination
            from postmaster.plugin_core_egress_quota_v10 import CoreEgressQuotaPolicy
            from postmaster.plugin_core_shared_egress_quota_v10 import CoreSqliteSharedEgressQuotaGate
            from postmaster.plugin_permissions_v10 import PermissionBroker
            from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
            broker=PermissionBroker(Path(sys.argv[2]))
            authority=CoreAuthorityLedger(broker)
            gate=CoreSqliteSharedEgressQuotaGate(
                db_path=Path(sys.argv[1]),authority=authority,
                policy=CoreEgressQuotaPolicy(
                    max_attempts=3,window_seconds=60,max_inflight=1,
                ),
            )
            pending=_Pending(
                caller=TrustedCaller("alice","tenant-a"),
                artifact=VerifiedArtifact(
                    "com.postmaster.egress","inst_egressdemo1","b"*64,
                ),
                generation=4,
                endpoint=CoreHttpsDestination(
                    "linkedin_api","https://api.linkedin.com","/v2/me",
                ),
                ticket=None,decision=None,body_json=b"",
            )
            print(gate.acquire_by_host(pending),flush=True)
            sys.stdin.buffer.read()
        """)
        code_root=Path(__file__).parents[1]/"src"
        child=subprocess.Popen(
            [sys.executable,"-c",script,str(self.db),
             str(self.broker._path)],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,text=True,
            env={"PYTHONPATH":str(code_root),"LANG":"C.UTF-8"},
        )
        try:
            readable,_,_=select.select([child.stdout],[],[],8)
            if not readable:
                child.kill()
                _,err=child.communicate(timeout=3)
                self.fail("independent Core quota child unavailable: "+err[-400:])
            permit=child.stdout.readline().strip()
            self.assertRegex(permit,r"^[a-f0-9]{32}$")
            self.assertIsNone(child.poll())
            self.assertEqual(self.gate.status_by_host().in_flight,1)
            with self.assertRaises(EgressQuotaDenied):
                self.gate.acquire_by_host(pending)
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)
        # A dead OS process did NOT silently free its durable permit.
        restarted=self.open_gate()
        self.assertEqual(restarted.status_by_host().in_flight,1)
        with self.assertRaises(EgressQuotaDenied):
            restarted.acquire_by_host(pending)
        # Only the trusted host may disable the exact plugin incarnation
        # and reconcile the orphaned reservation.
        self.auth.disable_installation_by_host(
            ART,tenant_id="tenant-a",expected_generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        self.assertEqual(restarted.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            authorized_actor="alice",user_confirmed=True,
        ),1)
        self.assertEqual(restarted.status_by_host().in_flight,0)

    def test_exact_tenant_destination_sha_and_generation_isolated(self):
        pending=self.granted_pending()
        scopes=[
            pending,
            replace(pending,caller=TrustedCaller("bob","tenant-b")),
            replace(pending,generation=5),
            replace(pending,artifact=VerifiedArtifact(
                ART.plugin_id,"inst_another123","c"*64,
            )),
            replace(pending,endpoint=CoreHttpsDestination(
                "whatsapp_api","https://graph.facebook.com",
                "/v22.0/messages",
            )),
        ]
        for scope in scopes:
            permit=self.gate.acquire_by_host(scope)
            self.gate.release_by_host(permit)
        self.assertEqual(self.open_gate().status_by_host().tracked_scopes,5)
        for scope in scopes:
            permit=self.gate.acquire_by_host(scope)
            self.gate.release_by_host(permit)

    def test_policy_mismatch_between_core_processes_denied_before_use(self):
        with self.assertRaises(EgressQuotaDenied):
            self.open_gate(CoreEgressQuotaPolicy(
                max_attempts=500,window_seconds=60,max_inflight=10,
            ))
        self.assertEqual(self.open_gate().policy,self.policy)

    def test_clock_goes_backwards_fails_closed_without_creating_permit(self):
        pending=self.granted_pending()
        permit=self.gate.acquire_by_host(pending)
        self.assertTrue(self.gate.release_by_host(permit))
        before=self.gate.status_by_host()
        with mock.patch(
            "postmaster.plugin_core_shared_egress_quota_v10.time.time",
            return_value=time.time()-3600,
        ):
            with self.assertRaises(EgressQuotaDenied):
                self.open_gate().acquire_by_host(pending)
        self.assertEqual(self.gate.status_by_host(),before)

    def test_symlink_hardlink_and_public_permissions_refused(self):
        link=self.root/"link.sqlite"
        link.symlink_to(self.db)
        with self.assertRaises(EgressQuotaDenied):
            CoreSqliteSharedEgressQuotaGate(
                db_path=link,authority=self.auth,policy=self.policy,
            )
        extra=self.root/"hardlink.sqlite"
        os.link(self.db,extra)
        try:
            with self.assertRaises(EgressQuotaDenied):
                self.open_gate()
        finally:
            extra.unlink()
        self.db.chmod(0o644)
        with self.assertRaises(EgressQuotaDenied):
            self.open_gate()
        self.db.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(EgressQuotaDenied):
            self.open_gate()
        self.root.chmod(0o700)


if __name__=="__main__":
    unittest.main()

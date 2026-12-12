"""Anti-rollback integration tests with an independently controlled witness.

MemoryWitness below is an explicitly TEST-ONLY independent CAS authority,
NOT a deployed KMS or production monotonic counter. It models what a
strongly consistent host-owned remote service must guarantee.

Tests restore an authentic OLD SQLite snapshot into its original inode,
leaving original row HMACs and audit head completely valid, and show that
the independent monotonic state still rejects the old approval.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from postmaster.plugin_core_external_wit_witness_v10 import (
    CoreExternalMonotonicWitWitness,CoreExternallyWitnessedWitPolicy,
    WitAuditWitnessState,WitnessWitDenied,
)
from postmaster.plugin_core_sqlite_reviewed_wit_v10 import (
    DurableWitReviewDenied,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from test_v10_core_sqlite_reviewed_wit import (
    SqliteReviewedWitPolicyTests,A,
)


class _TestOnlyExternalWitness(CoreExternalMonotonicWitWitness):
    def __init__(self):
        self._lock=threading.Lock()
        self.state=WitAuditWitnessState(0,"0"*64)
        self.available=True
        self.reject_cas=False
        self.calls=0

    def read_by_host(self)->WitAuditWitnessState:
        with self._lock:
            if not self.available:
                raise RuntimeError("external trusted monotonic counter unavailable")
            return self.state

    def compare_and_set_by_host(
        self,*,expected:WitAuditWitnessState,
        next_state:WitAuditWitnessState,
    )->bool:
        with self._lock:
            self.calls+=1
            if not self.available:
                raise RuntimeError("external CAS unavailable")
            if (
                self.reject_cas
                or self.state!=expected
                or next_state.sequence!=expected.sequence+1
            ):
                return False
            self.state=next_state
            return True


class ExternalSignedWitWitnessTests(unittest.TestCase):
    def setUp(self):
        fixture=SqliteReviewedWitPolicyTests(
            "test_owner_only_directory_file_and_nonroot_host_key",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.witness=_TestOnlyExternalWitness()
        self.policy=self.new_policy()

    def new_policy(self,*,witness=None):
        return CoreExternallyWitnessedWitPolicy(
            db_path=self.fixture.path,
            host_key=self.fixture.key,
            service_build_fingerprints=self.fixture.builds,
            verifier=self.fixture.verifier,
            catalog=self.fixture.catalog,
            witness=self.witness if witness is None else witness,
        )

    def approve(self,*,policy=None):
        return (policy or self.policy).review_by_host(
            caller=A,tenant_id="tenant-a",
            verified=self.fixture.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )

    def block(self,*,policy=None):
        return (policy or self.policy).block_publisher_key_for_tenant_by_host(
            caller=A,verified=self.fixture.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )

    def retire(self,review,*,policy=None):
        return (policy or self.policy).retire_by_host(
            review,caller=A,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )

    def snapshot(self):
        backup=self.fixture.directory/(
            "snapshot-"+str(self.witness.state.sequence)+".sqlite"
        )
        source=sqlite3.connect(self.fixture.path)
        dest=sqlite3.connect(backup)
        try:
            source.backup(dest)
        finally:
            dest.close()
            source.close()
        return backup

    def restore_snapshot_into_same_inode(self,backup:Path):
        previous=self.fixture.path.stat()
        source=sqlite3.connect(backup)
        target=sqlite3.connect(self.fixture.path)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        current=self.fixture.path.stat()
        self.assertEqual((previous.st_dev,previous.st_ino),
                         (current.st_dev,current.st_ino))
        self.assertEqual(current.st_mode&0o777,0o600)

    def test_external_witness_advances_on_signed_approve_retire_and_reapprove(self):
        self.assertEqual(self.policy.audit_status_by_host()["events"],0)
        self.assertEqual(self.witness.state,WitAuditWitnessState(0,"0"*64))
        original=self.approve()
        first=self.witness.state
        self.assertEqual(first.sequence,1)
        self.assertRegex(first.chain_head,r"^[0-9a-f]{64}$")
        self.assertTrue(self.retire(original))
        second=self.witness.state
        self.assertEqual(second.sequence,2)
        self.assertNotEqual(second.chain_head,first.chain_head)
        replacement=self.approve()
        self.assertEqual(self.witness.state.sequence,3)
        self.assertNotEqual(replacement.review_id,original.review_id)
        self.assertEqual(self.witness.calls,3)
        self.policy.assert_current_by_host(
            replacement,tenant_id="tenant-a",
            verified=self.fixture.verified,
        )
        self.assertEqual(self.policy.audit_status_by_host()["events"],3)
        self.assertEqual(self.fixture.fixture.services._leases,{})

    def test_valid_old_sqlite_snapshot_is_rejected_despite_matching_MACs_and_inode(self):
        # A complete, independently backed up, HMAC-valid initial DB
        # would fool the original SQLite-only audit guard; the separate
        # monotonic witness refuses its now-obsolete audit sequence.
        old=self.snapshot()
        self.approve()
        self.assertEqual(self.policy.audit_status_by_host()["events"],1)
        self.restore_snapshot_into_same_inode(old)
        with self.assertRaises(WitnessWitDenied):
            self.policy.audit_status_by_host()
        with self.assertRaises(WitnessWitDenied):
            self.new_policy()
        self.assertEqual(self.witness.state.sequence,1)

    def test_old_approved_snapshot_cannot_erase_an_accepted_publisher_key_block(self):
        old_review=self.approve()
        authorized_but_old=self.snapshot()
        self.assertTrue(self.block())
        self.assertEqual(self.witness.state.sequence,2)
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        self.restore_snapshot_into_same_inode(authorized_but_old)
        # Attacker restored old active review and removed valid tombstone
        # with FULL audit+HMAC state. Independent witness proves it stale.
        with self.assertRaises(WitnessWitDenied):
            self.policy.reviews_for_tenant_by_host("tenant-a")
        with self.assertRaises(WitnessWitDenied):
            self.new_policy()

    def test_external_KMS_outage_is_fail_closed_for_new_and_existing_calls(self):
        self.approve()
        self.witness.available=False
        with self.assertRaises(WitnessWitDenied):
            self.policy.audit_status_by_host()
        self.witness.available=True
        current=self.policy.match_signed_package_by_host(
            tenant_id="tenant-a",verified=self.fixture.verified,
        )
        self.assertEqual(current.review_id,next(iter(
            self.policy._approved.values(),
        )).review_id)
        self.witness.available=False
        with self.assertRaises(WitnessWitDenied):
            self.policy.assert_current_by_host(
                current,tenant_id="tenant-a",
                verified=self.fixture.verified,
            )

    def test_rejected_external_CAS_prevents_sqlite_review_commit(self):
        self.witness.reject_cas=True
        with self.assertRaises(WitnessWitDenied):
            self.approve()
        self.witness.reject_cas=False
        self.assertEqual(self.witness.state.sequence,0)
        self.assertEqual(self.policy.audit_status_by_host()["events"],0)
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        approved=self.approve()
        self.assertEqual(self.witness.state.sequence,1)
        self.policy.assert_current_by_host(
            approved,tenant_id="tenant-a",verified=self.fixture.verified,
        )

    def test_commit_crash_after_external_CAS_always_fails_closed(self):
        original=self.policy._witness_prepare_by_host
        def simulated_killed_process(*args,**kwargs):
            original(*args,**kwargs)
            raise RuntimeError("test-only crash after remote CAS before DB COMMIT")
        self.policy._witness_prepare_by_host=simulated_killed_process
        with self.assertRaises(RuntimeError):
            self.approve()
        self.assertEqual(self.witness.state.sequence,1)
        # A crash cannot auto-rewind external witness to make old DB valid.
        with self.assertRaises(WitnessWitDenied):
            self.policy.audit_status_by_host()
        with self.assertRaises(WitnessWitDenied):
            self.new_policy()

    def test_second_Core_can_explicitly_adopt_witnessed_signed_review_after_restart(self):
        original=self.approve()
        second=self.new_policy()
        with self.assertRaises(SurfaceDenied):
            second.match_signed_package_by_host(
                tenant_id="tenant-a",verified=self.fixture.verified,
            )
        resumed=second.resume_by_host(
            caller=A,tenant_id="tenant-a",verified=self.fixture.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        self.assertEqual(original.review_id,resumed.review_id)
        second.assert_current_by_host(
            resumed,tenant_id="tenant-a",verified=self.fixture.verified,
        )
        self.assertEqual(self.witness.state.sequence,1)
        self.assertFalse(self.fixture.fixture.auth.is_active_installation(
            self.fixture.verified.artifact,tenant_id="tenant-a",generation=1,
        ))

    def test_invalid_forged_external_witness_and_missing_host_service_denied(self):
        with self.assertRaises(TypeError):
            self.new_policy(witness=object())
        bad=_TestOnlyExternalWitness()
        bad.state=WitAuditWitnessState(1,"a"*64)
        with self.assertRaises(WitnessWitDenied):
            self.new_policy(witness=bad)
        with self.assertRaises(WitnessWitDenied):
            WitAuditWitnessState(True,"0"*64)
        with self.assertRaises(WitnessWitDenied):
            WitAuditWitnessState(-1,"0"*64)
        with self.assertRaises(WitnessWitDenied):
            WitAuditWitnessState(0,"X"*64)


if __name__=="__main__":
    unittest.main()

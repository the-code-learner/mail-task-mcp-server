"""Real SQLite cross-file grant-revocation race and failure-atomicity tests.

These tests run without Rust to isolate transactional guarantees. The real
WIT-to-Core suite also uses this same ContactStore fence on its commit path.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest

from postmaster.plugin_atomic_permission_v10 import (
    AtomicFenceUnavailable, SqliteAtomicGrantFence,
)
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore, ProposalRejected
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginIdentity, PluginPermissionDenied,
)
from postmaster.plugin_tool_catalog_v10 import CatalogDenied, TrustedCaller, VerifiedArtifact


class AtomicGrantFenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.broker_path = root / "broker.sqlite"
        self.domain_path = root / "contacts.sqlite"
        self.broker = PermissionBroker(self.broker_path)
        self.store = ContactStore(self.domain_path, broker=self.broker, authority_required=False)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.installed = VerifiedArtifact("com.postmaster.crm", "inst_crm12345", "a" * 64)
        self.identity = PluginIdentity(self.installed.plugin_id, self.installed.artifact_sha256)
        self.request = PermissionRequest("contacts", "edit", "contact_1")
        self.store.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=2, priority=0,
        )
        self.grant_id = self.broker.grant_by_host(
            self.identity, self.request,
            scope="selected", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
        )
        self.fence = SqliteAtomicGrantFence(self.broker)

    def check(self):
        return (self.broker.authorize(self.identity, self.request),)

    def commit(self, pre_effect=None, candidate=3):
        return self.store.commit_proposal(
            caller=self.caller, contact_id="contact_1", expected_revision=1,
            candidate=candidate, artifact=self.installed,
            pre_effect=pre_effect or self.check,
        )

    def test_allowed_core_mutation_commits_contact_and_outbox_together(self):
        self.assertEqual(self.commit()["priority"], 3)
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["revision"], 2)
        events = self.store.outbox_for(self.caller)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["contact_revision"], 2)

    def test_revocation_between_preflight_and_fence_is_denied(self):
        def revoke_in_gap():
            original = self.check()
            self.broker.revoke_by_host(
                self.grant_id, authorized_actor="alice", user_confirmed=True,
            )
            return original
        with self.assertRaises(CatalogDenied):
            self.commit(pre_effect=revoke_in_gap)
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    def test_revocation_committed_before_fence_is_denied(self):
        decisions = self.check()
        self.broker.revoke_by_host(
            self.grant_id, authorized_actor="alice", user_confirmed=True,
        )
        with self.store._db() as db:
            with self.fence.transaction(db) as locked:
                with self.assertRaises(PluginPermissionDenied):
                    locked.verify(self.identity, decisions)

    def test_commit_holding_both_locks_serializes_concurrent_revoke(self):
        entered = threading.Event()
        release = threading.Event()
        events = []

        def writing_transaction():
            with self.store._db() as db:
                with self.fence.transaction(db) as locked:
                    locked.verify(self.identity, self.check())
                    # Any separate broker write must wait for this transaction.
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("timed out waiting for release")
                    db.execute(
                        "UPDATE crm_fixture_contacts SET priority=3, revision=revision+1 "
                        "WHERE contact_id=? AND tenant_id=?",
                        ("contact_1", "tenant-a"),
                    )
                    db.execute(
                        "INSERT INTO crm_fixture_outbox "
                        "(tenant_id,contact_id,prior_priority,proposed_priority,contact_revision,event_type) "
                        "VALUES (?,?,?,?,?,?)",
                        ("tenant-a", "contact_1", 0, 3, 2, "crm.priority.updated.v1"),
                    )
            events.append("commit")

        def revoking_transaction():
            self.broker.revoke_by_host(
                self.grant_id, authorized_actor="alice", user_confirmed=True,
            )
            events.append("revoke")

        with ThreadPoolExecutor(max_workers=2) as pool:
            writer = pool.submit(writing_transaction)
            self.assertTrue(entered.wait(4))
            revoker = pool.submit(revoking_transaction)
            try:
                # The independent SQLite revoker cannot acknowledge before
                # the paired Core/ledger write reservation is released.
                time.sleep(0.1)
                self.assertFalse(revoker.done(), "revocation bypassed the ledger write lock")
            finally:
                release.set()
            writer.result(timeout=6)
            revoker.result(timeout=6)
        self.assertEqual(events, ["commit", "revoke"])
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["priority"], 3)
        self.assertEqual(len(self.store.outbox_for(self.caller)), 1)
        with self.assertRaises(PluginPermissionDenied):
            self.check()

    def test_invalid_guest_proposal_never_mutates_contact(self):
        with self.assertRaises(ProposalRejected):
            self.commit(candidate=99)
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    def test_domain_outbox_error_rolls_back_contact_update(self):
        with self.store._db() as db:
            db.execute("""
                CREATE TRIGGER reject_outbox BEFORE INSERT ON crm_fixture_outbox
                BEGIN SELECT RAISE(ABORT, 'fixture_outbox_failure'); END
            """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.commit()
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["priority"], 0)
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["revision"], 1)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    def test_reject_wal_mode_in_domain(self):
        with self.store._db() as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        with self.assertRaises(AtomicFenceUnavailable):
            self.commit()
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["revision"], 1)

    def test_fence_does_not_inherit_grant_from_different_digest(self):
        original = self.check()
        new_identity = PluginIdentity(self.identity.plugin_id, "b" * 64)
        with self.store._db() as db:
            with self.fence.transaction(db) as locked:
                with self.assertRaises(PluginPermissionDenied):
                    locked.verify(new_identity, original)

    def test_expired_grant_is_rejected_inside_fence(self):
        original = self.check()
        with self.broker._connect() as db:
            db.execute(
                "UPDATE plugin_grants SET expires_at=? WHERE id=?",
                (int(time.time()) - 1, self.grant_id),
            )
        with self.store._db() as db:
            with self.fence.transaction(db) as locked:
                with self.assertRaises(PluginPermissionDenied):
                    locked.verify(self.identity, original)

    def test_fence_refuses_other_service_or_unverified_empty_decisions(self):
        with self.store._db() as db:
            with self.fence.transaction(db) as locked:
                with self.assertRaises(PluginPermissionDenied):
                    locked.verify(self.identity, ())
                with self.assertRaises(PluginPermissionDenied):
                    locked.verify(self.identity, (None,))

    def test_fence_refuses_in_memory_and_preexisting_transactions(self):
        db = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(AtomicFenceUnavailable):
                with self.fence.transaction(db):
                    pass
        finally:
            db.close()
        with self.store._db() as db:
            db.execute("BEGIN")
            with self.assertRaises(AtomicFenceUnavailable):
                with self.fence.transaction(db):
                    pass
            db.rollback()


if __name__ == "__main__":
    unittest.main()

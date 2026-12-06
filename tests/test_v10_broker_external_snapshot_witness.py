"""Adversarial full Permission Broker SQLite rollback tests (v10 opt-in).

This in-memory CAS fake is ONLY a unit-test double; a production witness
requires a remote strongly consistent and independently durable service.
No v9/Portainer activation and no untrusted ZIPs are executed.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest

from postmaster.plugin_atomic_permission_v10 import SqliteAtomicGrantFence
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, BrokerWitnessDenied, CoreExternalBrokerWitness,
    WitnessedPermissionBroker,
)
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PluginIdentity, PermissionRequest,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller


class FakeExternalCAS(CoreExternalBrokerWitness):
    """Deterministic signed-independent-state simulation, never deployable."""

    def __init__(self):
        self.state = BrokerSnapshotState(0, "0" * 64)
        self.unavailable = False
        self.reject = False
        self.calls = 0

    def read_by_host(self):
        if self.unavailable:
            raise ConnectionError("trusted witness offline")
        return self.state

    def compare_and_set_by_host(self, *, expected, next_state):
        if self.unavailable:
            raise ConnectionError("trusted witness offline")
        if self.reject or expected != self.state:
            return False
        if next_state.sequence != expected.sequence + 1:
            return False
        self.state = next_state
        self.calls += 1
        return True


class RealBrokerSnapshotWitnessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.path = self.home / "broker.sqlite"
        self.witness = FakeExternalCAS()
        self.broker = WitnessedPermissionBroker(
            self.path, witness=self.witness, bootstrap_new=True,
        )
        self.admin = TrustedCaller("alice", "tenant-a")
        self.identity = PluginIdentity("example.crm", "a" * 64)
        self.request = PermissionRequest("contacts", "list_full", "contact_1")

    def initialize_authority(self):
        return CoreAuthorityLedger(self.broker)

    def test_explicit_initialization_no_silent_rebootstrap_or_downgrade(self):
        self.assertEqual(self.witness.state.sequence, 1)
        self.assertEqual(self.witness.calls, 1)
        reopened = WitnessedPermissionBroker(
            self.path, witness=self.witness,
        )
        with reopened._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM plugin_grants",
            ).fetchone()[0], 0)
        self.assertEqual(self.witness.state.sequence, 1)
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(
                self.path, witness=self.witness, bootstrap_new=True,
            )
        unsealed = self.home / "old-unprotected.sqlite"
        PermissionBroker(unsealed)
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(
                unsealed, witness=FakeExternalCAS(), bootstrap_new=True,
            )
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(
                self.home / "missing.sqlite", witness=FakeExternalCAS(),
            )

    def test_entire_authority_sessions_ACLs_and_grants_are_monotonic(self):
        authority = self.initialize_authority()
        seq = self.witness.state.sequence
        session = authority.start_session_by_host(
            self.admin, ttl_seconds=1800,
            authenticated_actor="alice", verified_login=True,
        )
        self.assertTrue(session)
        self.assertEqual(self.witness.state.sequence, seq + 1)
        authority.set_actor_access_by_host(
            self.admin, resource_id="contact_1",
            capability="contacts.list_full", allowed=True,
            authorized_actor="alice", user_confirmed=True,
        )
        first = self.broker.grant_by_host(
            self.identity, self.request, scope="selected",
            visibility="full", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
        )
        self.assertGreater(first, 0)
        self.assertEqual(
            self.broker.authorize(self.identity, self.request).grant_id,
            first,
        )
        self.broker.revoke_by_host(
            first, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(Exception):
            self.broker.authorize(self.identity, self.request)
        # Reopen in a second independent Core object: witness is shared,
        # previous revoked grant is never resurrected.
        next_core = WitnessedPermissionBroker(
            self.path, witness=self.witness,
        )
        with next_core._connect() as db:
            row = db.execute(
                "SELECT revoked_at FROM plugin_grants WHERE id=?",
                (first,),
            ).fetchone()
            self.assertIsNotNone(row["revoked_at"])
        self.assertGreater(self.witness.state.sequence, seq + 2)

    def test_full_old_sqlite_copy_cannot_resurrect_revoked_permission(self):
        first = self.broker.grant_by_host(
            self.identity, self.request, scope="selected",
            visibility="full", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
        )
        old = self.home / "old-valid-snapshot.sqlite"
        shutil.copyfile(self.path, old)
        self.broker.revoke_by_host(
            first, authorized_actor="alice", user_confirmed=True,
        )
        expected = self.witness.state
        shutil.copyfile(old, self.path)
        self.assertEqual(self.witness.state, expected)
        with self.assertRaises(BrokerWitnessDenied):
            self.broker.authorize(self.identity, self.request)
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(
                self.path, witness=self.witness,
            )
        self.assertEqual(self.witness.state, expected)

    def test_direct_sqlite_tamper_of_actor_acl_or_schema_is_detected(self):
        authority = self.initialize_authority()
        authority.set_actor_access_by_host(
            self.admin, resource_id="contact_1",
            capability="contacts.list_full", allowed=False,
            authorized_actor="alice", user_confirmed=True,
        )
        with sqlite3.connect(self.path) as raw:
            raw.execute(
                "UPDATE v10_actor_resource_acl SET allowed=1 "
                "WHERE tenant_id='tenant-a' AND principal_id='alice'"
            )
        with self.assertRaises(BrokerWitnessDenied):
            authority.start_session_by_host(
                self.admin,ttl_seconds=60,
                authenticated_actor="alice",verified_login=True,
            )
        # Even schema-only tampering is covered by the canonical digest.
        with sqlite3.connect(self.path) as raw:
            raw.execute("CREATE TABLE attacker_added(privilege INTEGER)")
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(self.path,witness=self.witness)

    def test_external_witness_offline_or_remote_ahead_denies_reads_and_writes(self):
        self.initialize_authority()
        self.witness.unavailable = True
        with self.assertRaises(BrokerWitnessDenied):
            with self.broker._connect() as db:
                db.execute("SELECT COUNT(*) FROM plugin_grants")
        with self.assertRaises(BrokerWitnessDenied):
            self.broker.grant_by_host(
                self.identity,self.request,scope="selected",
                visibility="full",allowed_resources=("contact_1",),
                authorized_actor="alice",user_confirmed=True,
            )
        self.witness.unavailable = False
        self.witness.state = BrokerSnapshotState(
            self.witness.state.sequence + 1, "b" * 64,
        )
        with self.assertRaises(BrokerWitnessDenied):
            self.broker.authorize(self.identity, self.request)

    def test_failed_external_CAS_does_not_commit_new_grant_or_session(self):
        authority = self.initialize_authority()
        before = self.witness.state
        self.witness.reject = True
        with self.assertRaises(BrokerWitnessDenied):
            authority.start_session_by_host(
                self.admin, ttl_seconds=300,
                authenticated_actor="alice", verified_login=True,
            )
        with self.assertRaises(BrokerWitnessDenied):
            self.broker.grant_by_host(
                self.identity,self.request,scope="selected",
                visibility="full",allowed_resources=("contact_1",),
                authorized_actor="alice",user_confirmed=True,
            )
        self.assertEqual(self.witness.state,before)
        with sqlite3.connect(self.path) as raw:
            self.assertEqual(raw.execute(
                "SELECT COUNT(*) FROM v10_core_sessions",
            ).fetchone()[0],0)
            self.assertEqual(raw.execute(
                "SELECT COUNT(*) FROM plugin_grants",
            ).fetchone()[0],0)
        self.witness.reject = False
        self.assertTrue(authority.start_session_by_host(
            self.admin,ttl_seconds=300,
            authenticated_actor="alice",verified_login=True,
        ))

    def test_connection_does_not_allow_unwitnessed_reads_writes_commits(self):
        conn = self.broker._connect()
        self.addCleanup(conn.close)
        with self.assertRaises(BrokerWitnessDenied):
            conn.execute("SELECT 1")
        with self.assertRaises(BrokerWitnessDenied):
            conn.execute("CREATE TABLE untracked(a)")
        with self.assertRaises(BrokerWitnessDenied):
            conn.commit()
        with self.assertRaises(sqlite3.DatabaseError):
            conn.cursor().execute("PRAGMA database_list")
        with self.assertRaises(sqlite3.DatabaseError):
            conn.cursor().execute("SELECT 1")
        before=self.witness.state
        with conn as db:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("PRAGMA writable_schema=ON")
            # Bare SQL or a raw Cursor must never COMMIT the SQLite file
            # before our independent monotonic witness CAS.
            for statement in ("COMMIT", "ROLLBACK", "END", "BEGIN"):
                with self.subTest(sql=statement):
                    with self.assertRaises((BrokerWitnessDenied,sqlite3.DatabaseError)):
                        db.execute(statement)
                    with self.assertRaises(sqlite3.DatabaseError):
                        db.cursor().execute(statement)
            db.execute("INSERT INTO plugin_permission_audit "
                       "(grant_id,plugin_id,event,actor,created_at) "
                       "VALUES(NULL,'example.crm','test','alice',1)")
        self.assertEqual(self.witness.state.sequence,before.sequence+1)
        with self.assertRaises(sqlite3.DatabaseError):
            conn.cursor().execute("SELECT * FROM plugin_grants")

    def test_domain_atomic_grant_fence_refuses_restored_permission_DB(self):
        authority = self.initialize_authority()
        authority.set_actor_access_by_host(
            self.admin, resource_id="contact_1",
            capability="contacts.list_full", allowed=True,
            authorized_actor="alice",user_confirmed=True,
        )
        domain_path = self.home / "domain.sqlite"
        with sqlite3.connect(domain_path) as db:
            db.execute("CREATE TABLE domain_events(id INTEGER PRIMARY KEY)")
        domain = sqlite3.connect(domain_path)
        self.addCleanup(domain.close)
        fence = SqliteAtomicGrantFence(self.broker)
        with fence.transaction(domain):
            domain.execute("INSERT INTO domain_events DEFAULT VALUES")
        old = self.home / "domain-old-broker-copy.sqlite"
        shutil.copyfile(self.path,old)
        authority.set_actor_access_by_host(
            self.admin, resource_id="contact_1",
            capability="contacts.list_full", allowed=False,
            authorized_actor="alice",user_confirmed=True,
        )
        shutil.copyfile(old,self.path)
        with self.assertRaises(BrokerWitnessDenied):
            with fence.transaction(domain):
                domain.execute("INSERT INTO domain_events DEFAULT VALUES")
        self.assertEqual(domain.execute(
            "SELECT COUNT(*) FROM domain_events",
        ).fetchone()[0],1)

    def test_source_data_changes_increment_only_once_per_context(self):
        initial = self.witness.state.sequence
        with self.broker._connect() as db:
            db.executescript(
                "CREATE TABLE v10_extra_test_table(x INTEGER);\n"
                "INSERT INTO v10_extra_test_table VALUES(1);\n"
            )
        self.assertEqual(self.witness.state.sequence,initial+1)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT x FROM v10_extra_test_table",
            ).fetchone()[0],1)
        self.assertEqual(self.witness.state.sequence,initial+1)
        with self.broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE v10_extra_test_table SET x=2")
        self.assertEqual(self.witness.state.sequence,initial+2)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT x FROM v10_extra_test_table",
            ).fetchone()[0],2)


if __name__ == "__main__":
    unittest.main()

"""Durable v10 Core caller/session/plugin lifecycle authority security tests.

Independent real SQLite connections, threads and persisted revision checks.
The WIT end-to-end regression suite also uses authority_required=True.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import tempfile
import threading
import time
import unittest

from postmaster.plugin_authority_ledger_v10 import (
    AuthorityDenied, CoreAuthorityLedger,
)
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginIdentity,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, TrustedCaller, VerifiedArtifact,
)


class CoreAuthorityFenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.broker = PermissionBroker(root / "broker.sqlite")
        self.authority = CoreAuthorityLedger(self.broker)
        self.scoped = ScopedPermissionBroker(self.broker)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.other = TrustedCaller("mallory", "tenant-b")
        self.artifact = VerifiedArtifact("com.postmaster.crm", "inst_crm12345", "a" * 64)
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id=self.caller.tenant_id, generation=2,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            self.caller, ttl_seconds=3600,
            authenticated_actor="alice", verified_login=True,
        )
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.store = ContactStore(
            root / "contact.sqlite", broker=self.broker,
            authority_required=True,
        )
        self.store.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=2,
        )
        self.scoped_identity = ScopedInstallation.from_host(
            self.caller.tenant_id, self.artifact, 2,
        )
        self.broker_grant = self.scoped.grant_by_host(
            self.scoped_identity,
            PermissionRequest("contacts", "edit"),
            scope="selected", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )

    def ticket(self):
        return self.authority.issue_ticket(
            self.caller, self.artifact, host_session_id=self.session,
            resource_id="contact_1", capability="contacts.edit",
        )

    def grant_decision(self):
        return (self.scoped.authorize(
            self.scoped_identity,
            PermissionRequest("contacts", "edit", "contact_1"),
        ),)

    def commit(self, *, ticket=None, pre_effect=None, caller=None, artifact=None):
        return self.store.commit_proposal(
            caller=caller or self.caller, contact_id="contact_1",
            expected_revision=1, candidate=3, artifact=artifact or self.artifact,
            pre_effect=pre_effect or self.grant_decision,
            authority_ticket=ticket,
        )

    def unchanged(self):
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["priority"], 0)
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["revision"], 1)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    def test_strict_host_rejects_missing_authority_ticket(self):
        with self.assertRaises(CatalogDenied):
            self.commit()
        self.unchanged()

    def test_authorized_session_acl_installation_and_grant_commit_atomically(self):
        res = self.commit(ticket=self.ticket())
        self.assertEqual(res["priority"], 3)
        self.assertEqual(res["revision"], 2)
        self.assertEqual(len(self.store.outbox_for(self.caller)), 1)

    def test_session_revoked_after_ticket_but_before_commit(self):
        ticket = self.ticket()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket)
        self.unchanged()

    def test_actor_acl_revoked_after_ticket_but_before_commit(self):
        ticket = self.ticket()
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=False, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket)
        self.unchanged()

    def test_plugin_disabled_after_ticket_but_before_commit(self):
        ticket = self.ticket()
        self.authority.disable_installation_by_host(
            self.artifact, tenant_id="tenant-a", authorized_actor="alice",
            user_confirmed=True,
        )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket)
        self.unchanged()

    def test_plugin_upgrade_invalidates_old_digest_and_generation(self):
        ticket = self.ticket()
        upgraded = VerifiedArtifact(self.artifact.plugin_id, self.artifact.installation_id, "b" * 64)
        self.authority.activate_installation_by_host(
            upgraded, tenant_id="tenant-a", generation=3,
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket)
        with self.assertRaises(AuthorityDenied):
            self.authority.disable_installation_by_host(
                self.artifact, tenant_id="tenant-a",
                authorized_actor="alice", user_confirmed=True,
            )
        with self.assertRaises(AuthorityDenied):
            self.ticket()
        self.unchanged()

    def test_actor_permission_revision_invalidation_even_if_still_allowed(self):
        ticket = self.ticket()
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket)
        self.unchanged()
        self.assertEqual(self.commit(ticket=self.ticket())["priority"], 3)

    def test_session_expiration_invalidates_queued_ticket(self):
        ticket = self.ticket()
        with self.broker._connect() as db:
            db.execute(
                "UPDATE v10_core_sessions SET expires_at=? WHERE session_id=?",
                (int(time.time()) - 1, self.session),
            )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket)
        self.unchanged()

    def test_cross_tenant_and_principal_session_binding(self):
        with self.assertRaises(AuthorityDenied):
            self.authority.issue_ticket(
                self.other, self.artifact, host_session_id=self.session,
                resource_id="contact_1", capability="contacts.edit",
            )
        ticket = self.ticket()
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=ticket, caller=self.other)
        self.unchanged()

    def test_ticket_resource_and_scope_substitution_refused(self):
        ticket = self.ticket()
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=replace(ticket, resource_id="contact_2"))
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=replace(ticket, capability="mail.messages.send"))
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=replace(ticket, tenant_id="tenant-b"))
        self.unchanged()

    def test_revoked_session_cannot_issue_new_ticket(self):
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(AuthorityDenied):
            self.ticket()

    def test_host_only_approvals_and_exact_install_identity(self):
        with self.assertRaises(AuthorityDenied):
            self.authority.set_actor_access_by_host(
                self.other, resource_id="contact_1", capability="contacts.edit",
                allowed=True, authorized_actor="plugin:com.postmaster.crm",
                user_confirmed=True,
            )
        with self.assertRaises(AuthorityDenied):
            self.authority.start_session_by_host(
                self.other, ttl_seconds=3600, authenticated_actor="mallory",
                verified_login=False,
            )
        with self.assertRaises(AuthorityDenied):
            self.authority.activate_installation_by_host(
                self.artifact, tenant_id="tenant-b", generation=3,
                authorized_actor="alice", user_confirmed=True,
            )
        with self.assertRaises(AuthorityDenied):
            self.authority.activate_installation_by_host(
                self.artifact, tenant_id="tenant-a", generation=2,
                authorized_actor="alice", user_confirmed=True,
            )

    def test_new_authenticated_session_survives_revocation_of_old(self):
        old = self.ticket()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            self.caller, ttl_seconds=3600,
            authenticated_actor="alice", verified_login=True,
        )
        with self.assertRaises(CatalogDenied):
            self.commit(ticket=old)
        self.assertEqual(self.commit(ticket=self.ticket())["priority"], 3)

    def _concurrent_revision_test(self, revoker):
        ticket = self.ticket()
        grant = self.grant_decision()
        started = threading.Event()
        release = threading.Event()
        log = []

        def locked_core_write():
            with self.store._db() as db:
                with self.store._fence.transaction(db) as locked:
                    locked.verify_scoped(self.scoped_identity, grant)
                    locked.verify_authority(
                        ticket, caller=self.caller, artifact=self.artifact,
                        resource_id="contact_1", capability="contacts.edit",
                    )
                    started.set()
                    if not release.wait(5):
                        raise AssertionError("locked commit release timed out")
                    db.execute(
                        "UPDATE crm_fixture_contacts SET priority=3, revision=2 "
                        "WHERE contact_id=? AND tenant_id=?",
                        ("contact_1", "tenant-a"),
                    )
                    db.execute(
                        "INSERT INTO crm_fixture_outbox "
                        "(tenant_id, contact_id, prior_priority, proposed_priority, "
                        "contact_revision, event_type) VALUES (?,?,?,?,?,?)",
                        ("tenant-a", "contact_1", 0, 3, 2, "crm.priority.updated.v1"),
                    )
            log.append("domain_commit")

        def mutate_authority():
            revoker()
            log.append("authority_revoke")

        with ThreadPoolExecutor(max_workers=2) as pool:
            w = pool.submit(locked_core_write)
            self.assertTrue(started.wait(4))
            v = pool.submit(mutate_authority)
            try:
                time.sleep(0.10)
                self.assertFalse(v.done(), "authority change bypassed held SQLite fence")
            finally:
                release.set()
            w.result(timeout=6)
            v.result(timeout=6)
        self.assertEqual(log, ["domain_commit", "authority_revoke"])
        self.assertEqual(self.store.read_for(self.caller, "contact_1")["priority"], 3)
        self.assertEqual(len(self.store.outbox_for(self.caller)), 1)
        with self.assertRaises(AuthorityDenied):
            self.authority.issue_ticket(
                self.caller, self.artifact, host_session_id=ticket.session_id,
                resource_id="contact_1", capability="contacts.edit",
            )

    def test_concurrent_session_revoke_serializes_after_core_commit(self):
        self._concurrent_revision_test(lambda: self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        ))

    def test_concurrent_actor_acl_revoke_serializes_after_core_commit(self):
        self._concurrent_revision_test(lambda: self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=False, authorized_actor="alice", user_confirmed=True,
        ))

    def test_concurrent_plugin_disable_serializes_after_core_commit(self):
        self._concurrent_revision_test(lambda: self.authority.disable_installation_by_host(
            self.artifact, tenant_id="tenant-a", authorized_actor="alice",
            user_confirmed=True,
        ))


if __name__ == "__main__":
    unittest.main()

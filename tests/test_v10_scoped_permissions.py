"""Real SQLite v10 scoped grant isolation and no-legacy-migration tests.

Two tenants deliberately install identical WASM bytes/plugin ID. Approval
for tenant A MUST NOT authorize tenant B, including after replacement,
disable, revocation, expired grants, a restart or concurrent Core writes.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import tempfile
import threading
import time
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginIdentity,
    PluginPermissionDenied, InvalidPluginPermission,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation, ScopedPermissionDecision,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, TrustedCaller, VerifiedArtifact, ToolDeclaration,
)


class ScopedGrantIsolationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.broker = PermissionBroker(root / "broker.sqlite")
        self.authority = CoreAuthorityLedger(self.broker)
        self.scoped = ScopedPermissionBroker(self.broker)
        self.a = VerifiedArtifact("com.postmaster.crm", "inst_tenantA123", "a"*64)
        self.b = VerifiedArtifact("com.postmaster.crm", "inst_tenantB123", "a"*64)
        self.tenant_a = TrustedCaller("alice", "tenant-a")
        self.tenant_b = TrustedCaller("bob", "tenant-b")
        for tenant, artifact in (
            (self.tenant_a, self.a), (self.tenant_b, self.b)
        ):
            self.authority.activate_installation_by_host(
                artifact, tenant_id=tenant.tenant_id, generation=1,
                authorized_actor=tenant.principal_id, user_confirmed=True,
            )
        self.ia = ScopedInstallation.from_host("tenant-a", self.a, 1)
        self.ib = ScopedInstallation.from_host("tenant-b", self.b, 1)
        self.request = PermissionRequest("contacts", "edit", "same_contact")
        self.store = ContactStore(
            root / "contacts.sqlite", broker=self.broker,
            authority_required=True,
        )
        self.store.seed_by_host(
            contact_id="contact_a", tenant_id="tenant-a",
            engagement_level=2,
        )
        self.store.seed_by_host(
            contact_id="contact_b", tenant_id="tenant-b",
            engagement_level=2,
        )

    def approve(self, identity=None, resources=("same_contact",), *,
                scope="selected", expires_at=None):
        target = identity or self.ia
        approver = self.tenant_a if target.tenant_id == "tenant-a" else self.tenant_b
        return self.scoped.grant_by_host(
            target, PermissionRequest("contacts", "edit"),
            scope=scope, allowed_resources=resources if scope == "selected" else (),
            visibility="none",
            authorized_actor=approver.principal_id, user_confirmed=True,
            approver=approver, expires_at=expires_at,
        )

    def authenticate(self, caller: TrustedCaller, artifact: VerifiedArtifact, resource: str):
        session = self.authority.start_session_by_host(
            caller, ttl_seconds=3600,
            authenticated_actor=caller.principal_id, verified_login=True,
        )
        self.authority.set_actor_access_by_host(
            caller, resource_id=resource, capability="contacts.edit",
            allowed=True, authorized_actor=caller.principal_id,
            user_confirmed=True,
        )
        return self.authority.issue_ticket(
            caller, artifact, host_session_id=session,
            resource_id=resource, capability="contacts.edit",
        )

    def test_scoped_approval_requires_live_exact_installation(self):
        ghost = ScopedInstallation("tenant-a", "inst_unknown123", self.a.plugin_id, "a"*64, 1)
        with self.assertRaises(PluginPermissionDenied):
            self.approve(ghost)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(ghost, self.request)

    def test_legacy_global_grants_are_not_migrated_or_fallback(self):
        self.broker.grant_by_host(
            PluginIdentity(self.a.plugin_id, self.a.artifact_sha256),
            PermissionRequest("contacts", "edit"),
            scope="selected", allowed_resources=("same_contact",),
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ia, self.request)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ib, self.request)
        # Legacy API remains readable ONLY for explicitly legacy tests;
        # secure brokered paths never query it.
        self.assertIsNotNone(self.broker.authorize(
            PluginIdentity(self.a.plugin_id, self.a.artifact_sha256),
            self.request,
        ).grant_id)

    def test_independent_tenants_share_wasm_digest_not_approval(self):
        self.approve(self.ia)
        self.assertEqual(self.scoped.authorize(self.ia, self.request).installation, self.ia)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ib, self.request)
        self.approve(self.ib)
        self.assertEqual(self.scoped.authorize(self.ib, self.request).installation, self.ib)
        with self.broker._connect() as db:
            rows = db.execute(
                "SELECT tenant_id, installation_id FROM v10_scoped_plugin_grants ORDER BY id"
            ).fetchall()
        self.assertEqual(
            [tuple(row) for row in rows],
            [("tenant-a", self.a.installation_id),
             ("tenant-b", self.b.installation_id)],
        )

    def test_scoped_host_approval_cannot_cross_tenant(self):
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.grant_by_host(
                self.ib, PermissionRequest("contacts", "edit"),
                scope="selected", allowed_resources=("same_contact",),
                authorized_actor="alice", user_confirmed=True,
                approver=self.tenant_a,
            )
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT count(*) FROM v10_scoped_plugin_grants",
            ).fetchone()[0], 0)

    def test_cross_tenant_revoke_cannot_target_other_installation(self):
        a_id = self.approve(self.ia)
        b_id = self.approve(self.ib)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.revoke_by_host(
                self.ia, b_id, authorized_actor="alice", user_confirmed=True, approver=self.tenant_a,
            )
        self.assertEqual(self.scoped.authorize(self.ib, self.request).grant_id, b_id)
        self.scoped.revoke_by_host(
            self.ia, a_id, authorized_actor="alice", user_confirmed=True, approver=self.tenant_a,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ia, self.request)
        self.assertEqual(self.scoped.authorize(self.ib, self.request).grant_id, b_id)

    def test_revoking_one_tenant_installation_leaves_peer_grant_active(self):
        self.approve(self.ia)
        b_id = self.approve(self.ib)
        self.authority.disable_installation_by_host(
            self.a, tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ia, self.request)
        self.assertEqual(self.scoped.authorize(self.ib, self.request).grant_id, b_id)
        with self.broker._connect() as db:
            rows = db.execute(
                "SELECT tenant_id, revoked_at FROM v10_scoped_plugin_grants ORDER BY id"
            ).fetchall()
        self.assertIsNotNone(rows[0]["revoked_at"])
        self.assertIsNone(rows[1]["revoked_at"])

    def test_update_same_digest_generation_requires_fresh_approval(self):
        self.approve(self.ia)
        self.authority.activate_installation_by_host(
            self.a, tenant_id="tenant-a", generation=2,
            authorized_actor="alice", user_confirmed=True,
        )
        new_ia = ScopedInstallation.from_host("tenant-a", self.a, 2)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ia, self.request)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(new_ia, self.request)
        self.approve(new_ia)
        self.assertEqual(self.scoped.authorize(new_ia, self.request).installation, new_ia)

    def test_upgrade_digest_invalidates_old_grants(self):
        self.approve(self.ia)
        new_artifact = VerifiedArtifact(self.a.plugin_id, self.a.installation_id, "b"*64)
        self.authority.activate_installation_by_host(
            new_artifact, tenant_id="tenant-a", generation=2,
            authorized_actor="alice", user_confirmed=True,
        )
        new = ScopedInstallation.from_host("tenant-a", new_artifact, 2)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ia, self.request)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(new, self.request)
        self.approve(new)
        self.assertIsNotNone(self.scoped.authorize(new, self.request).grant_id)

    def test_scope_and_resource_do_not_escape_exact_grant(self):
        self.approve(self.ia, resources=("contact_a",))
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.ia, self.request)
        self.assertEqual(self.scoped.authorize(
            self.ia, PermissionRequest("contacts", "edit", "contact_a"),
        ).resource_id, "contact_a")
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                self.ia, PermissionRequest("contacts", "delete", "contact_a"),
            )

    def test_broad_grant_does_not_create_user_acl(self):
        self.approve(self.ia, scope="all_authorized")
        self.assertEqual(self.scoped.authorize(self.ia, self.request).scope, "all_authorized")
        # No Core ACL/session was issued; guest cannot commit a contact.
        with self.assertRaises(CatalogDenied):
            self.store.commit_proposal(
                caller=self.tenant_a, contact_id="contact_a",
                expected_revision=1, candidate=3, artifact=self.a,
                pre_effect=lambda: (self.scoped.authorize(
                    self.ia, PermissionRequest("contacts", "edit", "contact_a"),
                ),),
            )
        self.assertEqual(self.store.read_for(self.tenant_a, "contact_a")["priority"], 0)

    def test_scoped_grant_fenced_contact_transaction(self):
        self.approve(self.ia, resources=("contact_a",))
        ticket = self.authenticate(self.tenant_a, self.a, "contact_a")
        result = self.store.commit_proposal(
            caller=self.tenant_a, contact_id="contact_a",
            expected_revision=1, candidate=3, artifact=self.a,
            authority_ticket=ticket,
            pre_effect=lambda: (self.scoped.authorize(
                self.ia, PermissionRequest("contacts", "edit", "contact_a"),
            ),),
        )
        self.assertEqual(result["priority"], 3)
        self.assertEqual(len(self.store.outbox_for(self.tenant_a)), 1)
        self.assertEqual(self.store.outbox_for(self.tenant_b), [])

    def test_fenced_grant_rejected_when_revoked_between_preflight_and_lock(self):
        id = self.approve(self.ia, resources=("contact_a",))
        ticket = self.authenticate(self.tenant_a, self.a, "contact_a")
        def revoke_in_gap():
            original = (self.scoped.authorize(
                self.ia, PermissionRequest("contacts", "edit", "contact_a"),
            ),)
            self.scoped.revoke_by_host(
                self.ia, id, authorized_actor="alice", user_confirmed=True, approver=self.tenant_a,
            )
            return original
        with self.assertRaises(CatalogDenied):
            self.store.commit_proposal(
                caller=self.tenant_a, contact_id="contact_a",
                expected_revision=1, candidate=3, artifact=self.a,
                authority_ticket=ticket, pre_effect=revoke_in_gap,
            )
        self.assertEqual(self.store.read_for(self.tenant_a, "contact_a")["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.tenant_a), [])

    def test_fenced_decision_cannot_be_substituted_from_other_tenant(self):
        self.approve(self.ia, resources=("contact_a",))
        self.approve(self.ib, resources=("contact_a",))
        ticket = self.authenticate(self.tenant_a, self.a, "contact_a")
        b_decision = self.scoped.authorize(
            self.ib, PermissionRequest("contacts", "edit", "contact_a"),
        )
        with self.assertRaises(CatalogDenied):
            self.store.commit_proposal(
                caller=self.tenant_a, contact_id="contact_a",
                expected_revision=1, candidate=3, artifact=self.a,
                authority_ticket=ticket,
                pre_effect=lambda: (b_decision,),
            )
        self.assertEqual(self.store.outbox_for(self.tenant_a), [])

    def test_legacy_decision_cannot_satisfy_scoped_fence(self):
        self.broker.grant_by_host(
            PluginIdentity(self.a.plugin_id, self.a.artifact_sha256),
            PermissionRequest("contacts", "edit"),
            scope="selected", allowed_resources=("contact_a",),
            authorized_actor="alice", user_confirmed=True,
        )
        ticket = self.authenticate(self.tenant_a, self.a, "contact_a")
        decision = self.broker.authorize(
            PluginIdentity(self.a.plugin_id, self.a.artifact_sha256),
            PermissionRequest("contacts", "edit", "contact_a"),
        )
        with self.assertRaises(CatalogDenied):
            self.store.commit_proposal(
                caller=self.tenant_a, contact_id="contact_a",
                expected_revision=1, candidate=3, artifact=self.a,
                authority_ticket=ticket, pre_effect=lambda: (decision,),
            )

    def test_expiration_fenced_under_same_sqlite_transaction(self):
        self.approve(self.ia, resources=("contact_a",), expires_at=int(time.time())+600)
        ticket = self.authenticate(self.tenant_a, self.a, "contact_a")
        def expired_after_authorize():
            decision = self.scoped.authorize(
                self.ia, PermissionRequest("contacts", "edit", "contact_a"),
            )
            with self.broker._connect() as db:
                db.execute(
                    "UPDATE v10_scoped_plugin_grants SET expires_at=? WHERE id=?",
                    (int(time.time()) - 1, decision.grant_id),
                )
            return (decision,)
        with self.assertRaises(CatalogDenied):
            self.store.commit_proposal(
                caller=self.tenant_a, contact_id="contact_a", expected_revision=1,
                candidate=3, artifact=self.a, authority_ticket=ticket,
                pre_effect=expired_after_authorize,
            )
        self.assertEqual(self.store.outbox_for(self.tenant_a), [])

    def test_host_only_approval_and_resource_defaults(self):
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.grant_by_host(
                self.ia, self.request, scope="selected",
                allowed_resources=("same_contact",),
                authorized_actor="plugin:com.postmaster.crm", user_confirmed=True,
                approver=self.tenant_a,
            )
        with self.assertRaises(InvalidPluginPermission):
            self.scoped.grant_by_host(
                self.ia, self.request, scope="plugin_only", allowed_resources=(),
                authorized_actor="alice", user_confirmed=True,
                approver=self.tenant_a,
            )
        with self.assertRaises(InvalidPluginPermission):
            ScopedInstallation("tenant-a", self.a.installation_id,
                               self.a.plugin_id, self.a.artifact_sha256, 0)
        with self.assertRaises(InvalidPluginPermission):
            ScopedInstallation("tenant-a", self.a.installation_id,
                               self.a.plugin_id, self.a.artifact_sha256, True)

    def test_scoped_audit_is_host_owned_and_tenant_specific(self):
        a_id = self.approve(self.ia)
        b_id = self.approve(self.ib)
        self.scoped.revoke_by_host(
            self.ia, a_id, authorized_actor="alice", user_confirmed=True,
            approver=self.tenant_a,
        )
        with self.broker._connect() as db:
            rows = db.execute(
                """SELECT grant_id, tenant_id, installation_id, event
                   FROM v10_scoped_permission_audit ORDER BY id"""
            ).fetchall()
        self.assertEqual(
            [(r["grant_id"], r["tenant_id"], r["installation_id"], r["event"])
             for r in rows],
            [(a_id, "tenant-a", self.a.installation_id, "granted"),
             (b_id, "tenant-b", self.b.installation_id, "granted"),
             (a_id, "tenant-a", self.a.installation_id, "revoked")],
        )

    def test_concurrent_revoke_serializes_after_scoped_core_effect(self):
        self.approve(self.ia, resources=("contact_a",))
        ticket = self.authenticate(self.tenant_a, self.a, "contact_a")
        decision = self.scoped.authorize(
            self.ia, PermissionRequest("contacts", "edit", "contact_a"),
        )
        entered, release = threading.Event(), threading.Event()
        sequence = []
        def core_effect():
            with self.store._db() as db:
                with self.store._fence.transaction(db) as locked:
                    locked.verify_scoped(self.ia, (decision,))
                    locked.verify_authority(
                        ticket, caller=self.tenant_a, artifact=self.a,
                        resource_id="contact_a", capability="contacts.edit",
                    )
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("core release timed out")
                    db.execute(
                        "UPDATE crm_fixture_contacts SET priority=3, revision=2 "
                        "WHERE contact_id=? AND tenant_id=?",
                        ("contact_a", "tenant-a"),
                    )
                    db.execute(
                        """INSERT INTO crm_fixture_outbox
                           (tenant_id, contact_id, prior_priority, proposed_priority,
                            contact_revision, event_type) VALUES (?,?,?,?,?,?)""",
                        ("tenant-a", "contact_a", 0, 3, 2, "crm.priority.updated.v1"),
                    )
            sequence.append("core")
        def revoke():
            self.scoped.revoke_by_host(
                self.ia, decision.grant_id,
                authorized_actor="alice", user_confirmed=True,
                approver=self.tenant_a,
            )
            sequence.append("revoke")
        with ThreadPoolExecutor(max_workers=2) as pool:
            w = pool.submit(core_effect)
            self.assertTrue(entered.wait(4))
            v = pool.submit(revoke)
            try:
                time.sleep(.10)
                self.assertFalse(v.done(), "scoped revoke bypassed held Core transaction")
            finally:
                release.set()
            w.result(timeout=6)
            v.result(timeout=6)
        self.assertEqual(sequence, ["core", "revoke"])
        self.assertEqual(self.store.read_for(self.tenant_a, "contact_a")["priority"], 3)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                self.ia, PermissionRequest("contacts", "edit", "contact_a"),
            )


class ScopedTenantCatalogTests(unittest.IsolatedAsyncioTestCase):
    """Two per-tenant progressive catalogs use ONE scoped grant ledger."""

    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.broker = PermissionBroker(Path(temp.name) / "grants.sqlite")
        self.authority = CoreAuthorityLedger(self.broker)
        self.scoped = ScopedPermissionBroker(self.broker)
        self.artifacts = {
            "tenant-a": VerifiedArtifact("com.postmaster.crm", "inst_tenantA123", "a" * 64),
            "tenant-b": VerifiedArtifact("com.postmaster.crm", "inst_tenantB123", "a" * 64),
        }
        self.callers = {
            "tenant-a": TrustedCaller("alice", "tenant-a"),
            "tenant-b": TrustedCaller("bob", "tenant-b"),
        }
        self.calls = []
        declarations = [ToolDeclaration(
            export_name="propose_priority",
            title="CRM prioritize",
            purpose="Isolated contact proposal by tenant",
            category="crm", risk="write",
            required_capabilities=("contacts.edit",),
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "minLength": 3}},
                "required": ["target"], "additionalProperties": False,
            },
        )]
        self.catalogs = {}
        for tenant_id, artifact in self.artifacts.items():
            caller = self.callers[tenant_id]
            self.authority.activate_installation_by_host(
                artifact, tenant_id=tenant_id, generation=1,
                authorized_actor=caller.principal_id, user_confirmed=True,
            )

            async def dispatch(actor, entry, args, pre_effect):
                pre_effect()
                self.calls.append((actor.tenant_id, entry.identity.installation_id))
                return {"tenant": actor.tenant_id, "installation": entry.identity.installation_id}

            host = BrokeredToolHost(
                broker=self.broker,
                tenant_of_installation=lambda entry, tenant=tenant_id: tenant,
                can_discover=lambda actor, entry, principal=caller.principal_id:
                    actor.principal_id == principal,
                actor_may_invoke=lambda actor, entry: True,
                resource_for_capability=lambda actor, entry, request, args: args.get("target"),
                actor_resource_acl=lambda actor, entry, request, decision:
                    request.resource_id == "shared_1",
                audit=lambda event, actor, entry: None,
                dispatch_to_runner=dispatch,
                scoped_broker=self.scoped,
                installation_generation=lambda entry: 1,
                installation_active=lambda actor, entry:
                    self.authority.is_active_installation(
                        entry.identity, tenant_id=actor.tenant_id, generation=1,
                    ),
            )
            catalog = host.catalog(multi_tenant=True)
            catalog.register(artifact, declarations, tenant_id=tenant_id)
            self.catalogs[tenant_id] = catalog

    def grant(self, tenant_id):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host(
                tenant_id, self.artifacts[tenant_id], 1,
            ),
            PermissionRequest("contacts", "edit"),
            scope="selected", allowed_resources=("shared_1",),
            authorized_actor=self.callers[tenant_id].principal_id, user_confirmed=True,
            approver=self.callers[tenant_id],
        )

    async def invoke(self, tenant_id):
        caller = self.callers[tenant_id]
        catalog = self.catalogs[tenant_id]
        item = catalog.search(caller, "CRM")["results"][0]
        return await catalog.invoke(
            caller, item["tool_id"], {"target": "shared_1"}, item["schema_digest"],
        )

    async def test_identical_code_two_tenant_catalogs_different_grants(self):
        self.grant("tenant-a")
        self.assertEqual((await self.invoke("tenant-a"))["tenant"], "tenant-a")
        with self.assertRaises(CatalogDenied):
            await self.invoke("tenant-b")
        self.assertEqual(self.calls, [("tenant-a", "inst_tenantA123")])
        self.assertEqual(
            self.catalogs["tenant-a"].search(self.callers["tenant-b"], "CRM")["results"], [],
        )
        self.grant("tenant-b")
        self.assertEqual((await self.invoke("tenant-b"))["tenant"], "tenant-b")
        self.assertEqual(len(self.calls), 2)

    async def test_disabling_tenant_a_hides_stale_metadata_not_tenant_b(self):
        self.grant("tenant-a")
        self.grant("tenant-b")
        self.authority.disable_installation_by_host(
            self.artifacts["tenant-a"], tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        self.assertEqual(
            self.catalogs["tenant-a"].search(self.callers["tenant-a"], "CRM")["results"], [],
        )
        self.assertEqual((await self.invoke("tenant-b"))["tenant"], "tenant-b")
        self.assertEqual(self.calls, [("tenant-b", "inst_tenantB123")])


if __name__ == "__main__":
    unittest.main()

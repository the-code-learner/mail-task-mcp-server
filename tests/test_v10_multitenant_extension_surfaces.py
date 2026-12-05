"""Native single-registry tenant isolation for v10 plugin extension surfaces.

Checks independent ownership/visibility/retirement of event, filter, guard,
service, provider and UI contributions under one shared registry; independent
persistent Core lifecycle and plugin grant updates; in-flight revocation.
These are metadata and authorization tests, not guest code or WebGUI loading.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import time
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_extension_surfaces_v10 import (
    ActiveContribution, Contribution, Surface, SurfaceDenied, SurfaceError,
    SurfaceRegistry, canonical_schema_digest,
)
from postmaster.plugin_lifecycle_core_v10 import CorePluginLifecycle
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, ToolDeclaration, TrustedCaller, VerifiedArtifact,
)


A = TrustedCaller("alice", "tenant-a")
A2 = TrustedCaller("mallory", "tenant-a")
B = TrustedCaller("bob", "tenant-b")
UNKNOWN = TrustedCaller("eve", "tenant-c")
D = canonical_schema_digest({"type": "object", "additionalProperties": False})
SURFACES = [
    Surface("mail.received", "event", 1, "after_commit", D, "mail.events.read"),
    Surface("mail.before_send", "guard", 1, "before_commit", D, "mail.send.guard"),
    Surface("mail.preprocess", "filter", 1, "before_validate", D, "mail.filters.use"),
    Surface("inbox.message_sidebar", "ui_slot", 1, "request", D, "ui.slots.publish"),
    Surface("crm.contact_lookup", "service", 1, "request", D, "crm.service.invoke"),
    Surface("crm.contact_provider", "provider", 1, "request", D, "crm.provider.invoke"),
]
CONTRIBUTIONS = [
    Contribution("on_receive", "mail.received", 1),
    Contribution("deny_send", "mail.before_send", 1, 25),
    Contribution("filter_inbox", "mail.preprocess", 1),
    Contribution("sidebar", "inbox.message_sidebar", 1, -3),
    Contribution("lookup", "crm.contact_lookup", 1),
    Contribution("provider", "crm.contact_provider", 1),
]
ART_A = VerifiedArtifact("com.postmaster.crm", "inst_shared12345", "a" * 64)
ART_B = VerifiedArtifact("com.postmaster.crm", "inst_shared12345", "a" * 64)


class NativeTenantExtensionTests(unittest.TestCase):
    def setUp(self):
        self.published = []
        self.installations = {("tenant-a", ART_A.installation_id),
                              ("tenant-b", ART_B.installation_id)}
        def active(entry):
            return ((entry.tenant_id, entry.identity.installation_id)
                    in self.installations)
        self.registry = SurfaceRegistry(
            SURFACES,
            can_publish=lambda art, surface: True,
            can_publish_tenant=lambda tenant, art, surface:
                self.published.append((tenant, art.plugin_id, surface.name)) or True,
            can_view=lambda caller, surface:
                isinstance(caller, TrustedCaller)
                and caller.principal_id in {
                    "tenant-a": "alice", "tenant-b": "bob",
                }.get(caller.tenant_id, ()),
            installation_active=active,
            multi_tenant=True,
        )

    def install(self, caller, artifact=None, contributions=None):
        art = artifact or ART_A
        return self.registry.install(
            art, contributions if contributions is not None else CONTRIBUTIONS,
            tenant_id=caller.tenant_id,
        )

    def test_six_surfaces_two_tenants_single_registry_same_install_id_digest(self):
        self.assertEqual(self.install(A), 1)
        self.assertEqual(self.install(B), 1)
        self.assertEqual(self.registry.revision, 2)
        for surface in SURFACES:
            left = self.registry.discover(A, surface.name)
            right = self.registry.discover(B, surface.name)
            self.assertEqual(len(left), 1)
            self.assertEqual(len(right), 1)
            self.assertEqual(left[0].identity, right[0].identity)
            self.assertEqual(left[0].declaration, right[0].declaration)
            self.assertEqual(left[0].tenant_id, "tenant-a")
            self.assertEqual(right[0].tenant_id, "tenant-b")
            self.assertTrue(self.registry.current(left[0]))
            self.assertTrue(self.registry.current(right[0]))
            self.assertEqual(self.registry.surface(A, surface.name), surface)
        self.assertEqual(len(self.registry._active), 2)
        self.assertEqual(self.registry.tenant_revision(A), 1)
        self.assertEqual(self.registry.tenant_revision(B), 1)

    def test_discovery_cannot_expose_another_tenant_even_with_open_view(self):
        self.install(A)
        # Tenant B is an authenticated and authorized viewer but has not
        # installed this extension; it must not see A's event or UI metadata.
        for point in SURFACES:
            self.assertEqual(self.registry.discover(B, point.name), ())
            self.assertEqual(len(self.registry.discover(A, point.name)), 1)
        with self.assertRaises(SurfaceDenied):
            self.registry.discover(UNKNOWN, "mail.received")

    def test_missing_tenant_invalid_principal_and_untrusted_caller_denied(self):
        for caller in (
            None, "tenant-a", A2, TrustedCaller("alice", ""),
            TrustedCaller("alice", "../x"), TrustedCaller("", "tenant-a"),
        ):
            with self.subTest(caller=caller), self.assertRaises(SurfaceDenied):
                self.registry.discover(caller, "inbox.message_sidebar")
            with self.subTest(caller=caller), self.assertRaises(SurfaceDenied):
                self.registry.surface(caller, "crm.contact_lookup")
        for tenant in (None, "", "../x"):
            with self.subTest(tenant=tenant), self.assertRaises(SurfaceError):
                self.registry.install(ART_A, CONTRIB := CONTRIB_LIST(), tenant_id=tenant)
        self.assertEqual(self.registry.revision, 0)

    def test_strict_registration_needs_persisted_gate_and_tenant_publish_policy(self):
        with self.assertRaises(SurfaceError):
            SurfaceRegistry(
                SURFACES, can_publish=lambda *args: True,
                can_view=lambda *args: True, multi_tenant=True,
            )
        with self.assertRaises(SurfaceError):
            SurfaceRegistry(
                SURFACES, can_publish=lambda *args: True,
                can_view=lambda *args: True, multi_tenant=True,
                installation_active=lambda entry: True,
            )
        with self.assertRaises(SurfaceError):
            self.registry.install(ART_A, CONTRIB_LIST())
        with self.assertRaises(SurfaceError):
            self.registry.retire(ART_A)
        with self.assertRaises(SurfaceError):
            self.registry.install(ART_A, [], tenant_id="tenant-a")

    def test_tenant_publish_policy_denied_atomically_no_partial_exports(self):
        policy = SurfaceRegistry(
            SURFACES, can_publish=lambda art, point: True,
            can_view=lambda caller, point: True,
            can_publish_tenant=lambda tenant, art, point:
                tenant != "tenant-b" or point.kind != "guard",
            installation_active=lambda entry: True,
            multi_tenant=True,
        )
        policy.install(ART_A, [CONTRIBUTIONS[0]], tenant_id="tenant-b")
        first = policy.discover(B, "mail.received")
        with self.assertRaises(SurfaceDenied):
            policy.install(ART_B, CONTRIB_LIST(), tenant_id="tenant-b")
        self.assertEqual(policy.tenant_revision(B), 1)
        self.assertEqual(policy.discover(B, "mail.received"), first)
        self.assertEqual(policy.discover(B, "mail.before_send"), ())

    def test_retire_a_does_not_remove_b_identical_external_installation(self):
        self.install(A)
        self.install(B)
        b_entry = self.registry.discover(B, "mail.received")[0]
        self.assertTrue(self.registry.retire(ART_A, tenant_id="tenant-a"))
        self.assertFalse(self.registry.retire(ART_A, tenant_id="tenant-a"))
        self.assertEqual(self.registry.discover(A, "mail.received"), ())
        self.assertTrue(self.registry.current(b_entry))
        self.assertEqual(self.registry.tenant_revision(A), 2)
        self.assertEqual(self.registry.tenant_revision(B), 1)
        self.assertEqual(len(self.registry.discover(B, "mail.received")), 1)

    def test_update_a_digest_retires_old_only_and_keeps_b(self):
        self.install(A)
        self.install(B)
        old_a = self.registry.discover(A, "mail.received")[0]
        old_b = self.registry.discover(B, "mail.received")[0]
        upgraded = VerifiedArtifact(
            ART_A.plugin_id, ART_A.installation_id, "b" * 64,
        )
        self.registry.install(upgraded, CONTRIB_LIST(), tenant_id="tenant-a")
        self.assertFalse(self.registry.current(old_a))
        self.assertTrue(self.registry.current(old_b))
        self.assertFalse(self.registry.retire(ART_A, tenant_id="tenant-a"))
        self.assertTrue(self.registry.retire(upgraded, tenant_id="tenant-a"))
        self.assertEqual(self.registry.tenant_revision(A), 3)
        self.assertEqual(self.registry.tenant_revision(B), 1)

    def test_same_plugin_second_install_within_tenant_is_denied(self):
        self.install(A)
        with self.assertRaises(SurfaceError):
            self.registry.install(
                VerifiedArtifact(ART_A.plugin_id, "inst_another1234", ART_A.artifact_sha256),
                CONTRIB_LIST(), tenant_id="tenant-a",
            )
        self.registry.install(
            VerifiedArtifact(ART_A.plugin_id, "inst_another1234", ART_A.artifact_sha256),
            CONTRIB_LIST(), tenant_id="tenant-b",
        )

    def test_same_install_cannot_change_plugin_id_in_tenant(self):
        self.install(A)
        with self.assertRaises(SurfaceError):
            self.registry.install(
                VerifiedArtifact("com.postmaster.other", ART_A.installation_id, ART_A.artifact_sha256),
                CONTRIB_LIST(), tenant_id="tenant-a",
            )
        self.assertEqual(self.registry.tenant_revision(A), 1)

    def test_priority_and_event_filter_guard_metadata_do_not_cross_tenant(self):
        self.install(A)
        self.install(B)
        b_peer = VerifiedArtifact("com.postmaster.extra", "inst_peer12345", "c" * 64)
        self.installations.add(("tenant-b", b_peer.installation_id))
        self.registry.install(
            b_peer, [Contribution("extra", "mail.received", 1, 50)],
            tenant_id="tenant-b",
        )
        self.assertEqual(
            [x.declaration.export_name for x in self.registry.discover(B, "mail.received")],
            ["extra", "on_receive"],
        )
        self.assertEqual(
            [x.declaration.export_name for x in self.registry.discover(A, "mail.received")],
            ["on_receive"],
        )
        self.assertEqual(
            self.registry.discover(B, "mail.before_send")[0].declaration.export_name,
            "deny_send",
        )

    def test_cross_tenant_dispatch_gated_for_every_surface_kind(self):
        self.install(A)
        self.install(B)
        for point in SURFACES:
            a = self.registry.discover(A, point.name)[0]
            b = self.registry.discover(B, point.name)[0]
            for caller, entry in ((A, a), (B, b)):
                got = self.registry.authorize_dispatch(
                    caller, entry, expected_kind=point.kind,
                    may_consume=lambda c, e, p: True,
                )
                self.assertEqual(got, point)
            for caller, entry in ((A, b), (B, a)):
                with self.assertRaises(SurfaceDenied):
                    self.registry.authorize_dispatch(
                        caller, entry, expected_kind=point.kind,
                        may_consume=lambda c, e, p: True,
                    )

    def test_dispatch_requires_actor_policy_correct_kind_and_current_revision(self):
        self.install(A)
        entry = self.registry.discover(A, "crm.contact_lookup")[0]
        with self.assertRaises(SurfaceDenied):
            self.registry.authorize_dispatch(
                A, entry, expected_kind="event", may_consume=lambda *args: True,
            )
        with self.assertRaises(SurfaceDenied):
            self.registry.authorize_dispatch(
                A, entry, expected_kind="service", may_consume=lambda *args: False,
            )
        with self.assertRaises(SurfaceDenied):
            self.registry.authorize_dispatch(
                A2, entry, expected_kind="service", may_consume=lambda *args: True,
            )
        self.assertTrue(self.registry.retire(ART_A, tenant_id="tenant-a"))
        with self.assertRaises(SurfaceDenied):
            self.registry.authorize_dispatch(
                A, entry, expected_kind="service", may_consume=lambda *args: True,
            )

    def test_stale_metadata_hidden_after_persisted_disable_even_without_retire(self):
        self.install(A)
        self.install(B)
        a = self.registry.discover(A, "inbox.message_sidebar")[0]
        self.installations.remove(("tenant-a", ART_A.installation_id))
        self.assertFalse(self.registry.current(a))
        self.assertEqual(self.registry.discover(A, "inbox.message_sidebar"), ())
        self.assertEqual(len(self.registry.discover(B, "inbox.message_sidebar")), 1)
        with self.assertRaises(SurfaceDenied):
            self.registry.authorize_dispatch(
                A, a, expected_kind="ui_slot", may_consume=lambda *args: True,
            )

    def test_concurrent_tenant_registration_and_independent_revisions(self):
        tenants = [f"tenant-{n}" for n in range(12)]
        def publish(tenant):
            return self.registry.install(ART_A, CONTRIB_LIST(), tenant_id=tenant)
        with ThreadPoolExecutor(max_workers=8) as pool:
            generations = list(pool.map(publish, tenants))
        self.assertEqual(generations, [1] * 12)
        self.assertEqual(self.registry.revision, 12)
        for tenant in tenants:
            self.assertEqual(
                self.registry.tenant_revision(TrustedCaller("tester", tenant)), 1,
            )

    def test_legacy_surfaces_remain_explicit_metadata_only(self):
        legacy = SurfaceRegistry(
            SURFACES, can_publish=lambda *args: True,
            can_view=lambda caller, point: caller == "tenant-a",
        )
        legacy.install(ART_A, [CONTRIBUTIONS[0]])
        self.assertEqual(len(legacy.discover("tenant-a", "mail.received")), 1)
        with self.assertRaises(SurfaceError):
            legacy.install(ART_A, CONTRIB_LIST(), tenant_id="tenant-a")
        with self.assertRaises(SurfaceError):
            legacy.retire(ART_A, tenant_id="tenant-a")

    def test_reentrant_installation_check_cannot_authorize_after_revoke(self):
        self.install(A)
        self.install(B)
        entry = self.registry.discover(A, "mail.before_send")[0]
        def revoke_on_policy(caller, candidate, point):
            self.installations.remove(("tenant-a", ART_A.installation_id))
            return True
        with self.assertRaises(SurfaceDenied):
            self.registry.authorize_dispatch(
                A, entry, expected_kind="guard", may_consume=revoke_on_policy,
            )
        self.assertEqual(len(self.registry.discover(B, "mail.before_send")), 1)


def CONTRIB_LIST():
    return list(CONTRIBUTIONS)


class SharedCoreLifecycleAndSurfaceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        broker = PermissionBroker(Path(tmp.name) / "broker.sqlite")
        self.broker = broker
        self.authority = CoreAuthorityLedger(broker)
        self.scoped = ScopedPermissionBroker(broker)
        self.effects = []
        self.retired = []
        self.plugins = {
            "tenant-a": VerifiedArtifact("com.postmaster.crm", "inst_tenantA12345", "a" * 64),
            "tenant-b": VerifiedArtifact("com.postmaster.crm", "inst_tenantB12345", "a" * 64),
        }
        def active(entry):
            if entry.tenant_id not in self.plugins:
                return False
            return self.authority.is_active_installation(
                entry.identity, tenant_id=entry.tenant_id,
            )
        self.surfaces = SurfaceRegistry(
            SURFACES,
            can_publish=lambda identity, point: True,
            can_publish_tenant=lambda tenant, identity, point:
                tenant in self.plugins and identity == self.plugins[tenant],
            can_view=lambda caller, point:
                isinstance(caller, TrustedCaller)
                and caller.principal_id == {"tenant-a": "alice", "tenant-b": "bob"}.get(
                    caller.tenant_id,
                ),
            installation_active=active, multi_tenant=True,
        )
        async def handler(caller, entry, args, pre_effect):
            decisions = pre_effect()
            self.effects.append((
                caller.tenant_id, entry.tenant_id, decisions[0].installation.tenant_id,
            ))
            return {"tenant": caller.tenant_id, "tool": entry.tool_id}
        host = BrokeredToolHost(
            broker=broker,
            tenant_of_installation=lambda entry: entry.tenant_id,
            can_discover=lambda caller, entry: (
                caller.principal_id == {"tenant-a": "alice", "tenant-b": "bob"}.get(
                    caller.tenant_id,
                )
            ),
            actor_may_invoke=lambda caller, entry: True,
            resource_for_capability=lambda caller, entry, request, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, request, decision:
                request.resource_id == "shared_1",
            audit=lambda event, caller, entry: None,
            dispatch_to_runner=handler,
            scoped_broker=self.scoped,
            installation_generation=lambda entry: 1,
            installation_active=lambda caller, entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=caller.tenant_id, generation=1,
                ),
        )
        self.catalog = host.catalog(multi_tenant=True)
        self.managers = {}
        tools = [ToolDeclaration(
            export_name="update_contact", title="CRM update contact",
            purpose="Update an explicitly authorized contact resource",
            input_schema={
                "type": "object", "additionalProperties": False,
                "properties": {"target": {"type": "string", "minLength": 1}},
                "required": ["target"],
            }, category="crm", risk="write", required_capabilities=("contacts.edit",),
        )]
        for tenant, caller in (("tenant-a", A), ("tenant-b", B)):
            manager = CorePluginLifecycle(
                authority=self.authority, catalog=self.catalog,
                surfaces=self.surfaces, tenant_id=tenant,
                runner_prepared=lambda art, generation: generation == 1,
                runner_retire=lambda art: self.retired.append(art.installation_id),
            )
            self.managers[tenant] = manager
            manager.publish(
                self.plugins[tenant], generation=1, tools=tools,
                contributions=CONTRIB_LIST(),
                authorized_actor=caller.principal_id, user_confirmed=True,
            )

    def grant(self, caller):
        plugin = self.plugins[caller.tenant_id]
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host(caller.tenant_id, plugin, 1),
            PermissionRequest("contacts", "edit"), scope="selected",
            allowed_resources=("shared_1",),
            authorized_actor=caller.principal_id, approver=caller,
            user_confirmed=True,
        )

    async def invoke(self, caller):
        entry = self.catalog.search(caller, "CRM")["results"][0]
        return await self.catalog.invoke(
            caller, entry["tool_id"], {"target": "shared_1"},
            entry["schema_digest"],
        )

    async def test_publish_both_tenants_one_registry_and_shared_catalog(self):
        self.grant(A)
        self.grant(B)
        for surface in SURFACES:
            self.assertEqual(len(self.surfaces.discover(A, surface.name)), 1)
            self.assertEqual(len(self.surfaces.discover(B, surface.name)), 1)
        self.assertEqual((await self.invoke(A))["tenant"], "tenant-a")
        self.assertEqual((await self.invoke(B))["tenant"], "tenant-b")
        self.assertEqual(len(self.effects), 2)

    async def test_disabling_tenant_a_persists_revocation_and_b_keeps_surfaces(self):
        self.grant(A)
        self.grant(B)
        old_a = self.surfaces.discover(A, "inbox.message_sidebar")[0]
        self.managers["tenant-a"].disable(
            self.plugins["tenant-a"],
            authorized_actor="alice", user_confirmed=True,
        )
        self.assertFalse(self.surfaces.current(old_a))
        self.assertEqual(self.surfaces.discover(A, "inbox.message_sidebar"), ())
        self.assertEqual(self.catalog.search(A)["results"], [])
        self.assertEqual(len(self.surfaces.discover(B, "inbox.message_sidebar")), 1)
        self.assertEqual((await self.invoke(B))["tenant"], "tenant-b")
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                ScopedInstallation.from_host("tenant-a", self.plugins["tenant-a"], 1),
                PermissionRequest("contacts", "edit", "shared_1"),
            )

    async def test_simulated_crash_after_durable_disable_leaves_no_ui_or_hook(self):
        self.grant(A)
        self.grant(B)
        a = self.surfaces.discover(A, "mail.received")[0]
        self.authority.disable_installation_by_host(
            self.plugins["tenant-a"], tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        # No in-memory SurfaceRegistry.retire()/ToolCatalog.retire()
        # called: remaining stale metadata MUST still be hidden.
        self.assertFalse(self.surfaces.current(a))
        for point in SURFACES:
            self.assertEqual(self.surfaces.discover(A, point.name), ())
            self.assertEqual(len(self.surfaces.discover(B, point.name)), 1)
        self.assertEqual(self.catalog.search(A)["results"], [])
        self.assertEqual((await self.invoke(B))["tenant"], "tenant-b")

    async def test_midflight_host_metadata_dispatch_rechecks_revoked_installation(self):
        self.grant(A)
        self.grant(B)
        a = self.surfaces.discover(A, "mail.before_send")[0]
        first, release = asyncio.Event(), asyncio.Event()

        async def consumer():
            first.set()
            await release.wait()
            # Before any guest call a trusted dispatcher must run this gate;
            # Core transaction or external I/O requires an additional fence.
            return self.surfaces.authorize_dispatch(
                A, a, expected_kind="guard",
                may_consume=lambda caller, entry, point: True,
            )

        pending = asyncio.create_task(consumer())
        await asyncio.wait_for(first.wait(), 2)
        self.managers["tenant-a"].disable(
            self.plugins["tenant-a"],
            authorized_actor="alice", user_confirmed=True,
        )
        release.set()
        with self.assertRaises(SurfaceDenied):
            await pending
        self.assertEqual(len(self.surfaces.discover(B, "mail.before_send")), 1)


if __name__ == "__main__":
    unittest.main()

"""v10 host lifecycle registry projection and persisted-first security tests.

These tests use real SQLite grants and Core registry metadata but a deliberately
synthetic Runner readiness callback. Real dynamic Wasmtime install is NOT wired.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
import unittest

from postmaster.plugin_authority_ledger_v10 import (
    CoreAuthorityLedger, AuthorityDenied,
)
from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceRegistry,
)
from postmaster.plugin_lifecycle_core_v10 import (
    CorePluginLifecycle, LifecycleDenied, LifecycleProjectionError,
)
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginIdentity, PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, ToolDeclaration, TrustedCaller, VerifiedArtifact,
)


class PersistedPluginLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.broker = PermissionBroker(Path(temp.name) / "broker.sqlite")
        self.authority = CoreAuthorityLedger(self.broker)
        self.scoped = ScopedPermissionBroker(self.broker)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.other = TrustedCaller("bob", "tenant-b")
        self.old = VerifiedArtifact("com.postmaster.crm", "inst_crm12345", "a" * 64)
        self.new = VerifiedArtifact("com.postmaster.crm", "inst_crm12345", "b" * 64)
        self.prepared = {self.old.artifact_sha256: 1, self.new.artifact_sha256: 2}
        self.retired = []
        self.runner_retire_raises = False
        self.holder = {}
        self.audit = []
        self.runner_calls = 0

        async def handler(caller, entry, args, pre_effect):
            self.runner_calls += 1
            pre_effect()
            return {"confirmed": True, "sha": entry.identity.artifact_sha256[:8]}

        host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: "tenant-a",
            can_discover=lambda caller, entry: caller.principal_id == "alice",
            actor_may_invoke=lambda caller, entry: True,
            resource_for_capability=lambda caller, entry, req, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, req, decision: req.resource_id == "contact_1",
            audit=lambda event, caller, entry: self.audit.append(event),
            dispatch_to_runner=handler,
            installation_active=lambda caller, entry: self.holder["manager"].catalog_gate(caller, entry),
            scoped_broker=self.scoped,
            installation_generation=lambda entry:
                self.prepared.get(entry.identity.artifact_sha256, 1),
        )
        self.catalog = host.catalog(multi_tenant=True)
        self.surfaces = SurfaceRegistry(
            [Surface(
                name="crm.contact.updated", kind="event", version=1,
                phase="after_commit", schema_digest="a" * 64,
                required_capability="contacts.edit",
            )],
            can_publish=lambda identity, surface: True,
            can_view=lambda caller, surface:
                isinstance(caller, TrustedCaller) and caller.tenant_id == "tenant-a",
            installation_active=lambda entry: self.holder["manager"].surface_gate(entry),
            can_publish_tenant=lambda tenant, identity, surface: tenant == "tenant-a",
            multi_tenant=True,
        )

        def retire_runner(artifact):
            if self.runner_retire_raises:
                raise RuntimeError("synthetic host Runner offline")
            self.retired.append(artifact.artifact_sha256)

        self.manager = CorePluginLifecycle(
            authority=self.authority, catalog=self.catalog,
            surfaces=self.surfaces, tenant_id="tenant-a",
            runner_prepared=lambda artifact, generation:
                self.prepared.get(artifact.artifact_sha256) == generation,
            runner_retire=retire_runner,
        )
        self.holder["manager"] = self.manager
        self.tools = [ToolDeclaration(
            export_name="propose_priority",
            title="CRM prioritize contact",
            purpose="Synthetic lifecycle test verifies Core grant and plugin identity",
            category="crm", risk="write",
            required_capabilities=("contacts.edit",),
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "minLength": 3}},
                "required": ["target"], "additionalProperties": False,
            },
        )]
        self.contributions = [Contribution(
            export_name="crm_callback", surface_name="crm.contact.updated",
            surface_version=1,
        )]

    def grant(self, artifact):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host(
                "tenant-a", artifact,
                self.prepared[artifact.artifact_sha256],
            ),
            PermissionRequest("contacts", "edit"),
            scope="selected", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )

    def publish(self, artifact=None, previous=None, generation=None, contributions=None):
        target = artifact or self.old
        return self.manager.publish(
            target, generation=(
                generation if generation is not None
                else self.prepared.get(target.artifact_sha256, 1)
            ),
            tools=self.tools,
            contributions=self.contributions if contributions is None else contributions,
            previous=previous,
            authorized_actor="alice", user_confirmed=True,
        )

    async def invoke(self, caller=None):
        caller = caller or self.caller
        visible = self.catalog.search(caller, "CRM")["results"]
        if not visible:
            raise CatalogDenied("no visible tools")
        entry = visible[0]
        return await self.catalog.invoke(
            caller, entry["tool_id"], {"target": "contact_1"}, entry["schema_digest"],
        )

    def contributions_visible(self):
        return self.surfaces.discover(self.caller, "crm.contact.updated")

    async def test_publish_requires_attested_prepared_component_and_explicit_approval(self):
        self.prepared.clear()
        with self.assertRaises(LifecycleDenied):
            self.publish()
        self.assertFalse(self.manager.is_active(self.old))
        self.prepared[self.old.artifact_sha256] = 1
        with self.assertRaises(LifecycleDenied):
            self.manager.publish(
                self.old, generation=1, tools=self.tools,
                authorized_actor="alice", user_confirmed=False,
            )
        self.assertFalse(self.manager.is_active(self.old))
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])

    async def test_publish_surface_tool_broker_and_disable_immediately(self):
        self.publish()
        self.grant(self.old)
        self.assertEqual(len(self.contributions_visible()), 1)
        self.assertTrue((await self.invoke())["confirmed"])
        self.manager.disable(self.old, authorized_actor="alice", user_confirmed=True)
        self.assertFalse(self.manager.is_active(self.old))
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])
        self.assertEqual(self.contributions_visible(), ())
        self.assertEqual(self.retired, [self.old.artifact_sha256])
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                ScopedInstallation.from_host("tenant-a", self.old, 1),
                PermissionRequest("contacts", "edit", "contact_1"),
            )

    async def test_durable_disable_hides_stale_metadata_after_simulated_crash(self):
        self.publish()
        self.grant(self.old)
        # Simulates process exit after persisting revoke but before registry
        # projections and Wasmtime unload: stale metadata remains in memory.
        self.authority.disable_installation_by_host(
            self.old, tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        self.assertFalse(self.manager.is_active(self.old))
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])
        self.assertEqual(self.contributions_visible(), ())
        self.assertEqual(self.runner_calls, 0)
        self.assertFalse(self.retired)

    async def test_update_blocks_old_and_does_not_inherit_grants(self):
        self.publish()
        self.grant(self.old)
        self.assertTrue((await self.invoke())["confirmed"])
        self.publish(self.new, previous=self.old, generation=2)
        self.assertFalse(self.manager.is_active(self.old))
        self.assertTrue(self.manager.is_active(self.new, generation=2))
        self.assertEqual(self.retired, [self.old.artifact_sha256])
        self.assertEqual(self.catalog.search(self.caller, "")["results"][0]["plugin_id"], self.new.plugin_id)
        self.assertEqual(len(self.contributions_visible()), 1)
        with self.assertRaises(CatalogDenied):
            await self.invoke()
        self.grant(self.new)
        reply = await self.invoke()
        self.assertEqual(reply["sha"], "bbbbbbbb")
        with self.assertRaises(LifecycleDenied):
            self.manager.disable(self.old, authorized_actor="alice", user_confirmed=True)
        self.assertTrue(self.manager.is_active(self.new))

    async def test_invalid_update_rejected_before_authority_changed(self):
        self.publish()
        with self.assertRaises(LifecycleDenied):
            self.publish(self.new, previous=self.old, generation=1)
        self.assertTrue(self.manager.is_active(self.old))
        with self.assertRaises(LifecycleDenied):
            self.publish(self.old, previous=self.old, generation=2)
        self.assertTrue(self.manager.is_active(self.old))

    async def test_publication_failure_disables_new_and_hides_partial_registration(self):
        invalid = [Contribution(
            export_name="missing", surface_name="crm.unknown", surface_version=1,
        )]
        with self.assertRaises(LifecycleProjectionError):
            self.publish(contributions=invalid)
        self.assertFalse(self.manager.is_active(self.old))
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                ScopedInstallation.from_host("tenant-a", self.old, 1),
                PermissionRequest("contacts", "edit", "contact_1"),
            )

    async def test_runner_retire_failure_cannot_resurrect_disabled_plugin(self):
        self.publish()
        self.grant(self.old)
        self.runner_retire_raises = True
        with self.assertRaises(LifecycleProjectionError):
            self.manager.disable(self.old, authorized_actor="alice", user_confirmed=True)
        self.assertFalse(self.manager.is_active(self.old))
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])
        self.assertEqual(self.contributions_visible(), ())

    async def test_host_remove_records_tombstone_and_rejects_repeated_revoke(self):
        self.publish()
        self.grant(self.old)
        self.manager.disable(
            self.old, authorized_actor="alice", user_confirmed=True,
            remove=True,
        )
        with self.broker._connect() as db:
            events = db.execute(
                "SELECT event FROM v10_plugin_lifecycle_audit ORDER BY id"
            ).fetchall()
        self.assertEqual([x["event"] for x in events], ["activate", "remove"])
        with self.assertRaises(LifecycleDenied):
            self.manager.disable(
                self.old, authorized_actor="alice", user_confirmed=True,
                remove=True,
            )
        self.assertFalse(self.manager.is_active(self.old))

    async def test_cross_tenant_cannot_discover_active_plugin(self):
        self.publish()
        self.assertEqual(self.catalog.search(self.other, "")["results"], [])
        self.assertEqual(len(self.contributions_visible()), 1)

    async def test_inflight_queued_tool_denied_after_durable_disable(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def queued(caller, entry, args, pre_effect):
            entered.set()
            await release.wait()
            pre_effect()
            return {"bad": "should_not_happen"}

        holder = {}
        host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: "tenant-a",
            can_discover=lambda caller, entry: caller.principal_id == "alice",
            actor_may_invoke=lambda caller, entry: True,
            resource_for_capability=lambda caller, entry, req, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, req, decision: req.resource_id == "contact_1",
            audit=lambda event, caller, entry: None,
            dispatch_to_runner=queued,
            installation_active=lambda caller, entry: self.manager.catalog_gate(caller, entry),
            scoped_broker=self.scoped,
            installation_generation=lambda entry:
                self.prepared.get(entry.identity.artifact_sha256, 1),
        )
        self.catalog = host.catalog(multi_tenant=True)
        self.manager.catalog = self.catalog
        self.publish()
        self.grant(self.old)
        call = asyncio.create_task(self.invoke())
        await asyncio.wait_for(entered.wait(), 2)
        self.manager.disable(self.old, authorized_actor="alice", user_confirmed=True)
        release.set()
        with self.assertRaises(CatalogDenied):
            await call


if __name__ == "__main__":
    unittest.main()

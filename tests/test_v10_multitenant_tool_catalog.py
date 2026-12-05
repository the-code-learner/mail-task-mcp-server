"""Postmaster v10 native one-registry multi-tenant MCP catalog security suite.

Real in-memory catalog with exact tenant-keyed dispatch plus real SQLite
Permission Broker and persistent Core lifecycle integration. No v9 routes.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_lifecycle_core_v10 import CorePluginLifecycle
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, CatalogError, ToolCatalog, ToolDeclaration,
    TrustedCaller, VerifiedArtifact, attach_to_mcp,
)


SCHEMA = {
    "type": "object", "additionalProperties": False,
    "properties": {"target": {"type": "string", "minLength": 1}},
    "required": ["target"],
}


def declaration(export_name="update_contact"):
    return ToolDeclaration(
        export_name=export_name,
        title="CRM contact priority",
        purpose="Update an explicitly authorized contact",
        input_schema=SCHEMA, category="crm", risk="write",
        required_capabilities=("contacts.edit",),
    )


A = TrustedCaller("alice", "tenant-a")
B = TrustedCaller("bob", "tenant-b")
A2 = TrustedCaller("another-user", "tenant-a")
SHARED_ID = "inst_shared12345"
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


def artifact(installation=SHARED_ID, digest=DIGEST_A, plugin="com.postmaster.crm"):
    return VerifiedArtifact(plugin, installation, digest)


class NativeTenantToolCatalogTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.effects = []

        async def execute(caller, entry, args, is_current):
            if not is_current():
                raise CatalogDenied("retired before host effect")
            self.effects.append((caller.tenant_id, entry.tenant_id,
                                 entry.identity.installation_id,
                                 entry.identity.artifact_sha256))
            return {
                "tenant": entry.tenant_id, "caller": caller.principal_id,
                "digest": entry.identity.artifact_sha256,
                "installation": entry.identity.installation_id,
            }

        self.catalog = ToolCatalog(
            can_discover=lambda caller, entry: True,
            can_invoke=lambda caller, entry: True,
            execute=execute,
            multi_tenant=True,
        )

    def register_pair(self):
        a = artifact()
        b = artifact()  # deliberately identical install ID and artifact digest
        self.catalog.register(a, [declaration()], tenant_id="tenant-a")
        self.catalog.register(b, [declaration()], tenant_id="tenant-b")
        return a, b

    async def invoke(self, caller, tool_id=None):
        listed = self.catalog.search(caller, "CRM")["results"]
        entry = listed[0]
        return await self.catalog.invoke(
            caller, tool_id or entry["tool_id"],
            {"target": "shared_1"}, entry["schema_digest"],
        )

    async def test_same_tool_id_name_plugin_and_sha_coexist_in_one_registry(self):
        a, b = self.register_pair()
        self.assertEqual(len(self.catalog._by_id), 2)
        left = self.catalog.search(A, "CRM")["results"]
        right = self.catalog.search(B, "CRM")["results"]
        self.assertEqual(len(left), 1)
        self.assertEqual(len(right), 1)
        self.assertEqual(left[0]["tool_id"], right[0]["tool_id"])
        self.assertEqual(left[0]["name"], right[0]["name"])
        self.assertEqual((await self.invoke(A))["tenant"], "tenant-a")
        self.assertEqual((await self.invoke(B))["tenant"], "tenant-b")
        self.assertEqual([x[:2] for x in self.effects],
                         [("tenant-a", "tenant-a"), ("tenant-b", "tenant-b")])

    async def test_lookup_uses_authenticated_caller_tenant_even_on_same_tool_id(self):
        self.register_pair()
        tool_id = SHARED_ID + ":update_contact"
        self.assertEqual(self.catalog.describe(A, tool_id)["tool_id"], tool_id)
        self.assertEqual(self.catalog.describe(B, tool_id)["tool_id"], tool_id)
        self.assertEqual((await self.invoke(A, tool_id))["caller"], "alice")
        self.assertEqual((await self.invoke(B, tool_id))["caller"], "bob")
        with self.assertRaises(CatalogDenied):
            self.catalog.describe(TrustedCaller("outsider", "tenant-c"), tool_id)

    async def test_retire_one_tenant_only_and_old_incarnation_cannot_retire_new(self):
        a, b = self.register_pair()
        self.assertTrue(self.catalog.retire(a, tenant_id="tenant-a"))
        self.assertEqual(self.catalog.search(A, "")["results"], [])
        self.assertEqual((await self.invoke(B))["tenant"], "tenant-b")
        self.assertFalse(self.catalog.retire(a, tenant_id="tenant-a"))
        self.assertTrue(self.catalog.retire(b, tenant_id="tenant-b"))
        self.assertEqual(self.catalog.search(B, "")["results"], [])

    async def test_updating_one_tenant_does_not_change_other_entry_or_revision(self):
        a, b = self.register_pair()
        old_b = self.catalog._lookup(B, SHARED_ID + ":update_contact")
        b_revision = self.catalog.search(B)["revision"]
        self.catalog.register(
            artifact(digest=DIGEST_B), [declaration()], tenant_id="tenant-a",
        )
        self.assertEqual(self.catalog.search(B)["revision"], b_revision)
        self.assertTrue(self.catalog.current(old_b))
        self.assertEqual((await self.invoke(A))["digest"], DIGEST_B)
        self.assertEqual((await self.invoke(B))["digest"], DIGEST_A)
        self.assertFalse(self.catalog.retire(a, tenant_id="tenant-a"))
        self.assertTrue(self.catalog.retire(artifact(digest=DIGEST_B), tenant_id="tenant-a"))

    def test_strict_registration_and_retirement_require_host_tenant(self):
        with self.assertRaises(CatalogError):
            self.catalog.register(artifact(), [declaration()])
        with self.assertRaises(CatalogError):
            self.catalog.register(artifact(), [declaration()], tenant_id="")
        with self.assertRaises(CatalogError):
            self.catalog.register(artifact(), [declaration()], tenant_id="../x")
        with self.assertRaises(CatalogError):
            self.catalog.retire(artifact())
        self.assertEqual(self.catalog.revision, 0)
        self.assertEqual(len(self.catalog._by_id), 0)

    def test_reject_second_installation_of_same_plugin_within_tenant(self):
        self.catalog.register(artifact(), [declaration()], tenant_id="tenant-a")
        with self.assertRaises(CatalogError):
            self.catalog.register(
                artifact(installation="inst_other12345"),
                [declaration()], tenant_id="tenant-a",
            )
        self.catalog.register(
            artifact(installation="inst_other12345"),
            [declaration()], tenant_id="tenant-b",
        )
        self.assertEqual(len(self.catalog._by_id), 2)

    def test_same_installation_id_cannot_be_taken_over_by_different_plugin(self):
        self.catalog.register(artifact(), [declaration()], tenant_id="tenant-a")
        with self.assertRaises(CatalogError):
            self.catalog.register(
                artifact(plugin="com.postmaster.other"),
                [declaration()], tenant_id="tenant-a",
            )
        self.assertEqual(self.catalog.search(A)["revision"], 1)

    def test_name_normalization_collision_within_tenant_only(self):
        self.catalog.register(
            artifact(installation="inst_longother12", plugin="com.example-crm"),
            [declaration()], tenant_id="tenant-a",
        )
        with self.assertRaises(CatalogError):
            self.catalog.register(
                artifact(installation="inst_yetother123", plugin="com.example.crm"),
                [declaration()], tenant_id="tenant-a",
            )
        self.catalog.register(
            artifact(installation="inst_yetother123", plugin="com.example.crm"),
            [declaration()], tenant_id="tenant-b",
        )

    def test_per_tenant_cursor_survives_other_tenant_publish(self):
        self.catalog.register(
            artifact(), [declaration(), declaration("merge_contact")],
            tenant_id="tenant-a",
        )
        first = self.catalog.search(A, "CRM", limit=1)
        self.assertEqual(first["revision"], 1)
        self.assertIsNotNone(first["next_cursor"])
        self.catalog.register(artifact(), [declaration()], tenant_id="tenant-b")
        self.assertEqual(self.catalog.search(A, "CRM")["revision"], 1)
        second = self.catalog.search(A, "CRM", limit=1, cursor=first["next_cursor"])
        self.assertEqual(len(second["results"]), 1)
        self.assertNotEqual(first["results"][0]["tool_id"], second["results"][0]["tool_id"])
        self.catalog.register(
            artifact(digest=DIGEST_B), [declaration()], tenant_id="tenant-a",
        )
        with self.assertRaises(CatalogError):
            self.catalog.search(A, "CRM", limit=1, cursor=first["next_cursor"])

    def test_cursor_bound_to_tenant_principal_filter_limit_and_query(self):
        self.catalog.register(
            artifact(), [declaration(), declaration("merge_contact")],
            tenant_id="tenant-a",
        )
        self.catalog.register(
            artifact(), [declaration(), declaration("merge_contact")],
            tenant_id="tenant-b",
        )
        token = self.catalog.search(A, "CRM", limit=1)["next_cursor"]
        self.assertIsNotNone(token)
        attempts = [
            (B, "CRM", {"limit": 1}),
            (A2, "CRM", {"limit": 1}),
            (A, "other", {"limit": 1}),
            (A, "CRM", {"limit": 2}),
            (A, "CRM", {"limit": 1, "category": "crm"}),
            (A, "CRM", {"limit": 1, "plugin_id": "com.postmaster.crm"}),
        ]
        for principal, query, kwargs in attempts:
            with self.subTest(principal=principal, query=query, kwargs=kwargs):
                with self.assertRaises(CatalogError):
                    self.catalog.search(principal, query, cursor=token, **kwargs)
        with self.assertRaises(CatalogError):
            self.catalog.search(
                A, "CRM", limit=1,
                cursor=token[:-1] + ("0" if token[-1] != "0" else "1"),
            )

    def test_anonymous_or_malformed_tenant_rejected_before_metadata(self):
        self.register_pair()
        for caller in (
            None, TrustedCaller("alice", ""), TrustedCaller("alice", "../tenant"),
        ):
            with self.subTest(caller=caller), self.assertRaises(CatalogDenied):
                self.catalog.search(caller, "")
        with self.assertRaises(CatalogDenied):
            self.catalog.describe(TrustedCaller("alice", ""), SHARED_ID + ":update_contact")

    async def test_inflight_retirement_rejects_effect_and_other_tenant_runs(self):
        waiting, proceed = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, current):
            if caller.tenant_id == "tenant-a":
                waiting.set()
                await proceed.wait()
            if not current():
                raise CatalogDenied("Core denies retired incarnation")
            return caller.tenant_id

        catalog = ToolCatalog(
            can_discover=lambda caller, entry: True,
            can_invoke=lambda caller, entry: True,
            execute=deferred, multi_tenant=True,
        )
        shared = artifact()
        catalog.register(shared, [declaration()], tenant_id="tenant-a")
        catalog.register(shared, [declaration()], tenant_id="tenant-b")
        a_desc = catalog.search(A)["results"][0]
        b_desc = catalog.search(B)["results"][0]
        a_task = asyncio.create_task(catalog.invoke(
            A, a_desc["tool_id"], {"target": "shared_1"}, a_desc["schema_digest"],
        ))
        await asyncio.wait_for(waiting.wait(), 2)
        self.assertEqual(await catalog.invoke(
            B, b_desc["tool_id"], {"target": "shared_1"}, b_desc["schema_digest"],
        ), "tenant-b")
        catalog.retire(shared, tenant_id="tenant-a")
        proceed.set()
        with self.assertRaises(CatalogDenied):
            await a_task
        self.assertEqual(len(catalog.search(B)["results"]), 1)

    def test_concurrent_tenant_registration_has_no_global_collision(self):
        all_tenants = [f"tenant-{n}" for n in range(12)]
        def publish(tenant):
            return self.catalog.register(
                artifact(), [declaration()], tenant_id=tenant,
            )
        with ThreadPoolExecutor(max_workers=8) as pool:
            generations = list(pool.map(publish, all_tenants))
        self.assertEqual(generations, [1] * 12)
        self.assertEqual(self.catalog.revision, 12)
        self.assertEqual(len(self.catalog._by_id), 12)
        for tenant in all_tenants:
            caller = TrustedCaller("owner", tenant)
            self.assertEqual(self.catalog.search(caller)["revision"], 1)
            self.assertEqual(len(self.catalog.search(caller)["results"]), 1)

    async def test_three_mcp_entrypoints_use_host_caller_not_tool_argument_tenant(self):
        self.register_pair()
        class TestMCP:
            def __init__(self):
                self.tools = {}
            def add_tool(self, fn, *, name):
                self.tools[name] = fn
        mcp = TestMCP()
        host_context = {"caller": A}
        attach_to_mcp(mcp, self.catalog, lambda: host_context["caller"])
        self.assertEqual(set(mcp.tools), {
            "postmaster_tool_search", "postmaster_tool_describe", "postmaster_tool_invoke",
        })
        first = mcp.tools["postmaster_tool_search"](query="CRM")["results"][0]
        host_context["caller"] = B
        second = mcp.tools["postmaster_tool_search"](query="CRM")["results"][0]
        self.assertEqual(first["tool_id"], second["tool_id"])
        output = await mcp.tools["postmaster_tool_invoke"](
            tool_id=first["tool_id"], arguments={"target": "shared_1"},
            expected_schema_digest=first["schema_digest"],
        )
        self.assertEqual(output["tenant"], "tenant-b")
        self.assertEqual(output["caller"], "bob")

    def test_legacy_registration_is_explicit_and_never_tenant_wildcard(self):
        catalog = ToolCatalog(
            can_discover=lambda caller, entry: True,
            can_invoke=lambda caller, entry: True,
            execute=lambda caller, entry, args, current: {},
        )
        with self.assertRaises(CatalogError):
            catalog.register(
                artifact(), [declaration()], tenant_id="tenant-a",
            )
        catalog.register(artifact(), [declaration()])
        self.assertIsNone(catalog._lookup(A, SHARED_ID + ":update_contact").tenant_id)
        with self.assertRaises(CatalogError):
            catalog.retire(artifact(), tenant_id="tenant-a")


class SharedTenantBrokerAndLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        broker = PermissionBroker(Path(temporary.name) / "broker.sqlite")
        self.broker = broker
        self.scoped = ScopedPermissionBroker(broker)
        self.authority = CoreAuthorityLedger(broker)
        self.artifacts = {
            "tenant-a": artifact("inst_tenantA12345"),
            "tenant-b": artifact("inst_tenantB12345"),
        }
        self.callers = {"tenant-a": A, "tenant-b": B}
        self.audit, self.effects, self.retired = [], [], []

        async def dispatch(caller, entry, args, pre_effect):
            decisions = pre_effect()
            self.effects.append((
                caller.tenant_id, entry.tenant_id, entry.identity.installation_id,
                decisions[0].installation.tenant_id,
            ))
            return {"tenant": entry.tenant_id, "install": entry.identity.installation_id}

        host = BrokeredToolHost(
            broker=broker,
            tenant_of_installation=lambda entry: entry.tenant_id,
            can_discover=lambda caller, entry: (
                caller.principal_id == self.callers[caller.tenant_id].principal_id
                if caller.tenant_id in self.callers else False
            ),
            actor_may_invoke=lambda caller, entry: True,
            resource_for_capability=lambda caller, entry, req, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, req, decision: req.resource_id == "shared_1",
            audit=lambda event, caller, entry: self.audit.append((event, caller.tenant_id)),
            dispatch_to_runner=dispatch,
            installation_active=lambda caller, entry: (
                self.authority.is_active_installation(
                    entry.identity, tenant_id=caller.tenant_id,
                    generation=1 if entry.identity.artifact_sha256 == DIGEST_A else 2,
                )
            ),
            scoped_broker=self.scoped,
            installation_generation=lambda entry:
                1 if entry.identity.artifact_sha256 == DIGEST_A else 2,
        )
        self.catalog = host.catalog(multi_tenant=True)
        self.managers = {
            tenant: CorePluginLifecycle(
                authority=self.authority, catalog=self.catalog, surfaces=None,
                tenant_id=tenant, runner_prepared=lambda art, generation: generation in (1, 2),
                runner_retire=lambda art: self.retired.append(art.installation_id),
            )
            for tenant in ("tenant-a", "tenant-b")
        }
        self.tools = [declaration()]
        for tenant, manager in self.managers.items():
            manager.publish(
                self.artifacts[tenant], generation=1, tools=self.tools,
                authorized_actor=self.callers[tenant].principal_id,
                user_confirmed=True,
            )

    def approve(self, tenant_id, *, artifact_override=None, generation=None):
        art = artifact_override or self.artifacts[tenant_id]
        gen = generation if generation is not None else (1 if art.artifact_sha256 == DIGEST_A else 2)
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host(tenant_id, art, gen),
            PermissionRequest("contacts", "edit"), scope="selected",
            allowed_resources=("shared_1",),
            authorized_actor=self.callers[tenant_id].principal_id,
            approver=self.callers[tenant_id], user_confirmed=True,
        )

    async def invoke(self, tenant_id):
        caller = self.callers[tenant_id]
        entry = self.catalog.search(caller, "CRM")["results"][0]
        return await self.catalog.invoke(
            caller, entry["tool_id"], {"target": "shared_1"}, entry["schema_digest"],
        )

    async def test_two_tenants_one_registry_identical_plugin_and_separate_grants(self):
        self.approve("tenant-a")
        self.assertEqual((await self.invoke("tenant-a"))["tenant"], "tenant-a")
        with self.assertRaises(CatalogDenied):
            await self.invoke("tenant-b")
        self.assertEqual(len(self.effects), 1)
        self.approve("tenant-b")
        self.assertEqual((await self.invoke("tenant-b"))["tenant"], "tenant-b")
        self.assertEqual([x[0] for x in self.effects], ["tenant-a", "tenant-b"])

    async def test_durable_disable_and_retire_tenant_a_keeps_b_online(self):
        self.approve("tenant-a")
        self.approve("tenant-b")
        self.managers["tenant-a"].disable(
            self.artifacts["tenant-a"], authorized_actor="alice",
            user_confirmed=True,
        )
        self.assertEqual(self.catalog.search(A)["results"], [])
        self.assertEqual((await self.invoke("tenant-b"))["tenant"], "tenant-b")
        self.assertEqual(self.retired, ["inst_tenantA12345"])
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                ScopedInstallation.from_host("tenant-a", self.artifacts["tenant-a"], 1),
                PermissionRequest("contacts", "edit", "shared_1"),
            )

    async def test_update_one_install_and_digest_does_not_revoke_peer(self):
        self.approve("tenant-a")
        self.approve("tenant-b")
        old_b = self.artifacts["tenant-b"]
        new_b = artifact(old_b.installation_id, digest=DIGEST_B)
        b_manager = self.managers["tenant-b"]
        b_manager.publish(
            new_b, generation=2, previous=old_b, tools=self.tools,
            authorized_actor="bob", user_confirmed=True,
        )
        self.artifacts["tenant-b"] = new_b
        self.assertEqual((await self.invoke("tenant-a"))["tenant"], "tenant-a")
        with self.assertRaises(CatalogDenied):
            await self.invoke("tenant-b")
        self.approve("tenant-b", artifact_override=new_b, generation=2)
        self.assertEqual((await self.invoke("tenant-b"))["tenant"], "tenant-b")
        self.assertEqual(self.retired, [old_b.installation_id])
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                ScopedInstallation.from_host("tenant-b", old_b, 1),
                PermissionRequest("contacts", "edit", "shared_1"),
            )

    async def test_backend_rejects_other_tenant_tool_id_even_if_guessable(self):
        self.approve("tenant-a")
        a = self.catalog.search(A, "CRM")["results"][0]
        with self.assertRaises(CatalogDenied):
            await self.catalog.invoke(
                B, a["tool_id"], {"target": "shared_1"}, a["schema_digest"],
            )
        self.assertEqual(self.effects, [])

    async def test_midflight_disable_one_tenant_does_not_cancel_other(self):
        first, release = asyncio.Event(), asyncio.Event()

        async def delayed(caller, entry, args, pre_effect):
            if caller.tenant_id == "tenant-a":
                first.set()
                await release.wait()
            pre_effect()
            return caller.tenant_id

        host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: entry.tenant_id,
            can_discover=lambda caller, entry: True,
            actor_may_invoke=lambda caller, entry: True,
            resource_for_capability=lambda caller, entry, req, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, req, decision: True,
            audit=lambda event, caller, entry: None,
            dispatch_to_runner=delayed,
            installation_active=lambda caller, entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=caller.tenant_id, generation=1,
                ),
            scoped_broker=self.scoped,
            installation_generation=lambda entry: 1,
        )
        catalog = host.catalog(multi_tenant=True)
        catalog.register(self.artifacts["tenant-a"], self.tools, tenant_id="tenant-a")
        catalog.register(self.artifacts["tenant-b"], self.tools, tenant_id="tenant-b")
        self.approve("tenant-a")
        self.approve("tenant-b")
        a = catalog.search(A)["results"][0]
        b = catalog.search(B)["results"][0]
        work = asyncio.create_task(catalog.invoke(
            A, a["tool_id"], {"target": "shared_1"}, a["schema_digest"],
        ))
        await asyncio.wait_for(first.wait(), 3)
        self.assertEqual(await catalog.invoke(
            B, b["tool_id"], {"target": "shared_1"}, b["schema_digest"],
        ), "tenant-b")
        self.authority.disable_installation_by_host(
            self.artifacts["tenant-a"], tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        release.set()
        with self.assertRaises(CatalogDenied):
            await work
        self.assertEqual(len(catalog.search(B)["results"]), 1)

    def test_strict_catalog_cannot_be_created_without_scoped_broker_and_install_gate(self):
        host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: entry.tenant_id,
            can_discover=lambda caller, entry: True,
            actor_may_invoke=lambda caller, entry: True,
            resource_for_capability=lambda caller, entry, req, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, req, decision: True,
            audit=lambda event, caller, entry: None,
            dispatch_to_runner=lambda caller, entry, args, check: {},
        )
        with self.assertRaises(TypeError):
            host.catalog(multi_tenant=True)


if __name__ == "__main__":
    unittest.main()

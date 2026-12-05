"""Real SQLite broker + real progressive MCP catalog integration tests.

Host/Runner transport is synthetic because Rust Runner production IPC does not
exist yet. Every mutating fixture checks authorization at the point of effect.
"""
import asyncio
from pathlib import Path
import tempfile
import unittest

from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginIdentity,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, CatalogError, ToolDeclaration, TrustedCaller, VerifiedArtifact,
)


class BrokeredCatalogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.broker = PermissionBroker(Path(self.temp.name) / "grants.sqlite")
        self.identity = VerifiedArtifact("example.crm", "inst_12345678", "a" * 64)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.events = []
        self.effects = []
        self.authorized_contacts = {"contact_1"}
        self.tenant = "tenant-a"
        self.actor_allowed = True
        self.visible = True
        self.audit_broken = False

        def audit(event, caller, entry):
            if self.audit_broken:
                raise RuntimeError("audit backend offline")
            self.events.append((event, caller.principal_id, entry.tool_id))

        def resource_for_capability(caller, entry, permission, args):
            # In production the Core service resolves this against its own
            # canonical resource/tenant index; not a guest-provided ACL flag.
            return args.get("target")

        def resource_acl(caller, entry, request, decision):
            return request.resource_id in self.authorized_contacts

        def dispatch(caller, entry, args, pre_effect):
            decisions = pre_effect()
            self.effects.append((args["target"], decisions[0].grant_id))
            return {"saved": True, "target": args["target"]}

        self.host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: self.tenant,
            can_discover=lambda caller, entry: self.visible,
            actor_may_invoke=lambda caller, entry: self.actor_allowed,
            resource_for_capability=resource_for_capability,
            actor_resource_acl=resource_acl,
            audit=audit,
            dispatch_to_runner=dispatch,
        )
        self.catalog = self.host.catalog()
        self._declare()

    def _declare(self, identity=None, caps=("contacts.list_full",)):
        self.catalog.register(
            identity or self.identity,
            [ToolDeclaration(
                export_name="link_contact", title="Link CRM contact",
                purpose="Link a permitted contact to a CRM record",
                input_schema={
                    "type": "object",
                    "properties": {"target": {"type": "string", "minLength": 1}},
                    "required": ["target"], "additionalProperties": False,
                },
                risk="write", required_capabilities=caps,
            )],
        )

    def _grant(self, *, scope="all_authorized", resources=(), identity=None):
        target = identity or self.identity
        return self.broker.grant_by_host(
            PluginIdentity(target.plugin_id, target.artifact_sha256),
            PermissionRequest("contacts", "list_full"),
            scope=scope, allowed_resources=resources,
            visibility="full", authorized_actor="alice",
            user_confirmed=True,
        )

    def _tool(self):
        return self.catalog.search(self.caller, "Link CRM")["results"][0]

    async def _invoke(self, *, target="contact_1"):
        tool = self._tool()
        return await self.catalog.invoke(
            self.caller, tool["tool_id"], {"target": target}, tool["schema_digest"],
        )

    async def test_real_broker_authorized_catalog_execution(self):
        grant = self._grant()
        tool = self._tool()
        desc = self.catalog.describe(self.caller, tool["tool_id"])
        self.assertEqual(desc["required_capabilities"], ["contacts.list_full"])
        self.assertEqual((await self._invoke())["saved"], True)
        self.assertEqual(self.effects, [("contact_1", grant)])
        self.assertEqual([x[0] for x in self.events], [
            "attempt", "authorized", "pre_effect", "completed",
        ])

    async def test_deny_missing_plugin_grant_even_with_actor_permission(self):
        with self.assertRaises(CatalogDenied):
            await self._invoke()
        self.assertFalse(self.effects)
        self.assertEqual([x[0] for x in self.events], ["attempt", "denied"])

    async def test_deny_actor_even_with_broad_plugin_grant(self):
        self._grant()
        self.actor_allowed = False
        with self.assertRaises(CatalogDenied):
            await self._invoke()
        self.assertFalse(self.effects)

    async def test_deny_cross_tenant_visibility_and_execution(self):
        self._grant()
        foreign = TrustedCaller("mallory", "tenant-b")
        self.assertEqual(self.catalog.search(foreign, "CRM")["results"], [])
        with self.assertRaises(CatalogDenied):
            self.catalog.describe(foreign, self._tool()["tool_id"])
        with self.assertRaises(CatalogDenied):
            await self.catalog.invoke(
                foreign, self._tool()["tool_id"], {"target": "contact_1"},
                self._tool()["schema_digest"],
            )
        self.assertFalse(self.effects)

    async def test_selected_resource_scope_and_core_acl(self):
        self._grant(scope="selected", resources=("contact_1",))
        self.authorized_contacts.add("contact_2")
        with self.assertRaises(CatalogDenied):
            await self._invoke(target="contact_2")
        self.assertEqual(len(self.effects), 0)
        self.authorized_contacts.remove("contact_1")
        with self.assertRaises(CatalogDenied):
            await self._invoke(target="contact_1")
        self.assertEqual(len(self.effects), 0)

    async def test_revoke_after_dispatch_queued_before_effect(self):
        grant = self._grant()
        started, release = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            started.set()
            await release.wait()
            pre_effect()
            self.effects.append(("committed", grant))
            return {"saved": True}

        self.host._dispatch = deferred
        task = asyncio.create_task(self._invoke())
        await asyncio.wait_for(started.wait(), 2)
        self.broker.revoke_by_host(grant, authorized_actor="alice", user_confirmed=True)
        release.set()
        with self.assertRaises(CatalogDenied):
            await task
        self.assertFalse(self.effects)

    async def test_retired_artifact_after_await_does_not_commit(self):
        self._grant()
        started, release = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            started.set()
            await release.wait()
            pre_effect()
            self.effects.append(("invalid", -1))

        self.host._dispatch = deferred
        task = asyncio.create_task(self._invoke())
        await asyncio.wait_for(started.wait(), 2)
        self.assertTrue(self.catalog.retire(self.identity))
        release.set()
        with self.assertRaises(CatalogDenied):
            await task
        self.assertFalse(self.effects)

    async def test_artifact_update_requires_fresh_exact_grant(self):
        self._grant()
        updated = VerifiedArtifact("example.crm", "inst_12345678", "b" * 64)
        self._declare(identity=updated)
        with self.assertRaises(CatalogDenied):
            await self._invoke()
        self._grant(identity=updated)
        self.assertEqual((await self._invoke())["saved"], True)

    async def test_unrecognized_capability_and_empty_caps_fail_closed(self):
        self._grant()
        self._declare(caps=("unregistered.operation",))
        with self.assertRaises(CatalogDenied):
            await self._invoke()
        self._declare(caps=())
        with self.assertRaises(CatalogDenied):
            await self._invoke()
        self.assertFalse(self.effects)

    async def test_schema_or_argument_mutation_rejected_before_runner(self):
        self._grant()
        tool = self._tool()
        with self.assertRaises(CatalogError):
            await self.catalog.invoke(
                self.caller, tool["tool_id"], {"target": "contact_1", "extra": True},
                tool["schema_digest"],
            )
        with self.assertRaises(CatalogError):
            await self.catalog.invoke(
                self.caller, tool["tool_id"], {"target": "contact_1"},
                "f" * 64,
            )
        self.assertFalse(self.effects)

    async def test_audit_sink_failure_fails_closed_before_execution(self):
        self._grant()
        self.audit_broken = True
        with self.assertRaises(RuntimeError):
            await self._invoke()
        self.assertFalse(self.effects)

    async def test_actor_revoked_during_await(self):
        self._grant()
        entered, release = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            entered.set()
            await release.wait()
            pre_effect()
            self.effects.append(("invalid", -1))

        self.host._dispatch = deferred
        task = asyncio.create_task(self._invoke())
        await asyncio.wait_for(entered.wait(), 2)
        self.actor_allowed = False
        release.set()
        with self.assertRaises(CatalogDenied):
            await task
        self.assertFalse(self.effects)


if __name__ == "__main__":
    unittest.main()

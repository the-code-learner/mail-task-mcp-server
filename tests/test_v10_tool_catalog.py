"""Host-only v10 MCP catalog contract: atomic registration, authorization, privacy."""
from __future__ import annotations

import asyncio
import copy
import unittest

from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied,
    CatalogError,
    ToolCatalog,
    ToolDeclaration,
    TrustedCaller,
    VerifiedArtifact,
    attach_to_mcp,
)


SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "lead_id": {"type": "string", "minLength": 1, "maxLength": 40},
        "stage": {"type": "string", "enum": ["new", "qualified", "won"]},
        "options": {
            "type": "object", "additionalProperties": False,
            "properties": {"notify": {"type": "boolean"}},
        },
    },
    "required": ["lead_id"],
}
ARTIFACT_SHA_A = "a" * 64
ARTIFACT_SHA_B = "b" * 64


def identity(plugin="com.example.crm", installation="inst_abc12345678", digest=ARTIFACT_SHA_A):
    return VerifiedArtifact(plugin, installation, digest)


def declaration(export="update_lead", *, schema=None, risk="write"):
    return ToolDeclaration(
        export_name=export, title="Update CRM lead",
        purpose="Update an authorized lead stage", category="crm",
        risk=risk, input_schema=copy.deepcopy(schema if schema is not None else SCHEMA),
        required_capabilities=("contacts.edit",),
    )


class ToolCatalogV10Tests(unittest.TestCase):
    def setUp(self):
        self.audit = []
        self.allowed_discovery = {"allowed", "writer"}
        self.allowed_execution = {"writer"}

        async def execute(caller, entry, args, current):
            self.audit.append(("execute", caller.principal_id, entry.name, args))
            self.assertTrue(current())
            return {"ok": True, "lead_id": args["lead_id"],
                    "instance": entry.identity.installation_id}

        self.catalog = ToolCatalog(
            can_discover=lambda caller, entry: (
                caller.principal_id in self.allowed_discovery
                and caller.tenant_id == "tenant-alpha"
            ),
            can_invoke=lambda caller, entry: (
                caller.principal_id in self.allowed_execution
                and caller.tenant_id == "tenant-alpha"
                and entry.risk == "write"
            ),
            execute=execute,
        )
        self.caller = TrustedCaller("writer", "tenant-alpha")
        self.allowed = TrustedCaller("allowed", "tenant-alpha")
        self.denied = TrustedCaller("untrusted", "tenant-alpha")
        self.other_tenant = TrustedCaller("writer", "tenant-beta")
        self.identity = identity()

    def register(self):
        return self.catalog.register(self.identity, [declaration()])

    def test_registration_does_not_execute_wasm_or_guest(self):
        version = self.register()
        self.assertEqual(version, 1)
        self.assertEqual(self.audit, [])
        self.assertEqual(self.catalog.revision, 1)

    def test_catalog_search_filters_and_paging(self):
        self.catalog.register(self.identity, [declaration("update_lead"),
                                              declaration("merge_lead")])
        found = self.catalog.search(self.caller, "lead", category="crm", limit=1)
        self.assertEqual(len(found["results"]), 1)
        self.assertIsNotNone(found["next_cursor"])
        second = self.catalog.search(self.caller, "lead", category="crm",
                                     limit=1, cursor=found["next_cursor"])
        self.assertEqual(len(second["results"]), 1)
        self.assertNotEqual(found["results"][0]["tool_id"], second["results"][0]["tool_id"])
        self.assertEqual(self.catalog.search(self.caller, "lead", plugin_id="com.example.other")["results"], [])

    def test_discovery_does_not_allow_invocation(self):
        self.register()
        found = self.catalog.search(self.allowed, "lead")["results"][0]
        self.assertEqual(found["name"], "pm_com_example_crm__update_lead")
        desc = self.catalog.describe(self.allowed, found["tool_id"])
        with self.assertRaises(CatalogDenied):
            asyncio.run(self.catalog.invoke(self.allowed, found["tool_id"],
                                             {"lead_id": "ld1"}, desc["schema_digest"]))
        self.assertEqual(self.audit, [])

    def test_unauthorized_cannot_discover_or_describe(self):
        self.register()
        tool_id = "inst_abc12345678:update_lead"
        self.assertEqual(self.catalog.search(self.denied, "")["results"], [])
        self.assertEqual(self.catalog.search(self.other_tenant, "")["results"], [])
        with self.assertRaises(CatalogDenied):
            self.catalog.describe(self.denied, tool_id)
        with self.assertRaises(CatalogDenied):
            self.catalog.describe(self.other_tenant, tool_id)
        with self.assertRaises(CatalogDenied):
            asyncio.run(self.catalog.invoke(self.denied, tool_id, {},
                                             "a" * 64))

    def test_authorized_invocation_and_strict_schema(self):
        self.register()
        desc = self.catalog.describe(self.caller, "inst_abc12345678:update_lead")
        ok = asyncio.run(self.catalog.invoke(
            self.caller, desc["tool_id"],
            {"lead_id": "lead-123", "stage": "qualified",
             "options": {"notify": True}}, desc["schema_digest"]
        ))
        self.assertEqual(ok["lead_id"], "lead-123")
        self.assertEqual(len(self.audit), 1)
        for arguments in (
            {}, {"lead_id": 25}, {"lead_id": "abc", "extra": True},
            {"lead_id": "abc", "options": {"notify": "yes"}},
            {"lead_id": "abc", "stage": "invalid"},
            {"lead_id": ""}, {"lead_id": "A" * 41},
        ):
            with self.subTest(arguments=arguments), self.assertRaises(CatalogError):
                asyncio.run(self.catalog.invoke(
                    self.caller, desc["tool_id"], arguments, desc["schema_digest"]
                ))
        self.assertEqual(len(self.audit), 1)

    def test_forbidden_complex_schema_is_rejected_not_silently_ignored(self):
        for bad in (
            {"type": "object", "additionalProperties": False,
             "properties": {"raw": {"type": "object", "additionalProperties": True}}},
            {"type": "object", "additionalProperties": False,
             "$ref": "#/definitions/anything"},
            {"type": "object", "additionalProperties": False,
             "properties": {"data": {"type": ["string", "null"]}}},
            {"type": "object", "additionalProperties": False,
             "properties": {"data": {"type": "string", "pattern": "(a+)+"}}},
            {"type": "array", "items": {"type": "string"}},
        ):
            with self.subTest(schema=bad), self.assertRaises(CatalogError):
                self.catalog.register(self.identity, [declaration(schema=bad)])
            self.assertEqual(self.catalog.revision, 0)

    def test_mutated_external_manifest_cannot_change_schema(self):
        schema = copy.deepcopy(SCHEMA)
        self.catalog.register(self.identity, [declaration(schema=schema)])
        schema["properties"]["lead_id"]["maxLength"] = 10000000
        desc = self.catalog.describe(self.caller, "inst_abc12345678:update_lead")
        self.assertEqual(desc["input_schema"]["properties"]["lead_id"]["maxLength"], 40)

    def test_registration_is_atomic_when_one_tool_invalid(self):
        with self.assertRaises(CatalogError):
            self.catalog.register(
                self.identity, [declaration("update_lead"), declaration("Invalid-Name")]
            )
        self.assertEqual(self.catalog.revision, 0)
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])

    def test_reject_same_export_and_normalized_name_collision(self):
        with self.assertRaises(CatalogError):
            self.catalog.register(self.identity, [declaration(), declaration()])
        self.register()
        colliding = identity("com.example-crm", "inst_other1234")
        with self.assertRaises(CatalogError):
            self.catalog.register(colliding, [declaration()])
        self.assertEqual(self.catalog.revision, 1)

    def test_reject_second_installation_of_same_plugin_id(self):
        self.register()
        with self.assertRaises(CatalogError):
            self.catalog.register(identity(installation="inst_other1234"), [declaration()])

    def test_update_changes_digest_and_invalidates_cursor_and_schema(self):
        self.register()
        first = self.catalog.describe(self.caller, "inst_abc12345678:update_lead")
        self.catalog.register(
            identity(digest=ARTIFACT_SHA_B),
            [declaration(schema={
                "type": "object", "additionalProperties": False,
                "properties": {"lead_id": {"type": "integer"}},
                "required": ["lead_id"],
            })],
        )
        self.assertEqual(self.catalog.revision, 2)
        second = self.catalog.describe(self.caller, first["tool_id"])
        self.assertNotEqual(first["schema_digest"], second["schema_digest"])
        with self.assertRaises(CatalogError):
            asyncio.run(self.catalog.invoke(self.caller, first["tool_id"],
                                             {"lead_id": "abc"}, first["schema_digest"]))
        # Wrong old incarnation cannot retire replacement.
        self.assertFalse(self.catalog.retire(self.identity))
        self.assertTrue(self.catalog.retire(identity(digest=ARTIFACT_SHA_B)))
        self.assertEqual(self.catalog.search(self.caller, "")["results"], [])

    def test_stale_search_cursor_after_update_is_rejected(self):
        self.catalog.register(self.identity, [declaration("update_lead"),
                                              declaration("merge_lead")])
        cursor = self.catalog.search(self.caller, "lead", limit=1)["next_cursor"]
        self.catalog.register(identity(digest=ARTIFACT_SHA_B), [declaration()])
        with self.assertRaises(CatalogError):
            self.catalog.search(self.caller, "lead", limit=1, cursor=cursor)

    def test_disable_before_dispatch_via_generation_guard(self):
        self.register()
        old_entry = self.catalog._lookup(self.caller, "inst_abc12345678:update_lead")
        self.assertTrue(self.catalog.current(old_entry))
        self.assertTrue(self.catalog.retire(self.identity))
        self.assertFalse(self.catalog.current(old_entry))
        with self.assertRaises(CatalogDenied):
            asyncio.run(self.catalog.invoke(self.caller, old_entry.tool_id,
                                             {"lead_id": "z"}, old_entry.schema_digest))

    def test_untrusted_call_inputs_and_search_bounds(self):
        self.register()
        with self.assertRaises(CatalogDenied):
            self.catalog.search(None, "lead")
        with self.assertRaises(CatalogError):
            self.catalog.search(self.caller, "x" * 201)
        with self.assertRaises(CatalogError):
            self.catalog.search(self.caller, "", limit=100000)
        with self.assertRaises(CatalogError):
            self.catalog.search(self.caller, "", cursor="wrong")
        with self.assertRaises(CatalogDenied):
            self.catalog.describe(self.caller, "not-valid-tool-id")

    def test_catalog_mcp_adapter_registration_and_dispatch(self):
        self.register()

        class TestMCP:
            def __init__(self):
                self.tools = {}

            def add_tool(self, fn, *, name):
                self.tools[name] = fn

        mcp = TestMCP()
        attach_to_mcp(mcp, self.catalog, lambda: self.caller)
        self.assertEqual(set(mcp.tools), {
            "postmaster_tool_search", "postmaster_tool_describe", "postmaster_tool_invoke"
        })
        records = mcp.tools["postmaster_tool_search"](query="lead")["results"]
        tool = mcp.tools["postmaster_tool_describe"](tool_id=records[0]["tool_id"])
        result = asyncio.run(mcp.tools["postmaster_tool_invoke"](
            tool_id=tool["tool_id"], arguments={"lead_id": "ok"},
            expected_schema_digest=tool["schema_digest"]
        ))
        self.assertTrue(result["ok"])
        self.assertEqual(len(self.audit), 1)

    def test_malformed_tool_ids_and_schema_digest_are_safe_denials(self):
        self.register()
        for bad in (None, 42, [], {}, True):
            with self.subTest(tool_id=bad), self.assertRaises(CatalogDenied):
                self.catalog.describe(self.caller, bad)
            with self.subTest(digest=bad), self.assertRaises(CatalogError):
                asyncio.run(self.catalog.invoke(
                    self.caller, "inst_abc12345678:update_lead", {"lead_id": "ok"}, bad
                ))

    def test_background_or_unverified_tools_are_not_implicitly_approved(self):
        # The registry has no default wildcard policy and no self-approving
        # manifest flag. Host functions always supply the permission decisions.
        self.assertNotIn("grant", dir(self.catalog))
        self.assertNotIn("approve", dir(self.catalog))
        self.register()
        self.allowed_execution.clear()
        e = self.catalog.describe(self.caller, "inst_abc12345678:update_lead")
        with self.assertRaises(CatalogDenied):
            asyncio.run(self.catalog.invoke(self.caller, e["tool_id"],
                                             {"lead_id": "a"}, e["schema_digest"]))


if __name__ == "__main__":
    unittest.main()

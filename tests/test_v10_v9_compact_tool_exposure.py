"""Opt-in compact original-v9 MCP discovery, no authorization bypass.

Uses the official SDK 2.x in-memory MCPServer. No real mail, privacy
proxy, records, credentials, DNS, production v9, or external network.
"""
from __future__ import annotations

import asyncio
import unittest

from mcp.server.mcpserver import Context, MCPServer
from postmaster.plugin_v9_compact_tools_v10 import (
    CompactMCPDenied,install_v9_compact_tool_mode,
)


class CompactV9MCPTests(unittest.TestCase):
    def setUp(self):
        self.mcp=MCPServer("synthetic-original-v9")
        self.sent=[]
        self.received_contexts=[]

        @self.mcp.tool()
        def runtime_status()->dict:
            return {"version":"9.8.11-beta.2","send":False}

        @self.mcp.tool()
        def get_email(email_id:str)->dict:
            return {"email_id":email_id,"body":"synthetic original handler"}

        @self.mcp.tool()
        def send_email(to:str,subject:str,ctx:Context)->dict:
            # This stands in for original v9 authorization, which the
            # compact facade must NEVER replace or silently skip.
            self.received_contexts.append(ctx)
            if not self.authorized:
                raise PermissionError("original mail policy refuses send")
            self.sent.append((to,subject))
            return {"sent":True}

        self.authorized=False

    def go(self,task):
        return asyncio.run(task)

    @staticmethod
    def json_of(result):
        # Original SDK call_tool returns CallToolResult. New envelope
        # can expose structuredContent or JSON text content.
        if getattr(result,"structured_content",None) is not None:
            return result.structured_content
        import json
        for item in result.content:
            if getattr(item,"type",None)=="text":
                return json.loads(item.text)
        raise AssertionError("MCP result cannot be decoded")

    def test_full_mode_is_strict_noop_original_schemas_unchanged(self):
        before=self.go(self.mcp.list_tools())
        self.assertIsNone(install_v9_compact_tool_mode(self.mcp,mode="full"))
        after=self.go(self.mcp.list_tools())
        self.assertEqual([(t.name,t.input_schema) for t in before],
                         [(t.name,t.input_schema) for t in after])
        self.assertEqual(len(after),3)

    def test_compact_list_is_four_stable_tools_and_original_handlers_remain(self):
        facade=install_v9_compact_tool_mode(self.mcp,mode="compact")
        visible=self.go(self.mcp.list_tools())
        self.assertEqual({t.name for t in visible},{
            "runtime_status","postmaster_compact_find",
            "postmaster_compact_describe","postmaster_compact_invoke",
        })
        page=self.go(facade.find(query="send",category="mail"))
        self.assertEqual([x["name"] for x in page["results"]],["send_email"])
        self.assertEqual(page["results"][0]["risk"],"high")
        self.assertFalse(page["discovery_does_not_authorize_execution"] is False)
        # A legacy client using the pinned direct name still works.
        legacy=self.go(self.mcp.call_tool("get_email",{"email_id":"mail_x"}))
        self.assertEqual(self.json_of(legacy)["email_id"],"mail_x")
        with self.assertRaises(CompactMCPDenied):
            install_v9_compact_tool_mode(self.mcp,mode="compact")

    def test_dangerous_action_uses_same_context_and_same_original_policy(self):
        facade=install_v9_compact_tool_mode(self.mcp,mode="compact")
        desc=self.go(facade.describe("send_email"))
        self.assertEqual(desc["risk"],"high")
        self.assertIn("to",desc["input_schema"]["properties"])
        ctx=Context(mcp_server=self.mcp)
        with self.assertRaises(Exception):
            self.go(facade.run("send_email",{
                "to":"recipient@example.invalid","subject":"probe",
            },desc["schema_digest"],ctx))
        self.assertEqual(self.sent,[])
        self.assertIs(self.received_contexts[-1],ctx)
        self.authorized=True
        sent=self.go(facade.run("send_email",{
            "to":"recipient@example.invalid","subject":"allowed original",
        },desc["schema_digest"],ctx))
        self.assertEqual(self.json_of(sent)["sent"],True)
        self.assertEqual(self.sent,[("recipient@example.invalid","allowed original")])
        self.assertIs(self.received_contexts[-1],ctx)

    def test_stale_digest_wrong_schema_and_gateway_recursion_fail_closed(self):
        facade=install_v9_compact_tool_mode(self.mcp,mode="compact")
        desc=self.go(facade.describe("get_email"))
        ctx=Context(mcp_server=self.mcp)
        with self.assertRaises(CompactMCPDenied):
            self.go(facade.run("get_email",{"email_id":"1"},"0"*64,ctx))
        with self.assertRaises(Exception):
            self.go(facade.run("get_email",{"wrong":"x"},desc["schema_digest"],ctx))
        with self.assertRaises(CompactMCPDenied):
            self.go(facade.run("postmaster_compact_invoke",{},desc["schema_digest"],ctx))
        self.mcp.remove_tool("get_email")

        @self.mcp.tool(name="get_email")
        def changed_schema(account_id:int)->str:
            return "new"
        with self.assertRaises(CompactMCPDenied):
            self.go(facade.run("get_email",{"email_id":"x"},desc["schema_digest"],ctx))

    def test_paged_discovery_and_stale_query_cursor(self):
        for i in range(25):
            def synthetic(message:str)->str:
                return message
            self.mcp.add_tool(synthetic,name=f"mail_search_{i:03d}")
        facade=install_v9_compact_tool_mode(self.mcp,mode="compact")
        first=self.go(facade.find("mail search",category="mail",limit=8))
        self.assertEqual(len(first["results"]),8)
        self.assertIsNotNone(first["next_cursor"])
        second=self.go(facade.find(
            "mail search",category="mail",limit=8,
            cursor=first["next_cursor"],
        ))
        self.assertFalse(
            set(x["name"] for x in first["results"]) &
            set(x["name"] for x in second["results"])
        )
        with self.assertRaises(CompactMCPDenied):
            self.go(facade.find("send",category="mail",limit=8,
                               cursor=first["next_cursor"]))

    def test_italian_category_search_and_no_unregistered_tool_execution(self):
        facade=install_v9_compact_tool_mode(self.mcp,mode="compact")
        # 'posta' is a navigation synonym, not a permission claim.
        page=self.go(facade.find("posta",limit=12))
        self.assertIn("get_email",[x["name"] for x in page["results"]])
        with self.assertRaises(CompactMCPDenied):
            self.go(facade.describe("import_secrets_to_remote"))
        with self.assertRaises(CompactMCPDenied):
            self.go(facade.run("import_secrets_to_remote",{},"a"*64,
                              Context(mcp_server=self.mcp)))

    def test_sdk_registered_gateway_describe_returns_bounded_original_schema(self):
        install_v9_compact_tool_mode(self.mcp,mode="compact")
        result=self.go(self.mcp.call_tool("postmaster_compact_describe",
                                         {"name":"get_email"}))
        info=self.json_of(result)
        self.assertIn("input_schema",info)
        self.assertEqual(info["name"],"get_email")
        self.assertTrue(info["existing_original_approval_and_auth_required"])

    def test_sdk_gateway_run_preserves_original_result_without_repacking(self):
        install_v9_compact_tool_mode(self.mcp,mode="compact")
        describe=self.json_of(self.go(self.mcp.call_tool(
            "postmaster_compact_describe",{"name":"get_email"},
        )))
        original=self.go(self.mcp.call_tool(
            "get_email",{"email_id":"mail_x"},
        ))
        through_gateway=self.go(self.mcp.call_tool(
            "postmaster_compact_invoke",{
                "name":"get_email","arguments":{"email_id":"mail_x"},
                "expected_schema_digest":describe["schema_digest"],
            },
        ))
        self.assertEqual(self.json_of(through_gateway),self.json_of(original))
        self.assertEqual(through_gateway.is_error,original.is_error)

    def test_sdk_gateway_does_not_hide_original_denial_results(self):
        install_v9_compact_tool_mode(self.mcp,mode="compact")
        describe=self.json_of(self.go(self.mcp.call_tool(
            "postmaster_compact_describe",{"name":"send_email"},
        )))
        try:
            denied=self.go(self.mcp.call_tool("postmaster_compact_invoke",{
                "name":"send_email",
                "arguments":{"to":"recipient@example.invalid","subject":"denied"},
                "expected_schema_digest":describe["schema_digest"],
            }))
        except Exception:
            pass  # The exact SDK may throw rather than encode is_error.
        else:
            self.assertTrue(denied.is_error)
        self.assertFalse(self.sent)
        self.assertEqual(len(self.received_contexts),1)

    def test_reference_scale_134_original_tools_reduce_advertised_count(self):
        mcp=MCPServer("synthetic-134-v9-tool-catalog")
        for idx in range(134):
            def original_tool(value:str="")->str:
                return value
            mcp.add_tool(original_tool,name=f"original_tool_{idx:03d}")
        self.assertEqual(len(self.go(mcp.list_tools())),134)
        facade=install_v9_compact_tool_mode(mcp,mode="compact")
        self.assertEqual(len(self.go(mcp.list_tools())),3)
        seen=set()
        page=self.go(facade.find(limit=12))
        while True:
            seen.update(t["name"] for t in page["results"])
            if not page["next_cursor"]:
                break
            page=self.go(facade.find(limit=12,cursor=page["next_cursor"]))
        self.assertEqual(len(seen),134)

    def test_invalid_or_implicit_switch_refused(self):
        with self.assertRaises(CompactMCPDenied):
            install_v9_compact_tool_mode(self.mcp,mode="unknown")
        with self.assertRaises(CompactMCPDenied):
            install_v9_compact_tool_mode(self.mcp,mode="")


if __name__=="__main__":
    unittest.main()

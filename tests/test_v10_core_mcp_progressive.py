"""Real MCP SDK compact registry, static v9 baseline and authorization fences.

Synthetic handlers, no SMTP, production data or actual signed runtime claim.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import unittest

from mcp.server.mcpserver import Context,MCPServer
from postmaster.core_mcp_progressive_v10 import (
    GATEWAY,OperationBinding,ProgressiveCatalogDenied,install_progressive_mcp,
)

ROOT=Path(__file__).resolve().parents[1]


def result_json(r):
    if getattr(r,"structured_content",None) is not None:
        return r.structured_content
    return json.loads(next(i.text for i in r.content if i.type=="text"))


class ProgressiveTests(unittest.TestCase):
    def go(self,task):
        return asyncio.run(task)

    def setUp(self):
        self.mcp=MCPServer("v10-progressive-fixture")
        self.ctx=Context(mcp_server=self.mcp)
        self.allowed=True
        self.visible=True
        self.effect=False
        self.calls=[]
        self.bindings=[
            OperationBinding("mail.send_email","send_email","mail",("posta","invio"),"external_effect",True),
            OperationBinding("knowledge.search","search_memory","knowledge",("memoria",)),
        ]

        @self.mcp.tool()
        def send_email(to:str,ctx:Context)->dict:
            self.calls.append(ctx)
            if not self.effect:raise PermissionError("original policy")
            return {"sent":to}

        @self.mcp.tool()
        def search_memory(query:str)->dict:
            return {"query":query}

        self.facade=install_progressive_mcp(self.mcp,
            bindings_by_host=lambda:tuple(self.bindings),
            authenticate_by_host=lambda ctx:self.allowed,
            visible_by_host=lambda ctx,b:self.visible or b.domain=="knowledge",
            validate_arguments_by_host=lambda ctx,b,a:set(a)==({"to"} if b.domain=="mail" else {"query"}),
            explicit_host_opt_in=True)

    def test_four_tools_complete_catalog_and_search(self):
        self.assertEqual({t.name for t in self.go(self.mcp.list_tools())},GATEWAY)
        all_=result_json(self.go(self.mcp.call_tool("postmaster_catalog",{})))
        self.assertTrue(all_["complete"])
        self.assertEqual(all_["total"],2)
        self.assertTrue(all("input_schema" in x for x in all_["operations"]))
        found=result_json(self.go(self.mcp.call_tool("postmaster_search",{"query":"posta"})))
        self.assertEqual([x["operation_id"] for x in found["operations"]],["mail.send_email"])
        self.assertNotIn("input_schema",found["operations"][0])
        self.assertFalse(found["discovery_authorizes_execution"])
        brief=self.go(self.facade.catalog(ctx=self.ctx,include_schemas=False))
        self.assertTrue(brief["complete"])
        self.assertNotIn("input_schema",brief["operations"][0])

    def test_real_original_context_and_effect_policy(self):
        desc=self.go(self.facade.describe(ctx=self.ctx,operation_id="mail.send_email"))
        args=dict(ctx=self.ctx,operation_id="mail.send_email",arguments={"to":"x@example.invalid"},
                  expected_schema_digest=desc["schema_digest"])
        with self.assertRaises(Exception):self.go(self.facade.execute(**args))
        self.assertIs(self.calls[-1],self.ctx)
        self.effect=True
        self.assertEqual(result_json(self.go(self.facade.execute(**args))),{"sent":"x@example.invalid"})
        self.assertIs(self.calls[-1],self.ctx)

    def test_permission_revocation_and_unknown_fields(self):
        desc=self.go(self.facade.describe(ctx=self.ctx,operation_id="mail.send_email"))
        args=dict(ctx=self.ctx,operation_id="mail.send_email",arguments={"to":"x@example.invalid"},
                  expected_schema_digest=desc["schema_digest"])
        with self.assertRaises(ProgressiveCatalogDenied):
            self.go(self.facade.execute(**{**args,"arguments":{"to":"x","owner_id":"spoof"}}))
        with self.assertRaises(ProgressiveCatalogDenied):
            self.go(self.facade.execute(**{**args,"expected_schema_digest":"0"*64}))
        self.visible=False
        self.assertEqual(self.go(self.facade.catalog(ctx=self.ctx))["total"],1)
        with self.assertRaises(ProgressiveCatalogDenied):self.go(self.facade.execute(**args))
        self.allowed=False
        with self.assertRaises(ProgressiveCatalogDenied):self.go(self.facade.catalog(ctx=self.ctx))
        self.assertEqual(self.calls,[])

    def test_schema_or_binding_change_refuses_stale_digest_and_recursion(self):
        desc=self.go(self.facade.describe(ctx=self.ctx,operation_id="knowledge.search"))
        self.bindings[1]=OperationBinding("knowledge.search","search_memory","knowledge",("different",))
        with self.assertRaises(ProgressiveCatalogDenied):
            self.go(self.facade.execute(ctx=self.ctx,operation_id="knowledge.search",arguments={"query":"q"},
                        expected_schema_digest=desc["schema_digest"]))
        with self.assertRaises(ProgressiveCatalogDenied):
            self.go(self.facade.describe(ctx=self.ctx,operation_id="postmaster_execute"))
        with self.assertRaises(ProgressiveCatalogDenied):
            OperationBinding("system.bad","postmaster_execute","system")

    def test_reference_scale_exact_static_inventory_not_parity_claim(self):
        baseline=json.loads((ROOT/"docs/v10-beta1-v9-operation-inventory.json").read_text())
        self.assertEqual(baseline["baseline"],"v9.8.11-beta.2")
        ops=baseline["operations"]
        self.assertEqual(len(ops),134)
        self.assertEqual(len({o["legacy_name"] for o in ops}),134)
        self.assertEqual({o["legacy_name"] for o in ops if o["decision"]=="retire_organizational_owner"},
                         {"create_owner","list_owners"})
        self.assertEqual(sum(o["domain"]=="database" for o in ops),21)
        mcp=MCPServer("v9-reference-scale")
        bindings=[]
        for op in ops:
            if op["proposed_operation_id"] is None:continue
            def fixture(value:str="")->str:return value
            mcp.add_tool(fixture,name=op["legacy_name"])
            bindings.append(OperationBinding(op["proposed_operation_id"],op["legacy_name"],op["domain"]))
        self.assertEqual(len(self.go(mcp.list_tools())),132)
        facade=install_progressive_mcp(mcp,bindings_by_host=lambda:tuple(bindings),
            authenticate_by_host=lambda ctx:True,visible_by_host=lambda ctx,b:True,
            validate_arguments_by_host=lambda ctx,b,a:True,explicit_host_opt_in=True)
        self.assertEqual({t.name for t in self.go(mcp.list_tools())},GATEWAY)
        ctx=Context(mcp_server=mcp)
        full=self.go(facade.catalog(ctx=ctx))
        self.assertEqual(full["total"],132)
        self.assertTrue(full["complete"])
        self.assertTrue(all("input_schema" in r for r in full["operations"]))
        first=self.go(facade.search(ctx=ctx,limit=8))
        self.assertEqual(len(first["operations"]),8)
        seen=set(r["operation_id"] for r in first["operations"])
        next_=first["next_cursor"]
        while next_:
            page=self.go(facade.search(ctx=ctx,limit=8,cursor=next_))
            for r in page["operations"]:
                self.assertNotIn(r["operation_id"],seen)
                seen.add(r["operation_id"])
            next_=page["next_cursor"]
        self.assertEqual(len(seen),132)
        bindings.pop()
        with self.assertRaises(ProgressiveCatalogDenied):
            self.go(facade.search(ctx=ctx,limit=8,cursor=first["next_cursor"]))

    def test_native_protocol_tool_keeps_metadata_and_explicit_opt_in(self):
        mcp=MCPServer("native-file")
        @mcp.tool(meta={"openai/fileParams":["file"]})
        def upload(file:str)->str:return file
        prior=self.go(mcp.list_tools())[0]
        kwargs=dict(bindings_by_host=lambda:(),authenticate_by_host=lambda ctx:True,
                    visible_by_host=lambda ctx,b:True,validate_arguments_by_host=lambda ctx,b,a:True,
                    direct_protocol_tools=("upload",))
        with self.assertRaises(ProgressiveCatalogDenied):install_progressive_mcp(mcp,**kwargs)
        install_progressive_mcp(mcp,**kwargs,explicit_host_opt_in=True)
        after=self.go(mcp.list_tools())
        self.assertEqual({t.name for t in after},GATEWAY|{"upload"})
        actual=next(t for t in after if t.name=="upload")
        self.assertEqual(actual.model_dump(by_alias=True),prior.model_dump(by_alias=True))


if __name__=="__main__":
    unittest.main()

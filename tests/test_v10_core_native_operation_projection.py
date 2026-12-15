"""Projection of real SDK schemas with exact original Context and handlers."""
import asyncio
import json
import unittest
from typing import Literal

from mcp.server.mcpserver import Context,MCPServer
from postmaster.core_mcp_native_operation_projection_v10 import NativeOperationProjection
from postmaster.core_mcp_progressive_v10 import ProgressiveCatalogDenied,ProgressiveCatalog


def decode(r):
    if getattr(r,"structured_content",None) is not None:return r.structured_content
    return json.loads(next(i.text for i in r.content if i.type=="text"))


class NativeOperationProjectionTests(unittest.TestCase):
    def go(self,task):return asyncio.run(task)

    def setUp(self):
        self.mcp=MCPServer("projection")
        self.ctx=Context(mcp_server=self.mcp)
        self.calls=[]
        self.allowed=True
        @self.mcp.tool()
        def v10_core_knowledge(action:Literal["list","search","inspect","create","update","delete","status","history","audit","restore","export"],
            ctx:Context,item_id:str|None=None,kind:Literal["memory","skill"]|None=None,
            query:str|None=None,title:str|None=None,content:str|None=None,
            expected_revision:int|None=None,revision:int|None=None,limit:int|None=None,offset:int|None=None)->dict:
            self.calls.append((action,ctx,query,title))
            if not self.allowed:raise PermissionError("original policy")
            return {"action":action,"query":query,"title":title}
        self.projection=NativeOperationProjection(list_original=self.mcp.list_tools,
            call_original=self.mcp.call_tool,registered_names=frozenset({"v10_core_knowledge"}))
        self.facade=ProgressiveCatalog(list_original=self.projection.list_tools,
            call_original=self.projection.call_tool,bindings_by_host=lambda:self.projection.bindings,
            authenticate_by_host=lambda ctx:True,visible_by_host=lambda ctx,b:True,
            validate_arguments_by_host=lambda ctx,b,args:True)

    def test_exact_discovery_and_dispatch_no_action_injection(self):
        all_=self.go(self.facade.catalog(ctx=self.ctx))
        self.assertEqual(all_["total"],11)
        self.assertTrue(all_["complete"])
        by={row["operation_id"]:row for row in all_["operations"]}
        schema=by["knowledge.search"]["input_schema"]
        self.assertEqual(set(schema["properties"]),{"query"})
        self.assertEqual(schema["required"],["query"])
        self.assertFalse(schema["additionalProperties"])
        def call(op,args):
            return self.go(self.facade.execute(ctx=self.ctx,operation_id=op,
                arguments=args,expected_schema_digest=by[op]["schema_digest"]))
        self.assertEqual(decode(call("knowledge.search",{"query":"memory"}))["action"],"search")
        self.assertEqual(self.calls,[("search",self.ctx,"memory",None)])
        for bad in ({"query":"q","action":"delete"},{"query":"q","owner_id":"spoof"},
                    {"query":None},{"query":1},{}):
            with self.assertRaises(ProgressiveCatalogDenied):call("knowledge.search",bad)
        with self.assertRaises(ProgressiveCatalogDenied):
            call("knowledge.update",{"item_id":"id","expected_revision":1})
        self.assertEqual(len(self.calls),1)
        self.assertEqual(set(by["knowledge.restore"]["input_schema"]["required"]),{"item_id","revision","expected_revision"})
        for bad in ({"item_id":"x","revision":1},{"item_id":"x","revision":1,"expected_revision":2,"owner_id":"foreign"}):
            with self.assertRaises(ProgressiveCatalogDenied):call("knowledge.restore",bad)
        self.allowed=False
        with self.assertRaises(Exception):call("knowledge.search",{"query":"denied"})
        self.assertEqual(self.calls[-1][1],self.ctx)
        self.assertEqual(self.calls[-1][0],"search")

    def test_missing_original_tool_refused(self):
        projection=NativeOperationProjection(list_original=self.mcp.list_tools,
            call_original=self.mcp.call_tool,
            registered_names=frozenset({"v10_core_knowledge","v10_core_events"}))
        with self.assertRaises(ProgressiveCatalogDenied):self.go(projection.list_tools())


if __name__=="__main__":unittest.main()

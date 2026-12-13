"""ACTUAL original nine-service v9→v10 signed progressive plugin tool metadata.

The REAL original signed RS256 Access JWT/ASGI/MCP SDK host adds only TWO
fixed catalog metadata tools after explicit Core host opt-in. Registered
plugin declarations are harmless fixture metadata, never installed/run.
Only the host's independently reviewed tenant+principal policy can
disclose a ToolEntry. No guest invocation or permission mutation.
"""
from __future__ import annotations

import hashlib
import json
import os
import unittest

from postmaster.plugin_tool_catalog_v10 import (
    ToolCatalog,ToolDeclaration,VerifiedArtifact,
)
from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)


class RealOriginalSignedProgressivePluginCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalThreeDomainSignedCoreIntegrationTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("source-backed original v9 Core+Access signed catalog OCI mandatory")
        f=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        self.fixture=f
        self.allow_catalog=True
        self.execution_attempts=0
        self.artifact=VerifiedArtifact(
            "com.postmaster.reviewed-demo","inst_reviewed12345",
            hashlib.sha256(b"metadata-only-synthetic-no-WASM-installed").hexdigest(),
        )
        def never_execute(*_args):
            self.execution_attempts+=1
            raise AssertionError("MCP metadata discovery may NEVER invoke any guest")
        self.catalog=ToolCatalog(
            can_discover=lambda caller,entry:(
                self.allow_catalog
                and caller.tenant_id=="tenant-a"
                and caller.principal_id==f.sdk.fixture.admin_principal
                and entry.identity==self.artifact
                and entry.tenant_id=="tenant-a"
            ),
            can_invoke=lambda *_:False,
            execute=never_execute,
            multi_tenant=True,
        )
        self.catalog.register(
            self.artifact,[ToolDeclaration(
                export_name="list_tasks",
                title="Reviewed test task catalog",
                purpose="List reviewed demonstration tasks; no guest execution",
                category="tasks",risk="read",
                input_schema={
                    "type":"object","properties":{
                        "cursor":{"type":"string","maxLength":80},
                    },
                    "required":[],"additionalProperties":False,
                },
                required_capabilities=("tasks.list",),
            )],tenant_id="tenant-a",
        )
        original_open=f.open_core
        def hosted_open(**changes):
            changes.setdefault("approved_plugin_catalog_by_host",self.catalog)
            return original_open(**changes)
        f.open_core=hosted_open
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.assertTrue(f.runtime.recheck_by_host()[
            "original_signed_progressive_catalog_metadata_only_enabled"
        ])
        self.assertFalse(f.runtime.recheck_by_host()[
            "original_catalog_guest_invoke_or_install_enabled"
        ])

    @staticmethod
    async def call(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def test_real_signed_MCP_dynamic_two_tool_search_and_describe_bounded_no_exec(self):
        f=self.fixture
        async def run(client):
            listed=await client.post("/mcp",headers=f.headers,json={
                "jsonrpc":"2.0","id":1810,"method":"tools/list",
            })
            self.assertEqual(listed.status_code,200,listed.text[:240])
            names={x["name"] for x in listed.json()["result"]["tools"]}
            self.assertEqual(names,{
                "v10_core_files","v10_core_knowledge",
                "v10_core_projects_tasks","v10_core_plugins_search",
                "v10_core_plugins_describe",
            })
            self.assertNotIn(
                "pm_com_postmaster_reviewed_demo__list_tasks",names,
            )
            found=await self.call(client,"v10_core_plugins_search",{
                "query":"tasks","limit":8,
            },f.headers,1811)
            self.assertEqual(found.status_code,200,found.text[:250])
            self.assertIn(self.artifact.installation_id+":list_tasks",found.text)
            self.assertIn("Reviewed test task catalog",found.text)
            self.assertNotIn(self.artifact.artifact_sha256,found.text)
            detail=await self.call(client,"v10_core_plugins_describe",{
                "tool_id":self.artifact.installation_id+":list_tasks",
            },f.headers,1812)
            self.assertEqual(detail.status_code,200,detail.text[:220])
            self.assertIn("tasks.list",detail.text)
            self.assertIn("additionalProperties",detail.text)
            self.assertIn("Catalog visibility is not approval",detail.text)
            wrong=await self.call(client,"v10_core_plugins_search",{
                "query":"tasks","tenant_id":"tenant-b",
            },f.headers,1813)
            self.assertEqual(wrong.status_code,403,wrong.text[:160])
            spoof=await self.call(client,"v10_core_plugins_describe",{
                "tool_id":self.artifact.installation_id+":list_tasks",
                "owner_id":"person-2",
            },f.headers,1814)
            self.assertEqual(spoof.status_code,403,spoof.text[:160])
            no_invoke=await self.call(client,"v10_core_plugin_invoke",{
                "tool_id":self.artifact.installation_id+":list_tasks",
                "arguments":{},
            },f.headers,1815)
            self.assertEqual(no_invoke.status_code,403,no_invoke.text[:160])
            self.assertEqual(self.execution_attempts,0)
        f.run_http(run)
        f.untouched()

    def test_real_signed_foreign_tenant_and_retired_host_metadata_invisible_no_side_effects(self):
        f=self.fixture
        foreign_headers={
            **f.headers,
            "Cf-Access-Jwt-Assertion":f.sdk.fixture.sign(subject="person-2"),
        }
        async def run(client):
            foreign=await self.call(client,"v10_core_plugins_search",{
                "query":"tasks",
            },foreign_headers,1821)
            self.assertEqual(foreign.status_code,200,foreign.text[:250])
            self.assertNotIn("Reviewed test task catalog",foreign.text)
            self.assertNotIn(self.artifact.installation_id,foreign.text)
            desc=await self.call(client,"v10_core_plugins_describe",{
                "tool_id":self.artifact.installation_id+":list_tasks",
            },foreign_headers,1822)
            self.assertNotIn("tasks.list",desc.text)
            self.assertNotIn("Reviewed test task catalog",desc.text)
            self.allow_catalog=False
            hidden=await self.call(client,"v10_core_plugins_search",{
                "query":"tasks",
            },f.headers,1823)
            self.assertEqual(hidden.status_code,200,hidden.text[:250])
            self.assertNotIn("Reviewed test task catalog",hidden.text)
            self.allow_catalog=True
            self.assertTrue(self.catalog.retire(
                self.artifact,tenant_id="tenant-a",
            ))
            retired=await self.call(client,"v10_core_plugins_search",{
                "query":"tasks",
            },f.headers,1824)
            self.assertEqual(retired.status_code,200,retired.text[:250])
            self.assertNotIn("Reviewed test task catalog",retired.text)
            self.assertEqual(self.execution_attempts,0)
            self.assertTrue(f.runtime.recheck_by_host()[
                "original_signed_progressive_catalog_metadata_only_enabled"
            ])
        f.run_http(run)
        f.untouched()


if __name__=="__main__":
    unittest.main()

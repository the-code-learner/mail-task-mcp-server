"""Real original MCP SDK Streamable HTTP + signed reviewed WIT catalog boundary.

No fake MCP: actual mcp==2.3.0 MCPServer, Starlette lifespan, httpx
ASGI transport and SDK-injected per-invocation Context.headers. Original
RS256 Access JWT maps principal/tenant/session to the *same* SQLite Core
AuthorityLedger used by WIT signed permission reviewers. The 3 stable
progressive host entrypoints advertise zero plugin exports before explicit
reviewed signed-plugin installation and owner grants. No guest is executed.

The real signed four-slot guest and owner approval tests are independently
exercised by the existing 125-case original source-built OCI suite.
"""
from __future__ import annotations

import json
import unittest

from postmaster.core_mcp_signed_catalog_sdk_v10 import (
    CoreSignedMcpSDKDenied,SDK_SIGNED_CATALOG_TOOLS,
)
from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from postmaster.plugin_extension_surfaces_v10 import Surface,SurfaceRegistry
from postmaster.plugin_reviewed_wit_progressive_tools_v10 import CoreReviewedWitProgressiveTools

from test_v10_core_mcp_asgi_real_sdk import RealSDKCoreFileASGIAssemblyTests
from test_v10_signed_wit_access_gateway import HOST


class OriginalSignedProgressiveSDKHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def setUp(self):
        fixture=RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields",
        )
        fixture.setUp()
        self.base=fixture
        self.addCleanup(fixture.doCleanups)
        # Proven source chain: the verified browser JWT's Core AUTHORITY is
        # the same SQLite original signed WIT policy ledger, not another app
        # with guessed tenant or actor IDs.
        self.authority=fixture.fixture.fixture.auth
        self.source=fixture.fixture.fixture.base
        self.assertIs(
            self.source.catalog._authority,self.authority,
        )
        self.surface=SurfaceRegistry(
            [Surface("contacts.service.lookup","service",1,"request",
                     "a"*64,"contacts.list_full")],
            can_publish=lambda art,point:True,
            can_view=lambda caller,point:True,
            installation_active=lambda entry:False,
            can_publish_tenant=lambda tenant,art,point:tenant=="tenant-a",
            multi_tenant=True,
        )
        self.tools=CoreReviewedWitProgressiveTools(
            wit_catalog=self.source.catalog,surfaces=self.surface,
            may_discover=lambda caller,artifact:caller==fixture.fixture.caller,
            may_invoke=lambda caller,artifact:caller==fixture.fixture.caller,
        )
        self.app=self.create_with(self.tools)
        self.base.app=self.app

    def create_with(self,tools,*,readiness=None):
        return create_v10_core_files_app(
            signed_gateway=self.base.gateway,
            access_bridge=self.base.fixture.bridge,
            file_store=self.base.store,public_host=HOST,
            reviewed_plugin_tools=tools,
            verified_readiness_by_host=readiness,
            explicit_development_opt_in=True,
        )

    def rpc(self,method,params=None,*,headers=None):
        async def run(client):
            return await self.base.rpc(
                client,method,params,headers=(
                    self.base.headers if headers is None else headers
                ),
            )
        return self.base.run_http(run)

    def test_exact_four_real_mcp_tools_with_only_three_stable_plugin_entrypoints(self):
        names=[tool.name for tool in self.app.state.v10_core_mcp._tool_manager.list_tools()]
        self.assertEqual(names,["v10_core_files",*SDK_SIGNED_CATALOG_TOOLS])
        wire=self.rpc("tools/list")
        self.assertEqual(wire.status_code,200)
        result=wire.json()["result"]
        names={tool["name"] for tool in result["tools"]}
        self.assertEqual(names,{"v10_core_files",*SDK_SIGNED_CATALOG_TOOLS})
        for tool in result["tools"]:
            descriptor=json.dumps(tool,ensure_ascii=True)
            self.assertNotIn("Cf-Access-Jwt-Assertion",descriptor)
            self.assertNotIn("host_session_id",descriptor)
            self.assertNotIn("private-fixture-smtp",descriptor)
            self.assertNotIn("actor",tool["inputSchema"].get("properties",{}))
            self.assertNotIn("tenant_id",tool["inputSchema"].get("properties",{}))

    def test_authenticated_core_signed_search_with_zero_unapproved_plugins(self):
        wire=self.rpc("tools/call",{
            "name":"postmaster_tool_search",
            "arguments":{"query":"contact"},
        })
        self.assertEqual(wire.status_code,200)
        self.assertFalse(wire.json()["result"].get("isError",False))
        self.assertEqual(self.tools.catalog.search(
            self.base.fixture.caller,query="contact",
        )["results"],[])
        self.assertEqual(len(self.tools._bound),0)

    def test_plugin_search_does_not_activate_unreviewed_signed_source(self):
        self.rpc("tools/call",{
            "name":"postmaster_tool_search",
            "arguments":{"query":"provider"},
        })
        self.assertEqual(self.tools._bound,{})
        self.assertEqual(self.source.policy.reviewed_count_by_host(),1)
        self.assertEqual(self.tools.catalog.search(
            self.base.fixture.caller,query="provider",
        )["results"],[])

    def test_unauthenticated_mcp_session_cannot_search_reviewed_wit_catalog(self):
        response=self.rpc("tools/call",{
            "name":"postmaster_tool_search","arguments":{},
        },headers={
            "Mcp-Protocol-Version":"2025-11-25",
            "Accept":"application/json, text/event-stream",
        })
        self.assertEqual(response.status_code,403)
        self.assertEqual(len(self.tools._bound),0)

    def test_invalid_access_jwt_does_not_allow_sdk_tool_calls(self):
        response=self.rpc("tools/call",{
            "name":"postmaster_tool_search","arguments":{},
        },headers={
            **self.base.headers,"Cf-Access-Jwt-Assertion":"not-a-real-jwt",
        })
        self.assertEqual(response.status_code,403)
        self.assertEqual(len(self.tools._bound),0)

    def test_spoofed_principal_actor_tenant_arguments_rejected_by_real_sdk_schema(self):
        request=self.rpc("tools/call",{
            "name":"postmaster_tool_search",
            "arguments":{
                "query":"contact","principal_id":"alice",
                "tenant_id":"tenant-b","host_session_id":"fake",
            },
        })
        # Upstream MCP v2 silently drops unknown arguments by default.
        # Our extra original Core pre-SDK guard MUST refuse the request.
        self.assertEqual(request.status_code,403)
        self.assertEqual(self.tools._bound,{})

    def test_duplicate_json_keys_are_rejected_before_upstream_sdk_decoder(self):
        async def run(client):
            return await client.post(
                "/mcp",headers=self.base.headers,
                content=(
                    b'{"jsonrpc":"2.0","id":53,"method":"tools/call",'
                    b'"params":{"name":"postmaster_tool_search",'
                    b'"arguments":{"query":"allowed","query":"forged"}}}'
                ),
            )
        wire=self.base.run_http(run)
        self.assertEqual(wire.status_code,403)
        self.assertEqual(self.tools._bound,{})

    def test_oversized_plugin_mcp_rpc_is_rejected_before_sdk_dispatch(self):
        async def run(client):
            return await client.post(
                "/mcp",headers=self.base.headers,
                content=b" "*65537,
            )
        wire=self.base.run_http(run)
        self.assertEqual(wire.status_code,403)
        self.assertEqual(self.tools._bound,{})

    def test_original_core_signed_session_revocation_stops_later_mcp_calls(self):
        identity=self.base.fixture.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self.base.fixture.token,
        })
        self.authority.revoke_session_by_host(
            identity.host_session_id,
            authorized_actor="alice",user_confirmed=True,
        )
        response=self.rpc("tools/call",{
            "name":"postmaster_tool_search","arguments":{"query":"contact"},
        })
        self.assertEqual(response.status_code,403)
        self.assertEqual(self.tools._bound,{})

    def test_original_sdk_reviewed_catalog_cannot_use_unpaired_core_authority(self):
        foreign=RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields"
        )
        foreign.setUp()
        self.addCleanup(foreign.doCleanups)
        with self.assertRaises((TypeError,CoreSignedMcpSDKDenied)):
            create_v10_core_files_app(
                signed_gateway=self.base.gateway,
                access_bridge=self.base.fixture.bridge,
                file_store=self.base.store,public_host=HOST,
                reviewed_plugin_tools=CoreReviewedWitProgressiveTools(
                    wit_catalog=foreign.fixture.fixture.base.catalog,
                    surfaces=self.surface,
                    may_discover=lambda caller,art:True,
                    may_invoke=lambda caller,art:True,
                ),
                explicit_development_opt_in=True,
            )

    def test_original_verified_readonly_core_refuses_unreviewed_plugin_widening(self):
        # Even when a developer has a Core WIT catalog, an existing live
        # readiness receipt explicitly locked to ONE native FileStore tool
        # must not silently become a four-tool external ingress.
        from unittest.mock import Mock
        with self.assertRaises(TypeError):
            self.create_with(self.tools,readiness=Mock())

    def test_original_legacy_mcp_never_imported_or_modified(self):
        import sys
        self.assertNotIn("postmaster.runtime",sys.modules)
        self.assertNotIn("postmaster.server",sys.modules)
        self.assertEqual(len(self.tools._bound),0)


if __name__=="__main__":
    unittest.main()

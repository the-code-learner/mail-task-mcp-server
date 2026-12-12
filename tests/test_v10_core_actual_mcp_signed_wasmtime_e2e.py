"""The missing vertical: genuine MCP v2 JWT -> WIT Core -> real Rust Wasmtime.

This is NOT a second unpaired signed plugin test and NOT a FakeFastMCP.
The same in-process ORIGINAL Core AuthorityLedger authenticates the
Cloudflare RS256 JWT, enforces resource ACL and five independently browser-
consented grants, and transmits signed 4-slot WIT import calls to the ACTUAL
nonroot Rust Wasmtime Component Runner over SO_PEERCRED Unix IPC. The
result comes back as actual MCP Streamable HTTP tools/call JSON-RPC.

The vendor HTTPS provider is an explicitly fake in-memory response; the
signed WASM and broker, original SQLite grants, actual MCP SDK and HTTP
ASGI origin/auth validators are all real. This runs only inside networkless
CI OCI, with disposable synthetic contact data and fresh test-only keys.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
import unittest

import httpx

from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from postmaster.file_store import FileStore
from postmaster.plugin_reviewed_wit_progressive_tools_v10 import (
    CoreReviewedWitProgressiveTools,
)
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.system_settings_v10 import SystemSettingsV10

from test_v10_core_pinned_https import FakeConnection
from test_v10_signed_access_owner_wasmtime_full_chain import (
    SignedJwtOwnerRealWasmtimeFullChainTests,HOST,ORIGIN,
)
from test_v10_signed_external_wasm_installer import REAL_RUNNER


class OriginalMCPJWTToRealSignedWasmtimeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # This original fixture starts the ACTUAL signed Rust/Wasmtime
        # component, JWT RS256/verified issuer+JWKS, original Core contact
        # and permission SQL, trusted browser two-step review and owner
        # independent five-grant approval flows. No guest grants issued yet.
        if REAL_RUNNER is not True:
            raise RuntimeError("actual original Rust Wasmtime CI binary required")
        original=SignedJwtOwnerRealWasmtimeFullChainTests(
            "test_real_four_import_Rust_guest_denied_until_both_owner_ACLs_and_all_five_consents",
        )
        await original.asyncSetUp()
        self.original=original
        self.addAsyncCleanup(original.asyncTearDown)
        self.addCleanup(original.doCleanups)
        self.base=original.base
        self.caller=original.admin
        self.owner=original.owner
        self.assertIsInstance(self.caller,TrustedCaller)
        self.assertNotEqual(self.caller,self.owner)
        self.assertIs(self.base.authority,original.bridge._authority)
        self.assertIs(self.base.catalog._authority,self.base.authority)
        self.assertIs(self.base.adapter._authority,self.base.authority)
        self.assertIs(self.base.adapter.services._authority,self.base.authority)
        self.assertIs(self.base.scoped._broker,self.base.authority._broker)
        self.assertNotEqual(self.caller.principal_id,"alice")
        self.assertTrue(self.caller.principal_id.startswith("cf_"))
        self.assertEqual(self.caller.tenant_id,"tenant-a")
        self.assertEqual(self.owner.tenant_id,"tenant-a")

        # Test fixture late-binds ALL FOUR original Core WIT resource
        # handlers to the exact authenticated JWT principal. Never mint
        # identity from model arguments or bypass original Core broker.
        self.assertEqual(self.base._host_caller_ref[0].principal_id,"alice")
        self.base._host_caller_ref[0]=self.caller
        self.base.registry._view=lambda caller,surface:caller==self.caller
        self.base.session=original.admin_identity.host_session_id
        for resource,capability in (
            ("contact_1","contacts.list_full"),
            ("contact_1","contacts.priority_view"),
            ("contact_1","contacts.list_masked"),
            ("linkedin_api","provider.read_scalar"),
            ("linkedin_api","network.http.request"),
        ):
            self.base.authority.set_actor_access_by_host(
                self.caller,resource_id=resource,capability=capability,
                allowed=True,authorized_actor="mcp-signed-jwt-ci",
                user_confirmed=True,
            )

        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        home=Path(self.temp.name)
        settings=SystemSettingsV10(
            str(home/"settings.db"),
            environment={
                "FILE_STORE_MAX_BYTES":str(48*1024*1024),
                "FILE_STORE_MAX_TOTAL_BYTES":str(96*1024*1024),
            },
        )
        self.store=FileStore(
            db_path=str(home/"files.db"),
            root=str(home/"files"),settings=settings,
        )
        # The genuine same-source signed gateway is bound to the same JWT,
        # selected resource inventory, original owner consent policy and
        # original reviewer: NOT a second unauthenticated fake UI.
        gateway=CoreSignedWitAccessGateway(
            bridge=original.bridge,
            admin_flow=original.admin_flow,
            reviewed_policy=self.base.policy,
            owner_flow=original.owner_flow,
            verified_inventory=original.verified_inventory,
            trusted_signed_plans=original.inventory.plans_for_owner_by_host,
            permission_reviewer=original.older.reviewer,
            trusted_resource_selection=original.selection,
            allowed_origin=ORIGIN,
            admin_csrf_host_key=b"C"*32,
            owner_csrf_host_key=b"U"*32,
            explicit_development_opt_in=True,
            selected_inventory=original.inventory,
            owner_assignment_flow=original.owner_admin,
            system_settings=settings,settings_csrf_host_key=b"S"*32,
            file_store_status=self.store.status,
            file_store_upload=self.store,file_upload_csrf_host_key=b"F"*32,
        )
        self.progressive=CoreReviewedWitProgressiveTools(
            wit_catalog=self.base.catalog,surfaces=self.base.registry,
            may_discover=lambda actor,art:actor==self.caller and art==self.base.artifact,
            may_invoke=lambda actor,art:actor==self.caller and art==self.base.artifact,
        )
        # Host-only registration: signed Ed25519 publisher, original live
        # installed Wasmtime component, original sealed review and guest
        # export. This does NOT grant any of the FIVE resource rights.
        self.tool_id=self.progressive.bind_signed_by_host(
            tenant_id="tenant-a",identity=self.base.artifact,
            generation=1,adapter=self.base.adapter,
            authorized_actor="mcp-signed-jwt-ci",user_confirmed=True,
        )
        self.descriptor=self.progressive.catalog.describe(
            self.caller,self.tool_id,
        )
        self.assertIn("contacts.list_full",self.descriptor["required_capabilities"])
        self.assertIn("network.http.request",self.descriptor["required_capabilities"])
        self.assertEqual(len(self.descriptor["required_capabilities"]),5)
        self.assertEqual(self.base.services._leases,{})

        self.app=create_v10_core_files_app(
            signed_gateway=gateway,access_bridge=original.bridge,
            file_store=self.store,public_host=HOST,
            reviewed_plugin_tools=self.progressive,
            explicit_development_opt_in=True,
        )
        self.headers={
            "Cf-Access-Jwt-Assertion":original.admin_jwt,
            "Mcp-Protocol-Version":"2025-11-25",
            "Accept":"application/json, text/event-stream",
        }
        self.assertEqual(
            [x.name for x in self.app.state.v10_core_mcp._tool_manager.list_tools()],
            ["v10_core_files","postmaster_tool_search",
             "postmaster_tool_describe","postmaster_tool_invoke"],
        )
        self.assertEqual(FakeConnection.events,[])
        # REAL MCP SDK StreamableHTTPSessionManager is single-run and
        # AnyIO requires its cancel scope to EXIT IN THE SAME TASK where
        # the lifelong Starlette lifespan was entered. unittest's
        # IsolatedAsyncioTestCase enters asyncSetUp/test/cleanups in
        # DISTINCT tasks despite sharing the same event loop. Therefore
        # run the original server lifespan in one separate, persistent
        # task and signal it to exit only after all HTTP calls/revocations.
        # Only real HTTPS/Uvicorn owns this original MCP SDK ASGI lifespan
        # on the joined TLS guest tests. The original six pure ASGI tests
        # keep a separate SAME-TASK AnyIO server owner until teardown.
        if getattr(self,"_v10_real_tls_test_owns_lifespan",False) is True:
            self._mcp_server_task=None
        else:
            self._mcp_started=asyncio.Event()
            self._mcp_stop=asyncio.Event()
            self._mcp_server_task=asyncio.create_task(
                self._run_mcp_lifespan(),name="original-v10-one-live-mcp-server",
            )
            self.addAsyncCleanup(self._stop_mcp_lifespan)
            await asyncio.wait_for(self._mcp_started.wait(),timeout=15)

    async def _run_mcp_lifespan(self):
        async with self.app.router.lifespan_context(self.app):
            self._mcp_started.set()
            await self._mcp_stop.wait()

    async def _stop_mcp_lifespan(self):
        self._mcp_stop.set()
        await asyncio.wait_for(self._mcp_server_task,timeout=15)

    async def rpc(self,method,params=None,*,headers=None,ident=5):
        body={"jsonrpc":"2.0","id":ident,"method":method}
        if params is not None:
            body["params"]=params
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url=ORIGIN,trust_env=False,
            timeout=httpx.Timeout(30.0),
        ) as client:
            return await client.post(
                "/mcp",headers=self.headers if headers is None else headers,
                json=body,
            )

    async def run_rpc(self,method,params=None,*,headers=None,ident=5):
        # Genuine Starlette/MCP session manager started exactly once in
        # asyncSetUp; real tools/list/call POST requests reuse that same
        # active managed app, including owner and JWT session revocations.
        return await self.rpc(method,params,headers=headers,ident=ident)

    async def invoke(self,*,arguments=None,tool_id=None,schema=None,token=None):
        headers=self.headers if token is None else {
            **self.headers,"Cf-Access-Jwt-Assertion":token,
        }
        return await self.run_rpc("tools/call",{
            "name":"postmaster_tool_invoke",
            "arguments":{
                "tool_id":self.tool_id if tool_id is None else tool_id,
                "arguments":{"contact_id":"contact_1"} if arguments is None else arguments,
                "expected_schema_digest":self.descriptor["schema_digest"]
                  if schema is None else schema,
            },
        },headers=headers)

    def user_approve_five_independent_browser_rights(self):
        self.original.grant_owner_management()
        grants=self.original.grant_all_five()
        self.assertEqual(len(grants),5)
        self.assertEqual(len(set(grants.values())),5)
        return grants

    @staticmethod
    def content(wire):
        assert wire.status_code==200,wire.text[:400]
        body=wire.json()
        assert "result" in body,body
        return body["result"]

    async def test_real_jwt_mcp_signed_catalog_search_and_describe_then_owner_gate(self):
        result=self.content(await self.run_rpc("tools/call",{
            "name":"postmaster_tool_search","arguments":{"query":"contact"},
        }))
        self.assertFalse(result.get("isError",False),result)
        self.assertEqual(
            result.get("structuredContent",{}).get("results",[{}])[0].get("tool_id"),
            self.tool_id,
        )
        detail=self.content(await self.run_rpc("tools/call",{
            "name":"postmaster_tool_describe",
            "arguments":{"tool_id":self.tool_id},
        }))
        self.assertFalse(detail.get("isError",False),detail)
        desc=detail.get("structuredContent",{})
        self.assertEqual(desc["schema_digest"],self.descriptor["schema_digest"])
        self.assertEqual(len(desc["required_capabilities"]),5)
        self.assertNotIn("contact_1",str(desc))
        self.assertNotIn("linkedin_api",str(desc))
        self.assertEqual(self.base.scoped._broker._path,self.base.authority._broker._path)
        self.assertEqual(FakeConnection.events,[])

    async def test_real_mcp_invocation_cannot_execute_original_guest_before_owner_consents(self):
        denied=self.content(await self.invoke())
        self.assertTrue(denied.get("isError",False),denied)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(FakeConnection.events,[])
        self.user_approve_five_independent_browser_rights()
        accepted=self.content(await self.invoke())
        self.assertFalse(accepted.get("isError",False),accepted)
        score=accepted.get("structuredContent",{})
        self.assertEqual(score["score"],2297)
        self.assertEqual(score["contact_revision"],1)
        self.assertEqual(score["plugin_generation"],1)
        self.assertEqual(score["signed_contract_sha256"],self.base.verified.wit_contract.digest)
        self.assertEqual(score["contact_id"],"contact_1")
        self.assertEqual(
            len([event for event in FakeConnection.events if event[0]=="send"]),1,
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",str(accepted))
        self.assertNotIn(self.original.admin_jwt,str(accepted))
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)

    async def test_wrong_schema_and_wrong_contact_block_original_rust_before_provider(self):
        self.user_approve_five_independent_browser_rights()
        wrong=await self.invoke(schema="f"*64)
        self.assertEqual(wrong.status_code,200)
        self.assertTrue(self.content(wrong).get("isError",False))
        foreign=await self.invoke(arguments={"contact_id":"contact_2"})
        self.assertEqual(foreign.status_code,200)
        self.assertTrue(self.content(foreign).get("isError",False))
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.base.services._leases,{})

    async def test_mcp_signed_guest_denied_after_actual_browser_owner_acl_revocation(self):
        grants=self.user_approve_five_independent_browser_rights()
        initial=self.content(await self.invoke())
        self.assertFalse(initial.get("isError",False),initial)
        self.assertIn("structuredContent",initial,initial)
        self.assertEqual(initial["structuredContent"]["score"],2297)
        count=len([event for event in FakeConnection.events if event[0]=="send"])
        self.assertEqual(count,1)
        # Actual signed JWT Core admin WebUI revokes the independently
        # assigned contact owner. Existing accepted MCP schema digest
        # remains cached; the grant cannot be resurrected.
        self.original.revoke_original_owner("contact_1")
        denied=self.content(await self.invoke())
        self.assertTrue(denied.get("isError",False),denied)
        self.assertEqual(
            len([event for event in FakeConnection.events if event[0]=="send"]),count,
        )
        self.assertEqual(self.base.services._leases,{})

    async def test_signed_other_user_and_client_supplied_actor_never_invoke_real_guest(self):
        self.user_approve_five_independent_browser_rights()
        denied=await self.invoke(token=self.original.owner_jwt)
        self.assertEqual(denied.status_code,200)
        self.assertTrue(self.content(denied).get("isError",False))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url=ORIGIN,trust_env=False,
            timeout=httpx.Timeout(30.0),
        ) as client:
            wire=await client.post(
                "/mcp",headers=self.headers,
                json={
                    "jsonrpc":"2.0","id":90,"method":"tools/call",
                    "params":{
                        "name":"postmaster_tool_invoke",
                        "arguments":{
                            "tool_id":self.tool_id,
                            "arguments":{"contact_id":"contact_1"},
                            "expected_schema_digest":self.descriptor["schema_digest"],
                            "principal_id":self.original.owner_principal,
                            "tenant_id":"tenant-b",
                        },
                    },
                },
            )
        self.assertEqual(wire.status_code,403)
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.base.services._leases,{})

    async def test_mcp_admin_jwt_logout_cannot_resurrect_signed_wit_cached_catalog(self):
        self.user_approve_five_independent_browser_rights()
        initial=self.content(await self.invoke())
        self.assertFalse(initial.get("isError",False),initial)
        self.assertIn("structuredContent",initial,initial)
        self.assertEqual(initial["structuredContent"]["score"],2297)
        self.base.authority.revoke_session_by_host(
            self.original.admin_identity.host_session_id,
            authorized_actor="mcp-signed-jwt-ci",user_confirmed=True,
        )
        revoked=await self.invoke()
        self.assertEqual(revoked.status_code,403)
        self.assertEqual(
            len([event for event in FakeConnection.events if event[0]=="send"]),1,
        )
        self.assertEqual(self.base.services._leases,{})


if __name__=="__main__":
    unittest.main()

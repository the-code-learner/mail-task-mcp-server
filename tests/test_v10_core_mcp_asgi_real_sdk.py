"""Actual Python MCP SDK v2 + Starlette ASGI v10 Core app acceptance.

This is NOT a FakeFastMCP: the installed MCPServer and session_manager are
started inside the real Starlette lifespan. The request travels through
httpx.ASGITransport, the Core signed ASGI boundary, the SDK Streamable HTTP
transport, official injected per-call Context.headers, and the original
Cloudflare RS256/Core session/FileStore authorization.

No external network, original credentials, user Portainer, or live v9 volume.
"""
from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
import tempfile
import unittest

import httpx

from postmaster.core_mcp_file_dispatch_v10 import CORE_FILE_TOOL_NAME
from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from postmaster.file_store import FileStore
from postmaster.system_settings_v10 import SystemSettingsV10
from test_v10_signed_wit_access_gateway import (
    VerifiedCoreAccessWitGatewayTests,HOST,ORIGIN,
)


class RealSDKCoreFileASGIAssemblyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        VerifiedCoreAccessWitGatewayTests.setUpClass()

    def setUp(self):
        fixture=VerifiedCoreAccessWitGatewayTests(
            "test_requires_explicit_opt_in_and_separate_host_csrf_secrets",
        )
        fixture.setUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home=Path(folder.name)
        settings=SystemSettingsV10(
            str(home/"settings.db"),
            environment={
                "FILE_STORE_MAX_BYTES":str(48*1024*1024),
                "FILE_STORE_MAX_TOTAL_BYTES":str(96*1024*1024),
            },
        )
        self.store=FileStore(
            db_path=str(home/"files.db"),
            root=str(home/"files"),
            settings=settings,
        )
        gateway=fixture.new_gateway(
            settings=settings,file_store_status=self.store.status,
            file_upload=self.store,
        )
        self.gateway=gateway
        self.app=create_v10_core_files_app(
            signed_gateway=gateway,access_bridge=fixture.bridge,
            file_store=self.store,public_host=HOST,
            explicit_development_opt_in=True,
        )
        self.headers={
            "Cf-Access-Jwt-Assertion":fixture.token,
            "Mcp-Protocol-Version":"2025-11-25",
            "Accept":"application/json, text/event-stream",
        }

    def run_http(self,func):
        async def run():
            # Only the parent Starlette can run MCPServer's long-lived
            # session manager; a mounted child does not inherit lifespan.
            async with self.app.router.lifespan_context(self.app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=self.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    return await func(client)
        return asyncio.run(run())

    @staticmethod
    async def rpc(client,method,params=None,headers=None,ident=1):
        wire={
            "jsonrpc":"2.0","id":ident,"method":method,
        }
        if params is not None:
            wire["params"]=params
        return await client.post(
            "/mcp",headers=headers,
            json=wire,
        )

    def test_actual_signed_workspace_navigation_and_existing_core_pages(self):
        async def run(client):
            url="/workspace/v10"
            denied=await client.get(url)
            self.assertEqual(denied.status_code,403)
            page=await client.get(url,headers=self.headers)
            self.assertEqual(page.status_code,200,page.text[:200])
            for marker in ('Access verified','aria-label="Main navigation"','Plugin Manager',
                           'Application panel not yet connected','/admin/v10/files','/admin/v10/settings'):
                self.assertIn(marker,page.text)
            self.assertIn("script-src 'none'",page.headers["content-security-policy"])
            self.assertIn("no-store",page.headers["cache-control"])
            self.assertNotIn(self.fixture.token,page.text)
            self.assertNotIn("owner_id",page.text)
            head=await client.head(url,headers=self.headers)
            self.assertEqual(head.status_code,200)
            self.assertEqual(head.content,b"")
            self.assertEqual(head.headers["content-length"],page.headers["content-length"])
            # Verify the exact CSS bytes are covered by the CSP hash.
            import base64,re
            css=re.search(r"<style>(.*?)</style>",page.text,re.S).group(1)
            pin=base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
            self.assertIn("sha256-"+pin,page.headers["content-security-policy"])
            mail=await client.get(url,params={"section":"mail"},headers=self.headers)
            self.assertEqual(mail.status_code,200)
            for marker in ("Email account","All accounts","All projects","All tags","Inbox","Compose"):
                self.assertIn(marker,mail.text)
            tasks=await client.get(url,params={"section":"tasks","tab":"calendar","mode":"month"},headers=self.headers)
            self.assertEqual(tasks.status_code,200)
            for marker in ("Agenda","Calendar","Week","Month"):
                self.assertIn(marker,tasks.text)
            analytics=await client.get(url,params={"section":"analytics"},headers=self.headers)
            self.assertEqual(analytics.status_code,200)
            for marker in ("All events","URL links","File links"):
                self.assertIn(marker,analytics.text)
            self.assertNotIn(">GeoIP<",analytics.text)
            self.assertNotIn("Email account",tasks.text)
            for params in ({"section":"bad"},{"section":"mail","tab":"bad"},{"owner_id":"spoof"},
                           {"section":"mail","mode":"month"}):
                refused=await client.get(url,params=params,headers=self.headers)
                self.assertEqual(refused.status_code,400,refused.text[:160])
            duplicate=await client.get(url+"?section=mail&section=tasks",headers=self.headers)
            self.assertEqual(duplicate.status_code,400)
            xss=await client.get(url,params={"q":"<script>alert(1)</script>"},headers=self.headers)
            self.assertEqual(xss.status_code,200)
            self.assertNotIn("<script>",xss.text)
            self.assertIn("&lt;script&gt;",xss.text)
            # The actual original File Store remains independently protected.
            existing=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(existing.status_code,200)
            post=await client.post(url,headers=self.headers,content=b"")
            self.assertEqual(post.status_code,405)
            self.assertEqual((await client.get(url+"/unknown",headers=self.headers)).status_code,404)
        self.run_http(run)

    def test_isolated_sdk_host_registers_one_schema_without_secret_fields(self):
        mcp=self.app.state.v10_core_mcp
        tools=mcp._tool_manager.list_tools()
        self.assertEqual(len(tools),1)
        self.assertEqual(tools[0].name,CORE_FILE_TOOL_NAME)
        props=tools[0].parameters["properties"]
        for secret in (
            "ctx","headers","download_url","owner_id",
            "project_id","session_id","jwt","request",
        ):
            self.assertNotIn(secret,props)
        self.assertIn("action",props)
        self.assertIn("native_file_id",props)
        self.assertNotIn("import_openai_file_v10",str(props))

    def test_real_sdk_jsonrpc_authenticates_and_isolates_principals(self):
        own=self.store.save_bytes(
            owner_id=self.fixture.admin_principal,
            project_id="tenant-a",
            filename="admin-original.bin",data=b"administrator-file",
        )
        other_token=self.fixture.sign(subject="person-2")
        other_identity=self.fixture.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":other_token,
        })
        other=self.store.save_bytes(
            owner_id=other_identity.caller.principal_id,
            project_id="tenant-b",filename="other-original.bin",
            data=b"other-tenant-file",
        )
        async def exercise(client):
            refused=await self.rpc(client,"tools/list",headers={
                "Accept":"application/json, text/event-stream",
                "Mcp-Protocol-Version":"2025-11-25",
            })
            self.assertEqual(refused.status_code,403)
            initialized=await self.rpc(
                client,"initialize",
                {
                    "protocolVersion":"2025-11-25",
                    "capabilities":{},
                    "clientInfo":{"name":"v10-sdk-ci","version":"0.1"},
                },
                headers=self.headers,
            )
            self.assertEqual(
                initialized.status_code,200,
                initialized.text[:400],
            )
            self.assertIn("result",initialized.json(),initialized.text[:400])
            discovered=await self.rpc(client,"tools/list",headers=self.headers,ident=2)
            self.assertEqual(discovered.status_code,200,discovered.text[:400])
            names=[t["name"] for t in discovered.json()["result"]["tools"]]
            self.assertEqual(names,[CORE_FILE_TOOL_NAME])
            found=await self.rpc(
                client,"tools/call",
                {"name":CORE_FILE_TOOL_NAME,"arguments":{"action":"list"}},
                headers=self.headers,ident=3,
            )
            self.assertEqual(found.status_code,200,found.text[:500])
            self.assertIn("admin-original.bin",found.text)
            self.assertNotIn("other-original.bin",found.text)
            self.assertNotIn(other_token,found.text)
            self.assertNotIn(self.fixture.token,found.text)
            self.assertNotIn("ctx",discovered.text)
            other_headers={**self.headers,"Cf-Access-Jwt-Assertion":other_token}
            foreign=await self.rpc(
                client,"tools/call",
                {"name":CORE_FILE_TOOL_NAME,"arguments":{"action":"list"}},
                headers=other_headers,ident=4,
            )
            self.assertEqual(foreign.status_code,200,foreign.text[:500])
            self.assertIn("other-original.bin",foreign.text)
            self.assertNotIn("admin-original.bin",foreign.text)
            return found,foreign
        self.run_http(exercise)

    def test_native_mcp_json_cannot_inject_signed_url_or_delete_without_host(self):
        original=self.store.save_bytes(
            owner_id=self.fixture.admin_principal,project_id="tenant-a",
            filename="original.bin",data=b"immutable-private-payload",
        )
        async def exercise(client):
            injected=await self.rpc(
                client,"tools/call",
                {"name":CORE_FILE_TOOL_NAME,"arguments":{
                    "action":"import_attached",
                    "native_file_id":"spoofed-native-file",
                    "download_url":"https://127.0.0.1/secret",
                }},headers=self.headers,ident=10,
            )
            self.assertNotIn("immutable-private-payload",injected.text)
            self.assertNotIn("127.0.0.1/secret",injected.text)
            unsafe=await self.rpc(
                client,"tools/call",
                {"name":CORE_FILE_TOOL_NAME,"arguments":{
                    "action":"delete","file_id":original["id"],
                    "expected_sha256":original["sha256"],
                    "confirm":True,
                }},headers=self.headers,ident=11,
            )
            self.assertNotIn('"deleted":"'+original["id"]+'"',unsafe.text)
            self.assertEqual(self.store.status()["files"],1)
            self.assertEqual(
                self.store.raw_bytes(original["id"])[1],
                b"immutable-private-payload",
            )
        self.run_http(exercise)

    def test_strict_factory_opt_in_never_uses_legacy_mcp_singleton(self):
        with self.assertRaises(TypeError):
            create_v10_core_files_app(
                signed_gateway=self.gateway,
                access_bridge=self.fixture.bridge,
                file_store=self.store,public_host=HOST,
                explicit_development_opt_in=False,
            )
        # The new server has exactly the single new v10 tool; legacy v9
        # multi-account and mail tools are not imported as a side effect.
        names=[tool.name for tool in
               self.app.state.v10_core_mcp._tool_manager.list_tools()]
        self.assertEqual(names,[CORE_FILE_TOOL_NAME])


if __name__=="__main__":
    unittest.main()

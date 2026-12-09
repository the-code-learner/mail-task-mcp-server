"""Actual TLS/TCP MCP SDK JWT -> five owner consents -> signed Rust Wasmtime.

This is NOT ASGITransport. An ephemeral, independently trusted x509 CA and
real uvicorn HTTPS listener on 127.0.0.1 are used for each test. The browser
owner rights, Core SQLite authority, official MCP SDK, Ed25519-signed external
four-slot component and original Rust/Wasmtime/UDS remain genuine. Only the
external HTTPS provider *response* is the existing in-process CI fixture.
No SMTP, public ingress, user mail or customer volumes.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import ssl
import tempfile
import time
import unittest

import httpx
import uvicorn

from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from test_v10_core_actual_mcp_signed_wasmtime_e2e import (
    OriginalMCPJWTToRealSignedWasmtimeTests,
)
from test_v10_core_pinned_https import FakeConnection
from test_v10_signed_access_owner_wasmtime_full_chain import HOST

_LOOPBACK="127.0.0.1"


class OriginalRealTLSMCPJWTToSignedWasmtime(
    OriginalMCPJWTToRealSignedWasmtimeTests
):
    """Only the three named tests below are selected by the strict OCI gate."""

    async def asyncSetUp(self):
        # The original SDK StreamableHTTPSessionManager is single-run.
        # Let the real HTTPS/Uvicorn ASGI lifespan own this app exactly once.
        self._v10_real_tls_test_owns_lifespan=True
        await super().asyncSetUp()
        self.assertIsNone(self._mcp_server_task)
        if (
            socket.if_nameindex() is None
            or {name for _,name in socket.if_nameindex()}!={"lo"}
        ):
            self.fail("real signed guest HTTPS test requires network=none loopback")
        self.tls_directory=tempfile.TemporaryDirectory(
            prefix="v10-real-mcp-signed-guest-tls-",dir="/tmp",
        )
        self.addCleanup(self.tls_directory.cleanup)
        ca,cert,key=_make_ephemeral_tls(Path(self.tls_directory.name))
        self.tls_ca=ca
        self.tls_config=uvicorn.Config(
            self.app,host=_LOOPBACK,port=0,
            ssl_certfile=str(cert),ssl_keyfile=str(key),
            proxy_headers=False,forwarded_allow_ips="",
            log_level="error",access_log=False,
            server_header=False,date_header=False,
            lifespan="on",workers=1,reload=False,
            timeout_keep_alive=2,
        )
        self.server=uvicorn.Server(self.tls_config)
        self.server_task=asyncio.create_task(self.server.serve())
        self.addAsyncCleanup(self._close_tls_server)
        deadline=time.monotonic()+20
        while not self.server.started and not self.server_task.done():
            if time.monotonic()>deadline:
                self.fail("original TLS MCP signed guest listener startup deadline")
            await asyncio.sleep(.035)
        self.assertTrue(self.server.started)
        self.assertFalse(self.server_task.done())
        self.assertEqual(len(self.server.servers),1)
        sockets=self.server.servers[0].sockets
        self.assertEqual(len(sockets),1)
        self.assertEqual(sockets[0].family,socket.AF_INET)
        address=sockets[0].getsockname()
        self.assertEqual(address[0],_LOOPBACK)
        self.assertTrue(1<=address[1]<=65535)
        self.tls_origin=f"https://{_LOOPBACK}:{address[1]}"
        self.tls_context=ssl.create_default_context(cafile=str(ca))
        self.assertTrue(self.tls_context.check_hostname)
        self.assertEqual(self.tls_context.verify_mode,ssl.CERT_REQUIRED)

    async def _close_tls_server(self):
        self.server.should_exit=True
        try:
            await asyncio.wait_for(self.server_task,timeout=15.0)
        except asyncio.TimeoutError:
            self.server_task.cancel()
            try:
                await self.server_task
            except asyncio.CancelledError:
                pass
            self.fail("original TLS MCP guest server did not stop")

    def tls_headers(self,token=None):
        return {
            **self.headers,
            "Host":HOST,
            **({"Cf-Access-Jwt-Assertion":token} if token is not None else {}),
        }

    async def tls_rpc(self,method,params=None,*,headers=None,ident=5):
        body={"jsonrpc":"2.0","id":ident,"method":method}
        if params is not None:
            body["params"]=params
        async with httpx.AsyncClient(
            verify=self.tls_context,trust_env=False,
            base_url=self.tls_origin,http2=False,
            timeout=httpx.Timeout(30.0),
        ) as client:
            response=await client.post(
                "/mcp",headers=self.tls_headers() if headers is None else headers,
                json=body,
            )
        self.assertEqual(response.http_version,"HTTP/1.1")
        return response

    async def tls_invoke(self,*,schema=None,arguments=None,token=None):
        return await self.tls_rpc("tools/call",{
            "name":"postmaster_tool_invoke",
            "arguments":{
                "tool_id":self.tool_id,
                "arguments":{"contact_id":"contact_1"} if arguments is None else arguments,
                "expected_schema_digest":self.descriptor["schema_digest"]
                    if schema is None else schema,
            },
        },headers=self.tls_headers(token))

    async def test_real_https_mcp_denies_then_runs_signed_guest_after_five_consents(self):
        denied=self.content(await self.tls_invoke())
        self.assertTrue(denied.get("isError",False),denied)
        self.assertEqual(FakeConnection.events,[])
        grants=self.user_approve_five_independent_browser_rights()
        self.assertEqual(len(grants),5)
        search=self.content(await self.tls_rpc("tools/call",{
            "name":"postmaster_tool_search","arguments":{"query":"contact"},
        }))
        self.assertFalse(search.get("isError",False),search)
        self.assertEqual(
            search["structuredContent"]["results"][0]["tool_id"],self.tool_id,
        )
        desc=self.content(await self.tls_rpc("tools/call",{
            "name":"postmaster_tool_describe",
            "arguments":{"tool_id":self.tool_id},
        }))
        self.assertEqual(
            desc["structuredContent"]["schema_digest"],
            self.descriptor["schema_digest"],
        )
        good=self.content(await self.tls_invoke())
        self.assertFalse(good.get("isError",False),good)
        receipt=good["structuredContent"]
        self.assertEqual(receipt["score"],2297)
        self.assertEqual(receipt["contact_revision"],1)
        self.assertEqual(receipt["plugin_generation"],1)
        self.assertEqual(
            receipt["signed_contract_sha256"],self.base.verified.wit_contract.digest,
        )
        self.assertNotIn(self.original.admin_jwt,str(good))
        self.assertNotIn("RAW_PROVIDER_TOKEN",str(good))
        self.assertEqual(
            len([x for x in FakeConnection.events if x[0]=="send"]),1,
        )
        self.assertEqual(self.base.services._leases,{})

    async def test_real_https_cached_mcp_descriptor_fails_after_browser_owner_revoke(self):
        self.user_approve_five_independent_browser_rights()
        initial=self.content(await self.tls_invoke())
        self.assertFalse(initial.get("isError",False),initial)
        self.assertEqual(initial["structuredContent"]["score"],2297)
        self.original.revoke_original_owner("contact_1")
        denied=self.content(await self.tls_invoke())
        self.assertTrue(denied.get("isError",False),denied)
        self.assertEqual(
            len([x for x in FakeConnection.events if x[0]=="send"]),1,
        )
        self.assertEqual(self.base.services._leases,{})

    async def test_real_https_certificate_host_owner_jwt_schema_and_logout_fences(self):
        # Trusting the ephemeral CA is mandatory; the default system trust
        # must independently reject the self-issued test certificate.
        async with httpx.AsyncClient(
            trust_env=False,base_url=self.tls_origin,
            timeout=httpx.Timeout(5.0),
        ) as untrusted:
            with self.assertRaises(httpx.ConnectError):
                await untrusted.post("/mcp",headers=self.tls_headers(),json={
                    "jsonrpc":"2.0","id":5,"method":"tools/list",
                })
        no_jwt={k:v for k,v in self.tls_headers().items()
                if k.lower()!="cf-access-jwt-assertion"}
        self.assertEqual(
            (await self.tls_rpc("tools/list",headers=no_jwt)).status_code,403,
        )
        self.assertEqual(
            (await self.tls_rpc("tools/list",headers={
                **self.tls_headers(),"Host":"evil.example.invalid",
            })).status_code,403,
        )
        self.user_approve_five_independent_browser_rights()
        wrong_user=self.content(await self.tls_invoke(
            token=self.original.owner_jwt,
        ))
        self.assertTrue(wrong_user.get("isError",False),wrong_user)
        wrong_schema=self.content(await self.tls_invoke(schema="f"*64))
        self.assertTrue(wrong_schema.get("isError",False),wrong_schema)
        self.assertEqual(FakeConnection.events,[])
        good=self.content(await self.tls_invoke())
        self.assertFalse(good.get("isError",False),good)
        self.assertEqual(good["structuredContent"]["score"],2297)
        self.base.authority.revoke_session_by_host(
            self.original.admin_identity.host_session_id,
            authorized_actor="real-https-mcp-ci",user_confirmed=True,
        )
        self.assertEqual((await self.tls_invoke()).status_code,403)
        self.assertEqual(
            len([x for x in FakeConnection.events if x[0]=="send"]),1,
        )
        self.assertEqual(self.base.services._leases,{})


__all__=["OriginalRealTLSMCPJWTToSignedWasmtime"]

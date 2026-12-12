"""Actual original eight-service HTTPS Core host lifecycle, networkless OCI only.

No mock Core: original frozen v9 source-backed Mail/Scheduler/FileStore,
signed RS256 JWT, owner browser, Core broker, knowledge and MCP SDK.
The host owns the network socket, JWT remains enforced by original ASGI,
and all SMTP/autonomous scheduler workers remain OFF.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import patch

import httpx
from starlette.applications import Starlette

from postmaster.core_v10_supervised_https_host import (
    OriginalV10LoopbackHTTPSHost,V10OriginalHTTPSHostDenied,
)
from test_v10_core_live_operational_readiness import (
    RealSevenOrEightServiceCoreOperationalTests,
)
from v10_container_real_loopback_tls_core import (
    _make_ephemeral_tls,_original_snapshot,_ORIGINAL_HOST,
)


class RealOriginalV10HTTPSHostOperationalTests(unittest.TestCase):
    def setUp(self):
        if os.name!="posix" or os.geteuid()==0 or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1":
            self.fail("mandatory nonroot real original Core integration, no skip")
        self.fixture=RealSevenOrEightServiceCoreOperationalTests(
            "test_exact_eight_service_actual_core_and_readonly_mcp"
        )
        self.fixture.setUpClass()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-real-host-",
            dir="/tmp",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.ca,self.cert,self.key=_make_ephemeral_tls(self.root)
        self.before=_original_snapshot(self.fixture)

    def host(self,*,app=None,cert=None,key=None,optin=True):
        return OriginalV10LoopbackHTTPSHost(
            app=self.fixture.app if app is None else app,
            tls_cert_file=self.cert if cert is None else cert,
            tls_key_file=self.key if key is None else key,
            explicit_development_opt_in=optin,
        )

    def assert_original_untouched(self):
        self.assertEqual(self.before,_original_snapshot(self.fixture))
        self.assertEqual(self.fixture.client.send_calls,0)
        self.assertIsNone(self.fixture.service._thread)
        self.assertIsNone(self.fixture.scheduler._thread)

    async def actual_https(self,port,*,tamper=False):
        trust=ssl.create_default_context(cafile=str(self.ca))
        trust.verify_mode=ssl.CERT_REQUIRED
        trust.check_hostname=True
        async with httpx.AsyncClient(
            verify=trust,trust_env=False,
            base_url=f"https://127.0.0.1:{port}",
            timeout=httpx.Timeout(10.0),http2=False,
        ) as client:
            signed={**self.fixture.headers,"Host":_ORIGINAL_HOST}
            allowed=await client.get("/admin/v10/files",headers=signed)
            self.assertEqual(allowed.status_code,200)
            rpc=await client.post(
                "/mcp",headers=signed,json={
                    "jsonrpc":"2.0","id":13,"method":"tools/call",
                    "params":{"name":"v10_core_files",
                              "arguments":{"action":"list"}},
                },
            )
            self.assertEqual(rpc.status_code,200,rpc.text[:350])
            unsigned=await client.get(
                "/admin/v10/files",headers={"Host":_ORIGINAL_HOST},
            )
            self.assertEqual(unsigned.status_code,403)
            forged=await client.get(
                "/admin/v10/files",
                headers={**self.fixture.headers,"Host":"evil.example.invalid"},
            )
            self.assertEqual(forged.status_code,403)
            if tamper:
                self.fixture.mutate(
                    self.fixture.op._paths["scheduler"],
                    "UPDATE jobs SET status='sending' WHERE id=?",
                    (self.fixture.three.mail_job["id"],),
                )
                refused=await client.get("/admin/v10/files",headers=signed)
                self.assertEqual(refused.status_code,503)

    def test_real_https_signed_original_core_mcp_jwt_and_stop(self):
        async def run():
            h=self.host()
            receipt=await h.start()
            try:
                self.assertEqual(receipt["loopback_host"],"127.0.0.1")
                self.assertTrue(receipt["real_https_socket_prebound"])
                self.assertTrue(receipt["original_eight_service_core_readiness"])
                self.assertFalse(receipt["production_ready"])
                self.assertEqual(h.bound_port,receipt["ephemeral_tls_port"])
                await self.actual_https(h.bound_port)
            finally:
                await h.stop()
            self.assertIsNone(h.bound_port)
            self.assertFalse(self.fixture.policy.active)
        asyncio.run(run())
        self.assert_original_untouched()

    def test_original_scheduler_tamper_revokes_real_tls_503_and_cleans_up(self):
        async def run():
            h=self.host()
            await h.start()
            try:
                await self.actual_https(h.bound_port,tamper=True)
            finally:
                await h.stop()
            self.assertFalse(self.fixture.policy.active)
        asyncio.run(run())
        self.assertEqual(self.fixture.client.send_calls,0)
        self.assertEqual(self.before["keys"],_original_snapshot(self.fixture)["keys"])
        self.assertEqual(self.before["sources"],_original_snapshot(self.fixture)["sources"])

    def test_second_start_of_live_server_is_refused_without_port_duplication(self):
        async def run():
            h=self.host()
            await h.start()
            original=h.bound_port
            try:
                with self.assertRaises(V10OriginalHTTPSHostDenied):
                    await h.start()
                self.assertEqual(h.bound_port,original)
                await self.actual_https(original)
            finally:
                await h.stop()
        asyncio.run(run())
        self.assert_original_untouched()

    def test_missing_explicit_development_optin_denied_before_any_socket(self):
        with self.assertRaises(V10OriginalHTTPSHostDenied):
            self.host(optin=False)
        self.assert_original_untouched()

    def test_unrelated_starlette_app_cannot_impersonate_original_verified_core(self):
        with self.assertRaises(V10OriginalHTTPSHostDenied):
            self.host(app=Starlette())
        self.assert_original_untouched()

    def test_original_tls_key_mode_world_readable_denied_before_socket(self):
        self.key.chmod(0o644)
        with self.assertRaises(V10OriginalHTTPSHostDenied):
            asyncio.run(self.host().start())
        self.assert_original_untouched()

    def test_tls_cert_symlink_refused_before_any_socket(self):
        link=self.root/"cert-symlink.pem"
        link.symlink_to(self.cert)
        with self.assertRaises(V10OriginalHTTPSHostDenied):
            asyncio.run(self.host(cert=link).start())
        self.assert_original_untouched()

    def test_tls_cert_parent_must_be_mode_0700_not_shared_directory(self):
        self.root.chmod(0o755)
        try:
            with self.assertRaises(V10OriginalHTTPSHostDenied):
                asyncio.run(self.host().start())
        finally:
            self.root.chmod(0o700)
        self.assert_original_untouched()

    def test_original_nonloopback_interface_is_refused_not_exposed(self):
        with patch.object(socket,"if_nameindex",return_value=[(1,"lo"),(2,"eth0")]):
            with self.assertRaises(V10OriginalHTTPSHostDenied):
                asyncio.run(self.host().start())
        self.assert_original_untouched()

    def test_live_smtp_environment_values_block_startup(self):
        with patch.dict(os.environ,{"SMTP_HOST":"smtp.operator.example"},clear=False):
            with self.assertRaises(V10OriginalHTTPSHostDenied):
                asyncio.run(self.host().start())
        self.assert_original_untouched()


if __name__=="__main__":
    unittest.main()

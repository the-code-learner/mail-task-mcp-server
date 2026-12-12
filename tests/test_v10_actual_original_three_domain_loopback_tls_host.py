"""Two real TLS/socket tests of original migrated THREE-domain writable Core.

Real physical nine-service v9→v10 source/backup/rollback, actual private
SQLite and blob clones, signed Access session, official MCP SDK; NOT a fake
Starlette app. All I/O is inside nonroot networkless CI and ephemeral /tmp
loopback TLS. No external SMTP, IMAP, Portainer or plugins.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import ssl
import tempfile
import unittest

import httpx

from ci.v10_container_real_loopback_tls_core import _make_ephemeral_tls
from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
)


class RealOriginalMigratedThreeDomainHTTPSTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real source-bound v10 HTTPS requires exact networkless UID65532")
        fixture=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        fixture.setUpClass()
        fixture.setUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        temp=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-real-migrated-https-")
        self.addCleanup(temp.cleanup)
        self.ca,self.cert,self.key=_make_ephemeral_tls(Path(temp.name))
        self.host=OriginalV10MutableCoreLoopbackTLS(
            core=fixture.runtime,
            tls_cert_file=self.cert,tls_key_file=self.key,
            explicit_development_opt_in=True,
        )
        self.signed={**fixture.headers,"Host":HOST}
        self.trust=ssl.create_default_context(cafile=str(self.ca))
        self.trust.verify_mode=ssl.CERT_REQUIRED
        self.trust.check_hostname=True

    async def rpc(self,client,name,args,ident):
        return await client.post("/mcp",headers=self.signed,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def test_real_https_one_original_signed_core_all_three_writable_mcp_domains(self):
        async def run():
            receipt=await self.host.start()
            self.assertTrue(
                receipt["three_original_writable_domains_on_one_signed_https_core"]
            )
            self.assertEqual(receipt["original_sqlite_source_physical_sha256_fenced"],8)
            self.assertFalse(receipt["production_ready"])
            self.assertFalse(receipt["real_rust_runner_supervision_enabled"])
            self.assertEqual(receipt["tls_host"],"127.0.0.1")
            self.assertTrue(self.host._guard.active)
            self.assertIsNotNone(self.host.bound_port)
            try:
                async with httpx.AsyncClient(
                    verify=self.trust,trust_env=False,
                    base_url=f"https://127.0.0.1:{self.host.bound_port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    files=await self.rpc(client,"v10_core_files",
                                         {"action":"list"},301)
                    self.assertEqual(files.status_code,200,files.text[:350])
                    owner=self.fixture.sdk.fixture.admin_principal
                    self.fixture.runtime.projects.scheduler.create_owner(
                        owner,"Host verified TLS principal"
                    )
                    project=await self.rpc(
                        client,"v10_core_projects_tasks",{
                            "action":"create_project","name":"Real source TLS project"
                        },302,
                    )
                    self.assertEqual(project.status_code,200,project.text[:350])
                    reminder=await self.rpc(
                        client,"v10_core_projects_tasks",{
                            "action":"create_reminder",
                            "title":"One original source TLS manual task",
                            "when_utc":"2032-01-01T10:00:00+00:00",
                        },303,
                    )
                    self.assertEqual(reminder.status_code,200,reminder.text[:350])
                    self.assertIn("manual task",reminder.text)
                    knowledge=await self.rpc(
                        client,"v10_core_knowledge",{
                            "action":"create","kind":"memory",
                            "title":"Real TLS original Core memory",
                            "content":"signed-migrated-tls-memory-execution",
                        },304,
                    )
                    self.assertEqual(knowledge.status_code,200,knowledge.text[:350])
                    self.assertIn("signed-migrated-tls-memory-execution",knowledge.text)
                    missing=await client.post(
                        "/mcp",headers={"Host":HOST,
                                        "Mcp-Protocol-Version":"2025-11-25",
                                        "Accept":"application/json, text/event-stream"},
                        json={"jsonrpc":"2.0","id":305,"method":"tools/call",
                              "params":{"name":"v10_core_knowledge",
                                        "arguments":{"action":"list"}}},
                    )
                    self.assertEqual(missing.status_code,403)
                    forged=await client.post(
                        "/mcp",headers={**self.signed,"Host":"evil.example.invalid"},
                        json={"jsonrpc":"2.0","id":306,"method":"tools/call",
                              "params":{"name":"v10_core_files",
                                        "arguments":{"action":"list"}}},
                    )
                    self.assertEqual(forged.status_code,403)
                    self.assertFalse(
                        self.fixture.runtime.projects.scheduler.status()["worker_alive"]
                    )
            finally:
                await self.host.stop()
            self.assertIsNone(self.host.bound_port)
            self.assertFalse(self.host._guard.active)
        asyncio.run(run())
        self.fixture.untouched()

    def test_real_https_source_drift_fails_closed_and_reaps_tls_listener(self):
        async def run():
            await self.host.start()
            port=self.host.bound_port
            try:
                async with httpx.AsyncClient(
                    verify=self.trust,trust_env=False,
                    base_url=f"https://127.0.0.1:{port}",
                    timeout=httpx.Timeout(20.0),http2=False,
                ) as client:
                    before=await self.rpc(client,"v10_core_files",
                                          {"action":"list"},321)
                    self.assertEqual(before.status_code,200,before.text[:250])
                    # Change ONLY disposable frozen signed STAGED source
                    # after a genuine TLS request; no actual v9 user files.
                    original=self.fixture.original.stage.mount._stores["scheduler"]
                    original.path.write_bytes(original.path.read_bytes()+b"\x00")
                    refused=await self.rpc(client,"v10_core_files",
                                           {"action":"list"},322)
                    self.assertEqual(refused.status_code,503,refused.text[:250])
                    # ASGI has immediately revoked admission. The bounded
                    # watchdog will ALSO shut the actual TLS listener down,
                    # not silently start a second server or mail worker.
                    for _ in range(60):
                        if self.host._revoked:
                            break
                        await asyncio.sleep(.1)
                    self.assertTrue(self.host._revoked)
                    self.assertFalse(
                        self.fixture.runtime.projects.scheduler.status()["worker_alive"]
                    )
            finally:
                await self.host.stop()
            self.assertIsNone(self.host.bound_port)
            self.assertFalse(self.host._guard.active)
        asyncio.run(run())


if __name__=="__main__":
    unittest.main()

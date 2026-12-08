"""Actual signed Access + MCP SDK + writable original FileStore, but gated read-only.

Runs real Starlette lifespan, httpx ASGI transport, original signed JWT,
real per-call SDK context and real stored binary SHA-256 from an isolated
Core v10 FileStore. Every external mutation is denied; no production mount,
real mail, plugin process or Portainer is touched.
"""
from __future__ import annotations

import asyncio
from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest

import httpx

from postmaster.core_mcp_file_dispatch_v10 import CORE_FILE_TOOL_NAME
from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from postmaster.core_v10_live_readiness import (
    CoreV10LiveFileMcpReadiness,CoreV10LiveReadinessDenied,
    CoreV10ReadOnlyIngress,
)
import test_v10_core_mcp_asgi_real_sdk as original_sdk_fixtures


class RealCoreReadOnlyAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original_sdk_fixtures.RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def setUp(self):
        base=original_sdk_fixtures.RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields"
        )
        base.setUp()
        self.base=base
        self.addCleanup(base.doCleanups)
        self.fixture=base.fixture
        self.store=base.store
        self.file=self.store.save_bytes(
            owner_id=self.fixture.admin_principal,project_id="tenant-a",
            filename="read-only-original.bin",
            data=b"actual-original-content-verified-with-sha256"*64,
        )
        self.policy=self.new_policy()
        self.app=self.app_with(self.policy)
        self.headers={
            "Cf-Access-Jwt-Assertion":self.fixture.token,
            "Mcp-Protocol-Version":"2025-11-25",
            "Accept":"application/json, text/event-stream",
        }

    def new_policy(self,**overrides):
        kwargs={
            "access_bridge":self.fixture.bridge,
            "gateway":self.base.gateway,
            "file_store":self.store,
            "public_host":original_sdk_fixtures.HOST,
            "signed_access_assertion_by_host":self.fixture.token,
            "expected_file_id":self.file["id"],
            "expected_file_sha256":self.file["sha256"],
            "expected_file_owner_id":self.fixture.admin_principal,
            "expected_original_file_count":1,
            "explicit_development_opt_in":True,
        }
        kwargs.update(overrides)
        return CoreV10LiveFileMcpReadiness(**kwargs)

    def app_with(self,policy):
        return create_v10_core_files_app(
            signed_gateway=self.base.gateway,
            access_bridge=self.fixture.bridge,
            file_store=self.store,
            public_host=original_sdk_fixtures.HOST,
            verified_readiness_by_host=policy,
            explicit_development_opt_in=True,
        )

    def run_http(self,func,*,start=True):
        async def run():
            async def visit():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=self.app),
                    base_url=original_sdk_fixtures.ORIGIN,
                    trust_env=False,timeout=httpx.Timeout(30.0),
                ) as client:
                    return await func(client)
            if start:
                async with self.app.router.lifespan_context(self.app):
                    return await visit()
            return await visit()
        return asyncio.run(run())

    @staticmethod
    async def rpc(client,method,params=None,ident=1):
        wire={"jsonrpc":"2.0","id":ident,"method":method}
        if params is not None:
            wire["params"]=params
        return await client.post("/mcp",json=wire,headers={
            "Cf-Access-Jwt-Assertion":client._test_jwt if hasattr(client,"_test_jwt") else "",
            "Mcp-Protocol-Version":"2025-11-25",
            "Accept":"application/json, text/event-stream",
        })

    def test_startup_is_real_three_service_receipt_not_promotion(self):
        async def exercise(client):
            receipt=self.app.state.v10_core_live_readiness_receipt
            self.assertTrue(self.policy.active)
            self.assertEqual(receipt.service_count,3)
            self.assertEqual(receipt.actual_sdk_tool_count,1)
            self.assertEqual(receipt.original_file_count,1)
            self.assertTrue(receipt.read_only_ingress)
            self.assertTrue(receipt.access_signed_principal_verified)
            self.assertFalse(receipt.production_ready)
            self.assertFalse(receipt.smtp_or_plugin_execution_verified)
            self.assertEqual(len(receipt.trust_binding_sha256),64)
            self.assertNotIn(self.fixture.token,repr(receipt))
            found=await client.get(
                "/admin/v10/files",
                headers={"Cf-Access-Jwt-Assertion":self.fixture.token},
            )
            self.assertEqual(found.status_code,200,found.text[:500])
            self.assertIn("read-only-original.bin",found.text)
        self.run_http(exercise)
        self.assertFalse(self.policy.active)
        self.assertIsNone(self.app.state.v10_core_live_readiness_receipt)

    def test_no_external_http_is_allowed_before_started_lifespan(self):
        async def exercise(client):
            for path in ("/mcp","/admin/v10/files","/admin/v10/files/upload"):
                denied=await client.get(path,headers=self.headers)
                self.assertEqual(denied.status_code,503,path)
        self.run_http(exercise,start=False)
        self.assertEqual(self.store.status()["files"],1)

    def test_real_mcp_sdk_initialize_list_and_readonly_actual_file_tool(self):
        async def exercise(client):
            start=await client.post(
                "/mcp",headers=self.headers,
                json={"jsonrpc":"2.0","id":1,"method":"initialize",
                      "params":{"protocolVersion":"2025-11-25",
                                "capabilities":{},
                                "clientInfo":{"name":"v10-real-host-readiness",
                                              "version":"0.1"}}},
            )
            self.assertEqual(start.status_code,200,start.text[:500])
            tools=await client.post(
                "/mcp",headers=self.headers,
                json={"jsonrpc":"2.0","id":2,"method":"tools/list"},
            )
            self.assertEqual(tools.status_code,200,tools.text[:500])
            names=[t["name"] for t in tools.json()["result"]["tools"]]
            self.assertEqual(names,[CORE_FILE_TOOL_NAME])
            result=await client.post(
                "/mcp",headers=self.headers,
                json={"jsonrpc":"2.0","id":3,"method":"tools/call",
                      "params":{"name":CORE_FILE_TOOL_NAME,
                                "arguments":{"action":"list"}}},
            )
            self.assertEqual(result.status_code,200,result.text[:500])
            self.assertIn("read-only-original.bin",result.text)
            self.assertNotIn(self.fixture.token,result.text)
        self.run_http(exercise)

    def test_mcp_import_delete_prompts_and_unknown_ops_are_refused_pre_sdk(self):
        async def exercise(client):
            attacks=[
                ("tools/call",{"name":CORE_FILE_TOOL_NAME,
                               "arguments":{"action":"delete",
                                            "file_id":self.file["id"],
                                            "confirm":True,
                                            "expected_sha256":self.file["sha256"]}}),
                ("tools/call",{"name":CORE_FILE_TOOL_NAME,
                               "arguments":{"action":"import_attached",
                                            "native_file_id":"fake-URL"}}),
                ("tools/call",{"name":"nonexistent_plugin",
                               "arguments":{"action":"list"}}),
                ("resources/read",{"uri":"file://secret"}),
                ("tools/call",{"name":CORE_FILE_TOOL_NAME,
                               "arguments":{"action":"inspect",
                                            "file_id":self.file["id"]}}),
            ]
            for idx,(method,params) in enumerate(attacks):
                reply=await client.post(
                    "/mcp",headers=self.headers,
                    json={"jsonrpc":"2.0","id":idx,"method":method,
                          "params":params},
                )
                self.assertEqual(reply.status_code,403,method)
            self.assertEqual(self.store.raw_bytes(self.file["id"])[1],
                             b"actual-original-content-verified-with-sha256"*64)
            self.assertEqual(self.store.status()["files"],1)
        self.run_http(exercise)

    def test_real_browser_mutating_routes_and_signed_admin_forms_blocked(self):
        async def exercise(client):
            paths=[
                "/admin/v10/files/upload",
                "/admin/v10/settings",
                "/admin/v10/files",
                "/owner/v10/plugins",
            ]
            for path in paths:
                reply=await client.post(
                    path,headers=self.headers,
                    content=b"original-binary-should-not-be-saved",
                )
                self.assertEqual(reply.status_code,403,path)
            private=await client.get("/owner/v10/plugins",headers=self.headers)
            self.assertEqual(private.status_code,403)
            self.assertEqual(self.store.status()["files"],1)
        self.run_http(exercise)

    def test_real_origin_missing_or_invalid_jwt_denied_by_signed_bridge(self):
        async def exercise(client):
            for headers in (
                {},{"Cf-Access-Jwt-Assertion":"not-signed"},
                {"Cf-Access-Jwt-Assertion":self.fixture.token,
                 "X-Forwarded-Proto":"https"},
                {"Cf-Access-Jwt-Assertion":self.fixture.token,
                 "Host":"malicious.example.test"},
            ):
                reply=await client.get("/admin/v10/files",headers=headers)
                self.assertEqual(reply.status_code,403,headers)
            self.assertEqual(self.store.status()["files"],1)
        self.run_http(exercise)

    def test_actual_core_source_file_mutation_revokes_lifespan(self):
        async def exercise(client):
            first=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(first.status_code,200)
            digest=self.file["sha256"]
            blob=self.store.blob_root/digest[:2]/digest[2:]
            blob.write_bytes(b"tampered-by-disposable-fixture")
            rejected=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(rejected.status_code,503)
            self.assertFalse(self.policy.active)
            another=await client.post(
                "/mcp",headers=self.headers,
                json={"jsonrpc":"2.0","id":1,"method":"tools/list"},
            )
            self.assertEqual(another.status_code,503)
        self.run_http(exercise)

    def test_deleted_original_file_id_revokes_readiness(self):
        async def exercise(client):
            with closing(sqlite3.connect(self.store.db_path)) as db:
                db.execute("DELETE FROM stored_files WHERE id=?",
                           (self.file["id"],))
                # contextlib.closing() closes without committing; make the
                # synthetic external-writer corruption durable before probe.
                db.commit()
            bad=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(bad.status_code,503)
            self.assertFalse(self.policy.active)
        self.run_http(exercise)

    def test_app_model_cannot_choose_a_new_owner_or_changed_store_count(self):
        self.policy=self.new_policy(expected_file_owner_id="forged-owner")
        self.app=self.app_with(self.policy)
        async def fail():
            with self.assertRaises(CoreV10LiveReadinessDenied):
                async with self.app.router.lifespan_context(self.app):
                    self.fail("invalid owner must never serve traffic")
        asyncio.run(fail())
        self.assertFalse(self.policy.active)

    def test_host_fresh_empty_mode_only_when_real_store_is_empty(self):
        # A previous-version snapshot cannot be mislabelled as 'fresh'.
        with self.assertRaises(CoreV10LiveReadinessDenied):
            self.new_policy(expected_file_id=None,expected_file_sha256=None,
                            expected_file_owner_id=None,
                            expected_original_file_count=1)
        empty=original_sdk_fixtures.RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields"
        )
        empty.setUp()
        self.addCleanup(empty.doCleanups)
        policy=CoreV10LiveFileMcpReadiness(
            access_bridge=empty.fixture.bridge,gateway=empty.gateway,
            file_store=empty.store,public_host=original_sdk_fixtures.HOST,
            signed_access_assertion_by_host=empty.fixture.token,
            expected_file_id=None,expected_file_sha256=None,
            expected_file_owner_id=None,expected_original_file_count=0,
            explicit_development_opt_in=True,
        )
        app=create_v10_core_files_app(
            signed_gateway=empty.gateway,
            access_bridge=empty.fixture.bridge,file_store=empty.store,
            public_host=original_sdk_fixtures.HOST,
            verified_readiness_by_host=policy,
            explicit_development_opt_in=True,
        )
        async def run():
            async with app.router.lifespan_context(app):
                self.assertEqual(
                    app.state.v10_core_live_readiness_receipt.original_file_count,0
                )
        asyncio.run(run())
        self.assertFalse(policy.active)

    def test_original_file_count_changed_after_ready_denies_read_only_gateway(self):
        async def exercise(client):
            first=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(first.status_code,200)
            self.store.save_bytes(
                owner_id=self.fixture.admin_principal,
                filename="unexpected-new-file.bin",data=b"other",
            )
            second=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(second.status_code,503)
        self.run_http(exercise)

    def test_revoked_original_access_session_closes_candidate_gate(self):
        async def exercise(client):
            active=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(active.status_code,200)
            identity=self.fixture.bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":self.fixture.token,
            })
            self.fixture.fixture.auth.revoke_session_by_host(
                identity.host_session_id,
                authorized_actor="host-admin",user_confirmed=True,
            )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
            self.assertFalse(self.policy.active)
        self.run_http(exercise)

    def test_mcp_tool_catalog_change_blocks_original_sdk_session(self):
        async def exercise(client):
            first=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(first.status_code,200)
            sdk=self.app.state.v10_core_mcp
            # Replacing a tool manager inside disposable isolated fixture
            # simulates an unexpected guest/plugin mutation.
            class Replaced:
                def list_tools(self):
                    return []
            sdk._tool_manager=Replaced()
            denied=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(denied.status_code,503)
        self.run_http(exercise)

    def test_guarded_factory_rejects_policy_bound_to_different_store(self):
        other=original_sdk_fixtures.RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields"
        )
        other.setUp()
        self.addCleanup(other.doCleanups)
        with self.assertRaises(TypeError):
            create_v10_core_files_app(
                signed_gateway=self.base.gateway,
                access_bridge=self.fixture.bridge,file_store=self.store,
                public_host=original_sdk_fixtures.HOST,
                verified_readiness_by_host=CoreV10LiveFileMcpReadiness(
                    access_bridge=other.fixture.bridge,
                    gateway=other.gateway,file_store=other.store,
                    public_host=original_sdk_fixtures.HOST,
                    signed_access_assertion_by_host=other.fixture.token,
                    expected_file_id=None,expected_file_sha256=None,
                    expected_file_owner_id=None,expected_original_file_count=0,
                    explicit_development_opt_in=True,
                ),
                explicit_development_opt_in=True,
            )

    def test_no_forged_initial_rpc_body_or_duplicate_json_method(self):
        async def exercise(client):
            duplicate=b'{"jsonrpc":"2.0","method":"tools/list","method":"tools/call"}'
            bad=await client.post(
                "/mcp",headers={**self.headers,"Content-Length":str(len(duplicate))},
                content=duplicate,
            )
            self.assertEqual(bad.status_code,403)
            batch=await client.post("/mcp",headers=self.headers,
                json=[{"jsonrpc":"2.0","id":1,"method":"tools/list"}])
            self.assertEqual(batch.status_code,403)
        self.run_http(exercise)

    def test_file_blob_symlink_rejected_even_when_bytes_match(self):
        async def exercise(client):
            digest=self.file["sha256"]
            blob=self.store.blob_root/digest[:2]/digest[2:]
            second=blob.with_name("safe-copy")
            second.write_bytes(blob.read_bytes())
            blob.unlink()
            blob.symlink_to(second)
            rejected=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(rejected.status_code,503)
            self.assertFalse(self.policy.active)
        self.run_http(exercise)

    def test_unqualified_original_factory_is_never_mistaken_for_guarded_core(self):
        self.assertIsNone(self.base.app.state.v10_live_readiness_policy)
        self.assertIsNone(self.base.app.state.v10_core_live_readiness_receipt)
        self.assertIsInstance(self.app.routes[0].app,CoreV10ReadOnlyIngress)


if __name__=="__main__":
    unittest.main()

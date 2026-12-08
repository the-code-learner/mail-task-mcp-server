"""Request-local first-party native ChatGPT MCP attachments: no global leakage.

Real signed Access JWTs, real v10 FileStore temp database, actual First-party
MCP add_tool adapter with per-request host headers, two simultaneous actors.
A host may only bind source files from the original authenticated MCP native
channel; the agent has no tool argument for signed download_url or tenant.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import httpx

from postmaster.core_mcp_attachment_scope_v10 import CoreNativeAttachmentScopeV10
from postmaster.core_mcp_file_dispatch_v10 import (
    CoreMcpFileDispatchDenied,CoreMcpFileStoreV10,CORE_FILE_TOOL_NAME,
    attach_core_file_tool_to_mcp_v10,
)
from postmaster.file_store import FileStore,FileStoreError
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from postmaster.remote_file_stream_v10 import import_openai_file_v10 as stream_import
from test_v10_access_jwt_auth import CloudflareAccessJWTTests


class OriginalNativeMcpAttachmentScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CloudflareAccessJWTTests.setUpClass()

    def setUp(self):
        fixture=CloudflareAccessJWTTests(
            "test_valid_jwt_binds_verified_subject_and_idempotent_session",
        )
        fixture.setUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        self.alice={"Cf-Access-Jwt-Assertion":fixture.sign()}
        self.bob={"Cf-Access-Jwt-Assertion":fixture.sign(
            payload={"sub":"second-principal"},
        )}
        self.bridge=CoreAccessSessionBridge(
            verifier=fixture.verifier,authority=fixture.authority,
            tenant_for_subject=lambda verified:{
                "cf-subject-123":"group-a","second-principal":"group-a",
            }.get(verified.provider_subject),
        )
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store=FileStore(
            db_path=str(Path(folder.name)/"files.db"),
            root=str(Path(folder.name)/"files"),
            max_bytes=8*1024*1024,
            max_total_bytes=24*1024*1024,
        )
        self.scope=CoreNativeAttachmentScopeV10(bridge=self.bridge)
        self.router=CoreMcpFileStoreV10(
            bridge=self.bridge,store=self.store,
            resolve_native_attachment=self.scope.resolve_native_attachment,
            explicit_development_opt_in=True,
        )
        class HostMCP:
            def __init__(self):
                self.tools={}
            def add_tool(self,func,*,name):
                self.tools[name]=func
        mcp=HostMCP()
        attach_core_file_tool_to_mcp_v10(
            mcp,router=self.router,
            original_request_headers_by_host=(
                self.scope.original_headers_from_current_request
            ),
        )
        self.tool=mcp.tools[CORE_FILE_TOOL_NAME]
        self.file_a={
            "file_id":"chatgpt-native-alice","file_name":"alice.bin",
            "download_url":"https://files.example.test/a?token=SECRET_ALICE",
            "mime_type":"application/octet-stream",
        }
        self.file_b={
            "file_id":"chatgpt-native-bob","file_name":"bob.bin",
            "download_url":"https://files.example.test/b?token=SECRET_BOB",
            "mime_type":"application/octet-stream",
        }

    def test_native_scope_requires_signed_active_request_not_process_globals(self):
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.tool(action="list")
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.scope.resolve_native_attachment(
                self.bridge.authenticate_headers(self.alice),
                self.file_a["file_id"],
            )
        with self.scope.bind_verified_request_by_host(
            original_headers=self.alice,original_native_files=[self.file_a],
        ) as alice:
            self.assertEqual(self.tool(action="list")["files"],[])
            resolved=self.scope.resolve_native_attachment(alice,self.file_a["file_id"])
            self.assertEqual(resolved,self.file_a)
            resolved["download_url"]="https://evil.example.test"
            self.assertEqual(
                self.scope.resolve_native_attachment(alice,self.file_a["file_id"]),
                self.file_a,
            )
            with self.assertRaises(CoreMcpFileDispatchDenied):
                self.scope.resolve_native_attachment(alice,self.file_b["file_id"])
            with self.scope.bind_verified_request_by_host(
                original_headers=self.bob,original_native_files=[self.file_b],
            ) as bob:
                self.assertNotEqual(alice,bob)
                self.assertEqual(self.tool(action="list")["files"],[])
                with self.assertRaises(CoreMcpFileDispatchDenied):
                    self.scope.resolve_native_attachment(
                        alice,self.file_a["file_id"],
                    )
                self.assertEqual(
                    self.scope.resolve_native_attachment(bob,self.file_b["file_id"]),
                    self.file_b,
                )
            # Nested requests restore original caller context atomically.
            self.assertEqual(
                self.scope.resolve_native_attachment(alice,self.file_a["file_id"]),
                self.file_a,
            )
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.tool(action="list")

    def test_two_concurrent_same_group_actors_never_share_file_or_headers(self):
        alice=self.bridge.authenticate_headers(self.alice)
        bob=self.bridge.authenticate_headers(self.bob)
        a=self.store.save_bytes(
            owner_id=alice.caller.principal_id,project_id="group-a",
            filename="a.bin",data=b"only-alice",
        )
        b=self.store.save_bytes(
            owner_id=bob.caller.principal_id,project_id="group-a",
            filename="b.bin",data=b"only-bob",
        )
        sync=threading.Barrier(2)
        def run(headers,attachment,own,forbidden):
            with self.scope.bind_verified_request_by_host(
                original_headers=headers,original_native_files=[attachment],
            ) as ctx:
                sync.wait(timeout=10)
                snap=self.tool(action="list")["files"]
                if {row["id"] for row in snap}!={own}:
                    raise AssertionError("request-local owner leakage")
                with self.assertRaises(CoreMcpFileDispatchDenied):
                    self.tool(action="inspect",file_id=forbidden)
                self.assertEqual(
                    self.scope.resolve_native_attachment(
                        ctx,attachment["file_id"],
                    ),attachment,
                )
                return ctx.caller.principal_id
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[
                pool.submit(run,self.alice,self.file_a,a["id"],b["id"]),
                pool.submit(run,self.bob,self.file_b,b["id"],a["id"]),
            ]
            principals={future.result(timeout=30) for future in futures}
        self.assertEqual(
            principals,{alice.caller.principal_id,bob.caller.principal_id},
        )
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.scope.original_headers_from_current_request()

    def test_original_file_is_imported_only_while_matching_native_scope_is_active(self):
        data=b"native-zip-original-not-model-json"*32000
        expected=hashlib.sha256(data).hexdigest()
        def tested_native_https(**kwargs):
            def response(request):
                self.assertEqual(
                    str(request.url),self.file_a["download_url"],
                )
                return httpx.Response(
                    200,
                    headers={"Content-Length":str(len(data))},
                    stream=httpx.ByteStream(data),
                )
            with httpx.Client(
                transport=httpx.MockTransport(response),
                follow_redirects=False,trust_env=False,
            ) as c:
                return stream_import(**kwargs,client=c)
        with patch(
            "postmaster.remote_file._resolved_addresses",
            return_value={__import__("ipaddress").ip_address("93.184.216.34")},
        ),patch(
            "postmaster.core_mcp_file_dispatch_v10.import_openai_file_v10",
            side_effect=tested_native_https,
        ):
            with self.scope.bind_verified_request_by_host(
                original_headers=self.alice,original_native_files=[self.file_a],
            ) as actor:
                saved=self.tool(
                    action="import_attached",native_file_id=self.file_a["file_id"],
                )["file"]
                self.assertEqual(saved["sha256"],expected)
                self.assertEqual(saved["owner_id"],actor.caller.principal_id)
                self.assertEqual(saved["project_id"],"group-a")
                self.assertEqual(self.store.raw_bytes(saved["id"])[1],data)
            with self.scope.bind_verified_request_by_host(
                original_headers=self.bob,original_native_files=[self.file_b],
            ):
                with self.assertRaises(CoreMcpFileDispatchDenied):
                    self.tool(
                        action="import_attached",
                        native_file_id=self.file_a["file_id"],
                    )
        self.assertEqual(self.store.status()["files"],1)

    def test_revoke_original_access_session_inside_scope_refuses_tool(self):
        with self.scope.bind_verified_request_by_host(
            original_headers=self.alice,original_native_files=[self.file_a],
        ) as actor:
            self.fixture.authority.revoke_session_by_host(
                actor.host_session_id,
                authorized_actor="alice",user_confirmed=True,
            )
            with self.assertRaises(CoreMcpFileDispatchDenied):
                self.tool(action="list")
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.tool(action="list")

    def test_source_metadata_is_bounded_and_no_native_url_can_be_spoofed(self):
        bads=(
            [self.file_a,self.file_a],
            [{**self.file_a,"download_url":"https://127.0.0.1/admin"}],
            [{**self.file_a,"download_url":"file:///etc/shadow"}],
            [{**self.file_a,"download_url":"https://evil.example/path\r\nX: bad"}],
            [{**self.file_a,"file_name":"../private"}],
            [{**self.file_a,"mime_type":"text/plain\r\nX: bad"}],
            [{**self.file_a,"extra_secret":"injected"}],
            [{**self.file_a,"file_id":"n"*513}],
            [{**self.file_a,"download_url":"https://files.example.test/"+"a"*8192}],
            [dict(file_id="missing-url")],
        )
        for files in bads:
            with self.subTest(case=str(files)[:80]),self.assertRaises(
                (CoreMcpFileDispatchDenied,FileStoreError),
            ):
                with self.scope.bind_verified_request_by_host(
                    original_headers=self.alice,original_native_files=files,
                ):
                    self.fail("untrusted native source scope was accepted")
            with self.assertRaises(CoreMcpFileDispatchDenied):
                self.scope.original_headers_from_current_request()
        limited=CoreNativeAttachmentScopeV10(
            bridge=self.bridge,max_attached_files=1,
        )
        with self.assertRaises(CoreMcpFileDispatchDenied):
            with limited.bind_verified_request_by_host(
                original_headers=self.alice,
                original_native_files=[self.file_a,self.file_b],
            ):
                self.fail("too many attached source files")
        with self.assertRaises(CoreMcpFileDispatchDenied):
            limited.original_headers_from_current_request()

    def test_different_jwt_session_same_actor_does_not_match_bound_request(self):
        other_token=self.fixture.sign(payload={
            "iat":int(time.time())-23,
        })
        other_headers={"Cf-Access-Jwt-Assertion":other_token}
        other=self.bridge.authenticate_headers(other_headers)
        with self.scope.bind_verified_request_by_host(
            original_headers=self.alice,original_native_files=[self.file_a],
        ) as original:
            self.assertEqual(original.caller,other.caller)
            self.assertNotEqual(original.host_session_id,other.host_session_id)
            with self.assertRaises(CoreMcpFileDispatchDenied):
                self.scope.resolve_native_attachment(
                    other,self.file_a["file_id"],
                )


if __name__=="__main__":
    unittest.main()

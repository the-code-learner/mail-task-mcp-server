"""First-party v10 MCP file dispatcher integration with genuine RS256 JWTs.

The mock HTTP native file adapter is authenticated by the original host
attachment resolver, never by model-controlled URL. All FileStore bytes and
SQLite transactions use isolated temporary paths. No Portainer/live v9 code.
"""
from __future__ import annotations

from contextlib import contextmanager
from io import BytesIO
import hashlib
import ipaddress
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

import httpx

from postmaster.core_mcp_file_dispatch_v10 import (
    CORE_FILE_TOOL_NAME, CoreMcpFileStoreV10, CoreMcpFileDispatchDenied,
    attach_core_file_tool_to_mcp_v10,
)
from postmaster.file_store import FileStore, FileStoreError
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from postmaster.remote_file_stream_v10 import import_openai_file_v10 as stream_import
from test_v10_access_jwt_auth import CloudflareAccessJWTTests


class CoreMcpFileDispatchTests(unittest.TestCase):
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
        self.token=fixture.sign()
        self.headers={"Cf-Access-Jwt-Assertion":self.token}
        self.bridge=CoreAccessSessionBridge(
            verifier=fixture.verifier,authority=fixture.authority,
            tenant_for_subject=lambda verified:{
                "cf-subject-123":"tenant-a",
                "other-owner":"tenant-a",
                "other-tenant":"tenant-b",
            }.get(verified.provider_subject),
        )
        self.other_token=fixture.sign(payload={"sub":"other-owner"})
        self.other_headers={"Cf-Access-Jwt-Assertion":self.other_token}
        self.tenant_token=fixture.sign(payload={"sub":"other-tenant"})
        self.tenant_headers={"Cf-Access-Jwt-Assertion":self.tenant_token}
        self.identity=self.bridge.authenticate_headers(self.headers)
        self.other=self.bridge.authenticate_headers(self.other_headers)
        self.tenant=self.bridge.authenticate_headers(self.tenant_headers)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.store=FileStore(
            db_path=str(root/"files.db"),
            root=str(root/"files"),
            max_bytes=50*1024*1024,
            max_total_bytes=120*1024*1024,
        )
        self.file_source={
            "download_url":"https://files.example.test/original?sig=SECRET_QUERY_TOKEN",
            "file_id":"native-chatgpt-input-1",
            "file_name":"original.zip",
            "mime_type":"application/zip",
        }
        self.seen=[]
        def resolver(identity,native_id):
            self.seen.append(("native",identity.caller.principal_id,native_id))
            if native_id!=self.file_source["file_id"]:
                return None
            return dict(self.file_source)
        self.resolver=resolver
        self.approvals=[]
        def approve(identity,fid,digest):
            self.approvals.append(
                (identity.caller.principal_id,fid,digest),
            )
            return True
        self.approve=approve
        self.router=self.new_router()

    def new_router(self, *, resolver=None, approve=None, enabled=True):
        return CoreMcpFileStoreV10(
            bridge=self.bridge,store=self.store,
            resolve_native_attachment=self.resolver if resolver is None else resolver,
            deletion_authorized_by_host=self.approve if approve is None else approve,
            explicit_development_opt_in=enabled,
        )

    def call(self,action,*,headers=None,**arguments):
        return self.router.invoke(
            headers=self.headers if headers is None else headers,
            arguments={"action":action,**arguments},
        )

    def save(self,*,data=b"payload",owner=None,tenant=None,filename="existing.bin"):
        return self.store.save_bytes(
            owner_id=owner or self.identity.caller.principal_id,
            project_id=tenant or self.identity.caller.tenant_id,
            filename=filename,data=data,
        )

    def test_explicit_opt_in_and_core_owned_compact_catalog(self):
        with self.assertRaises(TypeError):
            self.new_router(enabled=False)
        with self.assertRaises(TypeError):
            CoreMcpFileStoreV10(
                bridge=self.bridge,store=self.store,
                resolve_native_attachment=None,
                explicit_development_opt_in=True,
            )
        definition=self.router.tool_definition()
        self.assertEqual(definition["name"],CORE_FILE_TOOL_NAME)
        self.assertLess(len(str(definition)),2500)
        self.assertEqual(definition["inputSchema"]["additionalProperties"],False)
        self.assertNotIn("download_url",str(definition))
        self.assertNotIn("owner_id",str(definition))
        self.assertNotIn("project_id",str(definition))
        self.assertNotIn("session_id",str(definition))
        self.assertNotIn("token",str(definition))
        self.assertEqual(self.call("list")["files"],[])

    def test_real_signed_access_authenticated_owner_and_tenant_are_inseparable(self):
        own=self.save(data=b"my-file")
        other=self.save(
            data=b"other-file",owner=self.other.caller.principal_id,
            filename="other.bin",
        )
        external=self.save(
            data=b"tenant-b-file",owner=self.tenant.caller.principal_id,
            tenant="tenant-b",filename="external.bin",
        )
        own_ids={r["id"] for r in self.call("list")["files"]}
        self.assertEqual(own_ids,{own["id"]})
        self.assertEqual(
            {r["id"] for r in self.call("list",headers=self.other_headers)["files"]},
            {other["id"]},
        )
        self.assertEqual(
            {r["id"] for r in self.call("list",headers=self.tenant_headers)["files"]},
            {external["id"]},
        )
        self.assertEqual(self.call("inspect",file_id=own["id"])["file"]["sha256"],
                         own["sha256"])
        for forbidden in (other["id"],external["id"]):
            with self.subTest(forbidden=forbidden),self.assertRaises(
                CoreMcpFileDispatchDenied
            ):
                self.call("inspect",file_id=forbidden)
            with self.subTest(forbidden=forbidden),self.assertRaises(
                CoreMcpFileDispatchDenied
            ):
                self.call(
                    "delete",file_id=forbidden,expected_sha256=own["sha256"],
                    confirm=True,
                )
        self.assertEqual(self.store.status()["files"],3)
        self.assertEqual(self.approvals,[])

    def test_missing_forged_and_expired_access_assertions_never_query_files(self):
        saved=self.save()
        for headers in (
            {}, {"CF-Access-Authenticated-User-Email":"who@example.test"},
            {"Cf-Access-Jwt-Assertion":"garbage"},
            {"Cf-Access-Jwt-Assertion":self.token+"broken"},
            {"Cf-Access-Jwt-Assertion":self.token,
             "cf-access-jwt-assertion":self.token},
        ):
            with self.subTest(headers=list(headers)),self.assertRaises(
                CoreMcpFileDispatchDenied
            ):
                self.router.invoke(
                    headers=headers,arguments={"action":"inspect","file_id":saved["id"]},
                )
        self.assertEqual(self.seen,[])

    def test_native_import_saves_original_bytes_under_authenticated_scope(self):
        archive=BytesIO()
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_STORED) as z:
            z.writestr("payload/32-mib.bin",b"1234567890ABCDEF"*(32*1024*1024//16))
        original=archive.getvalue()
        self.assertGreater(len(original),32*1024*1024)
        def original_mcp_native_transport(**kwargs):
            def response(request):
                self.assertEqual(request.method,"GET")
                self.assertEqual(str(request.url),self.file_source["download_url"])
                return httpx.Response(
                    200,
                    headers={"Content-Type":"application/zip",
                             "Content-Length":str(len(original))},
                    stream=httpx.ByteStream(original),
                )
            with httpx.Client(
                transport=httpx.MockTransport(response),
                follow_redirects=False,trust_env=False,
            ) as client:
                return stream_import(**kwargs,client=client)
        with patch(
            "postmaster.remote_file._resolved_addresses",
            return_value={ipaddress.ip_address("93.184.216.34")},
        ),patch(
            "postmaster.core_mcp_file_dispatch_v10.import_openai_file_v10",
            side_effect=original_mcp_native_transport,
        ) as importer:
            result=self.call(
                "import_attached",native_file_id=self.file_source["file_id"],
                description="source data",
            )
        importer.assert_called_once()
        info=result["file"]
        self.assertEqual(info["size_bytes"],len(original))
        self.assertEqual(info["sha256"],hashlib.sha256(original).hexdigest())
        self.assertEqual(info["owner_id"],self.identity.caller.principal_id)
        self.assertEqual(info["project_id"],"tenant-a")
        self.assertEqual(result["source_file_id"],self.file_source["file_id"])
        self.assertEqual(self.store.raw_bytes(info["id"])[1],original)
        self.assertEqual(self.call("inspect",file_id=info["id"])["file"]["sha256"],
                         info["sha256"])
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        self.assertEqual(
            self.seen,[("native",self.identity.caller.principal_id,
                        self.file_source["file_id"])],
        )

    def test_agent_cannot_supply_url_owner_project_or_session_overrides(self):
        for args in (
            {"action":"import_attached","native_file_id":"native-chatgpt-input-1",
             "download_url":"https://localhost/admin"},
            {"action":"import_attached","native_file_id":"native-chatgpt-input-1",
             "owner_id":self.other.caller.principal_id},
            {"action":"import_attached","native_file_id":"native-chatgpt-input-1",
             "project_id":"tenant-b"},
            {"action":"list","session_id":self.identity.host_session_id},
            {"action":"list","limit":True},
            {"action":"list","limit":500},
            {"action":"list","offset":-1},
            {"action":"list","tag":"x"*100},
            {"action":"list","limit":1,"garbage":b"abc"},
            {"action":"inspect","file_id":"../private"},
            {"action":"delete","file_id":"INVALID","confirm":"true",
             "expected_sha256":"a"*64},
            {"action":"import_attached","native_file_id":"a"*513},
            {"action":"import_attached","native_file_id":"native-chatgpt-input-1",
             "filename":"../escape.bin"},
        ):
            with self.subTest(args=args),self.assertRaises(
                (CoreMcpFileDispatchDenied,FileStoreError),
            ):
                self.router.invoke(headers=self.headers,arguments=args)
        self.assertEqual(self.store.status()["files"],0)
        self.assertEqual(self.seen,[])

    def test_untrusted_or_missing_host_attachment_fails_before_network(self):
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.call("import_attached",native_file_id="fake-native-id")
        forged=self.new_router(resolver=lambda ctx,fid:{
            "download_url":"https://files.example.test/forged",
            "file_id":"different-id",
        })
        with self.assertRaises(CoreMcpFileDispatchDenied):
            forged.invoke(headers=self.headers,arguments={
                "action":"import_attached","native_file_id":"native-chatgpt-input-1",
            })
        self.assertEqual(self.store.status()["files"],0)

    def test_revocation_after_file_transfer_drops_every_tentative_row(self):
        def revoked_during_transfer(**kwargs):
            source=kwargs["source"]
            self.assertEqual(source["file_id"],self.file_source["file_id"])
            # This occurs after host has resolved and authenticated the
            # original native file, before post-stream FileStore commit.
            self.fixture.authority.revoke_session_by_host(
                self.identity.host_session_id,
                authorized_actor="alice",user_confirmed=True,
            )
            return stream_import(**kwargs,client=httpx.Client(
                transport=httpx.MockTransport(
                    lambda _:httpx.Response(
                        200,stream=httpx.ByteStream(b"must-not-publish"),
                    ),
                ),trust_env=False,
            ))
        with patch(
            "postmaster.remote_file._resolved_addresses",
            return_value={ipaddress.ip_address("93.184.216.34")},
        ),patch(
            "postmaster.core_mcp_file_dispatch_v10.import_openai_file_v10",
            side_effect=revoked_during_transfer,
        ):
            with self.assertRaises(CoreMcpFileDispatchDenied):
                self.call("import_attached",
                          native_file_id=self.file_source["file_id"])
        self.assertEqual(self.store.status()["files"],0)
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        self.assertEqual(list(self.store.incoming_root.iterdir()),[])

    def test_delete_requires_separate_host_approval_and_exact_sha(self):
        shared1=self.save(data=b"same-blob")
        shared2=self.save(data=b"same-blob",filename="shared-again.bin")
        self.assertEqual(shared1["sha256"],shared2["sha256"])
        self.assertEqual(self.store.status()["unique_blobs"],1)
        disallowed=self.new_router(
            approve=lambda *args:False,
        )
        with self.assertRaises(CoreMcpFileDispatchDenied):
            disallowed.invoke(headers=self.headers,arguments={
                "action":"delete","file_id":shared1["id"],
                "expected_sha256":shared1["sha256"],"confirm":True,
            })
        self.assertEqual(self.store.status()["files"],2)
        with self.assertRaises(CoreMcpFileDispatchDenied):
            self.call("delete",file_id=shared1["id"],confirm=True,
                      expected_sha256="b"*64)
        self.assertEqual(self.approvals,[])
        result=self.call(
            "delete",file_id=shared1["id"],
            expected_sha256=shared1["sha256"],confirm=True,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(self.approvals,[(
            self.identity.caller.principal_id,shared1["id"],shared1["sha256"],
        )])
        self.assertEqual(self.store.status()["files"],1)
        self.assertEqual(self.store.raw_bytes(shared2["id"])[1],b"same-blob")
        no_policy=CoreMcpFileStoreV10(
            bridge=self.bridge,store=self.store,
            resolve_native_attachment=self.resolver,
            explicit_development_opt_in=True,
        )
        with self.assertRaises(CoreMcpFileDispatchDenied):
            no_policy.invoke(headers=self.headers,arguments={
                "action":"delete","file_id":shared2["id"],
                "expected_sha256":shared2["sha256"],"confirm":True,
            })
        self.assertEqual(self.store.status()["files"],1)
        last=self.call("delete",file_id=shared2["id"],
                       expected_sha256=shared2["sha256"],confirm=True)
        self.assertTrue(last["blob_deleted"])
        self.assertEqual(self.store.status()["files"],0)

    def test_deleted_digest_concurrent_replace_is_fenced_in_store(self):
        record=self.save(data=b"v1")
        old=record["sha256"]
        replacement=self.store.update_metadata(
            record["id"],filename="renamed.bin",
        )
        self.assertEqual(replacement["sha256"],old)
        with self.assertRaises(FileStoreError):
            self.store.delete(record["id"],expected_sha256="f"*64)
        self.assertEqual(self.store.status()["files"],1)
        self.store.delete(record["id"],expected_sha256=old)
        self.assertEqual(self.store.status()["files"],0)

    def test_actual_mcp_sdk_registers_one_stable_v10_core_file_tool(self):
        # This is the real installed mcp>=2,<3 SDK object, NOT a stub
        # pretending add_tool works. No transport/listener is started.
        from mcp.server import MCPServer
        real=MCPServer(
            "Postmaster v10 isolated first-party File Store integration",
        )
        attach_core_file_tool_to_mcp_v10(
            real,router=self.router,
            original_request_headers_by_host=lambda:self.headers,
        )
        registrations=real._tool_manager.list_tools()
        names=[tool.name for tool in registrations]
        self.assertEqual(names,[CORE_FILE_TOOL_NAME])
        declared=registrations[0].parameters
        self.assertIn("action",declared["properties"])
        self.assertIn("native_file_id",declared["properties"])
        self.assertNotIn("download_url",declared["properties"])
        self.assertNotIn("owner_id",declared["properties"])
        self.assertNotIn("project_id",declared["properties"])
        self.assertNotIn("session_id",declared["properties"])

    def test_real_mcp_tool_registration_obtains_current_signed_headers_per_call(self):
        class FakeFastMCP:
            def __init__(self):
                self.tools={}
            def add_tool(self,func,*,name):
                if name in self.tools:
                    raise ValueError("duplicate Core tool")
                self.tools[name]=func
        mcp=FakeFastMCP()
        current={"headers":self.headers}
        audited=[]
        def headers_from_original_mcp_request():
            audited.append(current["headers"])
            return current["headers"]
        attach_core_file_tool_to_mcp_v10(
            mcp,router=self.router,
            original_request_headers_by_host=headers_from_original_mcp_request,
        )
        self.assertEqual(list(mcp.tools),[CORE_FILE_TOOL_NAME])
        original=self.save(data=b"my-file")
        foreign=self.save(
            data=b"other-file",owner=self.other.caller.principal_id,
            filename="other.bin",
        )
        tool=mcp.tools[CORE_FILE_TOOL_NAME]
        my_list=tool(action="list",limit=10)
        self.assertEqual(
            [x["id"] for x in my_list["files"]],[original["id"]],
        )
        current["headers"]=self.other_headers
        other_list=tool(action="list",limit=10)
        self.assertEqual(
            [x["id"] for x in other_list["files"]],[foreign["id"]],
        )
        with self.assertRaises(CoreMcpFileDispatchDenied):
            tool(action="inspect",file_id=original["id"])
        self.assertEqual(
            audited,[self.headers,self.other_headers,self.other_headers],
        )
        with self.assertRaises(TypeError):
            tool(action="list",owner_id=self.identity.caller.principal_id)
        with self.assertRaises(TypeError):
            tool(action="import_attached",download_url="https://evil.test/")
        with self.assertRaises(TypeError):
            attach_core_file_tool_to_mcp_v10(
                None,router=self.router,
                original_request_headers_by_host=headers_from_original_mcp_request,
            )

    def test_racing_delete_cannot_remove_a_replaced_file_id(self):
        original=self.save(data=b"original-before-host-approval")
        fid=original["id"]
        replacement=b"replacement-after-host-approval"
        changed=[]
        def host_changes_file_between_preflight_and_delete(identity,file_id,digest):
            self.assertEqual(digest,original["sha256"])
            self.store.delete(file_id)
            self.store.save_bytes(
                owner_id=identity.caller.principal_id,
                project_id=identity.caller.tenant_id,
                filename="replacement.bin",data=replacement,
                file_id=file_id,
            )
            changed.append(True)
            return True
        router=self.new_router(approve=host_changes_file_between_preflight_and_delete)
        with self.assertRaisesRegex(FileStoreError,"digest changed"):
            router.invoke(headers=self.headers,arguments={
                "action":"delete","file_id":fid,
                "expected_sha256":original["sha256"],"confirm":True,
            })
        self.assertEqual(changed,[True])
        self.assertEqual(self.store.raw_bytes(fid)[1],replacement)
        self.assertEqual(self.store.status()["files"],1)

    def test_revocation_during_separate_host_delete_approval_blocks_commit(self):
        saved=self.save(data=b"never-delete-on-revoked-original-session")
        def revoke_during_host_approval(identity,file_id,digest):
            self.fixture.authority.revoke_session_by_host(
                identity.host_session_id,
                authorized_actor="alice",user_confirmed=True,
            )
            return True
        router=self.new_router(approve=revoke_during_host_approval)
        with self.assertRaises(CoreMcpFileDispatchDenied):
            router.invoke(headers=self.headers,arguments={
                "action":"delete","file_id":saved["id"],
                "expected_sha256":saved["sha256"],"confirm":True,
            })
        self.assertEqual(self.store.status()["files"],1)
        self.assertEqual(self.store.raw_bytes(saved["id"])[1],
                         b"never-delete-on-revoked-original-session")

    def test_original_core_session_revocation_denies_all_followup_actions(self):
        saved=self.save()
        self.fixture.authority.revoke_session_by_host(
            self.identity.host_session_id,
            authorized_actor="alice",user_confirmed=True,
        )
        for args in (
            {"action":"list"},
            {"action":"inspect","file_id":saved["id"]},
            {"action":"delete","file_id":saved["id"],
             "expected_sha256":saved["sha256"],"confirm":True},
            {"action":"import_attached","native_file_id":self.file_source["file_id"]},
        ):
            with self.subTest(args=args),self.assertRaises(
                CoreMcpFileDispatchDenied
            ):
                self.router.invoke(headers=self.headers,arguments=args)
        self.assertEqual(self.store.status()["files"],1)
        self.assertEqual(self.approvals,[])


if __name__=="__main__":
    unittest.main()

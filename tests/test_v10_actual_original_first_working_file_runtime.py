"""The first ACTUAL v9→v10 signed private writable first-party FileStore.

Eight original source-inode-pinned SQLite DB copies and original physical
StoredFile blobs are independently verified BEFORE a first-party constructor
is allowed to write exclusively to private v10 DATA. Original v9 DATA+CODE,
independent rollback and original SMTP WAL are NEVER mutated. Real MCP SDK,
Cloudflare RS256 JWT, owner/project ACL and signed WebUI factory exercised.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import unittest

import httpx

from postmaster.system_settings_v10 import SystemSettingsV10
from test_v10_actual_original_file_blobs_private_derivative import (
    RealOriginalStoredFilePrivateDerivativeTests,
)
from test_v10_core_mcp_asgi_real_sdk import (
    RealSDKCoreFileASGIAssemblyTests,HOST,ORIGIN,
)
from v10_original_first_working_file_runtime import (
    OriginalV10WorkingFileRuntimeDenied,
    open_first_working_original_v10_file_service,
)
from v10_original_file_blobs_private_derivative import (
    OriginalV10FileBlobDerivativeDenied,
    verify_private_original_file_blobs,
)


class RealOriginalFirstWorkingFileRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory signed nonroot networkless first writable Core")
        original=RealOriginalStoredFilePrivateDerivativeTests(
            "test_real_original_storedfile_blob_bytes_independently_copied"
        )
        original.setUp()
        self.addCleanup(original.doCleanups)
        original.derive()
        self.original=original
        self.settings=SystemSettingsV10(
            db_path=str(original.stage.signed.base.workspace/"private-v10-working-settings.db"),
            environment={
                "FILE_STORE_MAX_BYTES":"16777216",
                "FILE_STORE_MAX_TOTAL_BYTES":"536870912",
                "FILE_STORE_MAX_FILES":"100000",
            },
        )
        self.old_proof=original.file_store.prove_migrated_original_source()
        self.runtime=self.open_runtime()
        self.addCleanup(self.runtime.close)
        self.initial=self.runtime.host_status()
        self.assertTrue(self.initial[
            "original_first_party_file_store_writable_on_private_copy"
        ])
        self.assertEqual(self.initial["original_first_party_file_store_readback_rows"],
                         self.old_proof["actual_original_migrated_file_store_rows"])

    def open_runtime(self,**changes):
        args={
            "source":self.original.file_store,
            "blob_derivative_parameters":self.original.inputs(),
            "settings":self.settings,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return open_first_working_original_v10_file_service(**args)

    def untouched(self):
        self.assertEqual(
            self.old_proof,
            self.original.file_store.prove_migrated_original_source(),
        )
        self.original.stage.unchanged()

    def test_actual_first_party_file_CRUD_only_on_migrated_writable_copy(self):
        store=self.runtime.store
        row=store.save_bytes(
            owner_id="v10-owner-A",project_id="v10-group-A",
            filename="v10-new-private-content.txt",
            data=b"first real writable source-migrated Core file content",
            media_type="text/plain",
        )
        self.assertEqual(store.get_info(row["id"])["sha256"],row["sha256"])
        self.assertEqual(base64.b64decode(
            store.read_base64(row["id"])["content_base64"]
        ),b"first real writable source-migrated Core file content")
        self.assertIn(row["id"],[x["id"] for x in store.list_files(
            owner_id="v10-owner-A",project_id="v10-group-A",
        )])
        updated=store.update_metadata(
            row["id"],description="first authorized private copy update",
            tags=["version-10"],
        )
        self.assertEqual(updated["description"],"first authorized private copy update")
        self.assertIn("version-10",updated["tags"])
        self.assertEqual(store.status()["files"],
                         self.initial["original_first_party_file_store_readback_rows"]+1)
        deleted=store.delete(row["id"],expected_sha256=row["sha256"])
        self.assertEqual(deleted["deleted"],row["id"])
        self.untouched()
        self.assertFalse(self.runtime.host_status()["production_ready"])

    def test_all_original_storedfile_ids_metadata_and_blob_bytes_remain_readable(self):
        with self.original.file_store._conn(read_only=True) as db:
            historical=db.execute(
                "SELECT id,owner_id,project_id,sha256,size_bytes FROM stored_files ORDER BY id"
            ).fetchall()
        self.assertGreaterEqual(len(historical),1)
        for row in historical:
            a=self.original.file_store.get_info(row["id"])
            b=self.runtime.store.get_info(row["id"])
            self.assertEqual(a,b)
            self.assertEqual(
                self.runtime.store.raw_bytes(row["id"])[1],
                self.original.file_store.raw_bytes(row["id"])[1],
            )
            self.assertEqual(b["owner_id"],row["owner_id"])
            self.assertEqual(b["project_id"],row["project_id"])
        self.untouched()

    def test_first_writable_commit_revokes_old_readonly_clone_signature_not_original(self):
        self.runtime.store.save_text(
            owner_id="v10-owner-A",project_id="v10-group-A",
            filename="new-in-migrated-v10.txt",
            content="v10 private DATA only",
        )
        # Original manifest sealed the INITIAL physical state; it MUST
        # NOT be incorrectly reused as a signed post-write generation.
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            verify_private_original_file_blobs(**self.original.inputs())
        self.untouched()

    def test_same_process_second_writable_candidate_denied_by_kernel_owner_lock(self):
        # The second bootstrap re-verifies HMAC proof first (unchanged),
        # but must refuse to acquire the existing exclusive private
        # kernel locks, never allowing two concurrent writer owners.
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.open_runtime()
        self.assertTrue(
            self.runtime.host_status()["original_first_party_file_store_writable_on_private_copy"]
        )
        self.untouched()

    def test_closed_owner_lease_refuses_future_first_party_writes_and_readback(self):
        self.runtime.close()
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.runtime.store.save_text(
                owner_id="v10-owner-A",
                filename="should-never-be-staged.txt",
                content="forbidden",
            )
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.runtime.store.list_files(limit=5)
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.runtime.host_status()
        self.untouched()

    def test_original_migrated_signed_owner_mcp_sdk_and_webui_read_new_write(self):
        sdk=RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields"
        )
        sdk.setUp()
        self.addCleanup(sdk.doCleanups)
        gateway=sdk.fixture.new_gateway(
            settings=self.settings,file_store_status=self.runtime.store.status,
            file_upload=self.runtime.store,
        )
        app=self.runtime.assemble_signed_files_core_app(
            signed_gateway=gateway,access_bridge=sdk.fixture.bridge,
            public_host=HOST,explicit_development_opt_in=True,
        )
        row=self.runtime.store.save_bytes(
            owner_id=sdk.fixture.admin_principal,
            project_id="tenant-a",
            filename="source-migrated-v10-owner-signed.txt",
            data=b"real authenticated first-party v10 private copy",
        )
        other_token=sdk.fixture.sign(subject="unrelated-v10-owner")
        # The production Access bridge creates a host-revocable session
        # before the other JWT may obtain an authenticated SDK response.
        # A detached synthetic token alone is correctly refused (403).
        sdk.fixture.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":other_token,
        })
        async def run():
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    headers={
                        "Cf-Access-Jwt-Assertion":sdk.fixture.token,
                        "Mcp-Protocol-Version":"2025-11-25",
                        "Accept":"application/json, text/event-stream",
                    }
                    rpc={"jsonrpc":"2.0","id":97,"method":"tools/call",
                         "params":{"name":"v10_core_files",
                                   "arguments":{"action":"list"}}}
                    mine=await client.post("/mcp",json=rpc,headers=headers)
                    self.assertEqual(mine.status_code,200,mine.text[:250])
                    self.assertIn(row["id"],mine.text)
                    self.assertIn("source-migrated-v10-owner-signed.txt",mine.text)
                    foreign=await client.post("/mcp",json=rpc,headers={
                        **headers,"Cf-Access-Jwt-Assertion":other_token,
                    })
                    self.assertEqual(foreign.status_code,200,foreign.text[:250])
                    self.assertNotIn(row["id"],foreign.text)
                    bad=await client.post("/mcp",json=rpc,headers={
                        "Mcp-Protocol-Version":"2025-11-25",
                        "Accept":"application/json, text/event-stream",
                    })
                    self.assertEqual(bad.status_code,403)
                    own=await client.get("/admin/v10/files",headers=headers)
                    self.assertEqual(own.status_code,200,own.text[:250])
                    self.assertIn("source-migrated-v10-owner-signed.txt",own.text)
                    no=await client.get("/admin/v10/files",headers={
                        **headers,"Cf-Access-Jwt-Assertion":other_token,
                    })
                    self.assertNotIn(row["id"],no.text)
        asyncio.run(run())
        self.untouched()

    def test_wrong_setting_path_or_optin_cannot_get_writable_original_store(self):
        self.settings.db_path=str(self.original.stage.mount._stage/"data"/"files.db")
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.open_runtime()
        self.settings.db_path=str(self.original.stage.signed.base.workspace/
                                  "private-v10-working-settings.db")
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.open_runtime(explicit_development_opt_in=False)
        self.untouched()


if __name__=="__main__":
    unittest.main()

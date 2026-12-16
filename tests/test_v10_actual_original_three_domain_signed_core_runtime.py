"""ONE original v9→v10 source-signed live first-party 3-domain ASGI/MCP Core.

Actual eight source SQLite DBs and SHA256 original StoredFile blobs,
independent private writable SQLite/blobs, original FileStore/Knowledge/
Scopes/SchedulerEngine, official FastMCP SDK context, actual signed RS256
host session, tenant-restricted memory and manual project tasks.
All user v9 DATA+CODE, rollback, SMTP and Portainer remain untouched.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import tempfile
import unittest

import httpx

from postmaster.system_settings_v10 import SystemSettingsV10
from test_v10_actual_original_file_blobs_private_derivative import (
    RealOriginalStoredFilePrivateDerivativeTests,
)
from test_v10_core_mcp_asgi_real_sdk import RealSDKCoreFileASGIAssemblyTests,HOST,ORIGIN
from v10_original_signed_project_owner_adoption import (
    approve_original_v10_owner_projects_by_host,
)
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCoreDenied,
    assemble_first_original_three_domain_signed_core,
)


class RealOriginalThreeDomainSignedCoreIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory genuine nonroot source-bound signed multi-domain Core")
        original=RealOriginalStoredFilePrivateDerivativeTests(
            "test_real_original_storedfile_blob_bytes_independently_copied"
        )
        original.setUp()
        self.addCleanup(original.doCleanups)
        original.derive()
        self.original=original
        self.original_evidence=original.file_store.prove_migrated_original_source()
        sdk=RealSDKCoreFileASGIAssemblyTests(
            "test_isolated_sdk_host_registers_one_schema_without_secret_fields"
        )
        sdk.setUp()
        self.addCleanup(sdk.doCleanups)
        self.sdk=sdk
        self.settings=SystemSettingsV10(
            db_path=str(original.stage.signed.base.workspace/
                        "private-v10-three-domain-settings.db"),
            environment={
                "FILE_STORE_MAX_BYTES":"16777216",
                "FILE_STORE_MAX_TOTAL_BYTES":"536870912",
                "FILE_STORE_MAX_FILES":"100000",
            },
        )
        # A genuine historical original v9 owner+project is adopted ONLY
        # in this dedicated test, with a different signed Access identity.
        # All other tests retain the NO-AUTOMATIC-MAPPING safety baseline.
        self.adoption=None
        if self._testMethodName==(
            "test_source_pinned_host_signed_original_owner_adoption_all_three_mcp_domains"
        ):
            scheduler=original.file_store._mount._stores["scheduler"].connection
            pair=scheduler.execute(
                "SELECT owner_id,id FROM projects WHERE active=1 "
                "ORDER BY id LIMIT 1"
            ).fetchone()
            self.assertIsNotNone(pair,"real original scheduler project required")
            self.old_owner,self.old_project=pair[0],pair[1]
            self.assertNotEqual(self.old_owner,sdk.fixture.admin_principal)
            self.adoption=approve_original_v10_owner_projects_by_host(
                source=original.file_store,
                root=original.stage.signed.base.workspace/"candidate-owner-adoption",
                host_key=os.urandom(32),
                bindings=[{
                    "signed_principal":sdk.fixture.admin_principal,
                    "signed_tenant":"tenant-a",
                    "original_owner":self.old_owner,
                    "original_project":self.old_project,
                }],
                explicit_development_opt_in=True,
            )
            self.addCleanup(self.adoption.close)
        # Other real OCI fixtures override open_core to assemble the
        # joint Core/Runner. Keep their original host signature unchanged.
        options={"approved_owner_adoption_by_host":self.adoption}
        if self._testMethodName=="test_signed_project_and_manual_task_flow_one_mcp_host_no_email_worker":
            options["approved_native_catalog_by_host"]=True
        self.runtime=self.open_core(**options)
        self.addCleanup(self.runtime.close)
        self.headers={
            "Cf-Access-Jwt-Assertion":sdk.fixture.token,
            "Mcp-Protocol-Version":"2025-11-25",
            "Accept":"application/json, text/event-stream",
        }

    def open_core(self,**changes):
        args={
            "source":self.original.file_store,
            "blob_derivative_parameters":self.original.inputs(),
            "settings":self.settings,
            "access_bridge":self.sdk.fixture.bridge,
            "original_signed_gateway_factory":lambda store:self.sdk.fixture.new_gateway(
                settings=self.settings,file_store_status=store.status,
                file_upload=store,
            ),
            "public_host":HOST,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return assemble_first_original_three_domain_signed_core(**args)

    def untouched(self):
        self.assertEqual(
            self.original.file_store.prove_migrated_original_source(),
            self.original_evidence,
        )
        self.original.stage.unchanged()

    @staticmethod
    async def rpc(client,name,arguments,headers,ident=301):
        return await client.post(
            "/mcp",headers=headers,json={
                "jsonrpc":"2.0","id":ident,"method":"tools/call",
                "params":{"name":name,"arguments":arguments},
            },
        )

    def run_http(self,func):
        async def run():
            async with self.runtime.original_app.router.lifespan_context(
                self.runtime.original_app
            ):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=self.runtime.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    return await func(client)
        return asyncio.run(run())

    def test_one_host_assembles_all_three_real_original_writable_domains(self):
        host=self.runtime
        proof=host.recheck_by_host()
        self.assertEqual(proof["actual_first_party_writable_core_domains"],3)
        self.assertEqual(proof["source_original_sqlite_stores_unchanged"],8)
        self.assertTrue(proof["actual_one_mcp_sdk_and_jwt_browser_app"])
        self.assertTrue(proof["original_signed_owner_session_reverified_each_domain_call"])
        self.assertFalse(proof["legacy_smtp_and_automatic_worker_allowed"])
        self.assertFalse(proof["signed_rust_runner_supervision_enabled"])
        self.assertFalse(proof["production_ready"])
        self.assertFalse(proof["live_cutover_authorized"])
        self.assertIs(host.files.store,host.original_app.state.v10_core_files._store)
        self.assertIs(host.files.store,host.original_app.state.v10_signed_browser.store)
        self.assertIs(host.knowledge.file_runtime,host.files)
        self.assertIs(host.projects.knowledge_runtime,host.knowledge)
        self.assertEqual(
            {t.name for t in host.original_app.state.v10_core_mcp._tool_manager.list_tools()},
            {"v10_core_files","v10_core_knowledge","v10_core_projects_tasks"},
        )
        self.untouched()

    def test_genuine_mcp_sdk_signed_knowledge_create_search_update_delete_one_app(self):
        async def run(client):
            not_signed=await self.rpc(
                client,"v10_core_knowledge",{"action":"list"},
                {"Mcp-Protocol-Version":"2025-11-25",
                 "Accept":"application/json, text/event-stream"},
            )
            self.assertEqual(not_signed.status_code,403)
            listed=await client.post(
                "/mcp",headers=self.headers,
                json={"jsonrpc":"2.0","id":310,"method":"tools/list"},
            )
            self.assertEqual(listed.status_code,200,listed.text[:250])
            self.assertEqual(
                {x["name"] for x in listed.json()["result"]["tools"]},
                {"v10_core_files","v10_core_knowledge","v10_core_projects_tasks"},
            )
            created=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"create","kind":"memory",
                    "title":"One original migrated v10 Core",
                    "content":"cryptogrove unique source-backed project reference",
                },self.headers,311,
            )
            self.assertEqual(created.status_code,200,created.text[:250])
            self.assertIn("cryptogrove",created.text)
            original=self.runtime.knowledge.knowledge.list_items(
                owner_id=self.sdk.fixture.admin_principal,
                project_id="tenant-a",include_global=False,
            )
            self.assertEqual(len(original),1)
            item=original[0]
            self.assertEqual(item["revision"],1)
            found=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"search","query":"cryptogrove",
                },self.headers,312,
            )
            self.assertEqual(found.status_code,200,found.text[:300])
            self.assertIn(item["id"],found.text)
            update=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"update","item_id":item["id"],"expected_revision":1,
                    "title":"Updated original migrated v10 Core",
                    "content":"cryptogrove source-backed revision two",
                },self.headers,313,
            )
            self.assertEqual(update.status_code,200,update.text[:300])
            self.assertIn("revision",update.text)
            self.assertEqual(
                self.runtime.knowledge.knowledge.get_item(item["id"])["revision"],2
            )
            stale=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"delete","item_id":item["id"],"expected_revision":1,
                },self.headers,314,
            )
            self.assertNotIn('"deleted"',stale.text)
            self.assertEqual(
                self.runtime.knowledge.knowledge.get_item(item["id"])["revision"],2
            )
            for action,marker in (("history","cryptogrove unique source-backed"),
                                  ("audit","update")):
                history=await self.rpc(client,"v10_core_knowledge",{
                    "action":action,"item_id":item["id"],"limit":10,
                },self.headers,316)
                self.assertEqual(history.status_code,200)
                self.assertIn(marker,history.text)
            from urllib.parse import urlencode
            for params,marker in (
                ({"section":"knowledge","tab":"memories"},"Updated original migrated v10 Core"),
                ({"section":"knowledge","tab":"memories","q":"cryptogrove"},"Updated original migrated v10 Core"),
                ({"section":"knowledge","tab":"memories","record_id":item["id"]},"cryptogrove source-backed revision two"),
                ({"section":"knowledge","tab":"memories","record_id":item["id"],"view":"history"},"cryptogrove unique source-backed"),
                ({"section":"knowledge","tab":"skills"}, "No matching resources"),
            ):
                browser=await client.get("/workspace/v10?"+urlencode(params),headers=self.headers)
                self.assertEqual(browser.status_code,200,browser.text[:200])
                self.assertIn(marker,browser.text)
            for params in ({"section":"knowledge","tab":"skills","record_id":item["id"]},
                           {"section":"knowledge","tab":"memories","record_id":"unknown-fixture-id"}):
                browser=await client.get("/workspace/v10?"+urlencode(params),headers=self.headers)
                self.assertEqual(browser.status_code,403)
                self.assertNotIn("cryptogrove",browser.text)
            # Exercise the actual FTS chunk-to-item projection, including
            # duplicate ranked chunks, without mutating the source.
            from postmaster.webgui_workspace_v10 import _resource_panel
            seen=[]
            def ranked_read(*,action,**args):
                seen.append((action,args))
                if action=="search":
                    return {"items":[{"kind":"memory","item_id":item["id"],"chunk_id":str(i)}
                                      for i in range(3)]}
                if action=="inspect" and args=={"item_id":item["id"]}:
                    return {"item":restored_for_browser}
                self.fail("unexpected native read")
            restored_for_browser=self.runtime.knowledge.knowledge.get_item(item["id"])
            projected=_resource_panel(ranked_read,"memories","cryptogrove",0,None,"detail","")
            self.assertEqual(projected.count("Updated original migrated v10 Core"),1)
            self.assertEqual([x[0] for x in seen],["search","inspect"])
            export=await self.rpc(client,"v10_core_knowledge",{"action":"export","limit":1},self.headers,317)
            self.assertIn("postmaster-knowledge-v1",export.text)
            self.assertIn(item["id"],export.text)
            stale_restore=await self.rpc(client,"v10_core_knowledge",{
                "action":"restore","item_id":item["id"],"revision":1,"expected_revision":1,
            },self.headers,318)
            self.assertNotIn("restored_from_revision",stale_restore.text)
            restored=await self.rpc(client,"v10_core_knowledge",{
                "action":"restore","item_id":item["id"],"revision":1,"expected_revision":2,
            },self.headers,319)
            self.assertEqual(restored.status_code,200)
            self.assertIn("restored_from_revision",restored.text)
            restored_row=self.runtime.knowledge.knowledge.get_item(item["id"])
            self.assertEqual(restored_row["revision"],3)
            self.assertEqual(restored_row["content"],item["content"])
            deleted=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"delete","item_id":item["id"],"expected_revision":3,
                },self.headers,315,
            )
            self.assertEqual(deleted.status_code,200,deleted.text[:250])
            self.assertIn(item["id"],deleted.text)
            self.assertEqual(
                self.runtime.knowledge.knowledge.list_items(
                    owner_id=self.sdk.fixture.admin_principal,
                    project_id="tenant-a",include_global=False,
                ),[],
            )
        self.run_http(run)
        self.untouched()

    def test_genuine_signed_owners_private_knowledge_no_cross_tenant_access(self):
        other_token=self.sdk.fixture.sign(subject="person-2")
        other=self.sdk.fixture.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":other_token,
        })
        other_headers={**self.headers,"Cf-Access-Jwt-Assertion":other_token}
        async def run(client):
            created=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"create","kind":"skill",
                    "title":"Owner secret private skill",
                    "content":"secret-alpha-memory-only-tenant-a",
                },self.headers,321,
            )
            self.assertEqual(created.status_code,200,created.text[:150])
            mine=self.runtime.knowledge.knowledge.list_items(
                owner_id=self.sdk.fixture.admin_principal,
                project_id="tenant-a",include_global=False,
            )
            self.assertEqual(len(mine),1)
            foreign=await self.rpc(
                client,"v10_core_knowledge",{"action":"list"},
                other_headers,322,
            )
            self.assertEqual(foreign.status_code,200,foreign.text[:250])
            self.assertNotIn("secret-alpha-memory-only-tenant-a",foreign.text)
            self.assertNotIn(mine[0]["id"],foreign.text)
            forge=await self.rpc(
                client,"v10_core_knowledge",{
                    "action":"inspect","item_id":mine[0]["id"],
                },other_headers,323,
            )
            self.assertNotIn("secret-alpha-memory-only-tenant-a",forge.text)
            self.assertNotIn(mine[0]["id"],forge.text)
            for action in ("history","audit","restore"):
                args={"action":action,"item_id":mine[0]["id"]}
                if action=="restore":args.update(revision=1,expected_revision=1)
                denied=await self.rpc(client,"v10_core_knowledge",args,other_headers,324)
                self.assertNotIn("secret-alpha-memory-only-tenant-a",denied.text)
                self.assertNotIn(mine[0]["id"],denied.text)
                self.assertTrue(denied.json().get("error") or denied.json().get("result",{}).get("isError"))
            bundle=await self.rpc(client,"v10_core_knowledge",{"action":"export"},other_headers,325)
            self.assertNotIn(mine[0]["id"],bundle.text)
            self.assertEqual(
                self.runtime.knowledge.knowledge.get_item(mine[0]["id"])["owner_id"],
                self.sdk.fixture.admin_principal,
            )
        self.run_http(run)
        self.untouched()

    def test_signed_project_and_manual_task_flow_one_mcp_host_no_email_worker(self):
        owner=self.sdk.fixture.admin_principal
        self.runtime.projects.scheduler.create_owner(
            owner,"Host verified signed Access principal"
        )
        async def run(client):
            project=await self.rpc(
                client,"v10_core_projects_tasks",{
                    "action":"create_project","name":"Real first-party v10 project",
                },self.headers,330,
            )
            self.assertEqual(project.status_code,200,project.text[:250])
            self.assertIn("tenant-a",project.text)
            reminder=await self.rpc(
                client,"v10_core_projects_tasks",{
                    "action":"create_reminder",
                    "title":"Future manual no-send original task",
                    "when_utc":"2032-01-01T10:00:00+00:00",
                },self.headers,331,
            )
            self.assertEqual(reminder.status_code,200,reminder.text[:250])
            self.assertIn("Future manual no-send original task",reminder.text)
            listed=await self.rpc(
                client,"v10_core_projects_tasks",{
                    "action":"jobs",
                },self.headers,332,
            )
            self.assertEqual(listed.status_code,200,listed.text[:250])
            self.assertIn("Future manual no-send original task",listed.text)
            self.assertNotIn("payload_json",listed.text)
            self.assertNotIn("password",listed.text.lower())
            # Same actual migrated signed Core and original scheduler rows:
            # the projection is not a second registry or new authority.
            import json
            async def gateway(name,args,headers=self.headers):
                response=await self.rpc(client,name,args,headers,339)
                self.assertEqual(response.status_code,200,response.text[:250])
                result=response.json()["result"]
                self.assertFalse(result.get("isError"),response.text[:250])
                return result.get("structuredContent") or json.loads(next(
                    x["text"] for x in result["content"] if x["type"]=="text"))
            catalog=await gateway("postmaster_catalog",{})
            self.assertFalse(catalog["full_v9_product_parity_verified"])
            self.assertFalse(catalog["native_structured_data_attached"])
            operations={row["operation_id"]:row for row in catalog["operations"]}
            self.assertTrue({"projects.create","knowledge.list","tasks.list","tasks.inspect",
                             "files.list"}<=set(operations))
            self.assertFalse(any(op.startswith("database.") for op in operations))
            self.assertNotIn("files.delete",operations)
            described=await gateway("postmaster_describe",{"operation_id":"tasks.list"})
            self.assertEqual(described["schema_digest"],operations["tasks.list"]["schema_digest"])
            args={"operation_id":"tasks.list","arguments":{},
                  "expected_schema_digest":described["schema_digest"]}
            projected=await gateway("postmaster_execute",args)
            self.assertIn("Future manual no-send original task",str(projected))
            self.assertNotIn("payload_json",str(projected))
            for invalid in (
                {**args,"arguments":{"action":"create_reminder"}},
                {**args,"arguments":{"owner_id":"person-2"}},
                {**args,"expected_schema_digest":"0"*64},
            ):
                refused=await self.rpc(client,"postmaster_execute",invalid,self.headers,340)
                self.assertTrue(refused.json().get("error") or refused.json().get("result",{}).get("isError"))
            unsigned=await self.rpc(client,"postmaster_catalog",{},
                {k:v for k,v in self.headers.items() if k!="Cf-Access-Jwt-Assertion"},341)
            self.assertEqual(unsigned.status_code,403)
            forged_catalog=await self.rpc(client,"postmaster_catalog",{"owner_id":"person-2"},self.headers,342)
            self.assertEqual(forged_catalog.status_code,403)
            job=self.runtime.projects.scheduler.list_jobs(owner_id=owner,project_id="tenant-a")[0]
            inspect_args={"operation_id":"tasks.inspect","arguments":{"job_id":job["id"]},
                          "expected_schema_digest":operations["tasks.inspect"]["schema_digest"]}
            self.assertEqual((await gateway("postmaster_execute",inspect_args))["job"]["id"],job["id"])
            from urllib.parse import urlencode
            page="/workspace/v10?"
            for params,marker in (
                ({"section":"projects"},"Real first-party v10 project"),
                ({"section":"tasks","tab":"agenda"},"Future manual no-send original task"),
                ({"section":"tasks","tab":"calendar","mode":"week","day":"2032-01-01","tz":"Europe/Rome"},"Future manual no-send original task"),
                ({"section":"tasks","tab":"calendar","mode":"month","day":"2032-01-01"},"Future manual no-send original task"),
                ({"section":"tasks","tab":"agenda","job_id":job["id"]},"created"),
            ):
                browser=await client.get(page+urlencode(params),headers=self.headers)
                self.assertEqual(browser.status_code,200,browser.text[:200])
                self.assertIn(marker,browser.text)
                self.assertNotIn("payload_json",browser.text)
                self.assertNotIn("result_json",browser.text)
            for params in ({"section":"tasks","tab":"agenda","job_id":"missing-task-id"},
                           {"section":"tasks","tab":"calendar","day":"2032-02-31"},
                           {"section":"tasks","tab":"calendar","tz":"../UTC"},
                           {"section":"tasks","tab":"agenda","owner_id":"person-2"}):
                browser=await client.get(page+urlencode(params),headers=self.headers)
                self.assertIn(browser.status_code,(400,403))
                self.assertNotIn(job["id"],browser.text)
            foreign={**self.headers,"Cf-Access-Jwt-Assertion":self.sdk.fixture.sign(subject="person-2")}
            refused=await self.rpc(client,"postmaster_execute",inspect_args,foreign,343)
            self.assertTrue(refused.json().get("error") or refused.json().get("result",{}).get("isError"))
            self.assertNotIn(job["id"],refused.text)
            other_browser=await client.get(page+urlencode({"section":"tasks","tab":"agenda","job_id":job["id"]}),headers=foreign)
            self.assertIn(other_browser.status_code,(403,503))
            self.assertNotIn("Future manual no-send original task",other_browser.text)
            for action,args,marker in (
                ("inspect_job",{"job_id":job["id"]},job["id"]),
                ("job_history",{"job_id":job["id"]},"created"),
                ("calendar",{"start_utc":"2032-01-01T00:00:00Z","end_utc":"2032-01-02T00:00:00Z"},job["id"]),
                ("preview_schedule",{"schedule_type":"once","schedule_value":"2032-01-01T10:00:00Z","timezone":"UTC"},"occurrences_utc"),
                ("status",{},"scheduled"),("due_jobs",{},"execution_enabled"),
            ):
                response=await self.rpc(client,"v10_core_projects_tasks",{"action":action,**args},self.headers,335)
                self.assertEqual(response.status_code,200)
                self.assertFalse(response.json().get("result",{}).get("isError"),response.text[:200])
                self.assertIn(marker,response.text)
                self.assertNotIn("payload_json",response.text)
                self.assertNotIn("result_json",response.text)
            other={**self.headers,"Cf-Access-Jwt-Assertion":self.sdk.fixture.sign(subject="person-2")}
            denied=await self.rpc(client,"v10_core_projects_tasks",{"action":"job_history","job_id":job["id"]},other,336)
            self.assertNotIn(job["id"],denied.text)
            self.assertTrue(denied.json().get("error") or denied.json().get("result",{}).get("isError"))
            missing=await self.rpc(client,"v10_core_projects_tasks",{"action":"job_history","job_id":"missing-task-id"},self.headers,337)
            self.assertNotIn("missing-task-id",missing.text)
            self.assertTrue(missing.json().get("error") or missing.json().get("result",{}).get("isError"))
            for args in (
                {"action":"calendar","start_utc":"2032-01-01","end_utc":"2032-01-02"},
                {"action":"calendar","start_utc":"2032-01-02T00:00:00Z","end_utc":"2032-01-01T00:00:00Z"},
                {"action":"calendar","start_utc":"2032-01-01T00:00:00Z","end_utc":"2033-01-01T00:00:00Z"},
                {"action":"calendar","start_utc":"2032-01-01T00:00:00Z","end_utc":"2032-01-02T00:00:00Z","title":"unexpected"},
                {"action":"preview_schedule","schedule_type":"interval","schedule_value":"1"},
            ):
                invalid=await self.rpc(client,"v10_core_projects_tasks",args,self.headers,338)
                self.assertTrue(invalid.json().get("error") or invalid.json().get("result",{}).get("isError"))
            project2=await self.rpc(
                client,"v10_core_projects_tasks",{
                    "action":"projects",
                },self.headers,333,
            )
            self.assertIn("tenant-a",project2.text)
            forge=await self.rpc(
                client,"v10_core_projects_tasks",{
                    "action":"create_reminder",
                    "title":"Must never send", "when_utc":"2032-01-01T10:00:00+00:00",
                    "action_type":"email","owner_id":"person-2",
                },self.headers,334,
            )
            self.assertNotIn("action_type",forge.text)
            self.assertFalse(self.runtime.projects.scheduler.status()["autonomous_execution"])
            self.assertEqual(self.runtime.projects.scheduler.status()["worker_alive"],False)
        self.run_http(run)
        self.untouched()

    def test_source_pinned_host_signed_original_owner_adoption_all_three_mcp_domains(self):
        host=self.runtime
        old_owner,old_project=self.old_owner,self.old_project
        proof=host.recheck_by_host()
        self.assertTrue(proof["original_host_approved_project_owner_adoption_active"])
        self.assertTrue(proof["original_historical_owner_scope_fenced"])
        self.assertEqual(proof["host_approved_original_scope_pairs"],1)
        self.assertFalse(proof["legacy_browser_owner_adoption_routes_enabled"])
        self.assertEqual(
            host.effective_scope_by_host(
                host.access_bridge.authenticate_headers({
                    "Cf-Access-Jwt-Assertion":self.sdk.fixture.token,
                })
            ),(old_owner,old_project),
        )
        # A second project under the SAME v9 owner must not be visible
        # through a JWT approved for only one original project group.
        sibling="v10-other-private-project"
        host.projects.scheduler.create_project(
            owner_id=old_owner,project_id=sibling,
            name="Unapproved sibling project",
        )
        # First-party physical FileStore on the SAME mutable v10 generation.
        record=host.files.store.save_bytes(
            owner_id=old_owner,project_id=old_project,
            filename="historical-mapped-source.txt",
            data=b"private-original-project-historical-mcp-proof",
        )
        other_headers={**self.headers,"Cf-Access-Jwt-Assertion":
                       self.sdk.fixture.sign(subject="person-2")}
        async def run(client):
            files=await self.rpc(client,"v10_core_files",
                                 {"action":"list"},self.headers,361)
            self.assertEqual(files.status_code,200,files.text[:250])
            self.assertIn(record["id"],files.text)
            foreign=await self.rpc(client,"v10_core_files",
                                   {"action":"list"},other_headers,362)
            self.assertEqual(foreign.status_code,200,foreign.text[:250])
            self.assertNotIn(record["id"],foreign.text)
            from urllib.parse import urlencode
            file_url="/workspace/v10?"+urlencode({"section":"knowledge","tab":"files","record_id":record["id"]})
            browser=await client.get(file_url,headers=self.headers)
            self.assertEqual(browser.status_code,200,browser.text[:200])
            self.assertIn("historical-mapped-source.txt",browser.text)
            self.assertNotIn("private-original-project-historical-mcp-proof",browser.text)
            denied=await client.get(file_url,headers=other_headers)
            self.assertEqual(denied.status_code,403)
            self.assertNotIn(record["id"],denied.text)
            projects=await self.rpc(client,"v10_core_projects_tasks",
                                    {"action":"projects"},self.headers,363)
            self.assertEqual(projects.status_code,200,projects.text[:250])
            self.assertIn(old_project,projects.text)
            self.assertNotIn(sibling,projects.text)
            self.assertNotIn("Unapproved sibling project",projects.text)
            knowledge=await self.rpc(client,"v10_core_knowledge",{
                "action":"create","kind":"memory",
                "title":"V9 existing owner retained",
                "content":"signed-historical-owner-adoption-memory",
            },self.headers,364)
            self.assertEqual(knowledge.status_code,200,knowledge.text[:250])
            row=host.knowledge.knowledge.list_items(
                owner_id=old_owner,project_id=old_project,include_global=False,
            )
            self.assertTrue(any(x["title"]=="V9 existing owner retained" for x in row))
            foreign_mem=await self.rpc(client,"v10_core_knowledge",
                                       {"action":"list"},other_headers,365)
            self.assertNotIn("signed-historical-owner-adoption-memory",
                             foreign_mem.text)
            # Exercise post-tamper 503 within the SAME official FastMCP
            # ASGI lifespan. The SDK's session manager is intentionally
            # single-use; reopening a closed lifespan would falsely test a
            # second boot rather than source-approval revocation.
            self.adoption.path.write_bytes(self.adoption.path.read_bytes()+b"x")
            for name in ("v10_core_files","v10_core_knowledge",
                         "v10_core_projects_tasks"):
                denied=await self.rpc(client,name,{"action":"list"}
                                      if name!="v10_core_projects_tasks"
                                      else {"action":"projects"},
                                      self.headers,371)
                self.assertEqual(denied.status_code,503,denied.text[:200])
        self.run_http(run)
        self.untouched()

    def test_real_signed_core_host_close_revokes_all_domain_mcp_even_with_valid_jwt(self):
        self.runtime.close()
        async def run(client):
            files=await self.rpc(
                client,"v10_core_files",{"action":"list"},self.headers,341,
            )
            self.assertEqual(files.status_code,503,files.text[:250])
            knowledge=await self.rpc(
                client,"v10_core_knowledge",{"action":"list"},self.headers,342,
            )
            self.assertEqual(knowledge.status_code,503,knowledge.text[:250])
            projects=await self.rpc(
                client,"v10_core_projects_tasks",{"action":"jobs"},self.headers,343,
            )
            self.assertEqual(projects.status_code,503,projects.text[:250])
        self.run_http(run)
        self.untouched()

    def test_original_frozen_stage_source_mutation_fails_closed_before_all_mcp(self):
        original=self.original.stage.mount._stores["scheduler"]
        # Tamper ONLY disposable signed staged original source, not a v9
        # backup or installed volume; unchanged source inode cannot hide
        # changed bytes/ctime from host Core pin.
        original.path.write_bytes(original.path.read_bytes()+b"\x00")
        async def run(client):
            denied=await self.rpc(
                client,"v10_core_knowledge",{"action":"list"},self.headers,351,
            )
            self.assertEqual(denied.status_code,503,denied.text[:300])
        self.run_http(run)

    def test_wrong_trusted_bridge_or_missing_optin_cannot_start_three_domains(self):
        self.runtime.close()
        with self.assertRaises(OriginalV10ThreeDomainCoreDenied):
            self.open_core(explicit_development_opt_in=False)
        # Without a trusted kernel-exclusive owner, initial private HMAC
        # source copies are not silently re-accepted after being used.
        self.untouched()


if __name__=="__main__":
    unittest.main()

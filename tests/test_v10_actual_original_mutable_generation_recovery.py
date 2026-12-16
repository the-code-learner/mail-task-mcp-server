"""ACTUAL first clean-source-migrated writable v10 generation restart.

Original signed nine-service v9→v10 V3 stage, eight real original SQLite
databases, StoredFile digest-addressed blobs, original rollback and SMTP holds.
One real bound loopback TLS/FastMCP/Core Access host, clean HTTPS drain, exact
private generation HMAC seal, new first-party Core constructor from the
verified sealed physical bytes. No live v9 machine/Portainer/provider egress.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import ssl
import tempfile
import unittest

import httpx

from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_original_mutable_generation_recovery import (
    OriginalV10GenerationRecoveryDenied,
    load_original_clean_mutable_generation_by_host,
)
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
)
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCoreDenied,
)


class RealOriginalMigratedCleanGenerationRecoveryTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("source-backed cleaned mutable generation needs true isolated nonroot OCI")
        fixture=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        fixture.setUpClass()
        fixture.setUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        workspace=fixture.original.stage.signed.base.workspace
        self.host_key=os.urandom(32)
        self.parameters={
            "source":fixture.original.file_store,
            "root_db":workspace/"candidate-derived-v10-sqlite",
            "root_blobs":workspace/"candidate-derived-v10-blobs",
            "journal":workspace/"candidate-mutable-generation-journal",
            "candidate":fixture.original.stage.candidate,
            "host_key":self.host_key,
            "explicit_development_opt_in":True,
        }
        temp=tempfile.TemporaryDirectory(dir="/tmp",
                                         prefix="v10-real-clean-recovery-")
        self.addCleanup(temp.cleanup)
        self.ca,self.cert,self.key=_make_ephemeral_tls(Path(temp.name))
        self.headers={**fixture.headers,"Host":HOST}

    @staticmethod
    async def rpc(client,name,args,ident,headers):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def test_real_https_three_domain_clean_close_hmac_then_new_mcp_core_recovers_all_writes(self):
        fixture=self.fixture
        owner=fixture.sdk.fixture.admin_principal
        project="tenant-a"
        fixture.runtime.projects.scheduler.create_owner(
            owner,"Original v10 source-migrated signer"
        )
        saved=fixture.runtime.files.store.save_bytes(
            owner_id=owner,project_id=project,filename="real-resumed-v10-file.txt",
            data=b"first-party-true-clean-v10-signed-reboot-persistence",
        )
        host=OriginalV10MutableCoreLoopbackTLS(
            core=fixture.runtime,tls_cert_file=self.cert,tls_key_file=self.key,
            generation_seal_host_parameters={
                k:v for k,v in self.parameters.items()
                if k not in ("source","explicit_development_opt_in")
            },
            explicit_development_opt_in=True,
        )
        async def original_live_https():
            await host.start()
            verify=ssl.create_default_context(cafile=str(self.ca))
            verify.verify_mode=ssl.CERT_REQUIRED
            verify.check_hostname=True
            try:
                async with httpx.AsyncClient(
                    verify=verify,trust_env=False,
                    base_url=f"https://127.0.0.1:{host.bound_port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    project_row=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_project","name":"Real clean restart group",
                    },451,self.headers)
                    self.assertEqual(project_row.status_code,200,project_row.text[:180])
                    job=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_reminder",
                        "title":"Real post-clean-reboot reminder",
                        "when_utc":"2032-01-01T10:00:00+00:00",
                    },452,self.headers)
                    self.assertEqual(job.status_code,200,job.text[:180])
                    stored=await self.rpc(client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":"Source-backed restartable Knowledge",
                        "content":"real-clean-private-generation-first-party-proof",
                    },453,self.headers)
                    self.assertEqual(stored.status_code,200,stored.text[:180])
                    files=await self.rpc(client,"v10_core_files",
                                         {"action":"list"},454,self.headers)
                    self.assertEqual(files.status_code,200,files.text[:180])
                    self.assertIn(saved["id"],files.text)
            finally:
                await host.stop()
        asyncio.run(original_live_https())
        sealed=host.clean_generation_receipt
        self.assertIsNotNone(sealed)
        self.assertEqual(sealed["generation"],1)
        self.assertEqual(sealed["working_first_party_domains_restorable"],3)
        self.assertFalse(sealed["production_ready"])
        self.assertFalse(sealed["unsealed_crash_writes_auto_recoverable"])
        self.assertTrue(sealed["external_anti_rollback_witness_required"])
        self.assertFalse(fixture.runtime.files.lease.active)
        # A stopped first-party scheduler rejects all new SQL connections;
        # never query it after the Core-owner kernel lease has closed.
        fixture.untouched()
        # A previous original HMAC baseline is NOT enough after writes.
        with self.assertRaises(OriginalV10ThreeDomainCoreDenied):
            fixture.open_core()
        loaded=load_original_clean_mutable_generation_by_host(
            **self.parameters,expected_sha256=sealed["sha256"]
        )
        loaded.prove_unmodified_for_boot()
        with self.assertRaises(OriginalV10GenerationRecoveryDenied):
            load_original_clean_mutable_generation_by_host(
                **{**self.parameters,"host_key":os.urandom(32)},
                expected_sha256=sealed["sha256"],
            )
        resumed=fixture.open_core(recovered_clean_generation_by_host=loaded)
        self.addCleanup(resumed.close)
        self.assertTrue(loaded.spent)
        self.assertTrue(resumed.recheck_by_host()[
            "original_source_migrated_clean_generation_reopened"
        ])
        self.assertEqual(resumed.files.store.get_info(saved["id"])["sha256"],
                         saved["sha256"])
        self.assertEqual(resumed.files.store.read_text(saved["id"])["text"],
                         "first-party-true-clean-v10-signed-reboot-persistence")
        knowledge=resumed.knowledge.knowledge.list_items(
            owner_id=owner,project_id=project,include_global=False,
        )
        self.assertTrue(any(x["title"]=="Source-backed restartable Knowledge"
                            for x in knowledge))
        jobs=resumed.projects.scheduler.list_jobs(
            owner_id=owner,project_id=project,
        )
        self.assertTrue(any(x["title"]=="Real post-clean-reboot reminder"
                            for x in jobs))
        self.assertFalse(resumed.projects.scheduler.status()["worker_alive"])
        # The NEW FastMCP instance must use the SAME signed JWT owner, not a
        # cached in-memory result from before the HTTPS host was closed.
        fixture.runtime=resumed
        async def second_signed_app(client):
            f=await self.rpc(client,"v10_core_files",
                             {"action":"list"},481,self.headers)
            self.assertEqual(f.status_code,200,f.text[:250])
            self.assertIn(saved["id"],f.text)
            k=await self.rpc(client,"v10_core_knowledge",
                             {"action":"search","query":"first-party-proof"},
                             482,self.headers)
            self.assertEqual(k.status_code,200,k.text[:250])
            p=await self.rpc(client,"v10_core_projects_tasks",
                             {"action":"jobs"},483,self.headers)
            self.assertEqual(p.status_code,200,p.text[:250])
            self.assertIn("Real post-clean-reboot reminder",p.text)
        fixture.run_http(second_signed_app)
        fixture.untouched()
        self._exercise_nine_native_signed_recovery()

    def _exercise_nine_native_signed_recovery(self):
        # Same actual installer, Ed25519 archive binding, canonical
        # derivative roots, signed Access/FastMCP, drain, generation and
        # separately keyed HEAD as the existing eight-store case above.
        import hashlib
        import json
        import sqlite3
        from contextlib import closing
        from postmaster.structured_data_v980 import StructuredDataService
        from postmaster.system_settings_v10 import SystemSettingsV10
        from test_v10_actual_original_signed_install_bridge import ActualOriginalOfflineInstallSignedSourceBridgeTests
        from test_v10_core_mcp_asgi_real_sdk import RealSDKCoreFileASGIAssemblyTests
        from v10_migration_safety import create_offline_backup
        from v10_operator_signed_staging_preview import (
            verify_original_v10_complete_install_bound_to_signed_preview,V10OperatorSignedStagingDenied,
        )
        from v10_original_stage_sqlite_core_mount import open_original_migrated_nine_sqlite_in_core
        from v10_original_nine_db_private_derivative import derive_private_original_nine_sqlite
        from v10_original_migrated_file_store_core_binding import OriginalV10MigratedCoreReadOnlyFileStore
        from v10_original_file_blobs_private_derivative import derive_private_original_file_blobs
        from v10_original_signed_project_owner_adoption import approve_original_v10_owner_projects_by_host
        from v10_both_modes_original_host_boot import (
            assemble_original_v10_both_modes_core_runner_by_host,V10BothModesOriginalHostDenied,
        )
        from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
        from v10_original_external_head_anchor import OriginalOutsideHostHead
        from v10_original_host_generation_head_witness import (
            load_original_v10_host_witness_bound_generation_by_host,OriginalV10HostGenerationWitnessDenied,
        )
        signed=ActualOriginalOfflineInstallSignedSourceBridgeTests(
            "test_real_original_nine_service_upgrade_and_smtp_held_bind_signed_source")
        signed.setUp()
        self.addCleanup(signed.doCleanups)
        base=signed.base
        with closing(sqlite3.connect((base.backup/"data"/"scheduler.db").as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
            pair=db.execute("SELECT owner_id,id FROM projects WHERE active=1 ORDER BY id LIMIT 1").fetchone()
        self.assertIsNotNone(pair)
        owner,project=pair
        original_path=base.old.data/"structured-data-v980.db"
        native=StructuredDataService(original_path)
        native.create_table(owner,project,"inventory",[{"name":"amount","type":"integer"}])
        row=native.insert(owner,project,"inventory",{"amount":7})
        original_path.chmod(0o600)
        backup=base.old.root/"nine-native-signed-core-backup"
        create_offline_backup({"data":base.old.data,"code":base.old.code},backup,stopped_confirmed=True)
        pin=hashlib.sha256((backup/"postmaster-v9-backup-manifest.json").read_bytes()).hexdigest()
        source_before=hashlib.sha256(original_path.read_bytes()).hexdigest()
        job="nine-native-core-recovery"
        base.call(job=job,backup=backup,pin=pin,native_ninth_staging_only=True)
        p={**signed.stage("upgrade"),"job_id":job,"original_backup":backup,
           "pinned_manifest_sha256":pin,"native_ninth_staging_only":True}
        preview=signed.inputs("upgrade")
        with self.assertRaises(V10OperatorSignedStagingDenied):
            verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=preview,offline_install_parameters=p)
        bound=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=preview,offline_install_parameters=p,explicit_native_ninth_stage_by_host=True)
        self.assertTrue(bound["original_native_ninth_signed_stage_verified"])
        self.assertFalse(bound["original_nine_service_and_secret_admission_verified"])
        workspace=base.workspace
        db_root=workspace/"candidate-derived-v10-sqlite"
        blob_root=workspace/"candidate-derived-v10-blobs"
        db_root.mkdir(mode=0o700);blob_root.mkdir(mode=0o700)
        candidate="candidate-nine-native"
        settings=SystemSettingsV10(db_path=str(workspace/"nine-native-settings.db"),environment={})
        sdk=RealSDKCoreFileASGIAssemblyTests("test_isolated_sdk_host_registers_one_schema_without_secret_fields")
        sdk.setUp()
        self.addCleanup(sdk.doCleanups)
        headers={"Cf-Access-Jwt-Assertion":sdk.fixture.token,"Host":HOST,
                 "Mcp-Protocol-Version":"2025-11-25","Accept":"application/json, text/event-stream"}
        gen=dict(root_db=db_root,root_blobs=blob_root,journal=workspace/"candidate-mutable-generation-journal",
                 candidate=candidate,host_key=os.urandom(32))
        head=dict(root=workspace/"candidate-host-generation-head-witness",witness_host_key=os.urandom(32),
                  previous_witness_sha256=None)
        anchor_tmp=tempfile.TemporaryDirectory(prefix="v10-outside-original-head-",dir="/tmp")
        self.addCleanup(anchor_tmp.cleanup)
        anchor_root=Path(anchor_tmp.name)
        anchor_key=os.urandom(32)
        runner_binary=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        self.assertTrue(runner_binary.is_file() and not runner_binary.is_symlink())
        runner_sha=hashlib.sha256(runner_binary.read_bytes()).hexdigest()
        wit=VerifiedArtifact("com.postmaster.smoke","inst_smoke123",
                             hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest())
        with open_original_migrated_nine_sqlite_in_core(
            offline_install_parameters=p,explicit_readonly_core_opt_in=True,
        ) as mount:
            db_params=dict(mount=mount,preview_parameters=preview,offline_install_parameters=p,
                root=db_root,candidate_name=candidate,host_key=os.urandom(32),explicit_development_opt_in=True)
            derived=derive_private_original_nine_sqlite(**db_params)
            self.assertTrue(derived["signed_original_archive_bound"])
            source=OriginalV10MigratedCoreReadOnlyFileStore(mount=mount,offline_install_parameters=p,
                host_system_settings=settings,explicit_native_ninth_by_host=True,explicit_development_opt_in=True)
            blob_params=dict(store=source,database_derivative_parameters=db_params,root=blob_root,
                candidate_name=candidate,host_key=os.urandom(32),explicit_development_opt_in=True)
            self.assertTrue(derive_private_original_file_blobs(**blob_params)[
                "original_nine_db_private_derivative_manifest_bound"])
            owner_key=os.urandom(32)
            owner_root=workspace/"candidate-owner-adoption"
            binding=[{"signed_principal":sdk.fixture.admin_principal,"signed_tenant":"tenant-a",
                      "original_owner":owner,"original_project":project}]
            from v10_original_signed_project_owner_adoption import load_original_v10_owner_projects_by_host
            adoption=approve_original_v10_owner_projects_by_host(source=source,root=owner_root,
                host_key=owner_key,bindings=binding,explicit_development_opt_in=True)
            from v10_original_signed_mailbox_read_core import (
                approve_original_v10_mailbox_accounts_by_host,
                load_original_v10_mailbox_accounts_by_host,OriginalV10MailboxCoreDenied,
            )
            account=mount._stores["mail_accounts"].connection.execute(
                "SELECT id FROM mail_accounts ORDER BY id LIMIT 1").fetchone()[0]
            mailbox_root=workspace/"candidate-mailbox-account-adoption"
            mailbox_key=os.urandom(32)
            grants=[{"signed_principal":sdk.fixture.admin_principal,
                     "signed_tenant":"tenant-a","account_id":account}]
            mailbox_grant=approve_original_v10_mailbox_accounts_by_host(
                source=source,root=mailbox_root,host_key=mailbox_key,bindings=grants,
                explicit_development_opt_in=True)
            self.addCleanup(mailbox_grant.close)
            def open_core(adopt,recovered=None,previous=None,*,include_anchor=True,include_native=True):
                ipc=tempfile.TemporaryDirectory(prefix="v10-nine-composite-runner-",dir="/tmp")
                self.addCleanup(ipc.cleanup)
                args=dict(source=source,blob_derivative_parameters=blob_params,settings=settings,
                    access_bridge=sdk.fixture.bridge,original_signed_gateway_factory=lambda store:sdk.fixture.new_gateway(
                        settings=settings,file_store_status=store.status,file_upload=store),
                    public_host=HOST,tls_cert_file=self.cert,tls_key_file=self.key,
                    runner_binary=runner_binary,expected_original_runner_sha256=runner_sha,
                    runner_private_directory=Path(ipc.name),startup_signed_wit_identity=wit,
                    generation_seal_host_parameters=gen,
                    host_head_witness_parameters={**head,"previous_witness_sha256":previous},
                    approved_owner_adoption_by_host=adopt,approved_native_catalog_by_host=include_native,
                    approved_mailbox_accounts_by_host=mailbox_grant,
                    recovered_clean_generation_by_host=recovered,explicit_development_opt_in=True)
                if include_anchor:
                    args.update(external_anchor_root=anchor_root,external_anchor_host_key=anchor_key)
                return assemble_original_v10_both_modes_core_runner_by_host(mode="upgrade",
                    preview_parameters=preview,offline_install_parameters=p,
                    expected_source_commit=preview["expected_source_commit"],
                    upgrade_host_parameters=args,explicit_development_opt_in=True)
            self.addCleanup(adoption.close)
            # Missing outside witness or explicit native grant must refuse
            # BEFORE any private mutation or runner startup.
            with self.assertRaises(V10BothModesOriginalHostDenied):
                open_core(adoption,include_anchor=False)
            with self.assertRaises(V10BothModesOriginalHostDenied):
                open_core(adoption,include_native=False)
            bundle=open_core(adoption)
            core=bundle.core
            self.addCleanup(core.close)
            self.assertTrue(core.recheck_by_host()["original_native_structured_data_attached"])
            self.assertTrue(core.recheck_by_host()["original_readonly_cached_mailbox_core_enabled"])
            self.assertEqual(core.recheck_by_host()["actual_first_party_writable_core_domains"],4)
            self.assertEqual(core.structured_data.path,db_root/candidate/"data"/mount._stores["structured_data"].relative)
            # Disposable candidate-only seed through the original cache
            # implementation AFTER Core verified initial byte parity.
            # The runtime itself remains read-only and network-disabled.
            from postmaster.mailbox_cache_v963 import MailboxCacheStore
            cache=MailboxCacheStore(core.mailbox.reader.db_path)
            folder="Fixture Nine Native Inbox"
            cache.replace_mailboxes(account,cache.list_mailboxes(account)+[
                {"name":folder,"role":"received","flags":[]}],
                synced_at="2030-01-01T00:00:00+00:00")
            cache.upsert_header(account_id=account,mailbox=folder,uid="903",
                uidvalidity=903,row={"message_id":"<nine-native-903@example.invalid>",
                    "date":"2030-01-01T00:00:00+00:00",
                    "subject":"Nine native sealed cache fixture"},
                flags=[],size_bytes=128,header_bytes=b"nine-native-cache-fixture")
            cache.store_body(account,folder,"903",
                b"Subject: Nine native sealed cache fixture\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                b"Nine native persisted private cached body",truncated=False)
            del cache
            async def exercise(bundle,expected,mutate):
                task=asyncio.create_task(bundle.serve())
                try:
                    port=await asyncio.wait_for(bundle.wait_until_ready(),timeout=60)
                    self.assertIsNotNone(bundle.runner_pid)
                    self.assertNotEqual(bundle.runner_pid,os.getpid())
                    self.assertTrue(bundle.host.supervisor._runner.healthy_by_host())
                    verify=ssl.create_default_context(cafile=str(self.ca))
                    async with httpx.AsyncClient(verify=verify,trust_env=False,
                        base_url=f"https://127.0.0.1:{port}",timeout=httpx.Timeout(30.0),http2=False) as client:
                        async def call(name,args):
                            response=await self.rpc(client,name,args,901,headers)
                            self.assertEqual(response.status_code,200,response.text[:180])
                            return response.json()["result"]
                        def decode(result):
                            self.assertFalse(result.get("isError"),str(result)[:180])
                            return result.get("structuredContent") or json.loads(next(
                                c["text"] for c in result["content"] if c["type"]=="text"))
                        cat=decode(await call("postmaster_catalog",{}))
                        ops={x["operation_id"]:x for x in cat["operations"]}
                        async def mail_call(op,args):
                            name="mail."+op
                            return await call("postmaster_execute",{"operation_id":name,
                                "expected_schema_digest":ops[name]["schema_digest"],"arguments":args})
                        self.assertEqual(decode(await mail_call("accounts",{}))["accounts"],
                                         [{"account_id":account}])
                        cached=decode(await mail_call("aggregate",{
                            "folder_role":"received","subject":"Nine native sealed cache fixture"}))
                        self.assertEqual(cached["total"],1)
                        self.assertEqual([(r["account_id"],r["mailbox"],r["uid"]) for r in cached["messages"]],
                                         [(account,folder,"903")])
                        self.assertNotIn("Nine native persisted private cached body",str(cached))
                        detail=decode(await mail_call("message",{
                            "account_id":account,"mailbox":folder,"uid":"903"}))
                        self.assertIn("Nine native persisted private cached body",detail["message"]["body"])
                        denied=await mail_call("aggregate",{"folder_role":"received","account_id":"foreign-account"})
                        self.assertTrue(denied.get("isError"))
                        browser=await client.get("/workspace/v10?section=mail&tab=inbox",headers=headers)
                        self.assertEqual(browser.status_code,200,browser.text[:180])
                        self.assertIn("Cached mail only",browser.text)
                        self.assertIn("All accounts",browser.text)
                        from urllib.parse import urlencode
                        detail_url="/workspace/v10?"+urlencode({"section":"mail","tab":"inbox",
                            "message_account":account,"mailbox":folder,"uid":"903"})
                        browser_detail=await client.get(detail_url,headers=headers)
                        self.assertEqual(browser_detail.status_code,200,browser_detail.text[:180])
                        self.assertIn("Nine native persisted private cached body",browser_detail.text)
                        async def native_call(op,**args):
                            name="database."+op
                            return await call("postmaster_execute",{"operation_id":name,
                                "expected_schema_digest":ops[name]["schema_digest"],
                                "arguments":{"project_id":project,"table":"inventory",**args}})
                        value=decode(await native_call("db_query"))["rows"][0]
                        self.assertEqual((value["_row_id"],value["amount"]),(row["row_id"],expected))
                        db_url="/workspace/v10?section=knowledge&tab=database"
                        inventory=await client.get(db_url,headers=headers)
                        self.assertEqual(inventory.status_code,200,inventory.text[:200])
                        self.assertIn("inventory",inventory.text)
                        table_view=await client.get(db_url+"&table=inventory",headers=headers)
                        self.assertEqual(table_view.status_code,200,table_view.text[:200])
                        self.assertIn("<td>"+str(expected)+"</td>",table_view.text)
                        self.assertNotIn("physical_name",table_view.text)
                        self.assertNotIn(owner,table_view.text)
                        for suffix,status in (("&table=unknown_table",403),("&table=inventory&owner_id=foreign",400),
                                              ("&table=inventory&db_offset=1",400)):
                            denied=await client.get(db_url+suffix,headers=headers)
                            self.assertEqual(denied.status_code,status,denied.text[:200])
                        if mutate:
                            decode(await native_call("db_update",filters={"_row_id":row["row_id"]},values={"amount":29}))
                            self.assertEqual(decode(await native_call("db_query"))["rows"][0]["amount"],29)
                        foreign=await native_call("db_query",project_id="foreign-project")
                        self.assertTrue(foreign.get("isError"))
                        # A trusted host deactivation in the SAME private
                        # registry revokes native database access even with
                        # the previously valid signed project grant/digest.
                        registry=bundle.core.projects.scheduler
                        with registry._connect() as db:
                            db.execute("UPDATE projects SET active=0 WHERE id=? AND owner_id=?",
                                       (project,owner))
                        try:
                            inactive=await native_call("db_query")
                            self.assertTrue(inactive.get("isError"))
                            browser_inactive=await client.get(db_url+"&table=inventory",headers=headers)
                            self.assertEqual(browser_inactive.status_code,403)
                            self.assertNotIn("<td>29</td>",browser_inactive.text)
                        finally:
                            with registry._connect() as db:
                                db.execute("UPDATE projects SET active=1 WHERE id=? AND owner_id=?",
                                           (project,owner))
                        self.assertEqual(decode(await native_call("db_query"))["rows"][0]["amount"],
                                         29 if mutate else expected)
                    bundle.request_shutdown_by_host("operator")
                    receipt=await asyncio.wait_for(task,timeout=60)
                finally:
                    if not task.done():
                        task.cancel()
                        await asyncio.gather(task,return_exceptions=True)
                self.assertIsNone(bundle.runner_pid)
                self.assertTrue(receipt["actual_compiled_rust_runner_exact_kernel_child_reaped"])
                self.assertTrue(receipt["original_outside_host_HEAD_verified_and_published"])
                self.assertTrue(receipt["original_first_party_four_writable_SQLite_domains"])
                self.assertFalse(receipt["production_ready"])
                return bundle.host.supervisor.clean_generation_receipt,bundle.host.supervisor.clean_host_witness_receipt
            sealed,witness=asyncio.run(exercise(bundle,7,True))
            self.assertEqual(sealed["source_sqlite_stores_unchanged"],9)
            self.assertEqual(sealed["working_first_party_domains_restorable"],4)
            self.assertFalse(core.files.lease.active)
            self.assertTrue(witness["all_current_original_private_SQLite_and_blobs_reverified"])
            load_args=dict(source=source,root=head["root"],witness_host_key=head["witness_host_key"],
                generation_root_db=db_root,generation_root_blobs=blob_root,generation_journal=gen["journal"],
                candidate=candidate,generation_host_key=gen["host_key"],expected_generation=1,
                expected_host_witness_sha256=witness["host_witness_sha256"],explicit_development_opt_in=True)
            with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
                load_original_v10_host_witness_bound_generation_by_host(**{**load_args,"expected_host_witness_sha256":"0"*64})
            recovered=load_original_v10_host_witness_bound_generation_by_host(**load_args)
            self.assertEqual(len(recovered.payload["db"]),9)
            self.assertEqual(recovered.payload["rows"]["structured_data"],1)
            # The signed previous generation does not substitute for the
            # original blob HMAC authority. Reject the wrong derivative
            # key under both locks BEFORE spending the clean proof.
            from v10_original_first_working_file_runtime import (
                open_first_working_original_v10_file_service,OriginalV10WorkingFileRuntimeDenied,
            )
            wrong_blob={**blob_params,"host_key":os.urandom(32)}
            with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
                open_first_working_original_v10_file_service(
                    source=source,blob_derivative_parameters=wrong_blob,settings=settings,
                    recovered_clean_generation_by_host=recovered,
                    explicit_development_opt_in=True,
                )
            self.assertFalse(recovered.spent)
            recovered.prove_unmodified_for_boot()
            # Both initial receipt digests must match the exact bytes
            # authenticated at boot and retained by the clean generation.
            self.assertEqual(recovered.payload["first_copy_hmac_manifest_sha256"],{
                "db":hashlib.sha256((db_root/candidate/"manifest.json").read_bytes()).hexdigest(),
                "blobs":hashlib.sha256((blob_root/candidate/"manifest.json").read_bytes()).hexdigest(),
            })
            # Original host adoption proof is independently reopened, not
            # a reused closed service lease or cached session.
            reopened=load_original_v10_owner_projects_by_host(source=source,root=owner_root,
                host_key=owner_key,explicit_development_opt_in=True)
            self.addCleanup(reopened.close)
            mailbox_grant=load_original_v10_mailbox_accounts_by_host(
                source=source,root=mailbox_root,host_key=mailbox_key,explicit_development_opt_in=True)
            self.addCleanup(mailbox_grant.close)
            resumed=open_core(reopened,recovered,previous=witness["host_witness_sha256"])
            self.addCleanup(resumed.core.close)
            self.assertTrue(recovered.spent)
            second,second_head=asyncio.run(exercise(resumed,29,False))
            self.assertEqual(second["generation"],2)
            self.assertEqual(second_head["prior_generation_head_sha256"],witness["host_witness_sha256"])
            outside=OriginalOutsideHostHead(anchor_root=anchor_root,private_core_root=workspace,
                expected_source_commit=preview["expected_source_commit"],
                expected_archive_sha256=bound["signed_archive_sha256"],host_key=anchor_key)
            try:self.assertEqual(outside.prior(),(2,second_head["host_witness_sha256"]))
            finally:outside.close()
            with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
                load_original_v10_host_witness_bound_generation_by_host(**load_args)
            mount.audit_by_core()
        self.assertEqual(hashlib.sha256(original_path.read_bytes()).hexdigest(),source_before)

    def test_unsealed_original_private_write_cannot_silently_resume_or_erase(self):
        fixture=self.fixture
        owner=fixture.sdk.fixture.admin_principal
        saved=fixture.runtime.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="unsealed-private-v10-application-write.txt",
            data=b"keep-uncertain-unsealed-committed-file-not-a-lossy-rollback",
        )
        saved_blob=fixture.runtime.files.store._blob_path(saved["sha256"])
        self.assertTrue(saved_blob.is_file())
        fixture.runtime.close()
        self.assertTrue(saved_blob.is_file())
        # No journal exists: the changed private bytes are preserved but
        # must never be treated as the original signed clean baseline.
        with self.assertRaises(OriginalV10GenerationRecoveryDenied):
            load_original_clean_mutable_generation_by_host(
                **self.parameters,expected_sha256="0"*64,
            )
        with self.assertRaises(OriginalV10ThreeDomainCoreDenied):
            fixture.open_core()
        self.assertTrue(saved_blob.is_file())
        fixture.untouched()


    def test_second_clean_https_mcp_generation_has_append_only_hmac_parent_and_no_stale_boot(self):
        fixture=self.fixture
        owner=fixture.sdk.fixture.admin_principal
        fixture.runtime.projects.scheduler.create_owner(
            owner,"Second generation original source owner",
        )
        saved=fixture.runtime.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="preserve-first-clean-generation.txt",
            data=b"real-first-clean-generation-private-file-payload",
        )
        seal_args={
            k:v for k,v in self.parameters.items()
            if k not in ("source","explicit_development_opt_in")
        }
        def host(core):
            return OriginalV10MutableCoreLoopbackTLS(
                core=core,tls_cert_file=self.cert,tls_key_file=self.key,
                generation_seal_host_parameters=seal_args,
                explicit_development_opt_in=True,
            )
        async def live_round(server,operations):
            await server.start()
            verify=ssl.create_default_context(cafile=str(self.ca))
            try:
                async with httpx.AsyncClient(
                    verify=verify,trust_env=False,
                    base_url=f"https://127.0.0.1:{server.bound_port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    await operations(client)
            finally:
                await server.stop()
            self.assertIsNotNone(server.clean_generation_receipt)
            return server.clean_generation_receipt
        async def first(client):
            p=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"create_project","name":"Real chained generations group",
            },501,self.headers)
            self.assertEqual(p.status_code,200,p.text[:250])
            f=await self.rpc(client,"v10_core_files",
                             {"action":"list"},502,self.headers)
            self.assertEqual(f.status_code,200,f.text[:250])
            self.assertIn(saved["id"],f.text)
        first_receipt=asyncio.run(live_round(host(fixture.runtime),first))
        self.assertEqual(first_receipt["generation"],1)
        self.assertIsNone(first_receipt["previous_generation_sha256"])
        prev=load_original_clean_mutable_generation_by_host(
            **self.parameters,expected_sha256=first_receipt["sha256"],
            expected_generation=1,
        )
        second_core=fixture.open_core(recovered_clean_generation_by_host=prev)
        self.addCleanup(second_core.close)
        self.assertTrue(prev.spent)
        async def second(client):
            k=await self.rpc(client,"v10_core_knowledge",{
                "action":"create","kind":"memory",
                "title":"Second original signed generation memory",
                "content":"signed-two-consecutive-clean-boot-generations",
            },511,self.headers)
            self.assertEqual(k.status_code,200,k.text[:250])
            task=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"create_reminder",
                "title":"Second post-reboot chained reminder",
                "when_utc":"2032-01-02T10:00:00+00:00",
            },512,self.headers)
            self.assertEqual(task.status_code,200,task.text[:250])
            f=await self.rpc(client,"v10_core_files",
                             {"action":"list"},513,self.headers)
            self.assertIn(saved["id"],f.text)
        second_receipt=asyncio.run(live_round(host(second_core),second))
        self.assertEqual(second_receipt["generation"],2)
        self.assertEqual(second_receipt["previous_generation_sha256"],
                         first_receipt["sha256"])
        self.assertNotEqual(second_receipt["sha256"],first_receipt["sha256"])
        self.assertFalse(second_core.files.lease.active)
        # A stale external witness may not rewind from generation 2 to 1.
        for index,digest in ((1,first_receipt["sha256"]),
                             (2,first_receipt["sha256"]),
                             (3,second_receipt["sha256"])):
            with self.assertRaises(OriginalV10GenerationRecoveryDenied):
                load_original_clean_mutable_generation_by_host(
                    **self.parameters,
                    expected_generation=index,expected_sha256=digest,
                )
        latest=load_original_clean_mutable_generation_by_host(
            **self.parameters,expected_generation=2,
            expected_sha256=second_receipt["sha256"],
        )
        third_core=fixture.open_core(recovered_clean_generation_by_host=latest)
        self.addCleanup(third_core.close)
        self.assertTrue(latest.spent)
        self.assertEqual(third_core.files.store.get_info(saved["id"])["sha256"],
                         saved["sha256"])
        self.assertEqual(
            third_core.files.store.read_text(saved["id"])["text"],
            "real-first-clean-generation-private-file-payload",
        )
        fixture.runtime=third_core
        async def third(client):
            k=await self.rpc(client,"v10_core_knowledge",{
                "action":"search","query":"consecutive",
            },521,self.headers)
            self.assertEqual(k.status_code,200,k.text[:250])
            self.assertIn("Second original signed generation memory",k.text)
            t=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"jobs",
            },522,self.headers)
            self.assertEqual(t.status_code,200,t.text[:250])
            self.assertIn("Second post-reboot chained reminder",t.text)
            # Manipulating ANY ancestor HMAC file revokes the existing
            # signed MCP ingress immediately, even though first-party
            # private SQL remains protected and readable to the HOST.
            oldest=self.parameters["journal"]/"generation-00000001.json"
            oldest.write_bytes(oldest.read_bytes()+b"x")
            denied=await self.rpc(client,"v10_core_files",
                                  {"action":"list"},523,self.headers)
            self.assertEqual(denied.status_code,503,denied.text[:200])
        fixture.run_http(third)
        fixture.untouched()
        # Tampered ancestor prevents a third boot under a genuine external
        # SHA pin without rolling back or erasing either generation.
        with self.assertRaises(OriginalV10GenerationRecoveryDenied):
            load_original_clean_mutable_generation_by_host(
                **self.parameters,
                expected_generation=2,expected_sha256=second_receipt["sha256"],
            )
        self.assertEqual(
            third_core.files.store.read_text(saved["id"])["text"],
            "real-first-clean-generation-private-file-payload",
        )
        fixture.untouched()


if __name__=="__main__":
    unittest.main()

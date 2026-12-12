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

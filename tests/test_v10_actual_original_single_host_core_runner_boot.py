"""TRUE original nine-service v9→v10 ONE SOURCE→ONE CORE+RUNNER BOOT.

Unlike the earlier independent component constructors, the test opens
the real first-party private eight-SQLite+blob Core, actual signed MCP,
source-built SHA-pinned child Rust Runner and long-lived signal-safe
service THROUGH THE SAME HOST FACTORY, twice with explicit host HEAD.

No user Portainer, real source data mutation, plugin ZIP or SMTP/IMAP.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

import httpx

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_original_host_generation_head_witness import (
    load_original_v10_host_witness_bound_generation_by_host,
)
from v10_original_single_host_core_runner_boot import (
    OriginalV10CompositeHostBootDenied,
    assemble_original_v10_complete_one_host_core_runner_by_host,
)


_SMOKE=hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest()


class RealOriginalSingleHostCompositeCoreRunnerBootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalThreeDomainSignedCoreIntegrationTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not hasattr(os,"pidfd_open")
        ):
            self.fail("real source-compiled signed Rust+original nine-service Linux OCI mandatory")
        f=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        self.fixture=f
        self.ca_tmp=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-one-host-core-runner-tls-",
        )
        self.addCleanup(self.ca_tmp.cleanup)
        self.ca,self.cert,self.key=_make_ephemeral_tls(Path(self.ca_tmp.name))
        self.bin=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        self.assertTrue(self.bin.is_file() and not self.bin.is_symlink())
        self.sha=hashlib.sha256(self.bin.read_bytes()).hexdigest()
        self.wit=VerifiedArtifact(
            "com.postmaster.smoke","inst_smoke123",_SMOKE,
        )
        self.generation_key=os.urandom(32)
        self.witness_key=os.urandom(32)
        self.assertNotEqual(self.generation_key,self.witness_key)
        self.first=None
        self.workspace=None
        self.gen=None
        self.head=None
        original_open=f.open_core

        # Intercept the fixture at the EXACT point the original source
        # and Access SDK have been staged but BEFORE any first-party
        # original private clone constructors or kernel writer locks.
        def first_one_host_open(**changes):
            self.workspace=f.original.stage.signed.base.workspace
            self.gen={
                "root_db":self.workspace/"candidate-derived-v10-sqlite",
                "root_blobs":self.workspace/"candidate-derived-v10-blobs",
                "journal":self.workspace/"candidate-mutable-generation-journal",
                "candidate":f.original.stage.candidate,
                "host_key":self.generation_key,
            }
            self.head={
                "root":self.workspace/"candidate-host-generation-head-witness",
                "witness_host_key":self.witness_key,
                "previous_witness_sha256":None,
            }
            self.first=self.build(**changes)
            return self.first.core

        f.open_core=first_one_host_open
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.assertIs(f.runtime,self.first.core)
        self.assertTrue(self.first.preflight_by_host()[
            "one_signed_first_party_Core_plus_compiled_Rust_Runner"
        ])
        self.assertFalse(f.runtime.recheck_by_host()[
            "legacy_smtp_and_automatic_worker_allowed"
        ])
        self.assertFalse(f.runtime._closed)

    def build(self,*,previous_head=None,**changes):
        f=self.fixture
        runner_temp=tempfile.TemporaryDirectory(
            prefix="v10-original-one-host-runner-IPC-",dir="/tmp",
        )
        self.addCleanup(runner_temp.cleanup)
        witness=dict(self.head)
        witness["previous_witness_sha256"]=previous_head
        args={
            "source":f.original.file_store,
            "blob_derivative_parameters":f.original.inputs(),
            "settings":f.settings,
            "access_bridge":f.sdk.fixture.bridge,
            "original_signed_gateway_factory":
                lambda store:f.sdk.fixture.new_gateway(
                    settings=f.settings,file_store_status=store.status,
                    file_upload=store,
                ),
            "public_host":HOST,
            "tls_cert_file":self.cert,
            "tls_key_file":self.key,
            "runner_binary":self.bin,
            "expected_original_runner_sha256":self.sha,
            "runner_private_directory":Path(runner_temp.name),
            "startup_signed_wit_identity":self.wit,
            "generation_seal_host_parameters":self.gen,
            "host_head_witness_parameters":witness,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return assemble_original_v10_complete_one_host_core_runner_by_host(**args)

    @staticmethod
    async def rpc(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def load(
        self,generation,head,*,expected_native_extension_snapshot_sha256=None,
    ):
        f=self.fixture
        return load_original_v10_host_witness_bound_generation_by_host(
            source=f.original.file_store,
            root=self.head["root"],witness_host_key=self.witness_key,
            generation_root_db=self.gen["root_db"],
            generation_root_blobs=self.gen["root_blobs"],
            generation_journal=self.gen["journal"],
            candidate=self.gen["candidate"],
            generation_host_key=self.gen["host_key"],
            expected_generation=generation,
            expected_host_witness_sha256=head,
            expected_native_extension_snapshot_sha256=
                expected_native_extension_snapshot_sha256,
            explicit_development_opt_in=True,
        )

    def test_exact_host_only_original_first_boot_then_two_real_HTTPS_Rust_service_generations_and_safe_v9(self):
        f=self.fixture
        bundle=self.first
        owner=f.sdk.fixture.admin_principal
        bundle.core.projects.scheduler.create_owner(
            owner,"Original v9 source host-only boot owner",
        )
        saved=bundle.core.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="one-source-one-host-boot-original-v9.txt",
            data=b"one real host boot, original first-party no SMTP",
        )
        headers={**f.headers,"Host":HOST}
        async def first_live():
            serve=asyncio.create_task(bundle.serve())
            port=await asyncio.wait_for(bundle.wait_until_ready(),timeout=30)
            self.assertGreater(port,0)
            verify=ssl.create_default_context(cafile=str(self.ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                projects=await self.rpc(client,"v10_core_projects_tasks",{
                    "action":"create_project","name":"Real original host boot group",
                },headers,1901)
                self.assertEqual(projects.status_code,200,projects.text[:240])
                reminder=await self.rpc(client,"v10_core_projects_tasks",{
                    "action":"create_reminder",
                    "title":"One original full host boot safe reminder",
                    "when_utc":"2035-01-01T10:00:00+00:00",
                },headers,1902)
                self.assertEqual(reminder.status_code,200,reminder.text[:240])
                knowledge=await self.rpc(client,"v10_core_knowledge",{
                    "action":"create","kind":"memory",
                    "title":"One original full host boot Knowledge",
                    "content":"Original signed Core+Rust two generation persistence",
                },headers,1903)
                self.assertEqual(knowledge.status_code,200,knowledge.text[:240])
                listing=await self.rpc(client,"v10_core_files",{
                    "action":"list",
                },headers,1904)
                self.assertEqual(listing.status_code,200,listing.text[:240])
                self.assertIn(saved["id"],listing.text)
                self.assertFalse(bundle.service.requested_stop)
                bundle.request_shutdown_by_host()
            return await asyncio.wait_for(serve,timeout=22)
        one=asyncio.run(first_live())
        self.assertEqual(one["clean_signed_original_generation"],1)
        self.assertTrue(one["original_full_host_composite_boot_and_clean_stop"])
        self.assertIsNotNone(one["trusted_independent_host_generation_head_sha256"])
        self.assertFalse(bundle.core.files.lease.active)
        self.assertIsNone(bundle.supervisor.runner_pid)
        f.untouched()
        # The HOST, NOT an agent or source file scan, retains this exact
        # external HMAC HEAD SHA+index and requires it before new Core.
        proof=self.load(1,one["trusted_independent_host_generation_head_sha256"])
        self.assertIsNotNone(proof.host_head_guard)
        second=self.build(
            previous_head=one["trusted_independent_host_generation_head_sha256"],
            recovered_clean_generation_by_host=proof,
        )
        self.addCleanup(second.core.close)
        self.assertTrue(proof.spent)
        self.assertEqual(
            second.core.files.store.read_text(saved["id"])["text"],
            "one real host boot, original first-party no SMTP",
        )
        async def second_live():
            task=asyncio.create_task(second.serve())
            port=await asyncio.wait_for(second.wait_until_ready(),timeout=30)
            verify=ssl.create_default_context(cafile=str(self.ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                knowledge=await self.rpc(client,"v10_core_knowledge",{
                    "action":"search","query":"original full host boot",
                },headers,1911)
                self.assertEqual(knowledge.status_code,200,knowledge.text[:250])
                self.assertIn("One original full host boot Knowledge",knowledge.text)
                jobs=await self.rpc(client,"v10_core_projects_tasks",{
                    "action":"jobs",
                },headers,1912)
                self.assertEqual(jobs.status_code,200,jobs.text[:240])
                self.assertIn("One original full host boot safe reminder",jobs.text)
                second.request_shutdown_by_host("operator")
            return await asyncio.wait_for(task,timeout=22)
        two=asyncio.run(second_live())
        self.assertEqual(two["clean_signed_original_generation"],2)
        self.assertNotEqual(
            two["trusted_independent_host_generation_head_sha256"],
            one["trusted_independent_host_generation_head_sha256"],
        )
        self.assertIsNotNone(self.load(
            2,two["trusted_independent_host_generation_head_sha256"],
        ))
        f.untouched()

    def test_operator_untrusted_key_or_provider_env_is_denied_before_a_new_real_core(self):
        f=self.fixture
        current=f.runtime
        self.assertTrue(current.files.lease.active)
        source_evidence=f.original.file_store.prove_migrated_original_source()
        with self.assertRaises(OriginalV10CompositeHostBootDenied):
            self.build(host_head_witness_parameters={
                **self.head,
                "witness_host_key":self.gen["host_key"],
            })
        with self.assertRaises(OriginalV10CompositeHostBootDenied):
            self.build(host_head_witness_parameters={
                **self.head,
                "previous_witness_sha256":"a"*64,
            })
        with patch.dict(os.environ,{"SMTP_HOST":"smtp.should-not-connect.invalid"}):
            with self.assertRaises(OriginalV10CompositeHostBootDenied):
                self.build()
        self.assertTrue(current.files.lease.active)
        self.assertFalse(current._closed)
        self.assertEqual(
            source_evidence,f.original.file_store.prove_migrated_original_source(),
        )
        f.untouched()


if __name__=="__main__":
    unittest.main()

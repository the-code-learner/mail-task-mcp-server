"""Actual nine-service-v9 source-migrated signed mutable Core + compiled Rust.

The historical source is immutable; eight private SQLite and StoredFile
blobs are used by one real signed Uvicorn/SDK/TLS Core, and the exact
compiled source-pinned Wasmtime Rust Runner child belongs to the SAME
kernel Core parent. Independent HMAC Core-generation and host HEAD seals
are permitted only on clean, jointly healthy ordered shutdown.

All tests run nonroot in the original networkless OCI 65532 namespace;
no operator v9/Portainer, real email send or guest plugin ZIP/command.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import signal
import ssl
import tempfile
import unittest

import httpx

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from test_v10_actual_original_mutable_generation_recovery import (
    RealOriginalMigratedCleanGenerationRecoveryTests,
)
from v10_original_host_generation_head_witness import (
    load_original_v10_host_witness_bound_generation_by_host,
)
from v10_original_mutable_core_runner_supervisor import (
    OriginalV10MutableCoreRunnerSupervisor,
    OriginalV10MutableCoreRunnerDenied,
)


_SMOKE=hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest()


class RealOriginalMutableCoreRustRunnerTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not hasattr(os,"pidfd_open")
        ):
            self.fail("source-built original nonroot compiled Rust + private original v9 mandatory")
        base=RealOriginalMigratedCleanGenerationRecoveryTests(
            "test_real_https_three_domain_clean_close_hmac_then_new_mcp_core_recovers_all_writes"
        )
        self.addCleanup(base.doCleanups)
        base.setUp()
        self.base=base
        self.fixture=base.fixture
        self.bin=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        self.assertTrue(self.bin.is_file() and not self.bin.is_symlink())
        self.sha=hashlib.sha256(self.bin.read_bytes()).hexdigest()
        self.artifact=VerifiedArtifact("com.postmaster.smoke","inst_smoke123",_SMOKE)
        workspace=base.fixture.original.stage.signed.base.workspace
        self.generation={
            k:v for k,v in base.parameters.items()
            if k not in ("source","explicit_development_opt_in")
        }
        self.head={
            "root":workspace/"candidate-host-generation-head-witness",
            "witness_host_key":os.urandom(32),
        }
        self.assertNotEqual(base.host_key,self.head["witness_host_key"])

    def supervisor(self,core,*,previous_head=None,
                   seals=True,identity=None):
        # Original Runner process host enforces that its private UDS parent
        # is *directly* /tmp, inode owner and mode 0700.
        temp=tempfile.TemporaryDirectory(
            prefix="v10-original-mutable-runner-",dir="/tmp",
        )
        self.addCleanup(temp.cleanup)
        return OriginalV10MutableCoreRunnerSupervisor(
            core=core,tls_cert_file=self.base.cert,
            tls_key_file=self.base.key,
            runner_binary=self.bin,
            expected_original_runner_sha256=self.sha,
            runner_private_directory=Path(temp.name),
            startup_signed_wit_identity=(
                self.artifact if identity is None else identity
            ),
            runner_max_connections=8,
            generation_seal_host_parameters=(self.generation if seals else None),
            host_head_witness_parameters=({
                **self.head,
                "previous_witness_sha256":previous_head,
            } if seals else None),
            explicit_development_opt_in=True,
        )

    def host_load(self,expected_generation:int,expected_sha256:str):
        params=self.base.parameters
        return load_original_v10_host_witness_bound_generation_by_host(
            source=params["source"],
            root=self.head["root"],
            witness_host_key=self.head["witness_host_key"],
            generation_root_db=params["root_db"],
            generation_root_blobs=params["root_blobs"],
            generation_journal=params["journal"],
            candidate=params["candidate"],
            generation_host_key=params["host_key"],
            expected_generation=expected_generation,
            expected_host_witness_sha256=expected_sha256,
            explicit_development_opt_in=True,
        )

    async def signed(self,client,name,args,ident):
        return await self.base.rpc(
            client,name,args,ident,self.base.headers,
        )

    async def live(self,h,fn):
        result=await h.start()
        self.assertTrue(result["actual_source_compiled_rust_wasmtime_kernel_child"])
        self.assertEqual(h.phase,"live")
        self.assertIsNotNone(h.runner_pid)
        self.assertTrue(h._runner.healthy_by_host())
        self.assertGreater(h.bound_port,0)
        verify=ssl.create_default_context(cafile=str(self.base.ca))
        try:
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{h.bound_port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                await fn(client)
        finally:
            await h.stop()
        self.assertEqual(h.phase,"stopped")
        self.assertIsNone(h.runner_pid)
        self.assertFalse(h.core.files.lease.active)

    def test_two_real_original_MCP_TLS_Rust_lifetimes_and_two_clean_sealed_host_HEADs(self):
        fixture=self.fixture
        original=fixture.runtime
        owner=fixture.sdk.fixture.admin_principal
        original.projects.scheduler.create_owner(
            owner,"Original signed Core+Rust parent owner",
        )
        saved=original.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="same-original-v9-source-rust-lifetime.txt",
            data=b"real-original-Rust-child-and-signed-Core-TLS-generation-persistence",
        )
        async def first(client):
            project=await self.signed(client,"v10_core_projects_tasks",{
                "action":"create_project","name":"Real source-migrated Rust Core group",
            },800)
            self.assertEqual(project.status_code,200,project.text[:200])
            stored=await self.signed(client,"v10_core_knowledge",{
                "action":"create","kind":"memory",
                "title":"First unified original source Core Rust",
                "content":"after-rust-start-before-TLS-clean-stop",
            },801)
            self.assertEqual(stored.status_code,200,stored.text[:200])
            p=await self.signed(client,"v10_core_projects_tasks",{
                "action":"create_reminder",
                "title":"Offline first unified Core Rust manual reminder",
                "when_utc":"2033-01-01T10:00:00+00:00",
            },802)
            self.assertEqual(p.status_code,200,p.text[:200])
            files=await self.signed(client,"v10_core_files",
                                    {"action":"list"},803)
            self.assertEqual(files.status_code,200,files.text[:200])
            self.assertIn(saved["id"],files.text)
        first_h=self.supervisor(original)
        asyncio.run(self.live(first_h,first))
        first_head=first_h.clean_host_witness_receipt
        self.assertIsNotNone(first_head)
        self.assertEqual(first_head["generation"],1)
        self.assertIsNotNone(first_h.clean_generation_receipt)
        fixture.untouched()
        proof=self.host_load(1,first_head["host_witness_sha256"])
        second_core=fixture.open_core(recovered_clean_generation_by_host=proof)
        self.addCleanup(second_core.close)
        self.assertTrue(proof.spent)
        self.assertEqual(second_core.files.store.get_info(saved["id"])["sha256"],
                         saved["sha256"])
        async def second(client):
            prior=await self.signed(client,"v10_core_knowledge",{
                "action":"search","query":"after-rust-start",
            },811)
            self.assertEqual(prior.status_code,200,prior.text[:200])
            self.assertIn("First unified original source Core Rust",prior.text)
            jobs=await self.signed(client,"v10_core_projects_tasks",
                                   {"action":"jobs"},812)
            self.assertEqual(jobs.status_code,200,jobs.text[:200])
            self.assertIn("Offline first unified Core Rust manual reminder",jobs.text)
            newer=await self.signed(client,"v10_core_knowledge",{
                "action":"create","kind":"memory",
                "title":"Second original signed Core Rust child",
                "content":"second-real-source-generation-after-runner-restart",
            },813)
            self.assertEqual(newer.status_code,200,newer.text[:200])
        second_h=self.supervisor(
            second_core,previous_head=first_head["host_witness_sha256"],
        )
        asyncio.run(self.live(second_h,second))
        second_head=second_h.clean_host_witness_receipt
        self.assertIsNotNone(second_head)
        self.assertEqual(second_head["generation"],2)
        self.assertEqual(second_head["prior_generation_head_sha256"],
                         first_head["host_witness_sha256"])
        last=self.host_load(2,second_head["host_witness_sha256"])
        third_core=fixture.open_core(recovered_clean_generation_by_host=last)
        self.addCleanup(third_core.close)
        self.assertEqual(third_core.files.store.read_text(saved["id"])["text"],
                         "real-original-Rust-child-and-signed-Core-TLS-generation-persistence")
        titles={item["title"] for item in third_core.knowledge.knowledge.list_items(
            owner_id=owner,project_id="tenant-a",include_global=False,
        )}
        self.assertTrue({
            "First unified original source Core Rust",
            "Second original signed Core Rust child",
        }.issubset(titles))
        fixture.untouched()

    def test_real_original_rust_runner_sigkill_revokes_entire_signed_core_and_does_not_HMAC_ack(self):
        fixture=self.fixture
        host=self.supervisor(fixture.runtime)
        async def run():
            await host.start()
            verify=ssl.create_default_context(cafile=str(self.base.ca))
            port=host.bound_port
            self.assertIsNotNone(port)
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                good=await self.signed(client,"v10_core_files",{
                    "action":"list",
                },821)
                self.assertEqual(good.status_code,200,good.text[:200])
                victim=host.runner_pid
                self.assertIsNotNone(victim)
                os.kill(victim,signal.SIGKILL)
                for _ in range(80):
                    if not host._runner.healthy_by_host():
                        break
                    await asyncio.sleep(.01)
                self.assertFalse(host._runner.healthy_by_host())
                # The host fences live TLS/MCP BEFORE releasing any
                # SQLite/blob kernel lease; a killed child cannot
                # participate in a false 'clean stop' seal.
                try:
                    denied=await self.signed(client,"v10_core_knowledge",{
                        "action":"list",
                    },822)
                    self.assertEqual(denied.status_code,503,denied.text[:200])
                except (httpx.ConnectError,httpx.ReadError):
                    self.assertTrue(host.failed_closed or host._tls._revoked)
                self.assertTrue(host.core.files.lease.active)
            await asyncio.wait_for(host.wait_for_stopped(),timeout=8)
        asyncio.run(run())
        self.assertTrue(host.failed_closed)
        self.assertEqual(host.phase,"stopped")
        self.assertIsNone(host.runner_pid)
        self.assertIsNone(host.clean_generation_receipt)
        self.assertIsNone(host.clean_host_witness_receipt)
        self.assertFalse(self.base.parameters["journal"].exists())
        self.assertFalse(self.head["root"].exists())
        self.assertFalse(host.core.files.lease.active)
        fixture.untouched()

    def test_unapproved_or_forged_smoke_WIT_cannot_start_original_signed_core_or_runner(self):
        invalid=VerifiedArtifact(
            "com.postmaster.smoke","inst_smoke123","f"*64,
        )
        with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
            self.supervisor(self.fixture.runtime,identity=invalid)
        self.assertFalse(self.fixture.runtime._closed)
        self.assertTrue(self.fixture.runtime.files.lease.active)
        self.assertEqual(
            {tool.name for tool in
             self.fixture.runtime.original_app.state.v10_core_mcp._tool_manager.list_tools()},
            {"v10_core_files","v10_core_knowledge","v10_core_projects_tasks"},
        )
        self.fixture.untouched()


if __name__=="__main__":
    unittest.main()

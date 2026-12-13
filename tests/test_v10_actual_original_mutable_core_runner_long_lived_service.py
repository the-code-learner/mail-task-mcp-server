"""ACTUAL long-lived original nine-service v9→v10 writable Core and Rust.

Three nonroot networkless first-party source tests:
- real actively served HTTPS JWT MCP writes, trusted stop, signed Core
  generation + independent host head and NEW Core readback;
- real compiled Runner SIGKILL during service permanently refuses
  signed HMAC 'clean' acknowledgement and automatically drains SDK;
- live coroutine cancellation refuses BOTH HMAC receipts, preserving
  original immutable source and rollback, even when SIGTERM races.
No SMTP/IMAP/network or user Portainer, no host v9 migration activation.
"""
from __future__ import annotations

import asyncio
import os
import signal
import ssl
import unittest

import httpx

from test_v10_actual_original_mutable_core_runner_supervisor import (
    RealOriginalMutableCoreRustRunnerTests,
)
from v10_original_mutable_core_runner_long_lived_service import (
    OriginalV10MutableCoreRunnerServiceLifetime,
    OriginalV10MutableCoreRunnerServiceDenied,
)


class RealOriginalMutableCoreRunnerLongLivedTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory genuine nonroot original v9+Rust long-lived OCI")
        base=RealOriginalMutableCoreRustRunnerTests(
            "test_unapproved_or_forged_smoke_WIT_cannot_start_original_signed_core_or_runner"
        )
        self.addCleanup(base.doCleanups)
        base.setUp()
        self.base=base
        self.fixture=base.fixture
        self.supervisor=base.supervisor(self.fixture.runtime)
        self.service=OriginalV10MutableCoreRunnerServiceLifetime(
            self.supervisor,explicit_development_opt_in=True,
        )

    async def signed(self,client,name,args,num):
        return await self.base.base.rpc(
            client,name,args,num,self.base.base.headers,
        )

    def assert_original_safe(self):
        self.fixture.untouched()
        self.assertEqual(self.service.phase,"stopped")
        self.assertEqual(self.supervisor.phase,"stopped")
        self.assertIsNone(self.supervisor.runner_pid)
        self.assertIsNone(self.supervisor.bound_port)
        self.assertFalse(self.fixture.runtime.files.lease.active)

    def test_real_long_lived_original_signed_https_MCP_trusted_clean_stop_and_recovered_core(self):
        owner=self.fixture.sdk.fixture.admin_principal
        self.fixture.runtime.projects.scheduler.create_owner(
            owner,"Original source-migrated long-lived Core owner",
        )
        saved=self.fixture.runtime.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="long-lived-clean-original-v9-source.txt",
            data=b"long-lived-real-signed-Core-and-Rust-persistent-bytes",
        )
        async def service_loop():
            task=asyncio.create_task(self.service.serve())
            port=await asyncio.wait_for(self.service.wait_until_ready(),timeout=25)
            self.assertEqual(port,self.supervisor.bound_port)
            self.assertEqual(self.service.phase,"live")
            self.assertTrue(self.supervisor._runner.healthy_by_host())
            verify=ssl.create_default_context(cafile=str(self.base.base.ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                project=await self.signed(client,"v10_core_projects_tasks",{
                    "action":"create_project","name":"Real original long-lived owner",
                },901)
                self.assertEqual(project.status_code,200,project.text[:200])
                know=await self.signed(client,"v10_core_knowledge",{
                    "action":"create","kind":"memory",
                    "title":"Long-lived original signed Core",
                    "content":"source-backed-first-party-Wasmtime-Rust-service",
                },902)
                self.assertEqual(know.status_code,200,know.text[:200])
                files=await self.signed(
                    client,"v10_core_files",{"action":"list"},903,
                )
                self.assertEqual(files.status_code,200,files.text[:200])
                self.assertIn(saved["id"],files.text)
                self.assertFalse(self.service.requested_stop)
                self.service.request_shutdown_by_host("SIGTERM")
                self.assertTrue(self.service.requested_stop)
            receipt=await asyncio.wait_for(task,timeout=20)
            self.assertTrue(receipt["real_signed_jwt_ASGI_FastMCP_listener_drained"])
            self.assertTrue(receipt["actual_compiled_rust_runner_exact_kernel_child_reaped"])
            self.assertTrue(receipt["original_source_kernel_SQLite_and_blobs_leases_released_after_sdk_drain"])
            self.assertEqual(receipt["trusted_host_stop_reason"],"SIGTERM")
            self.assertEqual(receipt["clean_signed_original_generation"],1)
            self.assertIsNotNone(receipt["trusted_independent_host_generation_head_sha256"])
            self.assertFalse(receipt["automatic_restart_or_mail_replay_allowed"])
            self.assertFalse(receipt["production_ready"])
            return receipt
        receipt=asyncio.run(service_loop())
        self.assert_original_safe()
        proof=self.base.host_load(
            1,receipt["trusted_independent_host_generation_head_sha256"],
        )
        reopened=self.fixture.open_core(recovered_clean_generation_by_host=proof)
        self.addCleanup(reopened.close)
        self.assertEqual(
            reopened.files.store.read_text(saved["id"])["text"],
            "long-lived-real-signed-Core-and-Rust-persistent-bytes",
        )
        self.assertTrue(any(
            r["title"]=="Long-lived original signed Core"
            for r in reopened.knowledge.knowledge.list_items(
                owner_id=owner,project_id="tenant-a",include_global=False,
            )
        ))
        self.fixture.untouched()
        with self.assertRaises(OriginalV10MutableCoreRunnerServiceDenied):
            asyncio.run(self.service.serve())

    def test_actual_runner_sigkill_during_long_lived_signed_core_is_fault_not_clean_HMAC(self):
        async def service_loop():
            task=asyncio.create_task(self.service.serve())
            port=await asyncio.wait_for(self.service.wait_until_ready(),timeout=25)
            verify=ssl.create_default_context(cafile=str(self.base.base.ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                response=await self.signed(
                    client,"v10_core_files",{"action":"list"},911,
                )
                self.assertEqual(response.status_code,200,response.text[:200])
            victim=self.supervisor.runner_pid
            self.assertIsNotNone(victim)
            os.kill(victim,signal.SIGKILL)
            with self.assertRaises(OriginalV10MutableCoreRunnerServiceDenied):
                await asyncio.wait_for(task,timeout=14)
        asyncio.run(service_loop())
        self.assert_original_safe()
        self.assertTrue(self.supervisor.failed_closed)
        self.assertIsNone(self.supervisor.clean_generation_receipt)
        self.assertIsNone(self.supervisor.clean_host_witness_receipt)
        self.assertFalse(self.base.generation["journal"].exists())
        self.assertFalse(self.base.head["root"].exists())

    def test_cancelled_original_signed_core_service_never_seals_false_clean_shutdown(self):
        async def service_loop():
            task=asyncio.create_task(self.service.serve())
            await asyncio.wait_for(self.service.wait_until_ready(),timeout=25)
            self.assertTrue(self.supervisor._runner.healthy_by_host())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        asyncio.run(service_loop())
        self.assert_original_safe()
        self.assertTrue(self.supervisor.failed_closed)
        self.assertIsNone(self.supervisor.clean_generation_receipt)
        self.assertIsNone(self.supervisor.clean_host_witness_receipt)
        self.assertFalse(self.base.generation["journal"].exists())
        self.assertFalse(self.base.head["root"].exists())


if __name__=="__main__":
    unittest.main()

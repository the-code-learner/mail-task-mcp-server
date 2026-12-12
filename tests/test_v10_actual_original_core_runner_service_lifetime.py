"""Actual long-lived original eight-service HTTPS Core + Rust Runner.

Uses one genuine original Core, signed JWT/MCP HTTPS, real Wasmtime kernel
child, real Linux SIGKILL and source-pinned legacy DATA/keys from fixtures.
No simulation of the supervisor, no SMTP/IMAP or user v9 installation.
"""
from __future__ import annotations

import asyncio
import json
import os
import select
import signal
import subprocess
import sys
import unittest

from test_v10_actual_original_core_runner_supervisor import (
    RealOriginalCoreRunnerUnifiedSupervisorTests,
)
from postmaster.core_v10_service_lifetime import (
    OriginalV10CoreRunnerServiceLifetime,
    V10OriginalServiceLifetimeDenied,
)


class RealOriginalCoreRunnerLongLivedServiceTests(unittest.TestCase):
    def setUp(self):
        if os.name!="posix" or os.geteuid()!=65532:
            self.fail("mandatory exact nonroot original Linux signed service fixture")
        original=RealOriginalCoreRunnerUnifiedSupervisorTests(
            "test_real_signed_original_eight_service_https_mcp_and_rust_wit_together"
        )
        original.setUp()
        self.addCleanup(original.doCleanups)
        self.fixture=original

    def lifetime(self,*,optin=True,signals=False):
        return OriginalV10CoreRunnerServiceLifetime(
            self.fixture.supervisor(),explicit_development_opt_in=optin,
            register_process_signals=signals,
        )

    def assert_reaped(self,service):
        self.assertEqual(service.phase,"stopped")
        self.assertIsNone(service.bound_port)
        self.assertIsNone(service._supervisor.child_pid)
        self.assertIsNone(service._supervisor.bound_port)
        self.assertFalse(self.fixture.fixture.policy.active)
        self.assertEqual(self.fixture.fixture.client.send_calls,0)
        self.assertIsNone(self.fixture.fixture.service._thread)
        self.assertIsNone(self.fixture.fixture.scheduler._thread)

    def test_true_long_lived_signed_https_mcp_service_until_host_shutdown(self):
        async def run():
            service=self.lifetime()
            live=asyncio.create_task(service.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),20)
            child=service._supervisor.child_pid
            self.assertTrue(child>1)
            self.assertNotEqual(child,os.getpid())
            self.assertEqual(service.phase,"live")
            await self.fixture.original.actual_https(port)
            self.assertFalse(live.done())
            service.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(live,20)
            self.assertTrue(receipt["host_shutdown_requested"])
            self.assertEqual(receipt["stop_reason"],"operator")
            self.assertTrue(receipt["rust_runner_kernel_child_reaped"])
            self.assertTrue(receipt["original_core_https_listener_closed"])
            self.assertFalse(receipt["automatic_restart_or_mail_replay"])
            self.assertFalse(receipt["full_v10_daemon_operational"])
            self.assertFalse(receipt["production_ready"])
            self.assertFalse(receipt["live_cutover_authorized"])
            await service.wait_until_stopped()
            self.assert_reaped(service)
        asyncio.run(run())
        self.fixture.original.assert_original_untouched()

    def test_real_sigkill_runner_fault_stops_https_and_fences_old_core(self):
        async def run():
            service=self.lifetime()
            running=asyncio.create_task(service.serve())
            await asyncio.wait_for(service.wait_until_ready(),20)
            os.kill(service._supervisor.child_pid,signal.SIGKILL)
            with self.assertRaises(V10OriginalServiceLifetimeDenied):
                await asyncio.wait_for(running,20)
            self.assertTrue(service._supervisor.failed_closed)
            await service.wait_until_stopped()
            self.assert_reaped(service)
        asyncio.run(run())
        self.fixture.original.assert_original_untouched()

    def test_unexpected_https_exit_revokes_live_rust_and_return_denied(self):
        async def run():
            service=self.lifetime()
            running=asyncio.create_task(service.serve())
            await asyncio.wait_for(service.wait_until_ready(),20)
            service._supervisor._https._server.should_exit=True
            with self.assertRaises(V10OriginalServiceLifetimeDenied):
                await asyncio.wait_for(running,20)
            self.assertTrue(service._supervisor.failed_closed)
            self.assert_reaped(service)
        asyncio.run(run())

    def test_original_scheduler_tamper_causes_no_smtp_replay_and_shutdown(self):
        async def run():
            service=self.lifetime()
            running=asyncio.create_task(service.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),20)
            await self.fixture.original.actual_https(port,tamper=True)
            with self.assertRaises(V10OriginalServiceLifetimeDenied):
                await asyncio.wait_for(running,20)
            self.assert_reaped(service)
        asyncio.run(run())
        self.assertEqual(self.fixture.fixture.client.send_calls,0)

    def test_async_cancellation_fences_and_reaps_kernel_child(self):
        async def run():
            service=self.lifetime()
            task=asyncio.create_task(service.serve())
            await asyncio.wait_for(service.wait_until_ready(),20)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await asyncio.wait_for(service.wait_until_stopped(),20)
            self.assert_reaped(service)
        asyncio.run(run())

    def test_single_start_no_replay_new_incarnation_after_normal_shutdown(self):
        async def run():
            service=self.lifetime()
            task=asyncio.create_task(service.serve())
            await asyncio.wait_for(service.wait_until_ready(),20)
            with self.assertRaises(V10OriginalServiceLifetimeDenied):
                await service.serve()
            service.request_shutdown_by_host("SIGTERM")
            receipt=await asyncio.wait_for(task,20)
            self.assertEqual(receipt["stop_reason"],"SIGTERM")
            self.assert_reaped(service)
            with self.assertRaises(V10OriginalServiceLifetimeDenied):
                await service.serve()
        asyncio.run(run())
        self.fixture.original.assert_original_untouched()

    def test_no_development_opt_in_or_prestart_untrusted_shutdown(self):
        with self.assertRaises(V10OriginalServiceLifetimeDenied):
            self.lifetime(optin=False)
        service=self.lifetime()
        with self.assertRaises(V10OriginalServiceLifetimeDenied):
            service.request_shutdown_by_host("SIGTERM")
        with self.assertRaises(V10OriginalServiceLifetimeDenied):
            service.request_shutdown_by_host("smtp_send")
        self.assertEqual(service.phase,"unstarted")
        self.assertIsNone(service._supervisor.child_pid)


    def test_actual_kernel_sigterm_subprocess_reaps_original_runner(self):
        # The real kernel SIGTERM reaches the CHILD Core process, not this
        # test runner: its asyncio signal handler must perform the complete
        # 8-service HTTPS/Wasmtime ordered shutdown without any mail send.
        env={
            "POSTMASTER_V10_DEV_ONLY":"1",
            "PYTHONUNBUFFERED":"1",
            "PYTHONDONTWRITEBYTECODE":"1",
            "PYTHONPATH":"/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci",
            "HOME":"/tmp",
            "PATH":"/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
        }
        cmd=[
            sys.executable,
            "/opt/postmaster/ci/v10_container_long_lived_service_child.py",
            "--ci-original-sigterm-service",
        ]
        child=subprocess.Popen(
            cmd,env=env,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            readable,_,_=select.select([child.stdout],[],[],45)
            self.assertTrue(readable,"real Core child never became HTTPS/MCP ready")
            line=child.stdout.readline()
            started=json.loads(line)
            self.assertEqual(started["phase"],"ready")
            self.assertEqual(started["core_pid"],child.pid)
            self.assertGreater(started["runner_pid"],1)
            self.assertNotEqual(started["runner_pid"],child.pid)
            self.assertTrue(started["actual_https_mcp_signed_admission_verified"])
            self.assertIsNone(child.poll())
            child.send_signal(signal.SIGTERM)
            stdout,stderr=child.communicate(timeout=45)
            self.assertEqual(child.returncode,0,
                             "original Core SIGTERM cleanup refused")
            rows=[json.loads(line) for line in stdout.splitlines() if line.strip()]
            self.assertEqual(len(rows),1)
            result=rows[0]
            self.assertEqual(result["phase"],"stopped")
            self.assertEqual(result["stop_reason"],"SIGTERM")
            self.assertTrue(result["original_rust_kernel_child_reaped"])
            self.assertTrue(result["core_mcp_readiness_revoked"])
            self.assertFalse(result["smtp_or_scheduler_send_started"])
            self.assertFalse(result["production_ready"])
            self.assertFalse(result["live_cutover_authorized"])
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=15)


if __name__=="__main__":
    unittest.main()

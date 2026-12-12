"""Source-backed original eight-service HTTPS + real Rust Runner supervisor.

All cases execute original Wasmtime binary, real owner-pinned Core
Starlette/FastMCP, authentic TLS/TCP and Cloudflare Access JWT against
private v9-fixture clones. No actual user mail or provider egress.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

import httpx
from starlette.applications import Starlette

from postmaster.core_v10_runner_supervisor import (
    OriginalV10CoreRunnerSupervisor,V10OriginalCoreRunnerSupervisorDenied,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from test_v10_actual_original_core_https_host import (
    RealOriginalV10HTTPSHostOperationalTests,
)
from v10_container_real_loopback_tls_core import _ORIGINAL_HOST,_original_snapshot


_ID_SHA=hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest()


class RealOriginalCoreRunnerUnifiedSupervisorTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not hasattr(os,"pidfd_open")
            or not hasattr(socket,"SO_PEERCRED")
        ):
            self.fail("mandatory nonroot real Linux signed original Core+Runner, no skips")
        self.original=RealOriginalV10HTTPSHostOperationalTests(
            "test_real_https_signed_original_core_mcp_jwt_and_stop"
        )
        self.original.setUp()
        self.addCleanup(self.original.doCleanups)
        self.private=tempfile.TemporaryDirectory(
            prefix="v10-unified-core-runner-",dir="/tmp",
        )
        self.addCleanup(self.private.cleanup)
        self.dir=Path(self.private.name)
        self.binary=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        if not self.binary.is_file() or self.binary.is_symlink():
            self.fail("original source-built compiled Rust Wasmtime binary mandatory")
        self.digest=hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.identity=VerifiedArtifact(
            "com.postmaster.smoke","inst_smoke123",_ID_SHA,
        )
        self.fixture=self.original.fixture

    def supervisor(self,*,identity=None,digest=None,app=None,optin=True,connections=8,runner_dir=None):
        return OriginalV10CoreRunnerSupervisor(
            app=self.fixture.app if app is None else app,
            tls_cert_file=self.original.cert,
            tls_key_file=self.original.key,
            runner_binary=self.binary,
            expected_original_runner_sha256=self.digest if digest is None else digest,
            runner_private_directory=self.dir if runner_dir is None else runner_dir,
            startup_signed_wit_identity=self.identity if identity is None else identity,
            runner_max_connections=connections,
            explicit_development_opt_in=optin,
        )

    def assert_original_safe(self):
        self.assertEqual(self.fixture.client.send_calls,0)
        self.assertIsNone(self.fixture.service._thread)
        self.assertIsNone(self.fixture.scheduler._thread)

    async def signed_get(self,port):
        trust=ssl.create_default_context(cafile=str(self.original.ca))
        trust.verify_mode=ssl.CERT_REQUIRED
        trust.check_hostname=True
        async with httpx.AsyncClient(
            verify=trust,trust_env=False,
            base_url=f"https://127.0.0.1:{port}",
            timeout=httpx.Timeout(5.0),http2=False,
        ) as client:
            return await client.get(
                "/admin/v10/files",
                headers={**self.fixture.headers,"Host":_ORIGINAL_HOST},
            )

    async def assert_failed_and_reaped(self,h):
        await asyncio.wait_for(h.wait_for_failure(),timeout=8)
        self.assertFalse(self.fixture.policy.active)
        self.assertTrue(h.failed_closed)
        await asyncio.wait_for(h.wait_for_stopped(),timeout=9)
        self.assertEqual(h.phase,"stopped")
        self.assertIsNone(h.child_pid)
        self.assertIsNone(h.bound_port)
        self.assert_original_safe()

    def test_real_signed_original_eight_service_https_mcp_and_rust_wit_together(self):
        async def run():
            h=self.supervisor()
            report=await h.start()
            try:
                self.assertEqual(
                    report["kind"],
                    "postmaster.v10.preproduction.original-core-runner-supervisor.v1",
                )
                self.assertTrue(report["actual_compiled_rust_wasmtime_startup_wit_verified"])
                self.assertTrue(report["original_core_parent_kernel_uid_pid_and_pidfd"])
                self.assertTrue(report["real_original_signed_eight_service_core_https_started"])
                self.assertFalse(report["production_ready"])
                self.assertFalse(report["live_cutover_authorized"])
                self.assertEqual(h.phase,"live")
                self.assertTrue(h._runner.healthy_by_host())
                self.assertTrue(self.fixture.policy.active)
                await self.original.actual_https(h.bound_port)
                self.assertFalse(h.failed_closed)
            finally:
                await h.stop()
            self.assertEqual(h.phase,"stopped")
            self.assertFalse(self.fixture.policy.active)
            self.assertIsNone(h.child_pid)
        asyncio.run(run())
        self.original.assert_original_untouched()

    def test_real_sigkill_runner_fences_actual_tls_to_503_and_auto_stops_core(self):
        async def run():
            h=self.supervisor()
            await h.start()
            port=h.bound_port
            pid=h.child_pid
            try:
                os.kill(pid,signal.SIGKILL)
                # Confirm the real Linux kernel processed SIGKILL. A process
                # is not dead synchronously at the instant os.kill returns.
                for _ in range(90):
                    if not h._runner.healthy_by_host():
                        break
                    await asyncio.sleep(.01)
                self.assertFalse(h._runner.healthy_by_host())
                # The ASGI extra gate is synchronous, so no stale Core
                # browser or MCP handler can receive a post-SIGKILL request.
                response=await self.signed_get(port)
                self.assertEqual(response.status_code,503)
                await self.assert_failed_and_reaped(h)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_real_sigterm_runner_detected_by_pidfd_and_reaps_both(self):
        async def run():
            h=self.supervisor()
            await h.start()
            try:
                os.kill(h.child_pid,signal.SIGTERM)
                await self.assert_failed_and_reaped(h)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_real_https_uvicorn_unexpected_exit_fences_and_kills_rust(self):
        async def run():
            h=self.supervisor()
            await h.start()
            child=h._runner._child
            try:
                h._https._server.should_exit=True
                await self.assert_failed_and_reaped(h)
                self.assertIsNotNone(child.poll())
            finally:
                await h.stop()
        asyncio.run(run())

    def test_original_scheduler_tamper_revokes_live_https_503_and_runner(self):
        async def run():
            h=self.supervisor()
            await h.start()
            try:
                await self.original.actual_https(h.bound_port,tamper=True)
                await self.assert_failed_and_reaped(h)
            finally:
                await h.stop()
        asyncio.run(run())
        after=_original_snapshot(self.fixture)
        self.assertEqual(after["keys"],self.original.before["keys"])
        self.assertEqual(after["sources"],self.original.before["sources"])

    def test_same_uid_unrelated_linux_process_still_denied_before_runner_json(self):
        async def run():
            h=self.supervisor(connections=5)
            await h.start()
            try:
                script=(
                    "import socket,sys\n"
                    "with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:\n"
                    " s.settimeout(4); s.connect(sys.argv[1])\n"
                    " b=b''\n"
                    " while not b.endswith(b'\\n'):\n"
                    "  part=s.recv(4096)\n"
                    "  if not part: break\n"
                    "  b+=part\n"
                    " print(b.decode('ascii'),end='')\n"
                )
                intruder=subprocess.run(
                    [sys.executable,"-c",script,str(h._runner._socket)],
                    env={"LANG":"C.UTF-8"},capture_output=True,timeout=8,
                    check=False,
                )
                self.assertEqual(intruder.returncode,0)
                self.assertEqual(
                    json.loads(intruder.stdout),
                    {"ok":False,"error":"unauthorized_peer"},
                )
                self.assertEqual(h._runner.probe(self.identity),1)
                self.assertEqual((await self.signed_get(h.bound_port)).status_code,200)
            finally:
                await h.stop()
        asyncio.run(run())
        self.original.assert_original_untouched()

    def test_second_launch_refused_while_actual_https_and_rust_remain_live(self):
        async def run():
            h=self.supervisor()
            await h.start()
            port,pid=h.bound_port,h.child_pid
            try:
                with self.assertRaises(V10OriginalCoreRunnerSupervisorDenied):
                    await h.start()
                self.assertEqual((h.bound_port,h.child_pid),(port,pid))
                self.assertEqual((await self.signed_get(port)).status_code,200)
            finally:
                await h.stop()
        asyncio.run(run())
        self.original.assert_original_untouched()

    def test_untrusted_signed_wit_artifact_prevents_http_socket_and_reaps_runner(self):
        fake=VerifiedArtifact("com.postmaster.smoke","inst_smoke123","f"*64)
        async def run():
            h=self.supervisor(identity=fake)
            with self.assertRaises(V10OriginalCoreRunnerSupervisorDenied):
                await h.start()
            self.assertIsNone(h.bound_port)
            self.assertIsNone(h.child_pid)
            self.assertFalse(self.fixture.policy.active)
            self.assertEqual(h.phase,"stopped")
        asyncio.run(run())
        self.assert_original_safe()

    def test_wrong_original_elf_sha_fails_before_network_ingress_or_rust_launch(self):
        async def run():
            h=self.supervisor(digest="f"*64)
            with self.assertRaises(V10OriginalCoreRunnerSupervisorDenied):
                await h.start()
            self.assertIsNone(h.child_pid)
            self.assertIsNone(h.bound_port)
            self.assertFalse(self.fixture.policy.active)
        asyncio.run(run())
        self.assert_original_safe()

    def test_weak_tls_key_stops_already_verified_runner_before_any_https_listener(self):
        self.original.key.chmod(0o644)
        async def run():
            h=self.supervisor()
            with self.assertRaises(V10OriginalCoreRunnerSupervisorDenied):
                await h.start()
            self.assertIsNone(h.child_pid)
            self.assertIsNone(h.bound_port)
            self.assertFalse(self.fixture.policy.active)
            self.assertEqual(h.phase,"stopped")
        asyncio.run(run())
        self.assert_original_safe()

    def test_foreign_starlette_app_cannot_be_substituted_for_original_signed_core(self):
        with self.assertRaises(Exception):
            self.supervisor(app=Starlette())
        self.assert_original_safe()

    def test_stale_private_runner_socket_after_sigkill_blocks_new_incarnation(self):
        async def run():
            h=self.supervisor()
            await h.start()
            try:
                os.kill(h.child_pid,signal.SIGKILL)
                await self.assert_failed_and_reaped(h)
                self.assertTrue(h._runner._socket.exists())
                second=self.supervisor()
                with self.assertRaises(V10OriginalCoreRunnerSupervisorDenied):
                    await second.start()
                self.assertIsNone(second.bound_port)
                self.assertIsNone(second.child_pid)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_removed_runner_uds_without_process_exit_still_revokes_core_and_reaps(self):
        async def run():
            h=self.supervisor()
            await h.start()
            try:
                h._runner._socket.unlink()
                await self.assert_failed_and_reaped(h)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_core_owner_must_explicitly_optin_before_constructing_both(self):
        with self.assertRaises(V10OriginalCoreRunnerSupervisorDenied):
            self.supervisor(optin=False)
        self.assert_original_safe()


if __name__=="__main__":
    unittest.main()

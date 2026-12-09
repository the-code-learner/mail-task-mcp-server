"""Fail-closed source admission: actual trusted TLS MCP -> signed Rust Wasmtime.

This gate cannot replace the three genuine nonroot OCI network TLS tests.
It prevents silently replacing the original composed path with fake transports,
skipped tests, hostname-disabled verification, untrusted public listeners, or
weakened release/refusal, preserving all prior v9 compatibility gates.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_REAL=(_ROOT/"tests/test_v10_core_real_tls_mcp_signed_wasmtime_e2e.py").read_text()
_PROBE=(_ROOT/"ci/v10_container_real_tls_mcp_signed_wasmtime_probe.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_OLD=(_ROOT/"tests/test_v10_core_actual_mcp_signed_wasmtime_e2e.py").read_text()


class ActualOriginalTLSMCPWasmtimeAdmission(unittest.TestCase):
    def test_real_https_owns_single_run_official_sdk_lifespan(self):
        parent=(_ROOT/"tests/test_v10_core_actual_mcp_signed_wasmtime_e2e.py").read_text()
        self.assertIn('if getattr(self,"_v10_real_tls_test_owns_lifespan",False) is True:',parent)
        self.assertIn("self._mcp_server_task=asyncio.create_task(",parent)
        self.assertIn("self._mcp_stop.set()",parent)
        self.assertIn("self._v10_real_tls_test_owns_lifespan=True",_REAL)
        self.assertIn("self.assertIsNone(self._mcp_server_task)",_REAL)
        self.assertIn('lifespan="on"',_REAL)
        self.assertNotIn('lifespan="off"',_REAL)

    def test_exact_three_real_https_composed_cases(self):
        self.assertEqual(_REAL.count("    async def test_real_https_"),3)
        self.assertIn("OriginalMCPJWTToRealSignedWasmtimeTests",_REAL)
        self.assertIn("await super().asyncSetUp()",_REAL)
        self.assertEqual(_PROBE.count("    \"test_real_https_"),3)
        self.assertIn("loader.loadTestsFromName(_CLASS+\".\"+method)",_PROBE)
        self.assertIn("result.testsRun!=3",_PROBE)

    def test_ephemeral_x509_hostname_and_verified_tcp_not_asgi_mock(self):
        for needle in (
            "_make_ephemeral_tls(",
            "uvicorn.Config(",
            "uvicorn.Server(",
            "self.server.serve()",
            'host=_LOOPBACK,port=0',
            'address[0],_LOOPBACK',
            'sockets[0].family,socket.AF_INET',
            "ssl.create_default_context(cafile=str(ca))",
            "ssl.CERT_REQUIRED",
            "verify=self.tls_context",
            "httpx.AsyncClient(",
            "self.tls_origin=f\"https://",
            'response.http_version,\"HTTP/1.1\"',
        ):
            self.assertIn(needle,_REAL)
        self.assertNotIn("ASGITransport(",_REAL)
        self.assertNotIn("verify=False",_REAL)
        self.assertNotIn("check_hostname=False",_REAL)

    def test_actual_signed_jwt_consent_and_real_four_import_response(self):
        for needle in (
            "self.user_approve_five_independent_browser_rights()",
            "self.base.verified.wit_contract.digest",
            'receipt["score"],2297',
            '"postmaster_tool_search"',
            '"postmaster_tool_describe"',
            '"postmaster_tool_invoke"',
            "self.base.services._leases,{}",
            "FakeConnection.events",
        ):
            self.assertIn(needle,_REAL)
        self.assertIn("original.bridge",_OLD)
        self.assertIn("self.base._host_caller_ref[0]=self.caller",_OLD)

    def test_cannot_use_untrusted_cert_or_wrong_host_or_missing_jwt(self):
        for needle in (
            "with self.assertRaises(httpx.ConnectError):",
            '"Host":"evil.example.invalid"',
            'if k.lower()!="cf-access-jwt-assertion"',
            "self.original.owner_jwt",
            'schema="f"*64',
            "self.assertEqual(FakeConnection.events,[])",
        ):
            self.assertIn(needle,_REAL)

    def test_actual_browser_owner_revocation_and_session_logout(self):
        for needle in (
            'self.original.revoke_original_owner("contact_1")',
            "self.base.authority.revoke_session_by_host(",
            "self.assertEqual((await self.tls_invoke()).status_code,403)",
            "len([x for x in FakeConnection.events if x[0]==\"send\"]),1",
        ):
            self.assertIn(needle,_REAL)

    def test_actual_oci_mode_is_nonroot_networkless_no_mounts(self):
        for needle in (
            '--ci-real-tls-mcp-signed-wasmtime',
            'os.geteuid()!=65532',
            'socket.if_nameindex()',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
            '"POSTMASTER_V10_DEV_ONLY"',
            "result.skipped or result.expectedFailures",
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_PROBE)
        self.assertIn('"--ci-real-tls-mcp-signed-wasmtime"',_BOOT)
        self.assertIn("run_original_real_tls_mcp_signed_wasmtime()",_BOOT)
        self.assertIn("ci/v10_container_real_tls_mcp_signed_wasmtime_probe.py",_DOCKER)

    def test_real_oci_workflow_retains_all_prior_original_evidence(self):
        for needle in (
            "--ci-real-tls-mcp-signed-wasmtime",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            "HostConfig.ReadonlyRootfs",
            'row["real_tls_signed_mcp_rust_guest_test_cases"]==3',
            "--ci-actual-mcp-signed-wasmtime",
            "--ci-real-loopback-https",
            "--ci-signed-plugin-full-chain",
        ):
            self.assertIn(needle,_CI)
        self.assertIn("--ci-persistent-v9-seed",_BOOT)

    def test_no_production_promotion_or_external_provider_claim(self):
        for needle in (
            '"original_provider_response":"synthetic-in-process-HTTPS-only"',
            '"external_network_enabled":False',
            '"published_production_tls_service":False',
            '"full_v10_daemon_operational":False',
            '"production_ready":False',
        ):
            self.assertIn(needle,_PROBE)
        self.assertNotIn("SMTP_HOST=",_REAL)
        self.assertNotIn("IMAP_HOST=",_REAL)


if __name__=="__main__":
    unittest.main()

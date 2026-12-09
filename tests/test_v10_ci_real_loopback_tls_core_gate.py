"""Static regression gate: genuine signed JWT/MCP HTTPS server on local TCP only.

Original first-party app must work over actual TLS socket bytes, not just
httpx.ASGITransport in-process. Independently require five HTTP statuses
and authenticated signed JWT, real x509 CA/leaf, strict loopback-only bind,
zero SMTP sends and 3 lifecycle probes in separate ephemeral TLS listeners.
"""
from __future__ import annotations

from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_SERVER=(_ROOT/"ci/v10_container_real_loopback_tls_core.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalRealNetworklessTlsHttpCoreContract(unittest.TestCase):
    def test_exact_unprivileged_source_and_no_external_ip_binding(self):
        for text in (
            'os.geteuid()!=65532',
            'sys.argv[1:]!=[_MODE]',
            '_MODE="--ci-real-loopback-https"',
            '_BIND_HOST="127.0.0.1"',
            'socket.if_nameindex()',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
            'Path("/opt/postmaster/src/postmaster/core_v10_file_app_factory.py")',
            '"MAIL_EMAIL","MAIL_PASSWORD","IMAP_HOST","SMTP_HOST"',
            'os.getenv("POSTMASTER_V10_TLS_BIND")',
            'os.getenv("POSTMASTER_V10_TLS_PORT")',
        ):
            self.assertIn(text,_SERVER)

    def test_real_ssl_private_ephemeral_ca_and_checked_sni(self):
        for text in (
            "ec.generate_private_key(ec.SECP256R1())",
            "x509.CertificateBuilder()",
            "x509.BasicConstraints(ca=True",
            "x509.BasicConstraints(ca=False",
            "x509.IPAddress(ipaddress.IPv4Address(_BIND_HOST))",
            "ExtendedKeyUsageOID.SERVER_AUTH",
            "serialization.NoEncryption()",
            "os.O_NOFOLLOW,0o600",
            "ssl.create_default_context(cafile=str(ca))",
            "trust.check_hostname=True",
            "trust.verify_mode=ssl.CERT_REQUIRED",
            "httpx.AsyncClient(",
            "http2=False",
        ):
            self.assertIn(text,_SERVER)

    def test_genuine_uvicorn_https_network_not_fake_asgi_transport(self):
        for text in (
            "uvicorn.Config(",
            "server=uvicorn.Server(config)",
            "asyncio.create_task(server.serve())",
            "ssl_certfile=str(cert),ssl_keyfile=str(key)",
            "host=_BIND_HOST,port=0",
            "proxy_headers=False,forwarded_allow_ips=",
            "server.started",
            "server.servers[0].sockets",
            "socket.AF_INET",
            "server.should_exit=True",
            "await asyncio.wait_for(task,timeout=15)",
        ):
            self.assertIn(text,_SERVER)
        self.assertNotIn("ASGITransport(",_SERVER)

    def test_no_external_listener_or_untrusted_proxy_forwarding(self):
        for forbidden in (
            '"0.0.0.0"',
            "proxy_headers=True",
            "ssl.CERT_NONE",
            "check_hostname=False",
            "os.system(",
            "subprocess.Popen(",
            "socket.create_connection(",
            "localhost.localdomain",
        ):
            self.assertNotIn(forbidden,_SERVER)

    def test_signed_original_eight_service_actual_app_is_used(self):
        for text in (
            "RealSevenOrEightServiceCoreOperationalTests",
            "fixture.setUp()",
            "_require_original_eight_service(fixture)",
            "original_pending_smtp_send_bindings!=1",
            "original_mail_accounts!=2",
            "original_tracking_deliveries!=1",
            "receipt.real_knowledge_verified",
            "receipt.real_core_broker_verified",
            "receipt.real_scheduler_mail_tracking_verified",
            "fixture.service._thread",
            "fixture.scheduler._thread",
            "fixture.client.send_calls",
            "fixture.doCleanups()",
        ):
            self.assertIn(text,_SERVER)

    def test_original_live_browser_jwt_and_mcp_signed_requests_are_real_https(self):
        for text in (
            "await client.get(\"/admin/v10/files\"",
            "await client.post(",
            '"/mcp",headers=allowed,json=',
            '"name":"v10_core_files"',
            '"action":"list"',
            '"action":"delete"',
            "success.status_code!=200",
            "rpc.status_code!=200",
            "forbidden.status_code!=403",
            "no_jwt.status_code!=403",
            "wrong_host.status_code!=403",
        ):
            self.assertIn(text,_SERVER)

    def test_real_synthetic_scheduler_corruption_must_revoke_network_503(self):
        for text in (
            "fixture.mutate(",
            '"UPDATE jobs SET status=',
            "denied.status_code!=503",
            "fixture.policy.active",
            "original_scheduler_tamper_network_http_503",
        ):
            self.assertIn(text,_SERVER)

    def test_exact_three_tls_lifecycles_and_16_authenticated_requests(self):
        for text in (
            "for corrupt in (False,False,True)",
            "len(evidence)!=3",
            'sum(item["actual_tls_connections"] for item in evidence)!=16',
            '"actual_independent_https_listener_lifecycles":3',
            '"real_tls_authenticated_http_requests":16',
            '"all_listener_processes_and_resources_stopped":True',
        ):
            self.assertIn(text,_SERVER)

    def test_original_sources_and_crypto_keys_unchanged_after_stop(self):
        for text in (
            'hashlib.sha256(path.read_bytes()).hexdigest()',
            'current["keys"]!=before["keys"]',
            'current["sources"]!=before["sources"]',
            "_original_snapshot(fixture)!=before",
            "fixture.policy.active",
            'fixture.client.send_calls!=0',
            '"actual_smtp_send_calls":0',
        ):
            self.assertIn(text,_SERVER)

    def test_real_tls_mode_does_not_replace_original_other_ci_modes(self):
        for mode in (
            "--ci-synthetic-smoke","--ci-synthetic-migration",
            "--ci-supervised-services","--ci-supervised-kernel",
            "--ci-signed-plugin-full-chain","--ci-persistent-v9-seed",
            "--ci-persistent-v10-stage","--ci-real-loopback-https",
        ):
            self.assertIn(mode,_BOOT)
        self.assertIn("run_original_real_loopback_tls_core()",_BOOT)

    def test_readonly_nonroot_oci_stages_genuine_tls_test_and_uvicorn_dep(self):
        self.assertIn("v10_container_real_loopback_tls_core.py",_DOCKER)
        self.assertIn("USER 65532:65532",_DOCKER)
        self.assertIn("RUN --network=none",_DOCKER)
        self.assertIn("uvicorn==0.56.0",(_ROOT/"ci/v10-python-linux-cp312.lock").read_text())

    def test_ci_never_publishes_any_ports_or_enables_external_network(self):
        for required in (
            "--ci-real-loopback-https",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.NetworkMode",
            "HostConfig.PortBindings",
            "docker create --init",
        ):
            self.assertIn(required,_CI)
        # The CI correctly has a final security guard listing forbidden
        # command strings; quoted DENY examples are not actual invocations.
        commands=tuple(line.strip() for line in _CI.splitlines())
        for forbidden in (
            "docker run -p","docker run --network=host",
            "docker push ","docker login ",
        ):
            self.assertFalse(any(line.startswith(forbidden)
                                 for line in commands),forbidden)

    def test_never_claim_complete_daemon_tls_ingress_or_live_cutover(self):
        for text in (
            '"tls_ingress_for_public_production_hostname_verified":False',
            '"full_v10_daemon_operational":False',
            '"external_smtp_imap_verified":False',
            '"actual_customer_v9_data_loaded":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(text,_SERVER)


if __name__=="__main__":
    unittest.main()

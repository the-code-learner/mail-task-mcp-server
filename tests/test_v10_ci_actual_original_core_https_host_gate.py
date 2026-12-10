"""Source contract: real bounded HTTPS host, source-verified actual Core and JWT.

This guard is fast stdlib on host CI, while actual original eight-service
real SSL/TCP tests are mandatory inside the independently reimported OCI.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalCoreVerifiedHTTPSHostSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_exact_original_starlette_signed_mcp_file_and_readiness_types(self):
        src=self.read("src/postmaster/core_v10_supervised_https_host.py")
        for marker in (
            "CoreV10LiveFileMcpReadiness",
            "CoreMcpFileStoreV10",
            "MCPServer",
            'getattr(state,"v10_core_signed_browser",None)',
            'getattr(state,"v10_core_live_readiness_receipt","invalid") is not None',
        ):
            self.assertIn(marker,src)

    def test_socket_is_real_prebound_only_on_ipv4_loopback(self):
        src=self.read("src/postmaster/core_v10_supervised_https_host.py")
        self.assertIn('socket.socket(socket.AF_INET,socket.SOCK_STREAM)',src)
        self.assertIn('sock.bind(("127.0.0.1",0))',src)
        self.assertIn('server.serve(sockets=[sock])',src)
        self.assertIn('actual.family!=socket.AF_INET',src)
        self.assertNotIn('"0.0.0.0"',src)

    def test_tls_private_key_is_required_and_no_cleartext_proxy_trust(self):
        src=self.read("src/postmaster/core_v10_supervised_https_host.py")
        for marker in (
            'stat.S_IMODE(meta.st_mode)!=0o600',
            'stat.S_IMODE(parent.st_mode)!=0o700',
            'ssl_certfile=str(self._cert)',
            'ssl_keyfile=str(self._key)',
            'proxy_headers=False,forwarded_allow_ips=""',
            'lifespan="on",workers=1,reload=False',
        ):
            self.assertIn(marker,src)

    def test_forbidden_smtp_external_network_and_v9_volumes_checked_before_bind(self):
        src=self.read("src/postmaster/core_v10_supervised_https_host.py")
        for marker in ('Path("/data").exists()',
                       'Path("/var/run/docker.sock").exists()',
                       '"SMTP_HOST","IMAP_HOST"',
                       'socket.if_nameindex()}!={"lo"}',
                       'os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"'):
            self.assertIn(marker,src)
        self.assertLess(src.index("self._preflight()"),src.index("sock.bind("))

    def test_on_start_and_shutdown_original_core_readiness_verification(self):
        src=self.read("src/postmaster/core_v10_supervised_https_host.py")
        for marker in ('ready.service_count!=8',
                       'ready.production_ready',
                       'ready.smtp_or_plugin_execution_verified',
                       'server.should_exit=True',
                       'await asyncio.wait_for(task,timeout=12)',
                       'self._app.state.v10_core_live_readiness_receipt is not None'):
            self.assertIn(marker,src)

    def test_ten_original_live_source_backed_tls_mcp_jwt_adversarial_cases(self):
        src=self.read("tests/test_v10_actual_original_core_https_host.py")
        self.assertEqual(src.count("    def test_"),10)
        for marker in (
            'RealSevenOrEightServiceCoreOperationalTests',
            '_original_snapshot',
            'httpx.AsyncClient(',
            'self.assertEqual(rpc.status_code,200',
            'self.assertEqual(unsigned.status_code,403)',
            'self.assertEqual(forged.status_code,403)',
            'self.assertEqual(refused.status_code,503)',
        ):
            self.assertIn(marker,src)

    def test_original_real_oci_entrypoint_mode_requires_all_ten_zero_skips(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-original-core-https-host"]',boot)
        self.assertIn('RealOriginalV10HTTPSHostOperationalTests',boot)
        self.assertIn('run.testsRun==10',boot)
        self.assertIn('--ci-original-core-https-host',ci)
        self.assertIn('real_original_https_host_cases',ci)
        self.assertIn('docker load --input "$ARCHIVE"',ci)

    def test_real_oci_host_must_run_networkless_nonroot_unpublished(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        start=ci.index("      - name: REAL original verified HTTPS Core host")
        end=ci.index("      - name:",start+12)
        segment=ci[start:end]
        for marker in (
            '--network=none --read-only --cap-drop=ALL',
            '--security-opt=no-new-privileges:true',
            '--pids-limit=256 --memory=3g --cpus=2',
            '--tmpfs /tmp:rw,nosuid,nodev',
            "HostConfig.NetworkMode",
            "HostConfig.PortBindings",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Privileged",
            "HostConfig.Binds",
            'json .Mounts',
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

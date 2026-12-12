"""Static CI refusal gate: real parent watchdog HTTPS Core kill/restart proof.

These guards ONLY admit the new original four-PID signed HTTPS lifecycle
test. They cannot substitute for executing the actual nonroot OCI mode.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_WATCH=(_ROOT/"ci/v10_container_supervised_https_watchdog.py").read_text()
_CHILD=(_ROOT/"ci/v10_container_supervised_https_child.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class SupervisedRealHTTPSCoreV10Admission(unittest.TestCase):
    def test_only_exact_original_nonroot_ci_oci_modes(self):
        for needle in (
            '["--ci-watchdog-real-https"]',
            'os.geteuid()!=65532',
            'socket.if_nameindex()',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
            'POSTMASTER_V10_DEV_ONLY',
        ):
            self.assertIn(needle,_WATCH)
        self.assertIn('sys.argv[1:]!=[_MODE]',_CHILD)
        self.assertIn('"postmaster.runtime" in sys.modules',_CHILD)

    def test_actual_child_host_runtime_is_original_eight_services(self):
        for needle in (
            'RealSevenOrEightServiceCoreOperationalTests(',
            'fixture.setUpClass()',
            'fixture.setUp()',
            '_require_original_eight_service(fixture)',
            'fixture.policy.recheck_by_host',
            'fixture.service._thread is not None',
            'fixture.scheduler._thread is not None',
            'fixture.client.send_calls!=0',
            'fixture.doCleanups()',
        ):
            self.assertIn(needle,_CHILD)

    def test_real_https_listener_not_an_in_memory_asgi_transport(self):
        for needle in (
            'uvicorn.Config(',
            'uvicorn.Server(config)',
            'asyncio.create_task(server.serve())',
            'ssl_certfile=str(cert),ssl_keyfile=str(key)',
            'host=_BIND,port=0',
            'sockets[0].family!=socket.AF_INET',
            'address[0]!=_BIND',
            'server.should_exit=True',
            'await asyncio.wait_for(task,timeout=15)',
        ):
            self.assertIn(needle,_CHILD)
        self.assertNotIn("ASGITransport(",_WATCH+_CHILD)
        self.assertNotIn("verify=False",_WATCH+_CHILD)

    def test_real_parent_validates_certificate_hostname_and_tls_tcp(self):
        for needle in (
            '_make_ephemeral_tls(folder)',
            'ssl.create_default_context(cafile=str(ca))',
            'trust.check_hostname',
            'ssl.CERT_REQUIRED',
            'httpx.Client(',
            'verify=trust,trust_env=False,http2=False',
            'base_url=f"https://{_BIND}:{port}"',
            'signed.http_version!="HTTP/1.1"',
        ):
            self.assertIn(needle,_WATCH)

    def test_original_core_auth_and_sdk_mutation_fences_are_network_measured(self):
        for needle in (
            'client.get("/admin/v10/files",headers=headers)',
            'client.post("/mcp",headers=headers,json={',
            '"name":"v10_core_files"',
            '"action":"list"',
            '"action":"delete"',
            'no_jwt.status_code!=403',
            'spoofed.status_code!=403',
            'denied.status_code!=403',
            'rpc.status_code!=200',
        ):
            self.assertIn(needle,_WATCH)

    def test_private_parent_child_challenge_and_never_log_bearer(self):
        for needle in (
            'nonce=secrets.token_hex(16)',
            '_send(child,"HELLO "+nonce)',
            'hmac.compare_digest(obj["challenge"],nonce)',
            'ready.get("parent_pid")!=os.getpid()',
            'ready.get("pid")!=child.pid',
            'stderr=subprocess.DEVNULL',
            'start_new_session=True',
            '_TOKEN.fullmatch(ready["jwt"])',
        ):
            self.assertIn(needle,_WATCH)
        self.assertIn('_HELLO.fullmatch(_line())',_CHILD)
        self.assertIn('token=fixture.headers.get("Cf-Access-Jwt-Assertion")',_CHILD)
        self.assertNotIn('print(token)',_WATCH+_CHILD)

    def test_real_crash_closes_old_port_and_starts_distinct_original_pid(self):
        for needle in (
            '"force-kill"',
            'os.killpg(child.pid,signal.SIGKILL)',
            'child.wait(timeout=10)!=-signal.SIGKILL',
            '_assert_gone(port)',
            'socket.create_connection((_BIND,port),timeout=.7)',
            'len({v["pid"] for v in visits})!=4',
            '"recovered"',
        ):
            self.assertIn(needle,_WATCH)

    def test_tamper_original_scheduler_http_503_before_new_restart(self):
        for needle in (
            '_send(child,"TAMPER")',
            '_frame(child,"revoked",nonce)',
            'denied.status_code!=503',
            '"UPDATE jobs SET status=',
            'if fixture.policy.active or fixture.client.send_calls:',
            '_out("revoked"',
            'fixture.op._paths["scheduler"]',
        ):
            self.assertIn(needle,_WATCH+_CHILD)

    def test_four_network_live_pid_lifecycle_and_bounded_health(self):
        for needle in (
            '_RESTARTS=("clean","force-kill","tamper","recovered")',
            '_CHECKS=3',
            '_send(child,"CHECK")',
            '_frame(child,"healthy",nonce)',
            'heartbeat.get("check")!=i+1',
            'sum(x["host_verified_https_probe_count"] for x in visits)!=12',
            '_send(child,"STOP")',
            '_frame(child,"stopped",nonce,timeout=30)',
            '_stop_all(child)',
        ):
            self.assertIn(needle,_WATCH)

    def test_frozen_original_legacy_state_and_workers_stay_inert(self):
        for needle in (
            'before=_original_snapshot(fixture)',
            '_original_snapshot(fixture)!=before',
            'original_sources_unchanged=True',
            'original_keys_unchanged=True',
            'readiness_revoked_on_shutdown=True',
            'MAIL_PASSWORD',
            'SMTP_HOST',
        ):
            self.assertIn(needle,_CHILD)
        self.assertIn('original_sources_unchanged") is not True',_WATCH)
        self.assertIn('original_keys_unchanged") is not True',_WATCH)

    def test_ci_builds_same_original_pinned_oci_and_never_publishes(self):
        for needle in (
            "--ci-watchdog-real-https",
            "ci/v10_container_supervised_https_watchdog.py",
            "ci/v10_container_supervised_https_child.py",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            "HostConfig.ReadonlyRootfs",
            'row["real_distinct_original_core_processes"]==4',
        ):
            self.assertIn(needle,_CI)
        for needle in (
            "v10_container_supervised_https_watchdog.py",
            "v10_container_supervised_https_child.py",
        ):
            self.assertIn(needle,_DOCKER)
        self.assertIn('["--ci-watchdog-real-https"]',_BOOT)
        self.assertIn("run_original_watchdog_real_https()",_BOOT)
        self.assertIn("--ci-persistent-v9-seed",_BOOT)
        self.assertIn("--ci-actual-mcp-signed-wasmtime",_BOOT)
        self.assertIn("--ci-real-tls-mcp-signed-wasmtime",_BOOT)

    def test_never_claim_release_or_mail_egress(self):
        for needle in (
            '"full_v10_daemon_operational":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
            '"external_network_enabled":False',
            '"live_customer_v9_state_mounted":False',
            '"real_mail_smtp_imap_calls":0',
        ):
            self.assertIn(needle,_WATCH)
        for unsafe in ("docker push ","gh release create","smtplib.SMTP("):
            self.assertNotIn(unsafe,_WATCH+_CHILD)


if __name__=="__main__":
    unittest.main()

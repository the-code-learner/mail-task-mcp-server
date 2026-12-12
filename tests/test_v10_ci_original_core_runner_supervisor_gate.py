"""Source contract for original Core+parent-pinned Rust Runner supervisor.

This executes with stdlib on host CI, while a mandatory independent
reimported OCI exercises real signed JWT, HTTPS, Rust WIT, SIGKILL and
original v9-frozen source states (no mocks, no skipped integration tests).
"""
from pathlib import Path
import unittest


_ROOT=Path(__file__).resolve().parents[1]


class OriginalCoreRunnerSupervisorSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_requires_existing_verified_original_core_and_real_compiled_rust(self):
        src=self.read("src/postmaster/core_v10_runner_supervisor.py")
        for marker in (
            "CoreV10LiveFileMcpReadiness",
            "OriginalV10CoreRunnerProcessHost",
            "OriginalV10LoopbackHTTPSHost",
            "VerifiedArtifact",
            "explicit_development_opt_in is not True",
            "startup_signed_wit_identity",
        ):
            self.assertIn(marker,src)

    def test_process_starts_and_wit_probe_completes_before_https_listener(self):
        src=self.read("src/postmaster/core_v10_runner_supervisor.py")
        self.assertLess(src.index("await self._runner.start()"),
                        src.index("self._runner.probe(self._identity,generation=1)"))
        self.assertLess(src.index("self._runner.probe(self._identity,generation=1)"),
                        src.index("await self._https.start()"))
        self.assertIn("or not self._runner.healthy_by_host()",src)

    def test_http_gate_always_checks_runner_before_original_sdk_or_browser(self):
        src=self.read("src/postmaster/core_v10_supervised_https_host.py")
        for marker in (
            "class _AdditionalHostOnlyFailClosedIngress:",
            "permitted=self._admission() is True",
            "await self._app(scope,receive,send)",
            "self._policy.stop_by_host()",
            "await _reject(send,503)",
            "additional_host_only_admission=self._runner_ready_by_host",
        ):
            if marker=="additional_host_only_admission=self._runner_ready_by_host":
                self.assertIn(marker,self.read("src/postmaster/core_v10_runner_supervisor.py"))
            else:
                self.assertIn(marker,src)
        self.assertLess(src.index("permitted=self._admission() is True"),
                        src.index("self._policy.stop_by_host()"))

    def test_original_pidfd_and_socket_checked_without_creating_unauthorized_wit_calls(self):
        runner=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ("def healthy_by_host(self)->bool:",
                       "child.poll() is not None",
                       "select.select([self._pidfd],[],[],0)",
                       "stat.S_ISSOCK(meta.st_mode)",
                       "stat.S_IMODE(meta.st_mode)==0o600"):
            self.assertIn(marker,runner)
        rust=self.read("plugin-runner/src/ipc.rs")
        self.assertIn("peer_pid == pinned_parent_pid",rust)
        self.assertIn("unsafe {libc::getppid()} == pinned_parent_pid",rust)
        self.assertNotIn("RunnerProbeClient",runner.split("def healthy_by_host",1)[1].split("    def probe(",1)[0])

    def test_original_policy_revoked_before_listeners_and_runner_are_stopped(self):
        src=self.read("src/postmaster/core_v10_runner_supervisor.py")
        section=src.split("    async def stop(self)->None:",1)[1]
        self.assertLess(section.index("self._policy.stop_by_host()"),
                        section.index("await self._https.stop()"))
        self.assertLess(section.index("await self._https.stop()"),
                        section.index("await self._runner.stop()"))
        self.assertIn("self._phase=\"stopped\"",section)
        self.assertIn("self._stopped.set()",section)

    def test_background_monitor_detects_runner_core_process_and_policy_failure(self):
        src=self.read("src/postmaster/core_v10_runner_supervisor.py")
        for marker in ("async def _monitor(self)->None:",
                       "await asyncio.sleep(.035)",
                       "not self._runner_ready_by_host()",
                       "task is None or task.done()",
                       "or not self._policy.active",
                       "self._fence()",
                       "asyncio.create_task(",
                       "await self._drain_fenced_and_stop()"):
            if marker=="await self._drain_fenced_and_stop()":
                self.assertIn("_drain_fenced_and_stop()",src)
            else:
                self.assertIn(marker,src)

    def test_fourteen_original_real_https_wit_and_kernel_failure_cases_are_mandatory(self):
        test=self.read("tests/test_v10_actual_original_core_runner_supervisor.py")
        self.assertEqual(test.count("    def test_"),14)
        for marker in (
            "RealOriginalV10HTTPSHostOperationalTests",
            "httpx.AsyncClient(",
            "h._runner.healthy_by_host()",
            "os.kill(pid,signal.SIGKILL)",
            "self.assertEqual(response.status_code,503)",
            "h._https._server.should_exit=True",
            "os.kill(h.child_pid,signal.SIGTERM)",
            "same_uid_unrelated_linux_process",
            '\"unauthorized_peer\"',
            "actual_https(h.bound_port,tamper=True)",
        ):
            self.assertIn(marker,test)

    def test_nonroot_reimported_original_oci_wires_exact_14_zero_skip_cases(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-original-core-runner-supervisor"]',boot)
        self.assertIn("RealOriginalCoreRunnerUnifiedSupervisorTests",boot)
        self.assertIn("run.testsRun==14",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn("--ci-original-core-runner-supervisor",ci)
        self.assertIn("real_original_core_runner_supervisor_cases",ci)
        self.assertIn('docker load --input "$ARCHIVE"',ci)

    def test_no_operator_mount_network_ports_or_implicit_production_admission(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        start=ci.index("      - name: REAL unified original Core HTTPS plus kernel-pinned Rust Runner")
        end=ci.index("      - name:",start+12)
        segment=ci[start:end]
        for marker in (
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs /tmp:rw,nosuid,nodev",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Privileged",
            "HostConfig.Binds",
            "json .Mounts",
            "HostConfig.PortBindings",
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

"""Contract of full original 125-case signed Wasmtime/Core plugin acceptance.

CI only. Static checks do not substitute for the real first-party test
runner executing ALL 125 cases in the compiled Linux/Rust/Python OCI.
"""
from __future__ import annotations

from pathlib import Path
import unittest

from v10_container_signed_plugin_full_chain import (
    _EXACT_CASES,_ORIGINAL_SIGNED_CASES,
)

_ROOT=Path(__file__).resolve().parents[1]
_PROBE=(_ROOT/"ci/v10_container_signed_plugin_full_chain.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_WORKFLOW=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalSignedPluginFullChainOCIContract(unittest.TestCase):
    def test_exact_125_real_source_cases_not_an_aggregate_guess(self):
        self.assertEqual(_EXACT_CASES,125)
        self.assertEqual(sum(v for _,_,v in _ORIGINAL_SIGNED_CASES),125)
        self.assertEqual(len(_ORIGINAL_SIGNED_CASES),17)
        self.assertEqual(len({m for m,_,_ in _ORIGINAL_SIGNED_CASES}),16)

    def test_every_plugin_test_class_comes_from_actual_git_source_module(self):
        for mod,cls,count in _ORIGINAL_SIGNED_CASES:
            with self.subTest(module=mod,cls=cls):
                self.assertTrue((_ROOT/"tests"/(mod+".py")).is_file())
                source=(_ROOT/"tests"/(mod+".py")).read_text()
                self.assertIn("class "+cls+"(",source)
                self.assertGreaterEqual(count,2)

    def test_genuine_original_wasmtime_signed_package_and_critical_owner_tests(self):
        required={
            "test_v10_signed_external_wasm_installer",
            "test_v10_signed_wit_durable_e2e",
            "test_v10_signed_access_owner_wasmtime_full_chain",
            "test_v10_signed_owner_wasmtime_e2e",
            "test_v10_signed_wit_real_tls",
            "test_v10_guest_wit_core_import",
            "test_v10_signed_worker_seccomp",
        }
        self.assertTrue(required.issubset({m for m,_,_ in _ORIGINAL_SIGNED_CASES}))

    def test_source_pinned_local_unittest_rejects_imported_or_replaced_classes(self):
        for text in (
            "cls.__module__!=module_name",
            "Path(module.__file__).resolve().parent",
            "loader.loadTestsFromTestCase(cls)",
            "cases.countTestCases()!=expected_count",
            "total!=_EXACT_CASES",
            "total+=_run_isolated_class(i,digest)",
            "result.testsRun!=expected_count",
        ):
            self.assertIn(text,_PROBE)

    def test_125_cases_cannot_turn_green_when_skipped_or_expected_failure(self):
        for text in (
            "result.skipped",
            "result.expectedFailures",
            "result.unexpectedSuccesses",
            'getattr(cls,"__unittest_skip__",False)',
            "not result.wasSuccessful()",
            "failfast=True",
        ):
            self.assertIn(text,_PROBE)

    def test_no_unsafe_runtime_or_host_environment_in_plugin_ci(self):
        for text in (
            'os.geteuid()!=65532',
            'os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"',
            'os.getenv("POSTMASTER_V10_RUNNER_BIN")!=str(_ORIGINAL_RUNNER)',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
            'socket.if_nameindex()',
            '"MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST"',
            '"CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN"',
            '"POSTMASTER_V10_TEST_DELEGATED_CGROUP"',
        ):
            self.assertIn(text,_PROBE)

    def test_original_real_rust_wasmtime_binary_is_compiled_and_checked(self):
        self.assertIn('hashlib.sha256(_ORIGINAL_RUNNER.read_bytes())',_PROBE)
        self.assertIn("real_original_rust_runner_sha256",_PROBE)
        self.assertIn("real_original_ed25519_signed_wasmtime_wit",_PROBE)
        self.assertIn("real_signed_runner_kernel_seccomp_tests",_PROBE)
        self.assertIn("actual_smtp_imap_invocations",_PROBE)

    def test_new_mode_is_exact_and_rest_of_test_modes_are_retained(self):
        for arg in (
            "--ci-synthetic-smoke","--ci-synthetic-migration",
            "--ci-supervised-services","--ci-supervised-kernel",
            "--ci-signed-plugin-full-chain",
        ):
            self.assertIn(arg,_BOOT)
        self.assertIn("run_original_signed_plugin_full_chain",_BOOT)
        self.assertIn('result["actual_cases_run"]==125',_BOOT)

    def test_compiled_offline_source_image_contains_actual_runner_and_tests(self):
        self.assertIn("v10_container_signed_plugin_full_chain.py",_DOCKER)
        self.assertIn("COPY --chown=65532:65532 tests/",_DOCKER)
        self.assertIn("plugin-runner/src/main.rs /opt/postmaster/plugin-runner/src/main.rs",_DOCKER)
        self.assertIn("plugin-runner/src/main.rs",_WORKFLOW)
        self.assertIn("COPY --chown=65532:65532 src/postmaster/",_DOCKER)
        self.assertIn("COPY --chown=65532:65532 --chmod=0500 bin/postmaster-plugin-runner",_DOCKER)
        self.assertIn("USER 65532:65532",_DOCKER)

    def test_plugin_ci_gets_its_own_networkless_readonly_nonroot_container(self):
        for requirement in (
            "--ci-signed-plugin-full-chain",
            "docker create --init",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=256 --memory=3g --cpus=2",
            "HostConfig.Binds",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Privileged",
        ):
            self.assertIn(requirement,_WORKFLOW)

    def test_original_signed_plugin_state_cannot_be_promoted_to_prod(self):
        for flag in (
            '"full_v10_daemon_operational":False',
            '"real_user_data_loaded":False',
            '"upstream_oci_publisher_signature_verified":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(flag,_PROBE)

    def test_each_of_17_actual_source_test_classes_runs_in_new_private_python_child(self):
        for required in (
            "start_new_session=True",
            "close_fds=True",
            'stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE',
            "child.communicate(timeout=90)",
            "os.killpg(child.pid,signal.SIGKILL)",
            '"--ci-plugin-case",str(index)',
            'cls.__module__!=module_name',
            '"POSTMASTER_V10_PLUGIN_PARENT_PID":str(os.getpid())',
            '"POSTMASTER_V10_PLUGIN_EXPECTED_RUNNER_SHA256":digest',
            "not hmac.compare_digest(digest,expected_digest)",
            "result.skipped",
            "actual_cases_skipped",
            "independent_python_processes_verified",
        ):
            self.assertIn(required,_PROBE)
        self.assertNotIn("import postmaster.runtime",_PROBE)

    def test_no_implicit_worker_start_or_live_migration_in_source_ci(self):
        for disallowed in (
            "shell=True","os.system(","smtplib.SMTP(",
            "imaplib.IMAP4(","uvicorn.run(","docker login ",
            "docker push ","/data/","import postmaster.server",
        ):
            self.assertNotIn(disallowed,_PROBE)


if __name__=="__main__":
    unittest.main()

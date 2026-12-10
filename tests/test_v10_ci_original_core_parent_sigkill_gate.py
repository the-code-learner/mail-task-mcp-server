"""Original kernel PR_SET_PDEATHSIG strict Core-parent Rust no-orphan CI source gate."""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalCoreParentKernelDeathSIGKILLSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_strict_rust_mode_arms_pdeathsig_before_loading_wasmtime(self):
        main=self.read("plugin-runner/src/main.rs")
        self.assertIn('cmd == "--ipc-parent-fenced-smoke"',main)
        self.assertIn('parent_liveness_v10::arm_core_parent_from_host()',main)
        self.assertIn('parent_liveness_v10::assert_parent_still_armed(parent)',main)
        self.assertLess(
            main.index('Some(parent_liveness_v10::arm_core_parent_from_host()?)'),
            main.index('load_crm_fixture(&mut runner)?',main.index('cmd == "--ipc-parent-fenced-smoke"')),
        )

    def test_only_host_pinned_exact_kernel_parent_cannot_fallback_to_uid_only(self):
        py=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('"--ipc-parent-fenced-smoke"',
                       '"POSTMASTER_V10_CORE_PARENT_PID":str(os.getpid())',
                       "expected_runner_pid=self._pid",
                       "self._pidfd=os.pidfd_open(child.pid,0)"):
            self.assertIn(marker,py)
        parent=self.read("plugin-runner/src/parent_liveness_v10.rs")
        for marker in ("libc::PR_SET_PDEATHSIG",
                       "libc::SIGKILL",
                       "libc::getppid()} != expected",
                       "assert_parent_still_armed(expected)?",
                       "pid.to_string() != raw"):
            self.assertIn(marker,parent)

    def test_existing_bounded_dev_only_rust_smoke_retained_for_legacy_regression(self):
        main=self.read("plugin-runner/src/main.rs")
        self.assertIn('cmd == "--ipc-smoke"',main)
        self.assertIn('development_opt_in()?;',main)
        test=self.read("tests/test_v10_runner_real_ipc.py")
        self.assertIn('"--ipc-smoke"',test)

    def test_actual_core_is_killed_in_separate_os_process_and_rust_pid_proven_dead(self):
        test=self.read("tests/test_v10_actual_original_core_parent_sigkill.py")
        self.assertEqual(test.count("    def test_"),4)
        for marker in (
            "core=subprocess.Popen(",
            "OriginalV10CoreRunnerProcessHost",
            "os.kill(core.pid,signal.SIGKILL)",
            "core.wait(timeout=5)",
            "self._pid_state_and_start(rust_pid)",
            "after[0] in (\"Z\",\"X\",\"x\")",
            "after[1]!=before[1]",
            "conn.connect(str(sock))",
            "self.assertFalse(alive",
        ):
            self.assertIn(marker,test)

    def test_strict_rust_no_marker_forged_and_noncanonical_cases_are_mandatory(self):
        test=self.read("tests/test_v10_actual_original_core_parent_sigkill.py")
        for marker in (
            "test_strict_rust_fence_missing_original_core_parent_marker_refused",
            "test_strict_rust_fence_forged_original_core_parent_pid_refused",
            "test_strict_rust_fence_noncanonical_parent_marker_refused",
            '"000"+str(os.getpid())',
        ):
            self.assertIn(marker,test)

    def test_new_mode_mandatory_reimported_original_no_network_zero_skip(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        boot=self.read("ci/v10_container_boot_probe.py")
        self.assertIn('["--ci-original-core-parent-sigkill"]',boot)
        self.assertIn("OriginalCoreParentKernelDeathSIGKILLTests",boot)
        self.assertIn("run.testsRun==4",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn('docker load --input "$ARCHIVE"',ci)
        start=ci.index("      - name: REAL original Core-parent SIGKILL")
        end=ci.index("      - name:",start+12)
        segment=ci[start:end]
        for marker in (
            '--network=none --read-only --cap-drop=ALL',
            '--security-opt=no-new-privileges:true',
            '--tmpfs /tmp:rw,nosuid,nodev',
            'HostConfig.NetworkMode',
            'HostConfig.ReadonlyRootfs',
            'HostConfig.Privileged',
            'HostConfig.Binds',
            'json .Mounts',
            'HostConfig.PortBindings',
            'original_core_parent_kernel_sigkill_cases',
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

"""Host-source-only guard for exact Core-parent Rust Runner process lifecycle."""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalCoreParentPinnedRunnerHostSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_native_rust_binary_exact_sha256_and_readonly_owner_verified(self):
        src=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('digest=hashlib.sha256()',
                       'while chunk:=source.read(1024*1024):',
                       'stat.S_IMODE(meta.st_mode)!=0o500',
                       'meta.st_uid!=os.geteuid()',
                       '_hash_binary(self._binary)!=self._expected_sha'):
            self.assertIn(marker,src)

    def test_direct_core_parent_is_required_and_runner_pid_is_pinned_before_ipc(self):
        src=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('subprocess.Popen(',
                       '"--ipc-parent-fenced-smoke"',
                       'self._pid=child.pid',
                       'expected_runner_uid=os.geteuid()',
                       'expected_runner_pid=self._pid',
                       '"POSTMASTER_V10_CORE_PARENT_PID":str(os.getpid())'):
            self.assertIn(marker,src)
        main=self.read("plugin-runner/src/main.rs")
        self.assertIn('cmd == "--ipc-parent-fenced-smoke"',main)
        self.assertIn('parent_liveness_v10::arm_core_parent_from_host()',main)
        self.assertIn('parent_liveness_v10::assert_parent_still_armed(parent)',main)
        rust=self.read("plugin-runner/src/ipc.rs")
        # Linux pidfd pins the exact child incarnation beyond a bare PID.
        for marker in ('self._pidfd=os.pidfd_open(child.pid,0)',
                       'self._pidfd is None','os.close(pidfd)',
                       'not hasattr(os,"pidfd_open")'):
            self.assertIn(marker,src)
        self.assertIn('peer_pid == pinned_parent_pid',rust)
        self.assertIn('unsafe {libc::getppid()} == pinned_parent_pid',rust)
        self.assertIn('"unauthorized_peer"',rust)

    def test_actual_parent_runner_kernel_policy_is_mandatory_before_fixture_load(self):
        main=self.read("plugin-runner/src/main.rs")
        boundary=main.index('if cmd == "--ipc-smoke" || cmd == "--ipc-parent-fenced-smoke"')
        self.assertLess(main.index("enforce_original_parent_runner_kernel_policy(Path::new(socket),parent)?",boundary),
                        main.index("let (mut runner, _) = loaded_runner()?",boundary))
        for marker in ("fd_guard_v10::require_clean_inherited_fds()?",
                       "fd_guard_v10::require_null_stdio()?",
                       "landlock_v10::enforce_if_requested(socket_path)?",
                       "libc::kill(parent,0)",".runner-kernel-probe-denied"):
            self.assertIn(marker,main)
        seccomp=self.read("plugin-runner/src/seccomp_v10.rs")
        for marker in ("libc::SYS_pidfd_send_signal","libc::SYS_tgkill","libc::PR_SET_PDEATHSIG"):
            self.assertIn(marker,seccomp)
        host=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('"POSTMASTER_V10_REQUIRE_LANDLOCK":"1"','_kernel_status(os.getpid())[2]+1',
                       "self._kernel_fenced_by_host()"):
            self.assertIn(marker,host)

    def test_private_uds_mode_and_directory_owner_protection(self):
        src=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('stat.S_ISSOCK(st.st_mode)',
                       'stat.S_IMODE(st.st_mode)!=0o600',
                       'stat.S_IMODE(meta.st_mode)!=0o700',
                       'path.parent!=Path("/tmp")',
                       'if self._socket.exists() or self._socket.is_symlink():'):
            self.assertIn(marker,src)

    def test_unguarded_host_or_network_and_provider_secrets_denied(self):
        src=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('POSTMASTER_V10_DEV_ONLY',
                       'os.geteuid()==0',
                       'socket.if_nameindex()}!={"lo"}',
                       'Path("/data").exists()',
                       'Path("/var/run/docker.sock").exists()',
                       '"SMTP_HOST","IMAP_HOST"'):
            self.assertIn(marker,src)

    def test_runner_child_environment_whitelisted_and_never_uses_shell(self):
        src=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        for marker in ('stdin=subprocess.DEVNULL',
                       'stdout=subprocess.DEVNULL',
                       'stderr=subprocess.DEVNULL',
                       'close_fds=True,restore_signals=True',
                       '"HOME":"/tmp","PATH":"/usr/bin:/bin"'):
            self.assertIn(marker,src)
        self.assertNotIn('shell=True',src)

    def test_sigkill_cannot_reuse_old_socket_and_process_reaped(self):
        src=self.read("src/postmaster/plugin_runner_process_host_v10.py")
        test=self.read("tests/test_v10_actual_original_runner_process_host.py")
        self.assertIn('child.terminate()',src)
        self.assertIn('child.kill()',src)
        self.assertIn('os.kill(oldpid,signal.SIGKILL)',test)
        self.assertIn('await new.start()',test)

    def test_16_real_compiled_wasmtime_and_kernel_parent_ipc_cases(self):
        test=self.read("tests/test_v10_actual_original_runner_process_host.py")
        self.assertEqual(test.count("    def test_"),16)
        for marker in ('self.assertEqual(h.probe(self.identity),1)',
                       'RunnerIPCRejected',
                       'intruder=subprocess.run(',
                       '{"ok":False,"error":"unauthorized_peer"}',
                       'OriginalV10RunnerProcessDenied'):
            self.assertIn(marker,test)

    def test_actual_reimported_oci_requires_16_runner_host_zero_skip_cases(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-original-parent-runner-host"]',boot)
        self.assertIn('RealOriginalV10ParentPinnedRunnerHostTests',boot)
        self.assertIn('run.testsRun==16',boot)
        self.assertIn('--ci-original-parent-runner-host',ci)
        self.assertIn('real_original_runner_host_cases',ci)
        self.assertIn('docker load --input "$ARCHIVE"',ci)

    def test_test_container_no_public_ingress_no_host_mounts(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        start=ci.index("      - name: REAL original Core-parent pinned Rust Runner")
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
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

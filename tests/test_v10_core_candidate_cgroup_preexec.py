"""Real Linux pre-exec C barrier + fail-closed optional cgroup v2 integration.

GitHub hosted runners typically have a read-only non-delegated cgroup
mount. Tests MUST NOT simulate a cgroup and claim kernel membership.
The source-pinned C kernel seccomp/GO barrier runs for real in CI.
A second opt-in real delegated-cgroup test runs only on an explicitly
prepared NONROOT cgroup2 host without mounting, sudo or changing v9.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from postmaster.core_candidate_supervisor_v10 import (
    CandidateLaunchDenied,CoreCandidateCommandV10,
    LocalCoreCandidateSupervisorV10,
    _attest_exact_cgroup_member,_stop_process_group,
)
from postmaster.plugin_linux_cgroup_v10 import (
    CoreLinuxCgroupV2Admission,CoreCgroupBudget,
)
from postmaster.plugin_signed_wasm_package_v10 import SignedWasmPackageDenied

import test_v10_core_candidate_supervisor as old_supervisor
import test_v10_core_candidate_no_network_kernel as no_network


@unittest.skipUnless(
    sys.platform=="linux" and hasattr(os,"uname")
    and os.uname().machine=="x86_64",
    "Linux x86_64 real seccomp bootstrap required; no simulation",
)
class CoreCandidatePreexecCgroupBarrierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        no_network.RealLinuxNoNetworkCoreCandidateTests.setUpClass()
        cls.launcher=no_network.RealLinuxNoNetworkCoreCandidateTests.launcher
        cls.launcher_sha=no_network.RealLinuxNoNetworkCoreCandidateTests.launcher_sha

    @classmethod
    def tearDownClass(cls):
        no_network.RealLinuxNoNetworkCoreCandidateTests.tearDownClass()

    def setUp(self):
        old=old_supervisor.CandidateSupervisorTests(
            "test_real_attested_subprocess_ready_then_guaranteed_stop"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.marker=old.workdir/"core-executed.marker"
        self.launcher_command=CoreCandidateCommandV10(
            self.launcher,self.launcher_sha,(),
        )
        self.unusable_cgroup=CoreLinuxCgroupV2Admission(
            delegated_root=old.workdir,
            budget=CoreCgroupBudget(
                memory_max_bytes=128*1024*1024,
                pids_max=8,cpu_quota_us=25000,cpu_period_us=100000,
            ),
        )

    def _script(self):
        return (
            "import os,time\n"
            "open('core-executed.marker','w').write('ONLY AFTER HOST GO')\n"
            "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD'])\n"
            "os.write(fd,('POSTMASTER_V10_READY:'"
            "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']"
            "+'\\n').encode())\n"
            "time.sleep(10)\n"
        )

    @contextmanager
    def raw_pinned_c_barrier(self,*,script=None):
        """Actual compiled C launcher (not Python monkeypatched fake)."""
        if script is None:
            script=self._script()
        target_fd=os.open(str(self.old.exe),os.O_RDONLY)
        prepared_r,prepared_w=os.pipe()
        release_r,release_w=os.pipe()
        ready_r,ready_w=os.pipe()
        fds=[target_fd,prepared_r,prepared_w,
             release_r,release_w,ready_r,ready_w]
        proc=None
        nonce="a"*48
        try:
            env={
                "PATH":"/usr/bin",
                "LANG":"C",
                "POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY":"1",
                "POSTMASTER_V10_CANDIDATE_READY_NONCE":nonce,
                "POSTMASTER_V10_CANDIDATE_READY_FD":str(ready_w),
                "POSTMASTER_V10_CGROUP_PREPARED_FD":str(prepared_w),
                "POSTMASTER_V10_CGROUP_RELEASE_FD":str(release_r),
            }
            proc=subprocess.Popen(
                [
                    str(self.launcher),f"/proc/self/fd/{target_fd}",
                    "-c","exec("+repr(script)+")",
                ],
                executable=str(self.launcher),
                cwd=self.old.workdir,
                env=env,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                close_fds=True,start_new_session=True,
                pass_fds=(target_fd,prepared_w,release_r,ready_w),
            )
            for fd in (prepared_w,release_r,ready_w):
                os.close(fd)
                fds.remove(fd)
            yield proc,prepared_r,release_w,ready_r,nonce
        finally:
            if proc is not None:
                _stop_process_group(proc)
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass

    @staticmethod
    def _byte(fd,timeout=2):
        r,_,_=select.select([fd],[],[],timeout)
        if not r:
            raise AssertionError("real kernel C launcher never sent pre-exec barrier byte")
        return os.read(fd,256)

    def test_real_c_installs_seccomp_before_sending_prepared_and_never_execs_without_go(self):
        with self.raw_pinned_c_barrier() as (proc,prepared,release,ready,nonce):
            self.assertEqual(self._byte(prepared),b"P")
            self.assertFalse(self.marker.exists())
            self.assertTrue(proc.poll() is None)
            self.assertEqual(select.select([ready],[],[],0.1)[0],[])
            status=(Path("/proc")/str(proc.pid)/"status").read_text()
            self.assertIn("NoNewPrivs:\t1",status)
            self.assertIn("Seccomp:\t2",status)
            self.assertTrue(
                any(line.startswith("Seccomp_filters:") for line in status.splitlines())
            )
            os.write(release,b"G")
            self.assertEqual(
                self._byte(ready),("POSTMASTER_V10_READY:"+nonce+"\n").encode()
            )
            self.assertEqual(self.marker.read_text(),"ONLY AFTER HOST GO")

    def test_real_c_invalid_release_never_executes_any_target_byte(self):
        with self.raw_pinned_c_barrier() as (proc,prepared,release,ready,nonce):
            self.assertEqual(self._byte(prepared),b"P")
            os.write(release,b"X")
            proc.wait(timeout=2)
            self.assertEqual(proc.returncode,125)
            self.assertFalse(self.marker.exists())
            self.assertEqual(self._byte(ready),b"")

    def test_real_c_release_eof_cannot_execute_candidate(self):
        with self.raw_pinned_c_barrier() as (proc,prepared,release,ready,nonce):
            self.assertEqual(self._byte(prepared),b"P")
            os.close(release)
            # The context manager will ignore EBADF when disposing its
            # original, now-closed descriptor. No new FDs are allocated.
            proc.wait(timeout=2)
            self.assertEqual(proc.returncode,125)
            self.assertFalse(self.marker.exists())

    def test_missing_cgroup_or_seccomp_combination_refused_before_process_spawn(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
        )
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"authorization"):
                with supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_cgroup=True,
                ):
                    pass
            popen.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_cgroup_requires_socket_fence_even_with_delegation_object(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
            delegated_cgroup=self.unusable_cgroup,
        )
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"authorization"):
                with supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,
                    require_kernel_cgroup=True,
                ):
                    pass
            popen.assert_not_called()

    def test_real_c_barrier_but_fake_temp_directory_cgroup_denied_before_go(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
            delegated_cgroup=self.unusable_cgroup,
        )
        marker_script="exec("+repr(self._script())+")"
        with self.assertRaises(CandidateLaunchDenied):
            with supervisor.stage_and_probe(
                ticket=self.old.ticket(),
                trusted_base_environment=self.old.env,
                candidate=self.old.candidate(marker_script),
                authorized_by_host=True,
                require_kernel_no_network=True,
                require_kernel_cgroup=True,
            ):
                pass
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.old.registry.revision(),0)

    def test_fake_membership_file_is_not_kernel_cgroup_attestation(self):
        fake=self.old.workdir/("signed-"+"a"*24)
        fake.mkdir(mode=0o700)
        (fake/"cgroup.procs").write_text(str(os.getpid()))
        (fake/"cgroup.events").write_text("populated 1\n")
        with self.assertRaises((SignedWasmPackageDenied,CandidateLaunchDenied)):
            _attest_exact_cgroup_member(self.unusable_cgroup,fake,os.getpid())

    def test_cgroup_gate_invalid_token_does_not_create_directory(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.unusable_cgroup.admit_before_wasm(
                child_pid=os.getpid(),token="../escaped",
            )
        self.assertFalse((self.old.workdir/"signed-../escaped").exists())

    def test_even_unverified_no_network_candidate_must_not_claim_cgroup(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
            delegated_cgroup=self.unusable_cgroup,
        )
        with supervisor.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            candidate=self.old.candidate(),authorized_by_host=True,
            require_kernel_no_network=True,
        ) as receipt:
            self.assertTrue(receipt.kernel_no_network_launcher_verified)
            self.assertFalse(receipt.kernel_cgroup_v2_membership_verified)
            self.assertFalse(receipt.kernel_cgroup_v2_controller_limits_verified)
            self.assertFalse(receipt.kernel_cgroup_descendant_termination_verified)

    def test_forged_admission_return_cannot_release_candidate_without_kernel_attestation(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
            delegated_cgroup=self.unusable_cgroup,
        )
        fake=self.old.workdir/("signed-"+"a"*24)
        with patch.object(
            self.unusable_cgroup,"admit_before_wasm",return_value=fake,
        ) as admitted:
            with self.assertRaises(CandidateLaunchDenied):
                with supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(
                        "exec("+repr(self._script())+")"
                    ),
                    authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_cgroup=True,
                ):
                    pass
        admitted.assert_called_once()
        self.assertFalse(self.marker.exists())

    def test_out_of_namespace_foreign_cgroup_member_cannot_be_claimed(self):
        wrong=self.old.workdir/("signed-"+"c"*24)
        with self.assertRaises(CandidateLaunchDenied):
            _attest_exact_cgroup_member(self.unusable_cgroup,wrong,1)

    def test_operator_cannot_supply_non_cgroup_object_to_actual_supervisor(self):
        with self.assertRaises(CandidateLaunchDenied):
            LocalCoreCandidateSupervisorV10(
                restart_gate=self.old.gate,
                private_synthetic_workdir=self.old.workdir,
                explicit_development_opt_in=True,
                no_network_launcher=self.launcher_command,
                delegated_cgroup=self.old.workdir,
            )

    def test_only_one_go_byte_can_release_target_and_extra_marker_not_accepted(self):
        with self.raw_pinned_c_barrier() as (proc,prepared,release,ready,nonce):
            self.assertEqual(self._byte(prepared),b"P")
            os.write(release,b"P")
            proc.wait(timeout=2)
            self.assertEqual(proc.returncode,125)
            self.assertFalse(self.marker.exists())

    def test_default_original_supervisor_rejects_cgroup_required_without_launcher(self):
        with self.assertRaises(CandidateLaunchDenied):
            with self.old.supervisor.stage_and_probe(
                ticket=self.old.ticket(),trusted_base_environment=self.old.env,
                candidate=self.old.candidate(),authorized_by_host=True,
                require_kernel_no_network=True,require_kernel_cgroup=True,
            ):
                pass


_REAL_ROOT=os.environ.get("POSTMASTER_V10_TEST_DELEGATED_CGROUP","")


@unittest.skipUnless(
    sys.platform=="linux" and os.getuid()!=0 and _REAL_ROOT,
    "REAL cgroup v2 kernel placement needs explicit nonroot predelegated root",
)
class OptInRealKernelCoreCgroupV2Tests(unittest.TestCase):
    """Unskipped ONLY on operator-supplied predelegated cgroup2 host.

    No Github-hosted CI success may be described as proof that cgroup
    placement works in production; the CI job runs negative tests and
    REAL unprivileged seccomp pre-exec barriers by default.
    """
    @classmethod
    def setUpClass(cls):
        no_network.RealLinuxNoNetworkCoreCandidateTests.setUpClass()
        cls.launcher=no_network.RealLinuxNoNetworkCoreCandidateTests.launcher
        cls.launcher_sha=no_network.RealLinuxNoNetworkCoreCandidateTests.launcher_sha

    @classmethod
    def tearDownClass(cls):
        no_network.RealLinuxNoNetworkCoreCandidateTests.tearDownClass()

    def test_actual_delegated_kernel_cgroup_contains_core_before_candidate_exec(self):
        old=old_supervisor.CandidateSupervisorTests(
            "test_real_attested_subprocess_ready_then_guaranteed_stop"
        )
        old.setUp()
        self.addCleanup(old.doCleanups)
        gate=CoreLinuxCgroupV2Admission(
            delegated_root=Path(_REAL_ROOT),
            budget=CoreCgroupBudget(
                memory_max_bytes=128*1024*1024,
                pids_max=8,cpu_quota_us=25000,cpu_period_us=100000,
            ),
        )
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=old.gate,private_synthetic_workdir=old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=CoreCandidateCommandV10(
                self.launcher,self.launcher_sha,(),
            ),
            delegated_cgroup=gate,
        )
        marker=old.workdir/"executed-after-cgroup"
        script=(
            "import errno,os,socket,time\n"
            "try:\n socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n"
            "except OSError as exc:\n"
            " assert exc.errno==errno.EPERM\n"
            "else:\n os._exit(88)\n"
            "open('executed-after-cgroup','w').write('ready')\n"
            "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD'])\n"
            "os.write(fd,('POSTMASTER_V10_READY:'"
            "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']"
            "+'\\n').encode())\n"
            "time.sleep(8)\n"
        )
        with supervisor.stage_and_probe(
            ticket=old.ticket(),trusted_base_environment=old.env,
            candidate=old.candidate("exec("+repr(script)+")"),
            authorized_by_host=True,
            require_kernel_no_network=True,require_kernel_cgroup=True,
        ) as receipt:
            self.assertTrue(receipt.kernel_cgroup_v2_membership_verified)
            self.assertTrue(receipt.kernel_cgroup_v2_controller_limits_verified)
            self.assertFalse(receipt.kernel_cgroup_descendant_termination_verified)
            self.assertEqual(marker.read_text(),"ready")
            self.assertTrue(receipt.kernel_no_network_launcher_verified)
            self.assertTrue(old._alive(receipt.pid))


if __name__=="__main__":
    unittest.main()

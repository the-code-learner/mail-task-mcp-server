"""Original signed Runner strict-kernel profile admission, development only.

Pure tests do not create Linux namespaces, cgroups or consume GitHub minutes.
Real nonroot kernel acceptance requires a separately delegated cgroup+userns
and compatible Landlock ABI >= 3, not assumed by Kaggle/CI.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from postmaster.plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
from postmaster.plugin_signed_wasm_installer_v10 import CoreSignedExternalRunnerLauncher
from postmaster.plugin_signed_wasm_package_v10 import SignedWasmPackageDenied
from postmaster.plugin_strict_runner_kernel_v10 import validate_kernel_status_by_host


_PROC = ("Name:\tpostmaster-plugin\nPid:\t173\n"
         "Uid:\t1000\t1000\t1000\t1000\n"
         "NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n")


class StrictSignedRunnerKernelTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.cgroup=CoreLinuxCgroupV2Admission(delegated_root=self.root)
        self.defaults=dict(runner_binary=self.root/"signed-runner",
                           private_socket_dir=self.root/"ipc")

    def test_strict_host_opt_in_requires_every_kernel_boundary(self):
        for config in (
            {},
            {"require_network_namespace":True},
            {"require_landlock":True},
            {"cgroup_admission":self.cgroup},
            {"require_network_namespace":True,"require_landlock":True},
            {"require_landlock":True,"cgroup_admission":self.cgroup},
            {"require_network_namespace":True,"cgroup_admission":self.cgroup},
        ):
            with self.subTest(config=config),self.assertRaises(ValueError):
                CoreSignedExternalRunnerLauncher(
                    **self.defaults,require_complete_sandbox=True,**config,
                )
        launcher=CoreSignedExternalRunnerLauncher(
            **self.defaults,cgroup_admission=self.cgroup,
            require_network_namespace=True,require_landlock=True,
            require_complete_sandbox=True,
        )
        self.assertTrue(launcher._require_complete_sandbox)
        self.assertIs(launcher._cgroup_admission,self.cgroup)
        self.assertTrue(launcher._require_landlock)
        self.assertTrue(launcher._require_network_namespace)
        self.assertFalse(CoreSignedExternalRunnerLauncher(
            **self.defaults,
        )._require_complete_sandbox)

    def test_strict_flag_type_cannot_be_forged_as_truthy_string(self):
        for input_value in ("1","false",1,0,None,[],{},object()):
            with self.subTest(input_value=repr(input_value)),self.assertRaises(TypeError):
                CoreSignedExternalRunnerLauncher(
                    **self.defaults,require_complete_sandbox=input_value,
                )

    def test_kernel_proof_accepts_only_exact_pid_uid_no_privileges_and_seccomp(self):
        validate_kernel_status_by_host(_PROC,expected_pid=173,expected_uid=1000)
        variants=(
            _PROC.replace("Pid:\t173","Pid:\t174"),
            _PROC.replace("Uid:\t1000\t1000\t1000\t1000",
                          "Uid:\t1000\t0\t1000\t1000"),
            _PROC.replace("NoNewPrivs:\t1","NoNewPrivs:\t0"),
            _PROC.replace("Seccomp:\t2","Seccomp:\t0"),
            _PROC.replace("Seccomp_filters:\t1","Seccomp_filters:\t0"),
            _PROC.replace("Seccomp_filters:\t1",""),
            _PROC+"Seccomp:\t2\n",
            _PROC.replace("Seccomp:\t2","Seccomp:\t2 2"),
            _PROC.replace("Seccomp:\t2","Seccomp:\ttrue"),
            _PROC*10000,
        )
        for candidate in variants:
            with self.subTest(candidate=candidate[:100]),self.assertRaises(SignedWasmPackageDenied):
                validate_kernel_status_by_host(
                    candidate,expected_pid=173,expected_uid=1000,
                )
        for pid,uid in ((0,1000),(173,0),(True,1000),(173,True),(173,-1)):
            with self.subTest(pid=pid,uid=uid),self.assertRaises(SignedWasmPackageDenied):
                validate_kernel_status_by_host(_PROC,expected_pid=pid,expected_uid=uid)

    def test_strict_worker_enforces_all_boundaries_before_loading_guest_wasm(self):
        root=Path(__file__).parents[1]
        py=(root/"src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        rust=(root/"plugin-runner/src/main.rs").read_text()
        start=rust.index("fn serve_external_signed_wasm(")
        end=rust.index("#[tokio::main",start)
        body=rust[start:end]
        self.assertLess(body.index("namespaces_v10::enter_if_requested()"),
                        body.index("external_worker_os_limits()?"))
        self.assertLess(body.index("external_worker_os_limits()?"),
                        body.index("landlock_v10::enforce_if_requested"))
        self.assertLess(body.index("landlock_v10::enforce_if_requested"),
                        body.index("strict_sandbox_v10::enforce_if_requested"))
        self.assertLess(body.index("strict_sandbox_v10::enforce_if_requested"),
                        body.index("io::stdin()"))
        self.assertIn('env["POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX"] = "1"',py)
        self.assertLess(py.index("self._cgroup_admission._verify_root()"),
                        py.index("proc = subprocess.Popen("))
        self.assertLess(py.index("check_running_worker_by_host("),
                        py.index("verifier.assert_verified_current(verified)",
                                 py.index("proc = subprocess.Popen(")))


if __name__=="__main__":
    unittest.main()

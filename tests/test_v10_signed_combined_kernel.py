"""Kernel-hostile combined userns/netns/IPC/UTS + Landlock + seccomp probe.

Default CI tests require BOTH host markers and must reject omissions without
performing namespace mutations. A separately provisioned safe nonroot Linux
host may set POSTMASTER_V10_TEST_COMBINED_KERNEL=1 for strict actual-kernel
proof. This does not claim cgroup delegation or production deployment.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RUNNER=os.environ.get("POSTMASTER_V10_RUNNER_BIN","")
READY=(sys.platform.startswith("linux") and bool(RUNNER)
       and Path(RUNNER).is_file() and hasattr(os,"getuid")
       and os.getuid()!=0)
OPTIN=os.environ.get("POSTMASTER_V10_TEST_COMBINED_KERNEL")=="1"


@unittest.skipUnless(READY,"compiled nonroot Linux signed Runner required")
class CombinedSignedKernelPolicy(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        self.ipc=root/"private-ipc"
        self.ipc.mkdir(mode=0o700)
        self.secret=root/"Core-private-key.db"
        self.secret.write_bytes(b"synthetic Core-only secret")
        self.secret.chmod(0o600)

    def invoke(self,net=None,landlock=None,parent=None):
        env={"POSTMASTER_V10_DEV_ONLY":"1","LANG":"C.UTF-8"}
        if net is not None:
            env["POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE"]=net
        if landlock is not None:
            env["POSTMASTER_V10_REQUIRE_LANDLOCK"]=landlock
        if parent is not None:
            env["POSTMASTER_V10_CORE_PARENT_PID"]=parent
        return subprocess.run(
            [RUNNER,"--combined-kernel-denial-probe",
             str(self.ipc),str(self.secret)],
            env=env,stdin=subprocess.DEVNULL,
            capture_output=True,timeout=20,check=False,
        )

    def test_missing_or_downgraded_host_markers_are_rejected(self):
        cases=[
            (None,None),(None,"1"),("1",None),
            ("0","1"),("1","0"),("true","1"),
            ("1","true"),("","1"),("1",""),
        ]
        for net,landlock in cases:
            with self.subTest(net=net,landlock=landlock):
                proc=self.invoke(net,landlock,str(os.getpid()))
                self.assertNotEqual(proc.returncode,0)
                self.assertEqual(proc.stdout.strip(),b"")
        self.assertEqual(self.secret.read_bytes(),b"synthetic Core-only secret")

    def test_full_markers_reject_wrong_original_core_pid_before_guest(self):
        bad=self.invoke("1","1",str(os.getpid()+10))
        self.assertNotEqual(bad.returncode,0)
        self.assertEqual(bad.stdout.strip(),b"")

    @unittest.skipUnless(OPTIN,"requires explicit safe rootless kernel host opt-in")
    def test_real_kernel_blocks_secret_network_and_allows_private_unix(self):
        result=self.invoke("1","1",str(os.getpid()))
        self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(result.stdout),{
            "parent_death_sigkill":True,
            "private_user_namespace":True,
            "private_network_namespace":True,
            "private_ipc_namespace":True,
            "private_uts_namespace":True,
            "landlock_secret_denied":True,
            "private_unix_socket_allowed":True,
            "tcp_denied":True,
            "ipv6_denied":True,
            "connect_denied":True,
            "no_new_privileges":True,
            "seccomp_mode":2,
        })
        self.assertEqual(self.secret.read_bytes(),b"synthetic Core-only secret")

    def test_rust_combined_kernel_admission_happens_before_hostile_file_reads(self):
        src=(Path(__file__).parents[1]/"plugin-runner/src/main.rs").read_text()
        start=src.index('[cmd, socket_parent, secret_file] if cmd == "--combined-kernel-denial-probe"')
        end=src.index('[cmd] if cmd == "--namespace-isolation-probe"',start)
        section=src[start:end]
        for name in (
            "parent_liveness_v10::arm_core_parent_from_host()",
            "fd_guard_v10::require_clean_inherited_fds()",
            "namespaces_v10::enter_if_requested()",
            "external_worker_os_limits()",
            "landlock_v10::enforce_if_requested(&socket_path)",
        ):
            self.assertLess(section.index(name),section.index("std::fs::read(secret_file)"))


if __name__=="__main__":
    unittest.main()

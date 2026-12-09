"""ACTUAL Linux ABI3+ private READ/WRITE Landlock Core boundary.

The trusted Core grants a deliberately narrow, pre-reviewed OS/Python
runtime read-only root (currently /usr) and the original disposable
0700 workdir. The original source v9 secrets in another root are read-
DENIED, even if the same UID owns them and Unix file mode is 0600.
Only a source-pinned C kernel launcher can install the rules. No v9,
Portainer, real SMTP, production OCI, host mount or privileged actions.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from postmaster.core_candidate_supervisor_v10 import (
    CandidateLaunchDenied,CoreCandidateCommandV10,
    LocalCoreCandidateSupervisorV10,
    _host_private_write_landlock_abi,
    _open_pinned_readonly_runtime_root,
)
import test_v10_core_candidate_no_network_kernel as native
import test_v10_core_candidate_supervisor as old_supervisor


@unittest.skipUnless(
    sys.platform=="linux" and hasattr(os,"uname")
    and os.uname().machine=="x86_64",
    "Linux x86_64 real Landlock kernel required",
)
class CoreCandidateKernelReadIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.RealLinuxNoNetworkCoreCandidateTests.setUpClass()
        cls.launcher=native.RealLinuxNoNetworkCoreCandidateTests.launcher
        cls.launcher_sha=native.RealLinuxNoNetworkCoreCandidateTests.launcher_sha

    @classmethod
    def tearDownClass(cls):
        native.RealLinuxNoNetworkCoreCandidateTests.tearDownClass()

    def setUp(self):
        old=old_supervisor.CandidateSupervisorTests(
            "test_real_attested_subprocess_ready_then_guaranteed_stop"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        outside=tempfile.TemporaryDirectory(prefix="v10-core-read-private-source-")
        self.addCleanup(outside.cleanup)
        self.outside=Path(outside.name).resolve()
        self.original_secret=self.outside/"original-secret.key"
        self.original_secret.write_bytes(b"ORIGINAL-v9-PRIVATE-KEY-CANNOT-BE-READ")
        self.original_secret.chmod(0o600)
        self.extra=self.outside/"original-project.json"
        self.extra.write_text('{"private":"ORIGINAL"}')
        self.extra.chmod(0o600)
        self.root=Path("/usr")
        self.launcher_command=CoreCandidateCommandV10(
            self.launcher,self.launcher_sha,(),
        )
        self.supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=old.gate,
            private_synthetic_workdir=old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
            host_readonly_runtime_roots=(self.root,),
        )

    def require_kernel(self):
        try:
            if _host_private_write_landlock_abi()>=3:
                return
        except CandidateLaunchDenied:
            pass
        self.skipTest("nonroot Linux Landlock ABI >= 3 unavailable (not simulated)")

    def script(self,body):
        return (
            "import errno,os,sys,socket,time,subprocess\n"
            "private="+repr(str(self.old.workdir))+"\n"
            "secret="+repr(str(self.original_secret))+"\n"
            "other="+repr(str(self.extra))+"\n"
            "runtime_exe="+repr(str(self.old.exe))+"\n"
            +body+"\n"
            "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD'])\n"
            "os.write(fd,('POSTMASTER_V10_READY:'"
            "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']"
            "+'\\n').encode())\n"
            "time.sleep(6)\n"
        )

    def stage(self,body):
        return self.supervisor.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            candidate=self.old.candidate(
                "exec("+repr(self.script(body))+")"
            ),
            authorized_by_host=True,
            require_kernel_no_network=True,
            require_kernel_private_writes=True,
            require_kernel_private_reads=True,
        )

    def test_actual_kernel_denies_same_uid_private_secret_read_but_runtime_python_still_executes(self):
        self.require_kernel()
        body="""
for path in (secret,other,'/etc/passwd'):
    try:
        with open(path,'rb') as f: f.read(1)
    except OSError as exc:
        if exc.errno not in (errno.EACCES,errno.EPERM):
            os._exit(201)
    else:
        os._exit(202)
# The independently pinned /usr Python executable and imported
# system standard library remain readable/executable.
with open(runtime_exe,'rb') as f:
    if f.read(4)!=b'\\x7fELF': os._exit(203)
import encodings,json,hashlib
with open(os.path.join(private,'local-state.txt'),'w') as f:
    f.write('allow local writable workspace')
if open(os.path.join(private,'local-state.txt')).read()!='allow local writable workspace':
    os._exit(204)
try:
    socket.socket(socket.AF_INET,socket.SOCK_STREAM)
except OSError as exc:
    if exc.errno!=errno.EPERM: os._exit(205)
else: os._exit(206)
"""
        with self.stage(body) as receipt:
            self.assertTrue(receipt.kernel_no_network_launcher_verified)
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
            self.assertTrue(receipt.kernel_landlock_private_reads_verified)
            self.assertEqual(receipt.kernel_landlock_runtime_read_roots,1)
            self.assertGreaterEqual(receipt.kernel_landlock_abi,3)
            self.assertEqual(
                (self.old.workdir/"local-state.txt").read_text(),
                "allow local writable workspace",
            )
            self.assertFalse(receipt.kernel_cgroup_v2_membership_verified)
            self.assertFalse(receipt.kernel_cgroup_descendant_termination_verified)
        self.assertEqual(
            self.original_secret.read_bytes(),b"ORIGINAL-v9-PRIVATE-KEY-CANNOT-BE-READ"
        )

    def test_same_uid_unlisted_private_json_and_key_are_not_readable_through_os_open(self):
        self.require_kernel()
        body="""
for path in (secret,other):
    try:
        fd=os.open(path,os.O_RDONLY)
    except OSError as exc:
        if exc.errno not in (errno.EPERM,errno.EACCES): os._exit(201)
    else:
        os.close(fd);os._exit(202)
"""
        with self.stage(body) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_reads_verified)

    def test_real_kernel_rejects_directory_listing_outside_allowlist(self):
        self.require_kernel()
        body="""
try:
    with os.scandir(os.path.dirname(secret)) as items: list(items)
except OSError as exc:
    if exc.errno not in (errno.EACCES,errno.EPERM): os._exit(201)
else:
    os._exit(202)
"""
        with self.stage(body):
            pass

    def test_real_kernel_rejects_reading_system_etc_even_when_file_world_readable(self):
        self.require_kernel()
        body="""
try:
    open('/etc/passwd','rb').read(1)
except OSError as exc:
    if exc.errno not in (errno.EACCES,errno.EPERM): os._exit(201)
else:
    os._exit(202)
"""
        with self.stage(body):
            pass

    def test_read_fence_inherited_by_independent_exec_and_setsid_child(self):
        self.require_kernel()
        body="""
child=(
 "import errno,sys\\n"
 "try:\\n open("+repr(secret)+",'rb').read(1)\\n"
 "except OSError as exc:\\n"
 " sys.exit(0 if exc.errno in (errno.EACCES,errno.EPERM) else 41)\\n"
 "else:\\n sys.exit(42)\\n"
)
p=subprocess.run([os.readlink('/proc/self/exe'),'-c',child],
                 start_new_session=True,close_fds=True)
if p.returncode!=0: os._exit(210)
"""
        with self.stage(body) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_reads_verified)

    def test_untrusted_root_and_sensitive_prefixes_rejected_even_from_trusted_host(self):
        for path in ("/","/data","/home","/tmp","/var","/etc","/proc",
                     "/run","/dev","/sys","/opt","/mnt","/root","/home/runner"):
            with self.subTest(path=path):
                with self.assertRaises(CandidateLaunchDenied):
                    _open_pinned_readonly_runtime_root(Path(path))

    def test_relative_root_and_symlinked_runtime_root_refused(self):
        with self.assertRaises(CandidateLaunchDenied):
            _open_pinned_readonly_runtime_root(Path("usr"))
        link=self.old.workdir/"sysroot-symlink"
        link.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(CandidateLaunchDenied):
            _open_pinned_readonly_runtime_root(link)

    def test_runtime_directory_fd_is_exact_same_original_nonwritable_kernel_inode(self):
        self.require_kernel()
        fd=_open_pinned_readonly_runtime_root(self.root)
        try:
            meta=os.fstat(fd)
            self.assertEqual(meta.st_ino,self.root.stat().st_ino)
            self.assertEqual(meta.st_dev,self.root.stat().st_dev)
            self.assertTrue(stat.S_ISDIR(meta.st_mode))
            self.assertFalse(meta.st_mode & stat.S_IWOTH)
        finally:
            os.close(fd)

    def test_missing_host_runtime_roots_disallows_positive_read_proof_before_spawn(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
        )
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaises(CandidateLaunchDenied):
                with supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_private_writes=True,
                    require_kernel_private_reads=True,
                ):
                    pass
            popen.assert_not_called()

    def test_read_only_policy_cannot_run_without_write_policy(self):
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaises(CandidateLaunchDenied):
                with self.supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_private_reads=True,
                ):
                    pass
            popen.assert_not_called()

    def test_unreviewed_host_runtime_roots_rejected_pre_spawn_and_no_secret_read(self):
        self.require_kernel()
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.launcher_command,
            host_readonly_runtime_roots=(self.outside,),
        )
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaises(CandidateLaunchDenied):
                with supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_private_writes=True,
                    require_kernel_private_reads=True,
                ):
                    pass
            popen.assert_not_called()
        self.assertEqual(
            self.original_secret.read_bytes(),b"ORIGINAL-v9-PRIVATE-KEY-CANNOT-BE-READ"
        )

    def test_unisolated_legacy_and_write_only_mode_cannot_claim_read_denial(self):
        with self.supervisor.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            candidate=self.old.candidate(),
            authorized_by_host=True,
            require_kernel_no_network=True,
            require_kernel_private_writes=True,
        ) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
            self.assertFalse(receipt.kernel_landlock_private_reads_verified)
            self.assertEqual(receipt.kernel_landlock_runtime_read_roots,0)

    def test_invalid_nonboolean_read_option_rejected_without_spawn(self):
        for value in (1,"1",None,[],0):
            with self.subTest(kind=type(value).__name__):
                with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
                    with self.assertRaises(CandidateLaunchDenied):
                        with self.supervisor.stage_and_probe(
                            ticket=self.old.ticket(),
                            trusted_base_environment=self.old.env,
                            candidate=self.old.candidate(),
                            authorized_by_host=True,
                            require_kernel_no_network=True,
                            require_kernel_private_writes=True,
                            require_kernel_private_reads=value,
                        ):
                            pass
                    popen.assert_not_called()

    def test_runtime_roots_are_not_inferred_from_candidate_or_plugin_arguments(self):
        for roots in (("/",),("/usr",), (Path("/usr"),Path("/usr")),
                      (Path("/usr"),)*7,["/usr"],None):
            with self.subTest(type=str(type(roots)),count=len(roots) if roots else 0):
                with self.assertRaises(CandidateLaunchDenied):
                    LocalCoreCandidateSupervisorV10(
                        restart_gate=self.old.gate,
                        private_synthetic_workdir=self.old.workdir,
                        explicit_development_opt_in=True,
                        no_network_launcher=self.launcher_command,
                        host_readonly_runtime_roots=roots,
                    )

    def test_new_private_read_fence_preserves_original_cgroup_preexec_barrier_source_order(self):
        c=(Path(__file__).parents[1]/"ci"/"v10-core-no-network-launcher.c").read_text()
        self.assertIn("LANDLOCK_ACCESS_FS_READ_FILE",c)
        self.assertIn("LANDLOCK_ACCESS_FS_READ_DIR",c)
        self.assertIn("LANDLOCK_ACCESS_FS_EXECUTE",c)
        self.assertIn("POSTMASTER_V10_READ_ROOT_FDS",c)
        self.assertLess(c.index("install_private_write_landlock("),
                        c.index("PR_SET_SECCOMP, SECCOMP_MODE_FILTER"))
        self.assertLess(c.index("PR_SET_SECCOMP, SECCOMP_MODE_FILTER"),
                        c.index("const char prepared_byte"))
        self.assertLess(c.index("const char prepared_byte"),
                        c.rindex("execv(argv[1]"))

    def test_verified_kernel_read_policy_does_not_grant_production_cutover(self):
        self.require_kernel()
        with self.stage(
            "if open(runtime_exe,'rb').read(4)!=b'\\x7fELF': os._exit(201)"
        ) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_reads_verified)
            self.assertTrue(receipt.synthetic_only)
            self.assertFalse(receipt.host_health_verified)
            self.assertFalse(receipt.kernel_cgroup_descendant_termination_verified)
            self.assertEqual(receipt.host_services_verified,0)


if __name__=="__main__":
    unittest.main()

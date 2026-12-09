"""ACTUAL Linux Landlock ABI >=3 protects host files from the Core candidate.

Read-only kernel ABI capability check. Positive tests run only if the
host's nonroot Linux kernel supports REAL unprivileged Landlock v3+.
No fake sandbox, container service, SMTP, Portainer, v9 or machine migration.
The existing source-pinned C kernel socket fence remains mandatory.
"""
from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from postmaster.core_candidate_supervisor_v10 import (
    CandidateLaunchDenied,CoreCandidateCommandV10,
    LocalCoreCandidateSupervisorV10,
    _host_private_write_landlock_abi,
    _open_private_landlock_workdir_fd,
)
import test_v10_core_candidate_no_network_kernel as actual_kernel
import test_v10_core_candidate_supervisor as old_supervisor


@unittest.skipUnless(
    sys.platform=="linux" and hasattr(os,"uname")
    and os.uname().machine=="x86_64",
    "Linux x86_64 kernel Landlock candidate required, never a fake sandbox",
)
class CoreCandidateRealLandlockWriteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        actual_kernel.RealLinuxNoNetworkCoreCandidateTests.setUpClass()
        cls.launcher=actual_kernel.RealLinuxNoNetworkCoreCandidateTests.launcher
        cls.launcher_sha=actual_kernel.RealLinuxNoNetworkCoreCandidateTests.launcher_sha

    @classmethod
    def tearDownClass(cls):
        actual_kernel.RealLinuxNoNetworkCoreCandidateTests.tearDownClass()

    def setUp(self):
        old=old_supervisor.CandidateSupervisorTests(
            "test_real_attested_subprocess_ready_then_guaranteed_stop"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        outside=tempfile.TemporaryDirectory(prefix="v10-landlock-outside-")
        self.addCleanup(outside.cleanup)
        self.outside=Path(outside.name).resolve()
        self.secret=self.outside/"original-host-secret.txt"
        self.secret.write_text("NEVER-MUTATED-v9-FIXTURE",encoding="utf-8")
        self.secret.chmod(0o600)
        self.existing=self.old.workdir/"allowed-existing.txt"
        self.existing.write_text("old disposable",encoding="utf-8")
        self.host=LocalCoreCandidateSupervisorV10(
            restart_gate=old.gate,
            private_synthetic_workdir=old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=CoreCandidateCommandV10(
                self.launcher,self.launcher_sha,(),
            ),
        )

    @staticmethod
    def _supported()->bool:
        try:
            return _host_private_write_landlock_abi()>=3
        except CandidateLaunchDenied:
            return False

    def _require_kernel(self):
        if not self._supported():
            self.skipTest("nonroot Linux Landlock ABI>=3 unavailable: no kernel isolation claim")

    def _script(self,body:str)->str:
        return (
            "import errno,os,socket,subprocess,sys,time\n"
            "outside="+repr(str(self.outside))+"\n"
            "secret="+repr(str(self.secret))+"\n"
            "allowed="+repr(str(self.old.workdir))+"\n"
            +body+"\n"
            "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD'])\n"
            "os.write(fd,('POSTMASTER_V10_READY:'"
            "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']"
            "+'\\n').encode())\n"
            "time.sleep(6)\n"
        )

    def _staged(self,body:str):
        return self.host.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            candidate=self.old.candidate(
                "exec("+repr(self._script(body))+")"
            ),
            authorized_by_host=True,
            require_kernel_no_network=True,
            require_kernel_private_writes=True,
        )

    def test_real_private_root_writes_allowed_host_secret_writes_denied(self):
        self._require_kernel()
        body="""
with open(os.path.join(allowed,'candidate-private.txt'),'wb') as f:
    f.write(b'ONLY-THIS-DISPOSABLE-ROOT')
with open(os.path.join(allowed,'allowed-existing.txt'),'w') as f:
    f.write('modified inside host-authorized root')
for action in ('truncate','new-file','delete','rename','hardlink'):
    try:
        if action=='truncate':
            open(secret,'wb').write(b'CORRUPTED')
        elif action=='new-file':
            open(os.path.join(outside,'forbidden.txt'),'w').write('BAD')
        elif action=='delete':
            os.unlink(secret)
        elif action=='rename':
            os.rename(os.path.join(allowed,'candidate-private.txt'),
                      os.path.join(outside,'moved.txt'))
        elif action=='hardlink':
            os.link(secret,os.path.join(allowed,'stolen.txt'))
    except OSError as exc:
        if exc.errno not in (errno.EACCES,errno.EPERM,errno.EXDEV):
            os._exit(201)
    else:
        os._exit(202)
with open(secret,'r') as f:
    if f.read()!='NEVER-MUTATED-v9-FIXTURE': os._exit(203)
try:
    socket.socket(socket.AF_INET,socket.SOCK_STREAM)
except OSError as exc:
    if exc.errno!=errno.EPERM: os._exit(204)
else:
    os._exit(205)
"""
        with self._staged(body) as receipt:
            self.assertTrue(receipt.kernel_no_network_launcher_verified)
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
            self.assertGreaterEqual(receipt.kernel_landlock_abi,3)
            self.assertFalse(receipt.kernel_cgroup_v2_membership_verified)
            self.assertEqual(
                (self.old.workdir/"candidate-private.txt").read_bytes(),
                b"ONLY-THIS-DISPOSABLE-ROOT",
            )
            self.assertEqual(self.existing.read_text(),
                             "modified inside host-authorized root")
        self.assertEqual(self.secret.read_text(),"NEVER-MUTATED-v9-FIXTURE")
        for filename in ("moved.txt","forbidden.txt"):
            self.assertFalse((self.outside/filename).exists())
        self.assertFalse((self.old.workdir/"stolen.txt").exists())

    def test_kernel_denies_open_truncate_append_overwrite_outside_even_when_same_uid(self):
        self._require_kernel()
        body="""
for mode in ('w','a','r+','wb','ab'):
    try:
        with open(secret,mode) as file:
            file.write(b'X' if 'b' in mode else 'X')
    except OSError as exc:
        if exc.errno not in (errno.EPERM,errno.EACCES):
            os._exit(201)
    else:
        os._exit(202)
"""
        with self._staged(body) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
        self.assertEqual(self.secret.read_text(),"NEVER-MUTATED-v9-FIXTURE")

    def test_kernel_disallows_create_or_unlink_in_untrusted_sibling_dir(self):
        self._require_kernel()
        body="""
for name in ('outside-a','outside-b'):
    try:
        open(os.path.join(outside,name),'w').write('unexpected')
    except OSError as exc:
        if exc.errno not in (errno.EACCES,errno.EPERM): os._exit(201)
    else: os._exit(202)
try:
    os.remove(secret)
except OSError as exc:
    if exc.errno not in (errno.EACCES,errno.EPERM): os._exit(203)
else: os._exit(204)
"""
        with self._staged(body) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
        self.assertFalse((self.outside/"outside-a").exists())
        self.assertFalse((self.outside/"outside-b").exists())

    def test_kernel_restriction_inherited_by_grandchild_exec_after_new_session(self):
        self._require_kernel()
        body="""
child=(
 "import errno,os,sys\\n"
 "try:\\n open("+repr(secret)+",'w').write('BREAK')\\n"
 "except OSError as exc:\\n"
 " sys.exit(0 if exc.errno in (errno.EACCES,errno.EPERM) else 41)\\n"
 "else:\\n sys.exit(42)\\n"
)
# The parent already has safe original DEVNULL stdio descriptors.
# Landlock deliberately denies opening a NEW writable /dev/null FD
# outside the private workspace. Reuse 0/1/2 without re-opening it.
p=subprocess.run([os.readlink('/proc/self/exe'),'-c',child],
                 close_fds=True,start_new_session=True)
if p.returncode!=0: os._exit(220)
"""
        with self._staged(body) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
        self.assertEqual(self.secret.read_text(),"NEVER-MUTATED-v9-FIXTURE")

    def test_real_kernel_landlock_rule_confines_symlink_to_outside(self):
        self._require_kernel()
        alias=self.old.workdir/"alias-to-outside"
        alias.symlink_to(self.secret)
        body="""
try:
    open(os.path.join(allowed,'alias-to-outside'),'w').write('CORRUPTED')
except OSError as exc:
    if exc.errno not in (errno.EACCES,errno.EPERM): os._exit(201)
else: os._exit(202)
"""
        with self._staged(body) as receipt:
            self.assertTrue(receipt.kernel_landlock_private_write_verified)
        self.assertEqual(self.secret.read_text(),"NEVER-MUTATED-v9-FIXTURE")

    def test_unsigned_legacy_synthetic_mode_does_not_claim_landlock(self):
        with self.host.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            candidate=self.old.candidate(),authorized_by_host=True,
            require_kernel_no_network=True,
        ) as receipt:
            self.assertTrue(receipt.kernel_no_network_launcher_verified)
            self.assertFalse(receipt.kernel_landlock_private_write_verified)
            self.assertEqual(receipt.kernel_landlock_abi,0)

    def test_nonliteral_landlock_option_rejected_without_spawn(self):
        for value in (1,"1",None):
            with self.subTest(value=value):
                with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
                    with self.assertRaises(CandidateLaunchDenied):
                        with self.host.stage_and_probe(
                            ticket=self.old.ticket(),
                            trusted_base_environment=self.old.env,
                            candidate=self.old.candidate(),authorized_by_host=True,
                            require_kernel_no_network=True,
                            require_kernel_private_writes=value,
                        ):
                            pass
                    popen.assert_not_called()

    def test_cannot_require_fs_writes_without_no_network_kernel_launcher(self):
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaises(CandidateLaunchDenied):
                with self.host.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),authorized_by_host=True,
                    require_kernel_private_writes=True,
                ):
                    pass
            popen.assert_not_called()

    def test_real_fenced_root_file_descriptor_points_to_same_owner_only_inode(self):
        self._require_kernel()
        fd=_open_private_landlock_workdir_fd(str(self.old.workdir))
        try:
            self.assertEqual(os.fstat(fd).st_ino,
                             self.old.workdir.stat().st_ino)
            self.assertEqual(os.fstat(fd).st_uid,os.getuid())
            self.assertEqual(self.old.workdir.stat().st_mode & 0o777,0o700)
        finally:
            os.close(fd)

    def test_group_readable_scratch_dir_refused_before_spawn(self):
        self._require_kernel()
        original=self.old.workdir.stat().st_mode
        self.old.workdir.chmod(0o750)
        try:
            with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
                with self.assertRaises(CandidateLaunchDenied):
                    with self.host.stage_and_probe(
                        ticket=self.old.ticket(),
                        trusted_base_environment=self.old.env,
                        candidate=self.old.candidate(),authorized_by_host=True,
                        require_kernel_no_network=True,
                        require_kernel_private_writes=True,
                    ):
                        pass
                popen.assert_not_called()
        finally:
            self.old.workdir.chmod(original & 0o777)

    def test_kernel_abi_missing_fail_closed_before_spawn(self):
        with patch(
            "postmaster.core_candidate_supervisor_v10._host_private_write_landlock_abi",
            side_effect=CandidateLaunchDenied("kernel ABI missing"),
        ),patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"ABI missing"):
                with self.host.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_private_writes=True,
                ):
                    pass
            popen.assert_not_called()

    def test_host_root_inode_invalid_refused_before_c_program_spawn(self):
        with patch(
            "postmaster.core_candidate_supervisor_v10._open_private_landlock_workdir_fd",
            side_effect=CandidateLaunchDenied("root not private"),
        ),patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"root not private"):
                with self.host.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),authorized_by_host=True,
                    require_kernel_no_network=True,
                    require_kernel_private_writes=True,
                ):
                    pass
            popen.assert_not_called()

    def test_custom_path_symlink_private_root_refused(self):
        alias=self.old.workdir/"linked-candidate-root"
        alias.symlink_to(self.old.workdir)
        with self.assertRaises(CandidateLaunchDenied):
            _open_private_landlock_workdir_fd(str(alias))

    def test_landlock_socketless_kernel_filter_cannot_modify_original_host_secret(self):
        self._require_kernel()
        body="""
try:
    os.rename(secret,os.path.join(allowed,'stolen-secret.txt'))
except OSError as exc:
    if exc.errno not in (errno.EACCES,errno.EPERM,errno.EXDEV):
        os._exit(201)
else:
    os._exit(202)
"""
        with self._staged(body):
            pass
        self.assertEqual(self.secret.read_text(),"NEVER-MUTATED-v9-FIXTURE")
        self.assertFalse((self.old.workdir/"stolen-secret.txt").exists())

    def test_original_core_cgroup_preexec_barrier_still_compiles_with_landlock_c_code(self):
        from postmaster.core_candidate_supervisor_v10 import _attest_exact_cgroup_member
        code=(Path(__file__).parents[1]/"ci"/"v10-core-no-network-launcher.c").read_text()
        self.assertIn("LANDLOCK_ACCESS_FS_TRUNCATE",code)
        self.assertIn("LANDLOCK_ACCESS_FS_REFER",code)
        self.assertIn("PR_SET_NO_NEW_PRIVS",code)
        self.assertIn("POSTMASTER_V10_CGROUP_PREPARED_FD",code)
        self.assertLess(code.index("install_private_write_landlock(writable_fd)"),
                        code.index("PR_SET_SECCOMP, SECCOMP_MODE_FILTER"))
        self.assertLess(code.index("PR_SET_SECCOMP, SECCOMP_MODE_FILTER"),
                        code.index("const char prepared_byte"))


if __name__=="__main__":
    unittest.main()

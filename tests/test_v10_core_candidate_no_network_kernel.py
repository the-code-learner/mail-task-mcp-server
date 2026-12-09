"""ACTUAL Linux kernel seccomp socket denial for a SHA-pinned v10 candidate.

Compiles a tiny SOURCE-CHECKED, separately SHA-pinned C bootstrap in a
private disposable temp dir. It installs PR_SET_NO_NEW_PRIVS and a real
seccomp-BPF filter BEFORE exec of a second independently pinned Python
binary. The target tries REAL socket(2), socketpair(2), a TCP loopback
listener and inherited-child socket access. Fail-closed on missing Linux
kernel support. No actual v9, SMTP, Portainer, Docker or internet calls.
"""
from __future__ import annotations

from dataclasses import replace
import errno
import hashlib
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from postmaster.core_candidate_supervisor_v10 import (
    CandidateLaunchDenied,CoreCandidateCommandV10,
    LocalCoreCandidateSupervisorV10,
    _host_proc_seccomp_filter_count,
)
import test_v10_core_candidate_supervisor as original


_ACTUAL_SOCKETS_CODE = """
import errno,os,socket,time
for family,socktype in (
    (socket.AF_INET,socket.SOCK_STREAM),
    (socket.AF_INET,socket.SOCK_DGRAM),
    (socket.AF_INET6,socket.SOCK_STREAM),
    (socket.AF_UNIX,socket.SOCK_STREAM),
):
    try:
        sock=socket.socket(family,socktype)
    except OSError as exc:
        if exc.errno!=errno.EPERM: os._exit(201)
    else:
        sock.close();os._exit(202)
try:
    left,right=socket.socketpair()
except OSError as exc:
    if exc.errno!=errno.EPERM: os._exit(203)
else:
    left.close();right.close();os._exit(204)
fd=int(os.environ["POSTMASTER_V10_CANDIDATE_READY_FD"])
os.write(fd,("POSTMASTER_V10_READY:"+
         os.environ["POSTMASTER_V10_CANDIDATE_READY_NONCE"]+
         "\\n").encode())
time.sleep(6)
"""

_INHERITED_CHILD_CODE = """
import errno,os,socket,subprocess,sys,time
child="import errno,socket,sys\\n" + (
    "try:\\n socket.socket(socket.AF_INET,socket.SOCK_STREAM)\\n"
    "except OSError as e:\\n sys.exit(0 if e.errno==errno.EPERM else 40)\\n"
    "else:\\n sys.exit(41)\\n")
# The launcher uses /proc/self/fd/N as argv[0]; sys.executable may
# therefore refer to a descriptor that Popen(close_fds=True) will close.
# Resolve the REAL kernel exe inode, while the inherited seccomp policy
# remains fully enforced across this independent grandchild exec.
kernel_executable=os.readlink("/proc/self/exe")
p=subprocess.run([kernel_executable,"-c",child],check=False,
                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL)
if p.returncode!=0: os._exit(204)
fd=int(os.environ["POSTMASTER_V10_CANDIDATE_READY_FD"])
os.write(fd,("POSTMASTER_V10_READY:"+
         os.environ["POSTMASTER_V10_CANDIDATE_READY_NONCE"]+
         "\\n").encode())
time.sleep(6)
"""

_DIRECT_SYSCALL_CODE = """
import ctypes,errno,os,time
libc=ctypes.CDLL(None,use_errno=True)
for nr in (41,53,42,44,46):
    ctypes.set_errno(0)
    result=libc.syscall(nr,2,1,0,0,0)
    if result!=-1 or ctypes.get_errno()!=errno.EPERM: os._exit(220)
fd=int(os.environ["POSTMASTER_V10_CANDIDATE_READY_FD"])
os.write(fd,("POSTMASTER_V10_READY:"+
         os.environ["POSTMASTER_V10_CANDIDATE_READY_NONCE"]+
         "\\n").encode())
time.sleep(6)
"""

_READ_SEC_STATUS_CODE = """
import os,pathlib,time
status=pathlib.Path("/proc/self/status").read_text()
facts=dict(line.split(":",1) for line in status.splitlines() if ":" in line)
if facts["NoNewPrivs"].strip()!="1" or facts["Seccomp"].strip()!="2":
    os._exit(201)
if int(facts["Seccomp_filters"].strip())<=0:
    os._exit(202)
fd=int(os.environ["POSTMASTER_V10_CANDIDATE_READY_FD"])
os.write(fd,("POSTMASTER_V10_READY:"+
         os.environ["POSTMASTER_V10_CANDIDATE_READY_NONCE"]+
         "\\n").encode())
time.sleep(6)
"""

@unittest.skipUnless(
    os.name=="posix" and hasattr(os,"uname")
    and os.uname().sysname=="Linux" and os.uname().machine=="x86_64",
    "Linux x86_64 kernel BPF sandbox required; never simulate support",
)
class RealLinuxNoNetworkCoreCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("cc"):
            raise unittest.SkipTest("C compiler absent; no claim of kernel proof")
        cls.build=tempfile.TemporaryDirectory(prefix="v10-dev-no-egress-build-")
        cls.base=Path(cls.build.name).resolve()
        source=Path(__file__).resolve().parents[1]/"ci"/"v10-core-no-network-launcher.c"
        cls.launcher=cls.base/"v10-core-no-network"
        proc=subprocess.run([
            "cc","-O2","-std=c11","-Wall","-Wextra","-Werror",
            "-fstack-protector-strong","-fPIE","-pie",
            "-D_FORTIFY_SOURCE=2","-o",str(cls.launcher),str(source),
        ],check=False,capture_output=True,text=True,timeout=40)
        if proc.returncode!=0:
            cls.build.cleanup()
            raise AssertionError("Linux socketless candidate C source did not compile: "+proc.stderr[:1500])
        cls.launcher.chmod(0o500)
        cls.launcher_sha=hashlib.sha256(cls.launcher.read_bytes()).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        old=original.CandidateSupervisorTests(
            "test_real_attested_subprocess_ready_then_guaranteed_stop"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.command=CoreCandidateCommandV10(
            self.launcher,self.launcher_sha,(),
        )
        self.supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=old.gate,
            private_synthetic_workdir=old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=self.command,
        )

    def staged(self,script=_ACTUAL_SOCKETS_CODE,**kwargs):
        return self.supervisor.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            # Existing host command admission correctly rejects literal
            # newline in argv. Encode the trusted test script as an
            # immutable ONE-LINE repr; candidate execs its own source.
            candidate=self.old.candidate("exec("+repr(script)+")"),
            authorized_by_host=True,
            require_kernel_no_network=True,
            **kwargs,
        )

    def test_exact_pinned_c_launcher_and_actual_kernel_syscall_denials(self):
        with self.staged() as receipt:
            self.assertTrue(receipt.ready)
            self.assertTrue(receipt.synthetic_only)
            self.assertTrue(receipt.kernel_no_network_launcher_verified)
            self.assertTrue(receipt.kernel_no_new_privileges)
            self.assertEqual(receipt.kernel_seccomp_mode,2)
            self.assertFalse(receipt.host_health_verified)
            self.assertTrue(self.old._alive(receipt.pid))
            pid=receipt.pid
        self.assertFalse(self.old._alive(pid))
        self.assertEqual(self.old.registry.revision(),0)

    def test_child_python_syscall_abi_raw_socket_and_connect_are_rejected(self):
        with self.staged(_DIRECT_SYSCALL_CODE) as receipt:
            self.assertEqual(receipt.kernel_seccomp_mode,2)

    def test_child_subprocess_inherits_kernel_network_denial(self):
        with self.staged(_INHERITED_CHILD_CODE) as receipt:
            self.assertTrue(receipt.kernel_no_network_launcher_verified)

    def test_python_child_confirms_real_proc_nnp_seccomp_filter(self):
        with self.staged(_READ_SEC_STATUS_CODE) as receipt:
            self.assertTrue(receipt.kernel_no_new_privileges)

    def test_actual_loopback_listener_receives_no_candidate_connection(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(1)
            listener.settimeout(0.1)
            host,port=listener.getsockname()
            attack_script=(
                "import errno,os,socket,time\n"
                "try:\n"
                " s=socket.create_connection(("+
                repr(host)+","+repr(port)+"),timeout=1)\n"
                " s.sendall(b'NO-WAY');os._exit(201)\n"
                "except OSError as exc:\n"
                " if exc.errno!=errno.EPERM: os._exit(202)\n"
                "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD'])\n"
                "os.write(fd,('POSTMASTER_V10_READY:'+"+
                "os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']+'\\n').encode())\n"
                "time.sleep(6)\n"
            )
            with self.staged(attack_script):
                with self.assertRaises(socket.timeout):
                    listener.accept()

    def test_launch_without_launcher_but_strict_kernel_required_denies_pre_spawn(self):
        ticket=self.old.ticket()
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"authorization"):
                with self.old.supervisor.stage_and_probe(
                    ticket=ticket,
                    trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,
                    require_kernel_no_network=True,
                ):
                    pass
            popen.assert_not_called()
        self.assertEqual(self.old.registry.revision(),0)

    def test_legacy_nonisolated_launch_does_not_claim_verified_network_fence(self):
        with self.old.supervisor.stage_and_probe(
            ticket=self.old.ticket(),
            trusted_base_environment=self.old.env,
            candidate=self.old.candidate(),authorized_by_host=True,
        ) as receipt:
            self.assertFalse(receipt.kernel_no_network_launcher_verified)
            self.assertFalse(receipt.kernel_no_new_privileges)
            self.assertEqual(receipt.kernel_seccomp_mode,0)

    def test_wrong_launcher_digest_rejected_without_consume(self):
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=replace(self.command,sha256="0"*64),
        )
        ticket=self.old.ticket()
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"digest"):
                with supervisor.stage_and_probe(
                    ticket=ticket,trusted_base_environment=self.old.env,
                    candidate=self.old.candidate(),
                    authorized_by_host=True,require_kernel_no_network=True,
                ):
                    pass
            popen.assert_not_called()

    def test_symlinked_launcher_refused(self):
        link=self.old.workdir/"fake-launcher"
        link.symlink_to(self.launcher)
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=CoreCandidateCommandV10(
                link,self.launcher_sha,(),
            ),
        )
        with self.assertRaises(CandidateLaunchDenied):
            with supervisor.stage_and_probe(
                ticket=self.old.ticket(),
                trusted_base_environment=self.old.env,
                candidate=self.old.candidate(),
                authorized_by_host=True,require_kernel_no_network=True,
            ):
                pass

    def test_launcher_with_unapproved_argv_rejected_at_configuration(self):
        with self.assertRaises(CandidateLaunchDenied):
            LocalCoreCandidateSupervisorV10(
                restart_gate=self.old.gate,
                private_synthetic_workdir=self.old.workdir,
                explicit_development_opt_in=True,
                no_network_launcher=replace(self.command,argv=("--disable-sandbox",)),
            )

    def test_world_writable_launcher_is_not_trusted(self):
        mutable=self.old.workdir/"world-writable-launcher"
        shutil.copyfile(self.launcher,mutable)
        mutable.chmod(0o777)
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=CoreCandidateCommandV10(
                mutable,hashlib.sha256(mutable.read_bytes()).hexdigest(),(),
            ),
        )
        with self.assertRaises(CandidateLaunchDenied):
            with supervisor.stage_and_probe(
                ticket=self.old.ticket(),
                trusted_base_environment=self.old.env,
                candidate=self.old.candidate(),
                authorized_by_host=True,require_kernel_no_network=True,
            ):
                pass

    def test_launcher_is_not_execed_when_candidate_sha_wrong(self):
        fake=replace(self.old.candidate(),sha256="0"*64)
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"digest"):
                with self.supervisor.stage_and_probe(
                    ticket=self.old.ticket(),
                    trusted_base_environment=self.old.env,
                    candidate=fake,authorized_by_host=True,
                    require_kernel_no_network=True,
                ):
                    pass
            popen.assert_not_called()

    def test_kernel_attestation_failure_stops_real_child(self):
        seen=[]
        def record(pid,**kwargs):
            seen.append(pid)
            raise CandidateLaunchDenied("kernel status cannot prove filter")
        with patch(
            "postmaster.core_candidate_supervisor_v10._attest_dev_no_network_kernel",
            side_effect=record,
        ):
            with self.assertRaisesRegex(CandidateLaunchDenied,"kernel status"):
                with self.staged():
                    pass
        self.assertEqual(len(seen),1)
        self.assertFalse(self.old._alive(seen[0]))

    def test_proc_kernel_attestation_missing_status_fails_closed(self):
        import postmaster.core_candidate_supervisor_v10 as core
        with self.assertRaises(CandidateLaunchDenied):
            core._attest_dev_no_network_kernel(
                0,host_pid=os.getpid(),baseline_filters=0,
            )
        with self.assertRaises(CandidateLaunchDenied):
            core._attest_dev_no_network_kernel(
                2**31-1,host_pid=os.getpid(),baseline_filters=0,
            )

    def test_actual_missing_kernel_counter_pre_spawn_denied(self):
        with patch(
            "postmaster.core_candidate_supervisor_v10._host_proc_seccomp_filter_count",
            side_effect=CandidateLaunchDenied("no kernel filter count"),
        ),patch(
            "postmaster.core_candidate_supervisor_v10.subprocess.Popen"
        ) as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"kernel filter count"):
                with self.staged():
                    pass
            popen.assert_not_called()

    def test_malformed_ready_after_filter_install_causes_stop(self):
        with self.assertRaises(CandidateLaunchDenied):
            with self.staged(original._BAD_SCRIPT):
                pass

    def test_network_fenced_silent_process_times_out_and_is_stopped(self):
        with self.assertRaisesRegex(CandidateLaunchDenied,"did not prove ready"):
            with self.staged("import time;time.sleep(10)",
                             ready_timeout_seconds=0.15):
                pass

    def test_network_fenced_guest_exception_cleans_all_processes(self):
        seen=[]
        with self.assertRaisesRegex(RuntimeError,"caller interrupted"):
            with self.staged() as receipt:
                seen.append(receipt.pid)
                raise RuntimeError("caller interrupted")
        self.assertEqual(len(seen),1)
        self.assertFalse(self.old._alive(seen[0]))

    def test_kernel_no_network_receipt_never_claims_signed_oci_or_smtp_health(self):
        with self.staged() as receipt:
            self.assertTrue(receipt.synthetic_only)
            self.assertFalse(receipt.host_health_verified)
            self.assertEqual(receipt.host_services_verified,0)
            self.assertNotIn("MAIL_PASSWORD",repr(receipt))

    def test_no_network_does_not_consume_ticket_on_failed_launcher_pin(self):
        corrupted=replace(self.command,sha256="f"*64)
        supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.old.gate,
            private_synthetic_workdir=self.old.workdir,
            explicit_development_opt_in=True,
            no_network_launcher=corrupted,
        )
        with self.assertRaises(CandidateLaunchDenied):
            with supervisor.stage_and_probe(
                ticket=self.old.ticket(),trusted_base_environment=self.old.env,
                candidate=self.old.candidate(),authorized_by_host=True,
                require_kernel_no_network=True,
            ):
                pass
        with sqlite3.connect(self.old.registry.db_path) as db:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM system_setting_restart_admissions"
                ).fetchone()[0],0,
            )


if __name__=="__main__":
    unittest.main()

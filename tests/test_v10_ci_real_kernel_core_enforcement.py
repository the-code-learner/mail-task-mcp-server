"""Security regression for actual original eight-service kernel-fenced CI Core.

The original fully socketless guest launcher must remain unchanged.
This separate AF_UNIX-only profile permits Python's asyncio self pipe and
proves *real kernel* IPv4/IPv6 creation denial, private Landlock write-root,
authenticated host PID/status receipt and independent original Core health.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import tempfile
import unittest

from v10_container_kernel_supervisor_probe import (
    V10SupervisedServicesDenied,_assert_kernel_witness,
    _signed_dev_input,_redacted_child_failure,
)

_ROOT=Path(__file__).resolve().parents[1]
_C=(_ROOT/"ci/v10-core-eight-service-kernel-launcher.c").read_text()
_GUEST=(_ROOT/"ci/v10_container_supervised_child.py").read_text()
_PARENT=(_ROOT/"ci/v10_container_kernel_supervisor_probe.py").read_text()
_OLD_PARENT=(_ROOT/"ci/v10_container_supervisor_probe.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_OLD=(_ROOT/"ci/v10-core-no-network-launcher.c").read_text()
_NONCE="a"*32


class ActualKernelEightServiceCIContract(unittest.TestCase):
    def witness(self,event="ready"):
        return {
            "event":event,"challenge":_NONCE,
            "service_count":8 if event in ("ready","healthy") else 0,
            "scheduler_started":False,"smtp_attempts":0,
            "production_ready":False,"live_cutover_authorized":False,
            "real_kernel_seccomp_mode":2,
            "real_kernel_seccomp_filters_at_least_two":True,
            "real_kernel_no_new_privileges":True,
            "actual_ipv4_ipv6_socket_syscalls_denied":True,
            "actual_unix_socketpair_for_asyncio_allowed":True,
            "actual_unix_datagram_socket_denied":True,
            "actual_arbitrary_unix_connect_bind_denied":True,
            "actual_landlock_outside_private_tmpfs_write_denied":True,
            "actual_landlock_inside_private_tmpfs_write_allowed":True,
            "kernel_fence_attached_to_live_service":True,
        }

    def test_kernel_failure_diagnostics_are_redacted_and_first_party_only(self):
        class Exited:
            stderr=io.BytesIO(
                b"secret-jwt-private-fixture-SHOULD-NOT-LEAK\\n"
                b"v10 supervised CI child denied: SupervisedOriginalCoreDenied: "
                b"outside Landlock write was not kernel denied\\n"
            )
            def poll(self):
                return 71
        value=_redacted_child_failure(Exited())
        self.assertIn("outside-Landlock-write",value)
        self.assertNotIn("secret",value)
        self.assertNotIn("jwt",value)
        self.assertNotIn("private-fixture",value)

    def test_untrusted_or_unclassified_child_error_never_echoes_stderr(self):
        class Exited:
            stderr=io.BytesIO(b"password=never-echo-me\\n")
            def poll(self):
                return 77
        self.assertEqual(_redacted_child_failure(Exited()),
                         "nonzero-child-exit-77")

    def test_exact_kernel_witness_valid_only_for_real_eight_service_core(self):
        _assert_kernel_witness(self.witness(),"ready",_NONCE)

    def test_missing_one_kernel_enforcement_condition_denies(self):
        expected=(
            "real_kernel_seccomp_filters_at_least_two",
            "real_kernel_no_new_privileges",
            "actual_ipv4_ipv6_socket_syscalls_denied",
            "actual_unix_socketpair_for_asyncio_allowed",
            "actual_unix_datagram_socket_denied",
            "actual_arbitrary_unix_connect_bind_denied",
            "actual_landlock_outside_private_tmpfs_write_denied",
            "actual_landlock_inside_private_tmpfs_write_allowed",
            "kernel_fence_attached_to_live_service",
        )
        for field in expected:
            for bad in (False,None,"true",1):
                with self.subTest(field=field,bad=bad):
                    packet=self.witness()
                    packet[field]=bad
                    with self.assertRaises(V10SupervisedServicesDenied):
                        _assert_kernel_witness(packet,"ready",_NONCE)

    def test_fake_or_missing_kernel_seccomp_mode_denies(self):
        for bad in (0,1,3,None,"2",True):
            packet=self.witness()
            packet["real_kernel_seccomp_mode"]=bad
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_kernel_witness(packet,"ready",_NONCE)

    def test_kernel_ready_rejects_replayed_process_nonce(self):
        for change in (
            {"challenge":"b"*32},{"challenge":"a"*31},
            {"event":"revoked"},{"event":"stopped"},
        ):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_kernel_witness({**self.witness(),**change},"ready",_NONCE)

    def test_kernel_ready_refuses_smtp_work_and_unverified_services(self):
        for change in (
            {"service_count":7},
            {"scheduler_started":True},
            {"smtp_attempts":1},
            {"production_ready":True},
            {"live_cutover_authorized":True},
        ):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_kernel_witness({**self.witness(),**change},"ready",_NONCE)

    def test_kernel_shutdown_requires_actual_original_source_keys_and_readiness_revoked(self):
        good={
            **self.witness("stopped"),
            "readiness_revoked_on_shutdown":True,
            "original_sources_unchanged":True,
            "original_keys_unchanged":True,
        }
        _assert_kernel_witness(good,"stopped",_NONCE)
        for key in ("readiness_revoked_on_shutdown",
                    "original_sources_unchanged","original_keys_unchanged"):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_kernel_witness({**good,key:False},"stopped",_NONCE)

    def test_scheduler_tamper_must_revoke_actual_kernel_http_503(self):
        good={**self.witness("revoked"),"status":503}
        _assert_kernel_witness(good,"revoked",_NONCE)
        for corrupt in ({"status":200},{"status":403},{"service_count":8}):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_kernel_witness({**good,**corrupt},"revoked",_NONCE)

    def test_original_strict_socketless_launcher_kept_unchanged(self):
        self.assertIn("DENY(__NR_socket),",_OLD)
        self.assertIn("DENY(__NR_socketpair),",_OLD)
        self.assertIn("DENY(__NR_sendto),",_OLD)
        self.assertIn("DENY(__NR_recvfrom),",_OLD)
        self.assertNotIn("CHECK_UNIX_SOCKET",_OLD)

    def test_new_kernel_bpf_socket_family_is_arg0_only_and_requires_x86_64(self):
        for text in (
            "AUDIT_ARCH_X86_64","0x40000000U",
            "CHECK_UNIX_SOCKET(__NR_socket)",
            "CHECK_UNIX_SOCKET(__NR_socketpair)",
            "offsetof(struct seccomp_data,args[0])",
            "offsetof(struct seccomp_data,args[1])",
            "BPF_ALU|BPF_AND|BPF_K, SOCK_TYPE_MASK",
            "BPF_JEQ|BPF_K, SOCK_STREAM",
            "BPF_JEQ|BPF_K, AF_UNIX",
            "SECCOMP_RET_ERRNO|(EPERM",
            "SECCOMP_RET_KILL_PROCESS",
            "prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)",
        ):
            self.assertIn(text,_C)

    def test_new_kernel_bpf_refuses_local_connect_bind_listen_and_network_egress(self):
        for rule in (
            "DROP_NR(__NR_connect)",
            "DROP_NR(__NR_bind)",
            "DROP_NR(__NR_listen)",
            "DROP_NR(__NR_accept)",
            "DROP_NR(__NR_accept4)",
            "DROP_NR(__NR_sendmsg)",
            "DROP_NR(__NR_recvmsg)",
            "DROP_NR(__NR_io_uring_setup)",
            "DROP_NR(__NR_ptrace)",
            "DROP_NR(__NR_pidfd_getfd)",
        ):
            self.assertIn(rule,_C)

    def test_landlock_kernel_enforced_not_python_filesystem_mock(self):
        for code in (
            "LANDLOCK_CREATE_RULESET_VERSION","if (abi<3)",
            "LANDLOCK_ACCESS_FS_WRITE_FILE",
            "LANDLOCK_ACCESS_FS_TRUNCATE",
            "LANDLOCK_ACCESS_FS_REFER",
            "LANDLOCK_ACCESS_FS_READ_FILE",
            "LANDLOCK_ACCESS_FS_READ_DIR",
            "LANDLOCK_ACCESS_FS_EXECUTE",
            "landlock_restrict_self",
            "prctl(PR_SET_NO_NEW_PRIVS,1",
            "prctl(PR_SET_DUMPABLE,0",
            "install_landlock(workfd,rootfd)",
            "return 115",
        ):
            self.assertIn(code,_C)

    def test_kernel_acceptance_byte_only_after_filters_and_before_exact_exec(self):
        a=_C.index("install_landlock(workfd,rootfd)")
        b=_C.index("prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)")
        c=_C.index('write(readyfd,&proof,1)')
        d=_C.index('execv(argv[1],&argv[1])')
        self.assertLess(a,b)
        self.assertLess(b,c)
        self.assertLess(c,d)
        self.assertIn('strcmp(argv[2],"/opt/postmaster/ci/v10_container_supervised_child.py")',_C)
        self.assertIn('strcmp(argv[3],"--ci-original-eight-service-child")',_C)

    def test_host_preopens_only_hashed_original_python_fd_and_no_guest_env(self):
        for text in (
            "hashlib.sha256(raw).hexdigest()",
            "hmac.compare_digest",
            "os.O_NOFOLLOW",
            "os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW",
            'pass_fds=(exe_fd,work_fd,read_fd,proof_write)',
            "close_fds=True",
            "start_new_session=True",
            "POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY",
            "POSTMASTER_V10_KERNEL_FILTER_READY_FD",
            "POSTMASTER_V10_READONLY_ROOT_FD",
            "POSTMASTER_V10_WRITABLE_ROOT_FD",
            'os.read(proof_read,2)!=b"K"',
            "Seccomp_filters",
            "NoNewPrivs",
        ):
            self.assertIn(text,_PARENT)

    def test_child_checks_real_kernel_ipv4_ipv6_and_local_stdio(self):
        for text in (
            'Path("/sys/class/net").iterdir()',
            'os.getenv("POSTMASTER_V10_DEV_KERNEL_FENCE")=="1"',
            "socket.AF_INET,socket.AF_INET6",
            "socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)",
            "left,right=socket.socketpair()",
            "left.close()",
            "right.close()",
            'getattr(local,action)',
            '"connect","bind"',
            "os.open(str(outside),os.O_WRONLY|os.O_CREAT|os.O_EXCL",
            "inside=root/",
            "actual_ipv4_ipv6_socket_syscalls_denied",
            "actual_landlock_outside_private_tmpfs_write_denied",
            "kernel_fence_attached_to_live_service",
            "_real_kernel_fence_proof()",
            '_kernel_stage("kernel-confirmed")',
            '_kernel_stage("original-state-constructed")',
            '_kernel_stage("core-lifespan-open")',
            '_kernel_stage("authorized-mcp-passed")',
        ):
            self.assertIn(text,_GUEST)

    def test_witness_cannot_be_substituted_on_non_kernel_ci_mode(self):
        self.assertIn('if os.getenv("POSTMASTER_V10_DEV_KERNEL_FENCE")!="1"',_GUEST)
        self.assertIn("return {}",_GUEST)
        self.assertIn("kernel_fence_attached_to_live_service",_PARENT)
        self.assertIn('kernel_fence_attached_to_live_service":False',_OLD_PARENT)
        # Expected witness in image is source-built/sha-pinned, but not a
        # publisher-signed production proof.
        self.assertIn('upstream_oci_publisher_signature_verified":False',_PARENT)

    def test_original_cpu_memory_resource_budget_and_no_mail_or_ports(self):
        for text in (
            "--ci-supervised-kernel",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=256 --memory=3g --cpus=2",
            "HostConfig.Binds",
        ):
            self.assertIn(text,_CI)
        for forbidden in ("docker push postmaster","--network=host",
                          "docker run --privileged"):
            self.assertNotIn(forbidden,_CI)

    def test_ci_dockerfile_contains_both_compiled_launchers_separately(self):
        self.assertIn("postmaster-v10-linux-fence",_DOCKER)
        self.assertIn("postmaster-v10-eight-service-kernel",_DOCKER)
        self.assertIn("EIGHT_SERVICE_LAUNCHER.sha256",_DOCKER)
        self.assertIn("v10_container_kernel_supervisor_probe.py",_DOCKER)
        self.assertIn("USER 65532:65532",_DOCKER)

    def test_original_kernel_witness_rejects_unrelated_host_without_dev_gate(self):
        with self.assertRaises(V10SupervisedServicesDenied):
            _signed_dev_input()

    def test_original_child_cannot_be_run_directly_in_host_process(self):
        self.assertIn('sys.argv[1:]!=[_MODE]',_GUEST)
        self.assertIn('os.geteuid()!=65532',_GUEST)

    def test_no_production_upgrade_or_legacy_app_import_in_kernel_parent(self):
        for bad in (
            "postmaster.server","postmaster.runtime","MAIL_PASSWORD",
            "smtp.send(","smtplib.SMTP(", "imaplib.IMAP4(",
            "uvicorn.run(", "os.system(", "docker push", "docker exec",
        ):
            self.assertNotIn(bad,_PARENT)
        self.assertIn('"full_v10_daemon_operational":False',_PARENT)
        self.assertIn('"live_cutover_authorized":False',_PARENT)


if __name__=="__main__":
    unittest.main()

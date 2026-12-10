"""Static fail-closed guards for v9 rollback *PROCESS* admission and kernel egress.

Actual 16 original v9/source/SQLite tests AND two real OS kernel-contained
read-only subprocesses + a physical SIGKILL are mandatory in offline CI.
Static string gates alone never prove a production no-SMTP policy.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_P=(_ROOT/"src/postmaster/core_v10_legacy_rollback_process_gate.py").read_text()
_C=(_ROOT/"ci/v10-core-eight-service-kernel-launcher.c").read_text()
_K=(_ROOT/"ci/v10_container_kernel_supervisor_probe.py").read_text()
_CHILD=(_ROOT/"ci/v10_container_rollback_mail_egress_child.py").read_text()
_PARENT=(_ROOT/"ci/v10_container_rollback_mail_egress_parent.py").read_text()
_T=(_ROOT/"tests/test_v10_core_legacy_rollback_process_gate.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()


class OriginalRollbackKernelLaunchAdmission(unittest.TestCase):
    def test_persistent_real_sqlite_full_sync_hmac_recovery_state(self):
        for needle in (
            "journal_mode=WAL","synchronous=FULL","BEGIN IMMEDIATE",
            "host_hmac_key","hmac.new(self._key,wire,hashlib.sha256)",
            "probe_running","probe_stopped","nonce_sha","row_hmac",
            "original_mail_rollback_process","_row_mac(",
        ):
            self.assertIn(needle,_P)

    def test_original_v9_scheduler_mail_mode_always_denied_before_any_spawn(self):
        for needle in (
            "def reject_autonomous_v9_mail_worker(",
            "original v9 autonomous scheduler execution permanently barred",
            "self.audit()",
        ):
            self.assertIn(needle,_P)
        for forbidden in ("subprocess.Popen(", ".process_once(", ".start()", ".send_email(", "SMTP("):
            self.assertNotIn(forbidden,_P)

    def test_v9_recovery_requires_original_actual_immutable_ledger_audit(self):
        for needle in (
            "audit_v10_legacy_mail_rollback_quarantine(",
            "expected_original_scheduler_sha256=self.scheduler_sha",
            "independently_pinned_original_v3_manifest_sha256=self.manifest",
            "independently_verified_original_replay_sha256=self.replay",
            "journal=self.journal",
            "report.v9_autonomous_scheduler_restart_authorized is not False",
        ):
            self.assertIn(needle,_P)

    def test_crashed_unfinished_process_does_not_auto_retry_after_host_restart(self):
        for needle in (
            "row[\"phase\"] not in (\"sealed\",\"probe_stopped\")",
            "crashed rollback recovery process must not auto-restart",
            "initialize_only_from_verified_original",
            "except FileExistsError:",
            "ticket.process_fence_row_hmac",
        ):
            self.assertIn(needle,_P)

    def test_revocation_or_unexpected_smtp_event_chain_change_denies_process(self):
        for needle in (
            "row[\"smtp_event_chain_sha\"]!=report.original_journal_event_chain_sha256",
            "original signed rollback process state or SMTP evidence changed",
            "original_uncertain_or_accepted",
            "report.orphan_v10_journal_operations",
        ):
            self.assertIn(needle,_P)

    def test_no_root_no_data_private_source_no_boolean_production_shortcut(self):
        for needle in (
            'os.geteuid()==0',
            'Path("/data").exists()',
            "stat.S_IMODE(st.st_mode)!=0o700",
            "stat.S_IMODE(st.st_mode)!=0o600",
            "full_original_v9_backup_verified_by_this_audit:bool=False",
            "production_ready:bool=False",
            "live_cutover_authorized:bool=False",
        ):
            self.assertIn(needle,_P)

    def test_original_compiled_c_kernel_policy_preserved_no_ip_and_landlock(self):
        for needle in (
            "no_ip_and_no_unix_connect[]",
            "SECCOMP_RET_KILL_PROCESS",
            "DROP_NR(__NR_connect)",
            "DROP_NR(__NR_bind)",
            "DROP_NR(__NR_listen)",
            "DROP_NR(__NR_accept)",
            "install_landlock(workfd,rootfd)",
            "PR_SET_NO_NEW_PRIVS",
            "PR_SET_SECCOMP",
            "original_rollback_readonly",
            "original_core",
            "!(original_core || original_rollback_readonly)",
        ):
            self.assertIn(needle,_C)

    def test_kernel_allowlist_does_not_accept_user_supplied_executable_or_mode(self):
        for needle in (
            '"/opt/postmaster/ci/v10_container_rollback_mail_egress_child.py"',
            '"--ci-rollback-legacy-mail-fenced-child"',
            "if (child_script,child_mode) not in (",
            "kernel launcher child must be an original trusted fixed Core mode",
        ):
            self.assertIn(needle,_K+_C)
        self.assertIn("execv(argv[1],&argv[1])",_C)

    def test_real_child_syscalls_ipv4_ipv6_unix_connect_and_landlock_denied(self):
        for needle in (
            "_forbidden_socket(socket.AF_INET,socket.SOCK_STREAM)",
            "_forbidden_socket(socket.AF_INET6,socket.SOCK_STREAM)",
            "_forbidden_socket(socket.AF_UNIX,socket.SOCK_DGRAM)",
            "local.connect(",
            "if exc.errno!=errno.EPERM",
            "landlock_outside_private_writes_denied",
            'mode=ro&immutable=1',
            "PRAGMA query_only=ON",
            "PRAGMA integrity_check",
            'Path("/sys/class/net").iterdir()',
        ):
            self.assertIn(needle,_CHILD)
        self.assertNotIn("socket.if_nameindex()",_CHILD.split("def main():")[0].replace(
            "# Inside seccomp even libc if_nameindex() may call forbidden", ""
        ))

    def test_process_host_commit_before_real_popen_and_sigkill(self):
        for needle in (
            "ticket=fence.arm_read_only_probe(",
            "_kernel_spawn(",
            "if fence.audit().phase!=\"probe_running\":",
            "os.killpg(child.pid,signal.SIGKILL)",
            "child.wait(timeout=10)",
            "OriginalLegacyRollbackProcessFenceV10(**kwargs)",
            'crashed.audit().phase!="probe_running"',
        ):
            self.assertIn(needle,_PARENT)

    def test_original_source_and_v10_journal_not_modified_by_readonly_recovery(self):
        for needle in (
            "fixture.backup_scheduler.read_bytes()",
            "fixture.journal.audit_all(",
            "original_v9_scheduler_and_v10_journal_unchanged",
            "real_original_v9_scheduled_mail_worker_launches",
            "real_smtp_imap_transport_calls",
        ):
            self.assertIn(needle,_PARENT)
        self.assertEqual(_PARENT.count('["journal_event_chain_sha256"]'),2)
        self.assertNotIn('["event_chain_sha256"]',_PARENT)

    def test_16_actual_real_sqlite_hmac_original_source_tests_nonroot(self):
        self.assertEqual(_T.count("    def test_"),16)
        for needle in (
            "OriginalV9RollbackSMTPQuarantineTests(",
            "test_corrupted_persisted_sqlite_hmac_denies_all_processes",
            "test_normal_os_child_ack_allows_a_second_explicit_safe_probe",
            "test_crashed_unreaped_readonly_probe_remains_fenced_on_fresh_host_restart",
            "test_wrong_original_source_replay_or_v3_pin_denies_even_readonly",
            "test_existing_original_pending_mail_denies_real_legacy_worker_before_spawn",
        ):
            self.assertIn(needle,_T)

    def test_actual_oci_invocation_with_two_pid_sigkill_zero_skip_and_no_network(self):
        for needle in (
            "--ci-original-rollback-kernel-no-mail",
            "test_v10_ci_real_rollback_kernel_process_fence.py",
            "test_v10_core_legacy_rollback_process_gate.py",
            "v10_container_rollback_mail_egress_parent.py",
            "v10_container_rollback_mail_egress_child.py",
            "core_v10_legacy_rollback_process_gate.py",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "real_kernel_ipv4_ipv6_and_unix_connect_denied",
        ):
            self.assertIn(needle,_CI)
        self.assertIn("run.testsRun==16",_BOOT)
        self.assertIn("actual_readonly_original_rollback_os_processes",_BOOT)

    def test_both_exact_original_host_and_kernel_child_are_copied_into_actual_oci(self):
        for needle in (
            "ci/v10_container_rollback_mail_egress_parent.py",
            "ci/v10_container_rollback_mail_egress_child.py",
            "/opt/postmaster/ci/v10_container_rollback_mail_egress_parent.py",
            "/opt/postmaster/ci/v10_container_rollback_mail_egress_child.py",
        ):
            self.assertIn(needle,_DOCKER)
        for needle in (
            'install -m 0644 ci/v10_container_rollback_mail_egress_parent.py',
            'install -m 0644 ci/v10_container_rollback_mail_egress_child.py',
        ):
            self.assertIn(needle,_CI)

    def test_no_network_ever_opened_or_real_mail_sent_by_parent(self):
        for forbidden in (
            "smtplib.SMTP(", "imaplib.IMAP4(", ".send_email(", ".process_once(",
            "requests.get(", "subprocess.run(['docker'",
        ):
            self.assertNotIn(forbidden,_PARENT)
        for needle in (
            '"real_smtp_imap_transport_calls":0',
            '"old_user_volume_mounted":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_PARENT)


if __name__=="__main__":
    unittest.main()

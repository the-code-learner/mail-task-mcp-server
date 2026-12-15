"""Static admission for original signed-owner mail-egress broker process/IPC.

Static source checks are NOT a substitute for the real Linux kernel/OCI,
RS256 Core owner consent, original v9 ScheduledEmailService.process_once,
two durable WAL commits or actual SIGKILL tests executed in nonroot OCI.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_B=(_ROOT/"src/postmaster/core_v10_mail_egress_broker.py").read_text()
_G=(_ROOT/"src/postmaster/core_v10_scheduled_smtp_guard.py").read_text()
_K=(_ROOT/"ci/v10-core-eight-service-kernel-launcher.c").read_text()
_KP=(_ROOT/"ci/v10_container_kernel_supervisor_probe.py").read_text()
_CHILD=(_ROOT/"ci/v10_container_original_mail_broker_child.py").read_text()
_PARENT=(_ROOT/"ci/v10_container_original_mail_broker_parent.py").read_text()
_T=(_ROOT/"tests/test_v10_core_original_mail_broker_wal.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_D=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_SOCKET=(_ROOT/"src/postmaster/core_v10_smtp_socketpair_protocol.py").read_text()
_SOCKET_TEST=(_ROOT/"tests/test_v10_core_smtp_socketpair_protocol.py").read_text()
_STARTTLS=(_ROOT/"src/postmaster/core_v10_smtp_starttls_socketpair.py").read_text()
_STARTTLS_TEST=(_ROOT/"tests/test_v10_core_smtp_starttls_socketpair.py").read_text()


class OriginalKernelMailBrokerSourceAdmission(unittest.TestCase):
    def test_existing_original_v9_scheduler_is_actually_brokered_after_wal_ticket(self):
        for needle in (
            "OriginalMailBrokerIPCProviderV10",
            "send_original_handoff(",
            "grant=grant,ticket=ticket,message=kwargs,idempotency_key=key",
            "self._authenticated_consent.arm_from_active_original_owner_consent(",
            "self._journal.confirm_server_accepted(",
        ):
            self.assertIn(needle,_G)

    def test_first_party_source_pinned_owner_grant_checks_are_independent_in_broker(self):
        for needle in (
            "grant_from_source_pinned_original_job(",
            "expected_original_scheduler_sha256=request[",
            "_hash_message(request[\"message\"])",
            "AuthenticatedOriginalMailOwnerConsentV10._digest_grant(grant)",
            "v10_mail_owner_consents",
            "signed[\"row_hmac\"]",
            "_CONSENT_VERSION",
            "_CONSENT_TAG",
            "grant.original_owner_id",
        ):
            self.assertIn(needle,_B)

    def test_broker_cannot_approve_original_owner_or_reopen_grants(self):
        for forbidden in (
            "approve_from_signed_access(",
            "authenticate_headers(",
            "CoreAccessSessionBridge(",
            "CloudflareAccessVerifier(",
            "owner_clicked_exact_send",
        ):
            self.assertNotIn(forbidden,_B)
        self.assertIn("broker cannot bypass signed original Core owner mode",_B)

    def test_second_full_synchronous_sqlite_wal_dispatch_precedes_provider(self):
        for needle in (
            "BEGIN IMMEDIATE",
            "v10_mail_broker_dispatches",
            "v10_mail_broker_mode",
            "source_grant_hash",
            "claim_token_hash",
            "broker-dispatch",
            "self.journal._receipt(db,op)",
        ):
            self.assertIn(needle,_B)
        self.assertIn("journal_mode=WAL",(
            _ROOT/"src/postmaster/core_v10_smtp_handoff_journal.py"
        ).read_text())
        self.assertIn("synchronous=FULL",(
            _ROOT/"src/postmaster/core_v10_smtp_handoff_journal.py"
        ).read_text())

    def test_unknown_provider_or_sigkill_cannot_replay_original_message(self):
        for needle in (
            '"in_doubt"',
            '"accepted"',
            "if mode not in (\"accepted\",\"drop_after_data\",*tls_failures):",
            "if explicitly_fake_provider_accepts is not True:",
            "broker.audit_dispatch(grant=grant,ticket=ticket)",
            "confirm_simulated_provider_accepted(",
        ):
            self.assertIn(needle,_B)
        self.assertIn("os.kill(os.getpid(),signal.SIGKILL)",_CHILD)
        self.assertIn("fresh_host_cannot_replay_original_mail",_PARENT)

    def test_no_ipc_request_can_choose_live_smtp_or_imap_provider(self):
        for needle in (
            'request.get("fake_provider_mode") not in ("accepted","unknown","sigkill","drop_after_data","tls_no_starttls","tls_untrusted_ca","tls_wrong_hostname")',
            '"CI-only-no-network"',
            '"host_hmac_key_hex"',
            "_MAX_IPC=131072",
            "original broker transport uncertain; never requeue or retry",
        ):
            self.assertIn(needle,_B)
        for bad in (
            "smtplib.SMTP(", "imaplib.IMAP4(", "requests.post(",
            "subprocess.Popen(", "socket.create_connection(",
        ):
            self.assertNotIn(bad,_B)

    def test_one_shot_private_parent_stdout_never_logs_email_or_host_key(self):
        for needle in (
            "self._used=True",
            "self._child.stdin.write(raw+b\"\\n\")",
            "select.select([self._child.stdout],[],[],15.0)",
            "self._child.stdout.readline(_MAX_RESPONSE+1)",
            "source_pinned:bool=True",
            "automatic_retry_authorized:bool=False",
        ):
            self.assertIn(needle,_B)
        self.assertNotIn("print(request)",_B+_CHILD+_PARENT)
        self.assertNotIn("print(self._host_key)",_B+_CHILD+_PARENT)

    def test_original_c_kernel_allowlist_is_exact_fixed_non_plugin_broker(self):
        for needle in (
            '"/opt/postmaster/ci/v10_container_original_mail_broker_child.py"',
            '"--ci-original-mail-egress-broker-child"',
            "original_broker_dispatch",
            "no_ip_and_no_unix_connect[]",
            "DROP_NR(__NR_connect)",
            "DROP_NR(__NR_bind)",
            "PR_SET_SECCOMP",
            "install_landlock(workfd,rootfd)",
            "PR_SET_NO_NEW_PRIVS",
        ):
            self.assertIn(needle,_K)
        self.assertNotIn("getenv(\"BROKER_SCRIPT\")",_K)

    def test_kernel_host_preopens_only_exact_child_and_attests_real_linux_filters(self):
        for needle in (
            '"/opt/postmaster/ci/v10_container_original_mail_broker_child.py"',
            '"--ci-original-mail-egress-broker-child"',
            "_kernel_spawn(",
            "_status",
            "_signed_dev_input",
        ):
            self.assertIn(needle,_KP+_PARENT)
        for needle in (
            "socket.socket(af,socket.SOCK_STREAM)",
            "if exc.errno!=errno.EPERM",
            "local.connect(",
            'Path("/sys/class/net").iterdir()',
            "Seccomp_filters",
            "NoNewPrivs",
        ):
            self.assertIn(needle,_CHILD)

    def test_real_original_scheduler_and_two_true_broker_os_children_exercised(self):
        for needle in (
            "RealRS256OwnerOriginalSMTPWALTests(",
            "OriginalScheduledV10GuardedMailClientFactory(",
            "ScheduledEmailService(",
            "original_worker.process_once()",
            '_case("accepted")',
            '_case("sigkill")',
            '_case("drop_after_data")',
            'exitcode!=(-signal.SIGKILL if mode in ("sigkill","ci_sigkill_after_250","ci_sigkill_after_broker_commit") else 71)',
            "broker_db.audit_original_without_ticket_for_host(",
            "workroot=fixture.source.root",
            "fixture.source.frozen.is_relative_to(workroot)",
        ):
            self.assertIn(needle,_PARENT)
        self.assertNotIn(
            'workroot=fixture.source.old.root/("isolated-broker-process-"+mode)',
            _PARENT,
        )

    def test_actual_third_kernel_child_post_data_eof_keeps_both_wals_in_doubt(self):
        for needle in (
            '_case("drop_after_data")',
            'any(item["broker_wal_phase"]!="in_doubt" for item in six[1:])',
            'any(item["core_wal_phase"]!="in_doubt" for item in six[1:])',
            'any(item["child_exit"]!=71 for item in (dropped,no_tls,bad_ca,wrong_host))',
            '"real_smtp_post_data_eof_permanent_uncertainty_verified":True',
        ):
            self.assertIn(needle,_PARENT)
        self.assertIn('if request["fake_provider_mode"]=="drop_after_data":',_CHILD)
        self.assertIn('dialogue.phase!="data_waiting_ack"',_B)
        self.assertIn('dialogue.exact_wire_sha256_verified is not True',_B)
        self.assertIn('return result,broker',_B)

    def test_three_kernel_enforced_tls_identity_failures_hold_original_wal(self):
        for needle in (
            '_case("tls_no_starttls")',
            '_case("tls_untrusted_ca")',
            '_case("tls_wrong_hostname")',
            'len({item["child_pid"] for item in eight})!=8',
            'any(item["broker_wal_phase"]!="in_doubt" for item in six[1:])',
            '"real_original_kernel_tls_negative_fail_closed_cases":3',
        ):
            self.assertIn(needle,_PARENT)
        for needle in (
            '"tls_no_starttls":("no_starttls","starttls_missing")',
            '"tls_untrusted_ca":("untrusted_ca","tls_denied")',
            '"tls_wrong_hostname":("wrong_hostname","tls_denied")',
            'dialogue.tls_certificate_verified is not False',
            'dialogue.data_started is not False',
            'return result,broker',
        ):
            self.assertIn(needle,_B)
        self.assertIn('"tls_no_starttls","tls_untrusted_ca","tls_wrong_hostname"',_CHILD)
        self.assertIn("real_original_kernel_tls_negative_fail_closed_cases",_CI)

    def test_two_post_250_crash_windows_are_actual_kernel_child_only(self):
        self.assertIn('mode=request.get("fake_provider_mode")',_CHILD)
        self.assertIn('OriginalMailBrokerDispatchAdmissionV10.confirm_simulated_provider_accepted=crash_at_receipt',_CHILD)
        self.assertIn('request={**request,"fake_provider_mode":"accepted"}',_CHILD)
        self.assertIn('killed_after_250=_case("ci_sigkill_after_250")',_PARENT)
        self.assertIn('killed_after_broker_commit=_case("ci_sigkill_after_broker_commit")',_PARENT)
        self.assertIn('killed_after_broker_commit["broker_wal_phase"]!="accepted"',_PARENT)
        for marker in ("actual_smtp_250_before_broker_receipt_SIGKILL_no_replay",
                       "actual_broker_receipt_before_core_ack_SIGKILL_no_replay"):
            self.assertIn(marker,_PARENT)
            self.assertIn(marker,_BOOT)
            self.assertIn(marker,_CI)

    def test_18_real_original_jwt_owner_consent_wal_cases_exercised_in_docker(self):
        self.assertEqual(_T.count("    def test_"),18)
        self.assertIn('self.o.source.payload["message"]',_T)
        self.assertNotIn('self.o.payload["message"]',_T)
        for needle in (
            "test_broker_cannot_begin_without_actual_signed_owner_jwt_consent",
            "test_broker_owner_revocation_races_real_begin_immediate_and_never_double_claims",
            "test_concurrent_brokers_claim_same_real_original_wal_at_most_once",
            "test_ambiguous_second_broker_claim_remains_in_doubt_across_real_host_reopen",
            "test_durable_broker_hmac_tamper_fails_closed_even_after_reopen",
            "test_host_private_ipc_request_cannot_choose_arbitrary_real_provider",
        ):
            self.assertIn(needle,_T)

    def test_source_pinned_broker_commit_case_refuses_any_live_provider_credentials(self):
        for needle in (
            "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
            "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            "os.geteuid()!=65532",
            'Path("/data").exists()',
            '"real_smtp_imap_transport_calls":0',
        ):
            self.assertIn(needle,_PARENT+_CHILD)
        self.assertIn('"production_ready":False',_PARENT)
        self.assertIn('"live_cutover_authorized":False',_PARENT)

    def test_container_stages_and_copies_source_locked_broker_parent_and_child(self):
        for name in (
            "v10_container_original_mail_broker_parent.py",
            "v10_container_original_mail_broker_child.py",
        ):
            self.assertIn("ci/"+name,_CI)
            self.assertIn("ci/"+name,_D)
            self.assertIn("/opt/postmaster/ci/"+name,_D)

    def test_boot_entrypoint_requires_nonroot_actual_one_time_broker_zero_skip(self):
        for needle in (
            "--ci-original-mail-broker-real-ipc",
            "run.testsRun==18",
            "not run.skipped",
            "run_actual_original_mail_kernel_broker()",
            "distinct_actual_linux_broker_processes",
            "real_rust_wasmtime_self_test",
        ):
            self.assertIn(needle,_BOOT)

    def test_ci_docker_enforces_no_user_mount_network_privileges_or_real_mail(self):
        for needle in (
            "ACTUAL original signed SMTP owner → eight-kernel-process egress broker",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "test_v10_ci_real_original_mail_broker_gate.py",
            "original_broker_rs256_owner_wal_test_cases",
            "real_smtp_imap_transport_calls",
            "production_ready",
            "live_cutover_authorized",
        ):
            self.assertIn(needle,_CI)

    def test_real_original_kernel_child_runs_smtp_dialogue_without_ip_or_dns(self):
        for needle in (
            "socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)",
            "smtplib.SMTP(",
            "local_hostname=\"postmaster-v10-offline.invalid\"",
            "smtp.ehlo(",
            "smtp.mail(",
            "smtp.rcpt(",
            "smtp.data(",
            "drop_after_data",
            "recipient_rejected",
            "data_rejected",
            "exact_wire_sha256_verified",
            "fake_provider_accepted",
            "real_smtp_imap_transport_calls: int = 0",
        ):
            self.assertIn(needle,_SOCKET)
        for forbidden in (
            "socket.create_connection(",
            "socket.getaddrinfo(",
            "SMTP_SSL(",
            "smtp.connect(",
            "smtp.login(",
            "socket.bind(",
        ):
            self.assertNotIn(forbidden,_SOCKET)
        self.assertIn("exercise_original_offline_starttls_socketpair_v10(",_B)

    def test_16_true_smtp_socketpair_cases_mandatory_in_original_oci(self):
        self.assertEqual(_SOCKET_TEST.count("    def test_"),16)
        for needle in (
            "test_rfc5321_dot_stuffing_preserves_original_binary_mime_sha",
            "test_server_eof_after_full_data_is_permanently_uncertain",
            "test_tampered_bcc_envelope_hash_denied_even_when_mime_unchanged",
            "test_actual_protocol_uses_no_dns_no_outbound_connect_or_network",
            "protocol_run.testsRun==16",
            "not protocol_run.skipped",
        ):
            self.assertIn(needle,_SOCKET_TEST+_BOOT)
        self.assertIn(
            "real_smtp_socketpair_protocol_cases",_CI,
        )

    def test_original_kernel_child_mandatorily_validates_real_tls_and_second_ehlo(self):
        for needle in (
            "ssl.create_default_context(",
            "ssl.CERT_REQUIRED",
            "client_ctx.check_hostname",
            "smtp.starttls(context=client_ctx)",
            "smtp.ehlo(_HELO)",
            "state[\"post_ehlo\"] = True",
            "smtp.mail(",
            "smtp.rcpt(",
            "smtp.data(",
            "socket.socketpair(",
            "ssl.TLSVersion.TLSv1_2",
            "V10OfflineSTARTTLSDenied",
            "private_fixture_root.stat().st_uid != os.geteuid()",
        ):
            self.assertIn(needle,_STARTTLS)
        for forbidden in (
            "ssl.CERT_NONE", "check_hostname = False",
            "socket.create_connection(", "socket.getaddrinfo(",
            "smtp.connect(", "smtp.login(",
        ):
            self.assertNotIn(forbidden,_STARTTLS)
        self.assertIn("dialogue.tls_certificate_verified is not True",_B)
        self.assertIn("dialogue.post_tls_ehlo_verified is not True",_B)
        self.assertIn("private_fixture_root=root",_B)

    def test_20_real_tls_smtp_san_downgrade_and_uncertain_data_cases_in_oci(self):
        self.assertEqual(_STARTTLS_TEST.count("    def test_"),20)
        for needle in (
            "test_real_ca_san_validated_tls_and_second_ehlo_accept_ascii",
            "test_real_untrusted_ca_fails_certificate_validation",
            "test_real_wrong_san_hostname_denied_even_with_trusted_ca",
            "test_starttls_not_advertised_disallows_any_plaintext_mail",
            "test_forged_pre_tls_smtputf8_does_not_authorize_utf8_mail",
            "test_real_postdata_250_eof_keeps_both_wals_in_doubt",
            "tls_run.testsRun!=20",
            "not tls_run.skipped",
        ):
            self.assertIn(needle,_STARTTLS_TEST+_BOOT)
        self.assertIn("real_smtp_starttls_test_cases",_CI)

    def test_privacy_and_fail_closed_when_simulated_provider_unknown(self):
        for forbidden in (
            '"/data/"',
            "smtp.live.",
            "open_real_smtp",
            "requests.get(",
        ):
            self.assertNotIn(forbidden,_B)
        for needle in (
            "original broker transport uncertain; never requeue or retry",
            "original broker cannot send an already-claimed email",
            "signed owner consent revoked before original broker send",
            "original broker send-once ledger altered, no replay",
        ):
            self.assertIn(needle,_B)


if __name__=="__main__":
    unittest.main()

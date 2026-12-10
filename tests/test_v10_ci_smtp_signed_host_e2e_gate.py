"""Pure host source gate for original signed AEAD/TLS SMTP E2E execution.

All 12 actual crypto/RS256/OAuth/X509/TCP + original v9 source tests MUST
run in SHA-pinned nonroot 66-wheel OCI. Host does not install crypto or
perform SMTP sends; no required test may be skipped.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_HOST=(_ROOT/"src/postmaster/core_v10_smtp_signed_host_submission.py").read_text()
_TEST=(_ROOT/"tests/test_v10_core_smtp_signed_host_submission.py").read_text()
_AUTH=(_ROOT/"tests/test_v10_core_smtp_authenticated_submission.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalSignedHostSMTPAEADTLSE2ESourceGate(unittest.TestCase):
    def test_exact_12_original_signed_host_smtp_cases_mandatory(self):
        self.assertEqual(_TEST.count("    def test_"),12)
        self.assertIn("integrated_run.testsRun!=12",_BOOT)
        self.assertIn("integrated_run.testsRun==12",_BOOT)
        self.assertIn("not integrated_run.skipped",_BOOT)
        self.assertIn(
            'row["real_original_signed_host_aead_smtp_e2e_cases"]==12',_CI
        )

    def test_original_frozen_v9_source_digest_and_signed_owner_first(self):
        for needle in (
            "grant_from_source_pinned_original_job(",
            "source!=grant",
            "_hash_message(original_message)!=grant.original_message_sha256",
            "expected_original_scheduler_sha256",
            "broker.manifest,grant.original_manifest_sha256",
        ):
            self.assertIn(needle,_HOST)
        for needle in (
            "RealOriginalSMTPProviderSecretVaultTests",
            "self.r.o.approve()",
            "arm_from_active_original_owner_consent(",
            "self.source.frozen",
        ):
            self.assertIn(needle,_TEST)

    def test_sequential_double_wal_then_aesgcm_spent_before_tcp_auth(self):
        landmarks=[
            "broker.begin_original_provider_dispatch(",
            "vault.seal_for_original_signed_handoff(",
            "vault.consume_once_after_durable_commit(",
            'spent.phase!="spent"',
            "exercise_original_preconnected_submission_v10(",
            "broker.confirm_simulated_provider_accepted(",
            "broker.journal.confirm_server_accepted(",
        ]
        for n in landmarks:
            self.assertIn(n,_HOST)
        indices=[_HOST.index(n) for n in landmarks]
        self.assertEqual(indices,sorted(indices))

    def test_actual_real_smtp_tls_250_not_mocked_transport(self):
        self.assertIn("RealOfflineSMTPAuthenticatedSubmissionTests",_TEST)
        self.assertIn("client_transport=connected_client",_TEST)
        self.assertIn("receipt=client_transport(plan,peer,ca)",_AUTH)
        self.assertIn("synthetic_submission_accepted",_HOST)
        self.assertIn('dialogue.phase!="accepted"',_HOST)
        self.assertIn("broker.audit_dispatch(",_HOST)
        self.assertIn("broker.journal.read_original(",_HOST)

    def test_no_double_send_after_smtp_data_250_or_missing_250(self):
        for needle in (
            "test_real_original_starttls_signed_owner_aead_auth_250_two_ledgers_green",
            "test_real_original_implicit_tls_first_bytes_before_auth_same_wals",
            "test_original_real_postdata_missing_250_permanently_uncertain",
            "test_real_original_auth_535_credential_spent_no_data",
            "test_real_original_starttls_missing_refuses_credential_and_mail",
            "test_original_provider_ca_pin_mismatch_denied_before_broker_wal",
        ):
            self.assertIn(needle,_TEST)
        self.assertIn('("in_doubt",("in_doubt",1),("spent",2))',_TEST)
        self.assertIn('("accepted",("accepted",2),("spent",2))',_TEST)

    def test_ca_pin_account_and_bcc_envelope_never_rebound(self):
        self.assertIn("profile.trust_anchor_sha256!=hashlib.sha256(",_HOST)
        self.assertIn("profile.original_account_id!=grant.original_account_id",_HOST)
        self.assertIn("plan.verify_synthetic_wire_without_network()",_HOST)
        self.assertIn("exact_original_bcc_envelope_bound:bool",_HOST)
        self.assertIn("test_original_immutable_source_mime_tamper_never_admitted",_TEST)
        self.assertIn("test_original_provider_wrong_account_or_tls_mode_denied_before_auth",_TEST)

    def test_host_only_no_provider_network_dns_or_mcp_bypass(self):
        for forbidden in (
            "socket.create_connection(", "socket.getaddrinfo(",
            "socket.socket(", "smtplib.SMTP(",
            "SMTP_HOST", "MAIL_PASSWORD", "requests.", "subprocess.",
            "mcp.Tool", "plugin.", "tenant_id=",
        ):
            self.assertNotIn(forbidden,_HOST)
        self.assertIn("preconnected_loopback_socket.family!=socket.AF_INET",_HOST)
        self.assertIn('os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"',_HOST)

    def test_receipt_redacted_never_live_or_retries(self):
        for needle in (
            "automatic_retry_authorized:bool=False",
            "production_ready:bool=False",
            "live_cutover_authorized:bool=False",
            "external_smtp_imap_transport_calls:int=0",
            "except Exception:",
            "_deny()",
        ):
            self.assertIn(needle,_HOST)
        receipt_body=_HOST.split(
            "return OriginalSignedHostSubmissionReceiptV10(",1
        )[-1]
        self.assertNotIn("host_only.password",receipt_body)
        self.assertNotIn("host_only.username",receipt_body)


if __name__=="__main__":
    unittest.main()

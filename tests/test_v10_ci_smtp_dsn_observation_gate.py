"""Pure-host source gate for RFC3464 signed original DSN evidence.

All 20 actual owner/WAL/AEAD+email.mime tests are mandatory in nonroot OCI;
the bare CI host must not silently skip crypto-backed tests.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_DSN=(_ROOT/"src/postmaster/core_v10_smtp_dsn_observation.py").read_text()
_TEST=(_ROOT/"tests/test_v10_core_smtp_dsn_observation.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalSignedSMTPRFC3464DSNGate(unittest.TestCase):
    def test_exact_20_real_dsn_cases_required_no_skip(self):
        self.assertEqual(_TEST.count("    def test_"),20)
        self.assertIn("dsn_run.testsRun!=20",_BOOT)
        self.assertIn("dsn_run.testsRun==20",_BOOT)
        self.assertIn("not dsn_run.skipped",_BOOT)
        self.assertIn('row["real_original_source_signed_dsn_cases"]==20',_CI)

    def test_only_host_hmac_attested_original_dsn_not_mail_body(self):
        for needle in (
            "host_mailbox_attestation_key:bytes",
            "host_row_hmac_key:bytes",
            "self._mailbox_key",
            "hmac.compare_digest(",
            "OriginalSyntheticDSNHostAttestationV10",
            "test_missing_host_attestation_never_uses_untrusted_mail_body",
            "test_forged_host_attestation_mac_never_writes_ledger",
        ):
            self.assertIn(needle,_DSN+_TEST)

    def test_reopen_original_source_and_audit_durable_broker_without_ticket(self):
        for needle in (
            "grant_from_source_pinned_original_job(",
            "pinned!=grant",
            "_hash_message(original_message)!=grant.original_message_sha256",
            "audit_original_without_ticket_for_host(",
            "self._vault._validate_row(",
            'lease["status"]!="spent"',
            'core.auto_retry_permitted is not False',
        ):
            self.assertIn(needle,_DSN)

    def test_strict_rfc3464_mime_recipient_status_structure(self):
        for needle in (
            'msg.get_content_type()!="multipart/report"',
            'msg.get_param("report-type")!="delivery-status"',
            '"message/delivery-status"',
            '"Final-Recipient","Action","Status"',
            "canonical not in approved_recipients",
            "canonical in seen",
            "_ACTION[action]",
            "_STAT.fullmatch(status)",
        ):
            self.assertIn(needle,_DSN)

    def test_recipient_hmac_privacy_no_raw_dsn_storage(self):
        for needle in (
            "v10_original_smtp_dsn_reports",
            "v10_original_smtp_dsn_recipients",
            'self._mac("private-original-mailbox",op,recipient)',
            'self._mac("recipient",*entry)',
            'self._mac("report",*row)',
            "test_no_plain_recipient_bcc_subject_message_or_url_persisted",
        ):
            self.assertIn(needle,_DSN+_TEST)
        self.assertNotIn("INSERT INTO smtp_handoffs",_DSN)

    def test_append_only_same_full_sqlite_wal_and_unchanged_core_broker(self):
        for needle in (
            "self._broker.journal._connect()",
            'db.execute("BEGIN IMMEDIATE")',
            'db.execute("COMMIT")',
            'self._broker.audit_original_without_ticket_for_host(',
            'self._broker.journal.read_original(',
            "test_repeated_same_report_is_denied_not_double_counted",
            "test_distinct_delayed_then_failed_reports_append_without_requeue",
        ):
            self.assertIn(needle,_DSN+_TEST)
        for forbidden in (
            "confirm_server_accepted(", "begin_original_provider_dispatch(",
            "arm_before_any_transport(", "SMTP.sendmail(",
        ):
            self.assertNotIn(forbidden,_DSN)

    def test_no_external_provider_network_or_untrusted_mcp_tool(self):
        for forbidden in (
            "socket.", "smtplib.", "requests.", "subprocess.",
            "getaddrinfo(", "create_connection(", "MAIL_PASSWORD",
            "SMTP_HOST", "plugin_manifest", "mcp.Tool",
        ):
            self.assertNotIn(forbidden,_DSN)
        self.assertIn('os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"',_DSN)

    def test_observation_never_treated_as_true_delivery_or_replay(self):
        for needle in (
            "automatic_retry_authorized:bool=False",
            "production_ready:bool=False",
            "live_cutover_authorized:bool=False",
            "real_smtp_imap_transport_calls:int=0",
            "test_delivered_dsn_is_only_observation_not_proof_user_read",
            "test_delayed_report_never_resolves_ambiguous_smtp_in_doubt",
        ):
            self.assertIn(needle,_DSN+_TEST)


if __name__=="__main__":
    unittest.main()

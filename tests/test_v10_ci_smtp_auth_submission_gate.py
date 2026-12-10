"""Static no-dependency guard for 24 real loopback authenticated SMTP cases.

The GitHub bootstrap intentionally does NOT install cryptography. Genuine
TLS and AUTH must execute inside pinned nonroot OCI, never a skipped host.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_CLIENT=(_ROOT/"src/postmaster/core_v10_smtp_authenticated_submission.py").read_text()
_TEST=(_ROOT/"tests/test_v10_core_smtp_authenticated_submission.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalAuthenticatedSMTPSubmissionOCIContract(unittest.TestCase):
    def test_exact_24_real_tcp_cryptography_cases_mandatory_no_skip(self):
        self.assertEqual(_TEST.count("    def test_"),24)
        self.assertIn("auth_run.testsRun==24",_BOOT)
        self.assertIn("not auth_run.skipped",_BOOT)
        self.assertIn('row["real_smtp_authenticated_tcp_test_cases"]==24',_CI)

    def test_mandatory_tls_before_any_auth_and_data(self):
        for needle in (
            "ssl.create_default_context(",
            "context.verify_mode != ssl.CERT_REQUIRED",
            "context.check_hostname",
            'mode not in ("starttls", "implicit_tls")',
            "smtp.starttls(context=context)",
            "context.wrap_socket(sock,server_hostname=_HOST)",
            "smtp.ehlo(_HELO)",
            'smtp.esmtp_features.get("auth","").upper().split()',
            "smtp.auth(",
            "initial_response_ok=False",
            "smtp.mail(",
            "smtp.rcpt(",
            "smtp.data(",
        ):
            self.assertIn(needle,_CLIENT)
        self.assertLess(_CLIENT.index('if tls_ok:'),_CLIENT.index('smtp.auth('))

    def test_pre_tls_forged_auth_not_permission_to_send_secret(self):
        self.assertIn("test_real_tcp_forged_pre_tls_auth_only_is_ignored",_TEST)
        self.assertIn("test_real_tcp_posttls_missing_auth_stops_before_secret_or_mail",_TEST)
        self.assertIn("test_real_tcp_posttls_login_only_does_not_fallback_to_login",_TEST)

    def test_real_ca_san_and_implicit_tls_bad_certs_denied(self):
        for needle in (
            "test_real_tcp_starttls_ca_san_post_ehlo_plain_auth_then_accept",
            "test_real_tcp_implicit_tls_465_style_auth_before_any_mime",
            "test_real_tcp_unknown_ca_denies_before_any_credential",
            "test_real_tcp_wrong_leaf_san_denies_before_any_credential",
            "test_real_tcp_expired_leaf_denies_before_credentials",
            "test_real_tcp_future_leaf_denies_before_credentials",
        ):
            self.assertIn(needle,_TEST)

    def test_no_operator_credentials_mcp_guest_or_external_provider_socket(self):
        for forbidden in (
            "socket.create_connection(", "socket.getaddrinfo(",
            "socket.socket(", "smtplib.SMTP_SSL(", "smtplib.SMTP("+"host=",
            "getenv('MAIL_PASSWORD')","getenv(\"MAIL_PASSWORD\")",
            "smtp.login(","smtplib.SMTP.login(",
            "ssl.CERT_NONE","check_hostname = False",
            "requests.post(","os.environ.get(\"SMTP_HOST\")",
        ):
            self.assertNotIn(forbidden,_CLIENT)
        self.assertIn('connected_loopback_socket.getpeername()[0] != "127.0.0.1"',_CLIENT)
        self.assertIn('connected_loopback_socket.getsockname()[0] != "127.0.0.1"',_CLIENT)

    def test_source_pinned_wire_internationalized_bcc_digest(self):
        self.assertIn("plan.verify_synthetic_wire_without_network()",_CLIENT)
        for needle in (
            "test_real_tcp_utf8_bcc_private_envelope_not_mime",
            "test_real_tcp_utf8_sender_mail_options_after_authenticated_tls",
            "test_real_tcp_unicode_domain_idna_alabel_transport",
            "test_real_tcp_dot_stuffing_exact_original_immutable_mime",
        ):
            self.assertIn(needle,_TEST)
        self.assertIn("plan._recipients",_CLIENT)

    def test_receipt_hides_secrets_never_authorizes_auto_retry_or_cutover(self):
        for needle in (
            "automatic_retry_authorized: bool = False",
            "production_ready: bool = False",
            "live_cutover_authorized: bool = False",
            "synthetic_submission_accepted: bool",
            "external_smtp_imap_transport_calls: int = 0",
        ):
            self.assertIn(needle,_CLIENT)
        self.assertIn("self.assertNotIn(self.password,repr(receipt))",_TEST)
        self.assertIn("test_real_tcp_postdata_eof_never_authorizes_retry",_TEST)

    def test_no_real_submission_allowed_outside_explicit_offline_development(self):
        self.assertIn('os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"',_CLIENT)
        self.assertIn("explicit_development_opt_in is not True",_CLIENT)
        self.assertIn("not trusted_synthetic_ca.parent.is_relative_to(Path(\"/tmp\"))",_CLIENT)
        self.assertIn("stat.S_IMODE(trusted_synthetic_ca.stat().st_mode) != 0o600",_CLIENT)
        self.assertIn("trusted_synthetic_ca.is_symlink()",_CLIENT)


if __name__=="__main__":
    unittest.main()

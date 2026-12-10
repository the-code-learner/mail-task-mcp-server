"""Actual RFC3207 STARTTLS with CA+SAN and post-TLS EHLO in no-IP OCI.

20 independent real TLS scenarios. No production SMTP/IMAP/network,
credentials, external DNS, stored private keys or customer mail source.
"""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from postmaster.core_v10_smtp_wire_admission import (
    plan_original_synthetic_smtp_wire,
)
from postmaster.core_v10_smtp_starttls_socketpair import (
    V10OfflineSTARTTLSDenied,
    exercise_original_offline_starttls_socketpair_v10,
)

_ASCII={
    "to":["alice@example.test"],"cc":[],"bcc":[],
    "subject":"Original owner scheduled email","body":"Hello offline.",
}
_CAPS=frozenset({"SMTPUTF8","8BITMIME"})


class RealOfflineSMTPSTARTTLSTests(unittest.TestCase):
    def setUp(self):
        env=mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        env.start()
        self.addCleanup(env.stop)
        private=tempfile.TemporaryDirectory(
            prefix="v10-starttls-test-fixture-",dir="/tmp",
        )
        self.addCleanup(private.cleanup)
        self.root=Path(private.name)

    def plan(self,*,sender="sender@example.test",message=None):
        return plan_original_synthetic_smtp_wire(
            sender_address=sender,
            message=dict(_ASCII if message is None else message),
            simulated_ehlo_extensions=_CAPS,
            explicit_development_opt_in=True,
        )

    def dialogue(self,plan=None,*,fault="none",outcome="accepted"):
        return exercise_original_offline_starttls_socketpair_v10(
            plan=self.plan() if plan is None else plan,
            private_fixture_root=self.root,
            simulated_tls_fault=fault,
            simulated_outcome=outcome,
            explicit_development_opt_in=True,
        )

    def test_real_ca_san_validated_tls_and_second_ehlo_accept_ascii(self):
        receipt=self.dialogue()
        self.assertEqual(receipt.phase,"accepted")
        self.assertTrue(receipt.tls_certificate_verified)
        self.assertTrue(receipt.tls_hostname_verified)
        self.assertTrue(receipt.post_tls_ehlo_verified)
        self.assertTrue(receipt.exact_wire_sha256_verified)
        self.assertTrue(receipt.private_envelope_verified)
        self.assertTrue(receipt.fake_provider_accepted)

    def test_unicode_header_body_7bit_content_inside_actual_tls(self):
        plan=self.plan(message=dict(_ASCII,
            subject="Résumé – こんにちは",body="Città, voilà 🍋"))
        self.assertTrue(plan._wire.isascii())
        self.assertEqual(self.dialogue(plan).phase,"accepted")

    def test_real_smtputf8_sender_requires_second_ehlo_capabilities(self):
        plan=self.plan(sender="jóse@example.test")
        self.assertTrue(plan.smtp_utf8_required)
        receipt=self.dialogue(plan)
        self.assertEqual(receipt.phase,"accepted")
        self.assertTrue(receipt.post_tls_ehlo_verified)

    def test_real_smtputf8_bcc_private_envelope_after_verified_tls(self):
        data=dict(_ASCII,to=["françois@example.test"],
                  cc=["tëst@example.test"],bcc=["béta@example.test"])
        plan=self.plan(message=data)
        self.assertEqual(plan.recipient_count,3)
        self.assertNotIn("béta".encode(),plan._wire)
        receipt=self.dialogue(plan)
        self.assertTrue(receipt.private_envelope_verified)
        self.assertEqual(receipt.phase,"accepted")

    def test_idna_domain_uses_same_immutable_ascii_envelope_over_tls(self):
        plan=self.plan(message=dict(_ASCII,to=["alice@bücher.example"]))
        self.assertEqual(plan._recipients,("alice@xn--bcher-kva.example",))
        self.assertEqual(self.dialogue(plan).phase,"accepted")

    def test_rfc5321_dot_stuffing_rehashes_exact_tls_protected_mime(self):
        plan=self.plan(message=dict(_ASCII,body="Start.\n.leading\n..two\nend."))
        receipt=self.dialogue(plan)
        self.assertTrue(receipt.exact_wire_sha256_verified)

    def test_multipart_html_amp_inside_verified_tls(self):
        plan=self.plan(message=dict(_ASCII,body="",
                       body_html="<p>Città &#128640;</p>",
                       body_amp="<html amp4email>μ</html>"))
        self.assertEqual(self.dialogue(plan).phase,"accepted")

    def test_real_server_550_rcpt_before_data_is_not_acceptance(self):
        receipt=self.dialogue(outcome="recipient_rejected")
        self.assertEqual(receipt.phase,"recipient_rejected")
        self.assertFalse(receipt.fake_provider_accepted)
        self.assertFalse(receipt.data_started)
        self.assertTrue(receipt.tls_certificate_verified)

    def test_real_server_554_data_before_message_is_not_acceptance(self):
        receipt=self.dialogue(outcome="data_rejected")
        self.assertEqual(receipt.phase,"data_rejected")
        self.assertFalse(receipt.fake_provider_accepted)
        self.assertFalse(receipt.exact_wire_sha256_verified)

    def test_real_postdata_250_eof_keeps_both_wals_in_doubt(self):
        receipt=self.dialogue(outcome="drop_after_data")
        self.assertEqual(receipt.phase,"data_waiting_ack")
        self.assertTrue(receipt.exact_wire_sha256_verified)
        self.assertTrue(receipt.data_started)
        self.assertFalse(receipt.fake_provider_accepted)
        self.assertFalse(receipt.automatic_retry_authorized)

    def test_starttls_not_advertised_disallows_any_plaintext_mail(self):
        receipt=self.dialogue(fault="no_starttls")
        self.assertEqual(receipt.phase,"starttls_missing")
        self.assertFalse(receipt.tls_certificate_verified)
        self.assertFalse(receipt.data_started)

    def test_real_untrusted_ca_fails_certificate_validation(self):
        receipt=self.dialogue(fault="untrusted_ca")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(receipt.tls_certificate_verified)
        self.assertFalse(receipt.fake_provider_accepted)
        self.assertFalse(receipt.data_started)

    def test_real_wrong_san_hostname_denied_even_with_trusted_ca(self):
        receipt=self.dialogue(fault="wrong_hostname")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(receipt.fake_provider_accepted)
        self.assertFalse(receipt.data_started)

    def test_real_expired_leaf_certificate_denied(self):
        receipt=self.dialogue(fault="expired_certificate")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(receipt.data_started)

    def test_real_not_yet_valid_certificate_denied(self):
        receipt=self.dialogue(fault="not_yet_valid_certificate")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(receipt.data_started)

    def test_forged_pre_tls_smtputf8_does_not_authorize_utf8_mail(self):
        plan=self.plan(message=dict(_ASCII,to=["françois@example.test"]))
        receipt=self.dialogue(plan,fault="pre_tls_only_smtputf8")
        self.assertEqual(receipt.phase,"post_tls_capabilities_denied")
        self.assertTrue(receipt.tls_certificate_verified)
        self.assertTrue(receipt.post_tls_ehlo_verified)
        self.assertFalse(receipt.data_started)

    def test_post_tls_smtputf8_capability_downgrade_denied(self):
        plan=self.plan(message=dict(_ASCII,to=["françois@example.test"]))
        receipt=self.dialogue(plan,fault="post_tls_no_smtputf8")
        self.assertEqual(receipt.phase,"post_tls_capabilities_denied")
        self.assertFalse(receipt.fake_provider_accepted)

    def test_post_tls_8bitmime_capability_downgrade_denied(self):
        plan=self.plan(sender="jóse@example.test")
        receipt=self.dialogue(plan,fault="post_tls_no_8bitmime")
        self.assertEqual(receipt.phase,"post_tls_capabilities_denied")
        self.assertFalse(receipt.fake_provider_accepted)

    def test_tampered_wire_or_private_bcc_denied_before_tls(self):
        good=self.plan(message=dict(_ASCII,bcc=["secret@example.test"]))
        for bad in (
            replace(good,wire_sha256="b"*64),
            replace(good,_recipients=("attacker@example.test",)),
        ):
            with self.subTest(bad=bad.wire_sha256):
                with self.assertRaises(V10OfflineSTARTTLSDenied):
                    self.dialogue(bad)

    def test_no_live_network_no_dns_private_ca_cleanup_and_developer_optin(self):
        plan=self.plan(message=dict(_ASCII,bcc=["private@example.test"]))
        with (
            mock.patch("socket.create_connection",side_effect=AssertionError(
                "live TCP forbidden"
            )),
            mock.patch("socket.getaddrinfo",side_effect=AssertionError(
                "DNS forbidden"
            )),
            mock.patch("socket.getfqdn",side_effect=AssertionError(
                "reverse DNS forbidden"
            )),
        ):
            receipt=self.dialogue(plan)
        self.assertEqual(receipt.phase,"accepted")
        self.assertFalse(list(self.root.iterdir()))
        self.assertEqual(receipt.real_smtp_imap_transport_calls,0)
        self.assertFalse(receipt.production_ready)
        self.assertFalse(receipt.live_cutover_authorized)
        self.assertNotIn("private@",repr(receipt))
        with self.assertRaises(V10OfflineSTARTTLSDenied):
            exercise_original_offline_starttls_socketpair_v10(
                plan=plan,private_fixture_root=self.root,
                explicit_development_opt_in=False,
            )
        with mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"0"}):
            with self.assertRaises(V10OfflineSTARTTLSDenied):
                self.dialogue(plan)


if __name__=="__main__":
    unittest.main()

"""Actual smtplib SMTP dialogue without an IP socket, DNS or live provider.

The transport is an AF_UNIX socketpair preconnected to a fixed synthetic
server. These 16 cases must run in the real nonroot OCI *and* under compiled
kernel confinement for the original signed worker's accepted case.
"""
from __future__ import annotations

from dataclasses import replace
import os
import unittest
from unittest import mock

from postmaster.core_v10_smtp_wire_admission import (
    plan_original_synthetic_smtp_wire, V10SyntheticSMTPWireDenied,
)
from postmaster.core_v10_smtp_socketpair_protocol import (
    exercise_original_offline_smtp_socketpair_v10,
    V10OfflineSMTPDialogueDenied,
)

_CAPS=frozenset({"SMTPUTF8","8BITMIME"})
_BASE={
    "to":["alice@example.test"],"cc":[],"bcc":[],
    "subject":"Original owner scheduled email","body":"Hello offline.",
}


class RealOfflineSMTPSocketpairProtocolTests(unittest.TestCase):
    def setUp(self):
        env=mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        env.start()
        self.addCleanup(env.stop)

    def plan(self,*,sender="sender@example.test",message=None,
             capabilities=frozenset()):
        return plan_original_synthetic_smtp_wire(
            sender_address=sender,
            message=dict(_BASE if message is None else message),
            simulated_ehlo_extensions=capabilities,
            explicit_development_opt_in=True,
        )

    def exchange(self,plan=None,*,outcome="accepted",capabilities=frozenset()):
        if plan is None:
            plan=self.plan(capabilities=capabilities)
        return exercise_original_offline_smtp_socketpair_v10(
            plan=plan,simulated_outcome=outcome,
            simulated_ehlo_extensions=capabilities,
            explicit_development_opt_in=True,
        )

    def test_exact_ascii_envelope_without_esmtp_extras_roundtrips_smtp_data(self):
        result=self.exchange()
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(result.fake_provider_accepted)
        self.assertTrue(result.exact_wire_sha256_verified)
        self.assertTrue(result.envelope_recipients_verified)
        self.assertTrue(result.mail_from_options_verified)
        self.assertEqual(result.real_smtp_imap_transport_calls,0)

    def test_unicode_header_and_body_use_7bit_without_smtputf8_capability(self):
        data=dict(_BASE,subject="Résumé – こんにちは",body="Città, voilà 🍋")
        plan=self.plan(message=data)
        self.assertTrue(plan._wire.isascii())
        result=self.exchange(plan)
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(result.exact_wire_sha256_verified)

    def test_utf8_sender_requires_and_uses_both_mail_options(self):
        plan=self.plan(sender="jóse@example.test",capabilities=_CAPS)
        self.assertEqual(plan.mail_from_options,("SMTPUTF8","BODY=8BITMIME"))
        result=self.exchange(plan,capabilities=_CAPS)
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(result.mail_from_options_verified)

    def test_utf8_recipients_and_bcc_are_all_in_envelope_but_not_data_headers(self):
        data=dict(_BASE,to=["françois@example.test"],
                  cc=["tëst@example.test"],bcc=["béta@example.test"])
        plan=self.plan(message=data,capabilities=_CAPS)
        self.assertEqual(plan.recipient_count,3)
        self.assertNotIn(b"b\xc3\xa9ta",plan._wire)
        self.assertEqual(self.exchange(plan,capabilities=_CAPS).phase,"accepted")

    def test_unicode_idna_domain_is_normalized_to_a_label_before_rcpt(self):
        plan=self.plan(message=dict(_BASE,to=["alice@bücher.example"]))
        self.assertEqual(plan._recipients,("alice@xn--bcher-kva.example",))
        self.assertEqual(self.exchange(plan).phase,"accepted")

    def test_rfc5321_dot_stuffing_preserves_original_binary_mime_sha(self):
        plan=self.plan(message=dict(_BASE,body="Start.\n.leading dot\n..two\nend."))
        receipt=self.exchange(plan)
        self.assertEqual(receipt.phase,"accepted")
        self.assertTrue(receipt.exact_wire_sha256_verified)

    def test_html_amp_multipart_quoted_printable_data_digest_is_exact(self):
        data=dict(_BASE,body="",body_html="<p>Città &#128640;</p>",
                  body_amp="<html amp4email>μ</html>")
        plan=self.plan(message=data)
        self.assertEqual(self.exchange(plan).phase,"accepted")

    def test_recipient_rejection_does_not_enter_data_phase(self):
        result=self.exchange(outcome="recipient_rejected")
        self.assertEqual(result.phase,"recipient_rejected")
        self.assertFalse(result.data_started)
        self.assertFalse(result.fake_provider_accepted)
        self.assertFalse(result.automatic_retry_authorized)

    def test_server_rejects_data_command_without_transmitting_mime(self):
        result=self.exchange(outcome="data_rejected")
        self.assertEqual(result.phase,"data_rejected")
        self.assertTrue(result.data_started)
        self.assertFalse(result.exact_wire_sha256_verified)
        self.assertFalse(result.fake_provider_accepted)

    def test_server_eof_after_full_data_is_permanently_uncertain(self):
        result=self.exchange(outcome="drop_after_data")
        self.assertEqual(result.phase,"data_waiting_ack")
        self.assertTrue(result.data_started)
        self.assertTrue(result.exact_wire_sha256_verified)
        self.assertFalse(result.fake_provider_accepted)
        self.assertFalse(result.automatic_retry_authorized)

    def test_invalid_forged_mime_digest_is_rejected_before_socketpair(self):
        plan=self.plan()
        with self.assertRaises(V10OfflineSMTPDialogueDenied):
            self.exchange(replace(plan,wire_sha256="b"*64))

    def test_tampered_bcc_envelope_hash_denied_even_when_mime_unchanged(self):
        plan=self.plan(message=dict(_BASE,bcc=["hidden@example.test"]))
        self.assertNotIn(b"hidden@",plan._wire)
        bad=replace(
            plan,_recipients=("alice@example.test","attacker@example.test")
        )
        self.assertFalse(bad.verify_synthetic_wire_without_network())
        with self.assertRaises(V10OfflineSMTPDialogueDenied):
            self.exchange(bad)

    def test_invalid_unreviewed_mode_or_extensions_never_select_live_smtp(self):
        plan=self.plan()
        for bad in ("live","retry","smtp://example.test","real-provider"):
            with self.subTest(bad=bad):
                with self.assertRaises(V10OfflineSMTPDialogueDenied):
                    self.exchange(plan,outcome=bad)
        with self.assertRaises(V10OfflineSMTPDialogueDenied):
            self.exchange(plan,capabilities={"SMTPUTF8"})

    def test_missing_smtputf8_capabilities_refuse_international_envelope(self):
        with self.assertRaises(V10SyntheticSMTPWireDenied):
            self.plan(
                message=dict(_BASE,to=["françois@example.test"]),
                capabilities=frozenset(),
            )
        plan=self.plan(
            message=dict(_BASE,to=["françois@example.test"]),capabilities=_CAPS,
        )
        with self.assertRaises(V10OfflineSMTPDialogueDenied):
            self.exchange(plan,capabilities=frozenset({"SMTPUTF8"}))

    def test_without_exact_developer_optin_protocol_refuses_all_sockets(self):
        plan=self.plan()
        with self.assertRaises(V10OfflineSMTPDialogueDenied):
            exercise_original_offline_smtp_socketpair_v10(
                plan=plan,simulated_ehlo_extensions=frozenset(),
                explicit_development_opt_in=False,
            )
        with mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"0"}):
            with self.assertRaises(V10OfflineSMTPDialogueDenied):
                self.exchange(plan)

    def test_actual_protocol_uses_no_dns_no_outbound_connect_or_network(self):
        plan=self.plan(message=dict(_BASE,bcc=["private@example.test"]))
        with (
            mock.patch("socket.create_connection",side_effect=AssertionError(
                "live connection forbidden"
            )),
            mock.patch("socket.getaddrinfo",side_effect=AssertionError(
                "DNS forbidden"
            )),
            mock.patch("socket.getfqdn",side_effect=AssertionError(
                "reverse DNS forbidden"
            )),
        ):
            receipt=self.exchange(plan)
        self.assertEqual(receipt.phase,"accepted")
        self.assertEqual(receipt.real_smtp_imap_transport_calls,0)
        self.assertFalse(receipt.production_ready)
        self.assertFalse(receipt.live_cutover_authorized)
        self.assertNotIn("private@",repr(receipt))


if __name__=="__main__":
    unittest.main()

"""No-network SMTPUTF8 and seven-bit MIME regression tests for original v10.

Tests exercise genuine stdlib RFC 2047, RFC 5322/6531 envelope behavior
without constructing a socket or sending messages.
"""
from __future__ import annotations

from dataclasses import replace
from email import policy
from email.parser import BytesParser
import os
from unittest import TestCase, main, mock

from postmaster.core_v10_smtp_wire_admission import (
    V10SyntheticSMTPWireDenied,
    plan_original_synthetic_smtp_wire,
)

ASCII = "sender@example.test"
BASE = {"to": ["alice@example.test"], "cc": [], "bcc": [],
        "subject": "Original scheduled email", "body": "Hello."}


class SyntheticOriginalSMTPUTF8WireTests(TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"POSTMASTER_V10_DEV_ONLY": "1"})
        env.start()
        self.addCleanup(env.stop)

    def plan(self, *, sender=ASCII, message=None, extensions=frozenset(),
             size=None):
        return plan_original_synthetic_smtp_wire(
            sender_address=sender,
            message=dict(BASE if message is None else message),
            simulated_ehlo_extensions=extensions,
            simulated_size_limit=size,
            explicit_development_opt_in=True,
        )

    def fails(self, **kw):
        with self.assertRaises(V10SyntheticSMTPWireDenied):
            self.plan(**kw)

    def test_unicode_subject_and_text_need_no_smtputf8_when_envelope_ascii(self):
        data = dict(BASE, subject="Conferma: caffè a Venezia ☕",
                    body="Città, voilà — メール")
        plan = self.plan(message=data)
        self.assertFalse(plan.smtp_utf8_required)
        self.assertEqual(plan.mail_from_options, ())
        headers, body = plan._wire.split(b"\r\n\r\n", 1)
        self.assertTrue(headers.isascii())
        self.assertTrue(body.isascii())
        self.assertIn(b"=?utf-8?", headers.lower())
        self.assertTrue(plan.verify_synthetic_wire_without_network())
        self.assertNotIn("caffè", str(plan))
        self.assertNotIn("alice@", str(plan))

    def test_envelope_unicode_localpart_requires_both_smtputf8_and_8bitmime(self):
        data = dict(BASE, to=["françois@example.test"])
        self.fails(message=data)
        self.fails(message=data, extensions=frozenset({"SMTPUTF8"}))
        self.fails(message=data, extensions=frozenset({"8BITMIME"}))
        plan = self.plan(
            message=data, extensions=frozenset({"SMTPUTF8", "8BITMIME"})
        )
        self.assertTrue(plan.smtp_utf8_required)
        self.assertEqual(plan.mail_from_options, ("SMTPUTF8", "BODY=8BITMIME"))
        headers, body = plan._wire.split(b"\r\n\r\n", 1)
        self.assertIn("françois".encode(), headers)
        self.assertTrue(body.isascii())

    def test_utf8_sender_localpart_requires_capabilities_too(self):
        self.fails(sender="jóse@example.test")
        self.assertTrue(self.plan(
            sender="jóse@example.test",
            extensions=frozenset({"SMTPUTF8", "8BITMIME"})
        ).smtp_utf8_required)

    def test_unicode_domain_translates_to_idna_ascii_without_smtputf8(self):
        data = dict(BASE, to=["hello@bücher.example"])
        plan = self.plan(message=data)
        self.assertFalse(plan.smtp_utf8_required)
        self.assertIn(b"hello@xn--bcher-kva.example", plan._wire)
        # Existing A-label recipients must be accepted without being
        # misclassified as a non-roundtrippable Unicode domain.
        punycode = self.plan(
            message=dict(BASE, to=["hello@xn--bcher-kva.example"])
        )
        self.assertEqual(punycode._recipients, plan._recipients)

    def test_bcc_only_envelope_never_mime_headers_and_has_no_recipient_leak(self):
        data = dict(BASE, cc=["copy@example.test"],
                    bcc=["hidden@example.test"])
        plan = self.plan(message=data)
        parsed = BytesParser(policy=policy.default).parsebytes(plan._wire)
        self.assertIsNone(parsed["Bcc"])
        self.assertEqual(len(plan._recipients), 3)
        self.assertIn("hidden@example.test", plan._recipients)
        self.assertNotIn(b"hidden@example.test", plan._wire)
        self.assertNotIn("hidden@example.test", str(plan))

    def test_html_amp_multipart_7bit_fallback_and_deterministic_digest(self):
        data = dict(BASE, body="", body_html="<p>à bientot</p>",
                    body_amp="<html amp4email>μ</html>")
        first = self.plan(message=data)
        second = self.plan(message=data)
        self.assertEqual(first._wire, second._wire)
        self.assertEqual(first.wire_sha256, second.wire_sha256)
        parsed = BytesParser(policy=policy.default).parsebytes(first._wire)
        self.assertTrue(parsed.is_multipart())
        types = [x.get_content_type() for x in parsed.walk() if not x.is_multipart()]
        self.assertEqual(types, [
            "text/plain", "text/html", "text/x-amp-html"
        ])
        self.assertTrue(first._wire.split(b"\r\n\r\n", 1)[1].isascii())

    def test_single_unicode_change_recomputes_bytes_but_not_network(self):
        a = self.plan()
        b = self.plan(message=dict(BASE, body="Helló."))
        self.assertNotEqual(a.wire_sha256, b.wire_sha256)
        self.assertNotEqual(a.original_message_sha256, b.original_message_sha256)
        self.assertEqual(b.network_transport_calls, 0)
        self.assertFalse(b.production_ready)
        self.assertFalse(b.live_cutover_authorized)

    def test_crlf_subject_header_injection_never_leaves_process(self):
        self.fails(message=dict(BASE, subject="OK\r\nBcc: other@example.test"))
        self.fails(message=dict(BASE, subject="OK\nBcc: other@example.test"))
        self.fails(message=dict(BASE, subject="NUL\x00attack"))

    def test_crlf_sender_or_recipient_and_display_name_refused(self):
        for sender in ("owner\r\nBcc:e@ex.test@example.test",
                       "Name <sender@example.test>",
                       "user name@example.test", '"quoted"@example.test'):
            with self.subTest(sender=sender):
                self.fails(sender=sender)
        self.fails(message=dict(BASE, to=["x@example.test\r\nX: injected"]))
        self.fails(message=dict(BASE, to=["Display <x@example.test>"]))
        # Avoid silent stdlib IDNA2003 aliasing of an original recipient.
        self.fails(message=dict(BASE, to=["user@faß.example"]))

    def test_mailbox_idna_and_dns_label_validation(self):
        for address in ("x@bad..example", "x@-bad.example", "x@bad-.example",
                        "x@localhost", ".x@example.test", "x..y@example.test",
                        "x.@example.test", "x@example.test\n",
                        "x@example.test\u202e", "x@\u0000example.test"):
            with self.subTest(address=address):
                self.fails(sender=address)

    def test_unicode_controls_and_bidi_mailbox_refused(self):
        for address in ("a\u200db@example.test", "a\u202eb@example.test",
                        "a\ud800b@example.test", "a\u00a0@example.test"):
            with self.subTest(address=repr(address)):
                self.fails(sender=address)

    def test_oversized_mailboxes_and_recipient_fanout_are_bounded(self):
        self.fails(sender="a"*65 + "@example.test")
        self.fails(message=dict(BASE, to=["a@example.test"]*1001))
        self.fails(message=dict(BASE, to=[]))
        self.fails(message=dict(BASE, to="alice@example.test"))

    def test_repeated_recipients_denied_without_header_collapse(self):
        self.fails(message=dict(BASE, cc=["alice@example.test"]))
        self.fails(message=dict(BASE, bcc=["alice@example.test"]))

    def test_non_ascii_body_is_encoded_with_7bit_when_8bitmime_absent(self):
        plan = self.plan(message=dict(BASE, body="漢字 café Grüß Gott"))
        self.assertNotIn("漢字".encode(), plan._wire)
        self.assertIn(b"quoted-printable", plan._wire.lower())
        self.assertFalse(plan.smtp_utf8_required)

    def test_fake_ehlo_extensions_are_typed_and_not_network_authority(self):
        for value in ({"SMTPUTF8", "8BITMIME"}, "SMTPUTF8",
                      frozenset({"smtputf8"}),
                      frozenset({"SMTPUTF8\r\nAUTH"})):
            with self.subTest(value=repr(value)):
                self.fails(extensions=value)

    def test_size_cap_and_local_octet_limit_refuse_before_transport(self):
        self.fails(size=10)
        self.fails(size=0)
        self.fails(size=True)
        self.fails(message=dict(BASE, body="A" * 1048576))
        self.assertTrue(self.plan(size=100000).verify_synthetic_wire_without_network())

    def test_header_body_controls_surrogates_and_unknown_fields_refused(self):
        self.fails(message=dict(BASE, body="\x00"))
        self.fails(message=dict(BASE, body="\x01"))
        self.fails(message=dict(BASE, body="\ud800"))
        self.fails(message=dict(BASE, unexpected_transport_host="127.0.0.1"))
        self.fails(message=dict(BASE, attachments=[{"url": "https://example.test"}]))

    def test_original_no_send_is_never_enabled_without_exact_dev_optin(self):
        with self.assertRaises(V10SyntheticSMTPWireDenied):
            plan_original_synthetic_smtp_wire(
                sender_address=ASCII, message=dict(BASE),
                simulated_ehlo_extensions=frozenset(),
            )
        with mock.patch.dict(os.environ, {"POSTMASTER_V10_DEV_ONLY": "0"}):
            self.fails()

    def test_wire_digest_validation_detects_in_memory_postplan_mutation(self):
        original = self.plan()
        modified = replace(original, _wire=original._wire + b"x")
        self.assertFalse(modified.verify_synthetic_wire_without_network())

    def test_bcc_is_not_saved_in_readable_receipt_even_with_utf8_sender(self):
        data = dict(BASE, bcc=["hídden@example.test"])
        plan = self.plan(message=data, extensions=frozenset({"SMTPUTF8", "8BITMIME"}))
        self.assertEqual(plan.recipient_count, 2)
        self.assertNotIn("hídden", str(plan))
        self.assertNotIn("sender@example", str(plan))
        self.assertIn("hídden@example.test", plan._recipients)
        self.assertNotIn("hídden@example.test".encode(), plan._wire)


if __name__ == "__main__":
    main()

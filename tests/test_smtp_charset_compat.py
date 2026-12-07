"""RFC2045/2047/6531 SMTP MIME interoperability; NO real SMTP sends.

Regression grounded by current configured Hostinger EHLO:
8BITMIME supported, SMTPUTF8 NOT advertised. Legacy v9 erroneously
classified Unicode Subject/display names as SMTPUTF8-only, despite
ordinary RFC2047 ASCII encoded-word transport being interoperable.
"""
from __future__ import annotations

from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
import os
import smtplib
import sys
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.smtp_charset_compat import (
    SmtpMimeCompatibilityError,_mailbox_requires_smtputf8,
    prepare_smtp_mime,
)
from postmaster.mail_v950 import _SMTPAttemptFailure
from test_v9_5_mail_client import ClientFixture,FakeSMTP


def _email(*,subject="Caffè e benvenuto ☕",text="È una prova con emoji 👋")->EmailMessage:
    msg=EmailMessage()
    msg["From"]="Thérèse <sender@example.org>"
    msg["To"]="Eléna <receiver@example.net>"
    msg["Subject"]=subject
    msg.set_content(text,charset="utf-8")
    return msg


class WireFakeSMTP(FakeSMTP):
    def __init__(self,*,features=None):
        super().__init__(features=features)
        self.wire=[]
    def data(self,payload):
        self.wire.append(payload)
        return super().data(payload)


class MimeCompatibilityPureTests(unittest.TestCase):
    def test_non_ascii_subject_and_display_names_are_ascii_mime_even_without_8bitmime(self):
        message=_email()
        original=message.as_bytes(policy=policy.SMTP)
        self.assertFalse(original.isascii())
        result=prepare_smtp_mime(
            message,sender="sender@example.org",
            recipients=["receiver@example.net"],features={},
        )
        self.assertTrue(result.wire.isascii())
        self.assertTrue(result.seven_bit_wire)
        self.assertFalse(result.smtputf8_required)
        self.assertFalse(result.body_8bitmime_required)
        self.assertEqual(result.mail_options,())
        self.assertIn(b"=?utf-8?",result.wire.lower())
        self.assertNotIn(b"\r\nBcc:",result.wire)
        parsed=BytesParser(policy=policy.default).parsebytes(result.wire)
        self.assertEqual(str(parsed["Subject"]),"Caffè e benvenuto ☕")
        self.assertEqual(str(parsed["From"]),"Thérèse <sender@example.org>")
        self.assertEqual(parsed.get_content(),"È una prova con emoji 👋\r\n")
        self.assertIn(parsed.get("Content-Transfer-Encoding"),("base64","quoted-printable"))
        self.assertEqual(str(message["Subject"]),"Caffè e benvenuto ☕")
        # No destructive Unicode body/head rewrites in the original draft.
        self.assertEqual(message.get_content(),"È una prova con emoji 👋\n")

    def test_multi_part_unicode_and_rfc2231_attachment_filename_remain_7bit(self):
        msg=_email(text="Résumé e fatturazione – euro €")
        msg.add_alternative("<p>È una <b>prova</b> 👋</p>",subtype="html",charset="utf-8")
        msg.add_attachment(
            b"%PDF-1.4\nno-network-test",maintype="application",
            subtype="pdf",filename="résumé del progetto.pdf",
        )
        wire=prepare_smtp_mime(
            msg,sender="sender@example.org",
            recipients=["first@example.net","second@example.net"],
            features={"8bitmime":""},
        ).wire
        self.assertTrue(wire.isascii())
        parsed=BytesParser(policy=policy.default).parsebytes(wire)
        self.assertTrue(parsed.is_multipart())
        leaf=list(parsed.walk())
        self.assertEqual(len([x for x in leaf if x.get_content_type()=="text/html"]),1)
        attachment=[x for x in leaf if x.get_filename()]
        self.assertEqual(len(attachment),1)
        self.assertEqual(attachment[0].get_filename(),"résumé del progetto.pdf")

    def test_non_ascii_envelope_requires_smtputf8_and_8bitmime(self):
        msg=EmailMessage()
        msg["From"]="müller@example.org"
        msg["To"]="receiver@example.net"
        msg["Subject"]="Caffè"
        msg.set_content("Test utf8")
        self.assertTrue(_mailbox_requires_smtputf8(
            "müller@example.org",["receiver@example.net"],
        ))
        for features in ({},{"8bitmime":""},{"smtputf8":""}):
            with self.subTest(features=features),self.assertRaises(
                smtplib.SMTPNotSupportedError
            ):
                prepare_smtp_mime(
                    msg,sender="müller@example.org",
                    recipients=["receiver@example.net"],features=features,
                )
        result=prepare_smtp_mime(
            msg,sender="müller@example.org",
            recipients=["receiver@example.net"],
            features={"smtputf8":"","8bitmime":""},
        )
        self.assertTrue(result.smtputf8_required)
        self.assertTrue(result.body_8bitmime_required)
        self.assertEqual(result.mail_options,("SMTPUTF8","BODY=8BITMIME"))
        self.assertIn("müller".encode("utf-8"),result.wire)

    def test_invalid_envelope_and_leaked_bcc_fail_before_smtp(self):
        for bad in (
            "receiver@example.net\r\nBcc: other@example.org",
            "receiver@\x00example.net",
            "",
            "totally-not-an-address",
        ):
            with self.subTest(bad=repr(bad)),self.assertRaises(
                SmtpMimeCompatibilityError
            ):
                prepare_smtp_mime(
                    _email(),sender="sender@example.org",
                    recipients=[bad],features={"8bitmime":""},
                )
        leaked=_email()
        leaked["Bcc"]="private@example.net"
        with self.assertRaises(SmtpMimeCompatibilityError):
            prepare_smtp_mime(
                leaked,sender="sender@example.org",
                recipients=["receiver@example.net"],features={},
            )

    def test_7bit_serialization_remains_deterministic_without_any_ehlo_extensions(self):
        msg=_email(subject="Gennaio: qualità, collaudo, 🎯")
        one=prepare_smtp_mime(
            msg,sender="sender@example.org",
            recipients=["receiver@example.net"],features={},
        )
        two=prepare_smtp_mime(
            msg,sender="sender@example.org",
            recipients=["receiver@example.net"],features={},
        )
        self.assertEqual(one, two)
        self.assertTrue(one.wire.isascii())


class LegacyTransportInteropTests(ClientFixture):
    def test_real_v9_transport_does_not_require_smtputf8_for_unicode_subject(self):
        client=self.client()
        fake=WireFakeSMTP(features={"8bitmime":"","size":"48811212"})
        client._smtp_connect=lambda : (fake,"plain")
        msg=_email()
        self.assertFalse(client._needs_smtputf8(
            msg,["receiver@example.net"],"sender@example.org",
        ))
        result=client._smtp_send_once(
            msg,["receiver@example.net"],"example-delivery-no-send",
        )
        self.assertEqual(fake.mail_calls[0][1],[])
        self.assertEqual(fake.rcpt_calls[0][0],"receiver@example.net")
        self.assertEqual(fake.data_calls,1)
        self.assertEqual(len(fake.wire),1)
        self.assertTrue(fake.wire[0].isascii())
        self.assertFalse(result["smtp_capabilities"]["smtputf8"])
        self.assertIn(b"=?utf-8?",fake.wire[0].lower())

    def test_non_ascii_envelope_must_not_issue_mail_from_or_data_without_smtputf8(self):
        client=self.client()
        fake=WireFakeSMTP(features={"8bitmime":""})
        client._smtp_connect=lambda : (fake,"plain")
        msg=_email()
        with self.assertRaises(_SMTPAttemptFailure) as cm:
            client._smtp_send_once(
                msg,["müller@example.net"],"no-network-envelope-test",
            )
        self.assertIsInstance(cm.exception.original,smtplib.SMTPNotSupportedError)
        self.assertEqual(fake.mail_calls,[])
        self.assertEqual(fake.rcpt_calls,[])
        self.assertEqual(fake.wire,[])


if __name__=="__main__":
    unittest.main()

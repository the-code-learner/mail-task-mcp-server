"""Pure SMTP charset/MIME transport compatibility. Absolutely no network I/O.

ASCII envelope mailbox addresses do NOT need SMTPUTF8 merely because
Subject, display names, UTF-8 message bodies or attachment filenames
contain non-ASCII Unicode. RFC 2047/2231 headers and MIME
quoted-printable/base64 give an ordinary 7-bit safe SMTP payload.

An actual UTF-8 mailbox *local part* requires advertised SMTPUTF8 and
8BITMIME (RFC 6531). Never transliterate an internationalized mailbox
or silently claim a delivery capability from BODY=8BITMIME alone.
"""
from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
import smtplib
from typing import Mapping,Any


class SmtpMimeCompatibilityError(ValueError):
    """Unsafe SMTP MIME or envelope cannot be transported unchanged."""


@dataclass(frozen=True)
class PreparedSmtpMime:
    wire:bytes
    mail_options:tuple[str,...]
    smtputf8_required:bool
    seven_bit_wire:bool
    body_8bitmime_required:bool


def _mailbox_requires_smtputf8(sender:str,recipients:list[str])->bool:
    """Use ONLY SMTP ENVELOPE mailbox strings, never decoded header text."""
    if (
        not isinstance(sender,str) or not sender
        or not isinstance(recipients,list) or not recipients
        or any(not isinstance(x,str) or not x for x in recipients)
    ):
        raise SmtpMimeCompatibilityError(
            "verified SMTP sender and recipient mailboxes required"
        )
    for address in (sender,*recipients):
        if (
            len(address)>320 or "@" not in address
            or any(c in "\r\n\x00" or ord(c)<32 or ord(c)==127 for c in address)
        ):
            raise SmtpMimeCompatibilityError(
                "invalid SMTP envelope mailbox; no silent address rewriting"
            )
    try:
        (sender+"".join(recipients)).encode("ascii")
        return False
    except UnicodeEncodeError:
        return True


def _feature(features:Mapping[str,Any],name:str)->bool:
    return any(
        isinstance(key,str) and key.casefold()==name.casefold()
        for key in features
    )


def prepare_smtp_mime(
    message:EmailMessage,*,sender:str,recipients:list[str],
    features:Mapping[str,Any],
)->PreparedSmtpMime:
    """Determine exact safe SMTP DATA and MAIL options without connecting.

    For ASCII mailbox identities, encode *every* header and body into
    ASCII-safe 7-bit MIME, avoiding any reliance on SMTPUTF8 or
    8BITMIME at the remote relay. The original Unicode message object
    remains intact. For non-ASCII mailbox identities, require both
    server extensions and serialize RFC 6532 UTF-8 headers.
    """
    if not isinstance(message,EmailMessage) or not isinstance(features,Mapping):
        raise SmtpMimeCompatibilityError(
            "structured original MIME and verified EHLO features required"
        )
    # A transport-layer raw MIME header must never expose an untrusted
    # Bcc field. The draft's Bcc remains exclusively in SMTP RCPT TO.
    if "Bcc" in message or "Resent-Bcc" in message:
        raise SmtpMimeCompatibilityError(
            "private Bcc must not appear in delivered RFC5322 headers"
        )
    internationalized=_mailbox_requires_smtputf8(sender,recipients)
    if internationalized:
        if not _feature(features,"SMTPUTF8"):
            raise smtplib.SMTPNotSupportedError(
                "SMTPUTF8 required for internationalized envelope mailbox; "
                "server does not advertise SMTPUTF8"
            )
        if not _feature(features,"8BITMIME"):
            raise smtplib.SMTPNotSupportedError(
                "SMTPUTF8 requires 8BITMIME; server does not advertise 8BITMIME"
            )
        wire=message.as_bytes(policy=policy.SMTPUTF8)
        return PreparedSmtpMime(
            wire=wire,mail_options=("SMTPUTF8","BODY=8BITMIME"),
            smtputf8_required=True,seven_bit_wire=wire.isascii(),
            body_8bitmime_required=True,
        )
    # SMTP policy default cte_type="8bit" may send UTF-8 body octets
    # without BODY=8BITMIME. Force 7bit CTE for portable SMTP instead.
    wire=message.as_bytes(policy=policy.SMTP.clone(cte_type="7bit"))
    if not wire.isascii():
        raise SmtpMimeCompatibilityError(
            "RFC2047/RFC2231 and 7-bit MIME serialization not possible; no SMTP send"
        )
    return PreparedSmtpMime(
        wire=wire,mail_options=(),
        smtputf8_required=False,seven_bit_wire=True,
        body_8bitmime_required=False,
    )


__all__=[
    "PreparedSmtpMime","SmtpMimeCompatibilityError",
    "prepare_smtp_mime","_mailbox_requires_smtputf8",
]

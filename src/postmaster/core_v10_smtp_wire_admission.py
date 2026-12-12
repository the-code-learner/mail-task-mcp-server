"""Offline-only v10 SMTPUTF8/7-bit MIME admission for original scheduled mail.

Pure, bounded stdlib serialization. No DNS, sockets, SMTP, credentials, sends,
automatic retry or capability probing. The original signed owner, source
digest and durable broker claims are handled by the enclosing Core broker.

Do NOT expose as MCP/guest transport or treat the synthetic EHLO input as
verified production STARTTLS. An external SMTP service requires independent
identity/TLS/network and post-EHLO capability authentication.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
import hashlib
import json
import os
import re
import unicodedata
from typing import Any

_MAX_WIRE = 1048576
_MAX_RECIPIENTS = 1000
_LOCAL_ASCII = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "!#$%&'*+-/=?^_\u0060{|}~."
)
_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SMTP_EXTENSION = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,39}$")
_ALLOWED_FIELDS = frozenset({
    "to", "cc", "bcc", "subject", "body", "body_html", "body_amp",
    "track_opens", "campaign_id", "newsletter_mode", "unsubscribe_url",
    "unsubscribe_email", "one_click_unsubscribe", "automatic_unsubscribe",
    "dsn_notify_success", "attachments",
})


class V10SyntheticSMTPWireDenied(RuntimeError):
    """Fixed redacted reason only. No raw address, body or server string."""


def _deny() -> None:
    raise V10SyntheticSMTPWireDenied(
        "synthetic SMTP envelope or MIME wire admission denied"
    )


def _mailbox(value: object) -> tuple[str, bool]:
    """Strict addr-spec only; IDNA domains need no SMTPUTF8 themselves."""
    if type(value) is not str or len(value) > 254 or value.count("@") != 1:
        _deny()
    local, domain = value.split("@")
    if not local or len(local.encode("utf-8")) > 64:
        _deny()
    if local[0] == "." or local[-1] == "." or ".." in local:
        _deny()
    for char in local:
        if char in _LOCAL_ASCII:
            continue
        if ord(char) < 128 or unicodedata.category(char)[0] not in "LMN":
            _deny()
    if any(
        ord(char) < 33 or ord(char) == 127
        or unicodedata.category(char)[0] == "C"
        for char in domain
    ):
        _deny()
    if len(domain) > 253 or "." not in domain:
        _deny()
    output = []
    for label in domain.split("."):
        if not label:
            _deny()
        try:
            # Stdlib IDNA2003 may silently remap Unicode (e.g. sharp-s).
            # Do not silently change the approved original recipient.
            # A genuinely non-roundtrippable U-label is denied rather than
            # redirected to a different SMTP envelope destination.
            alabel = label.encode("idna").decode("ascii").lower()
            restored = alabel.encode("ascii").decode("idna").lower()
        except (UnicodeError, ValueError):
            _deny()
        if (
            len(alabel) > 63 or _LABEL.fullmatch(alabel) is None
            or (
                not label.isascii()
                and restored != unicodedata.normalize("NFC", label).lower()
            )
        ):
            _deny()
        output.append(alabel)
    ascii_domain = ".".join(output)
    if len(ascii_domain) > 253:
        _deny()
    mailbox = local + "@" + ascii_domain
    if len(mailbox.encode("utf-8")) > 254:
        _deny()
    return mailbox, not local.isascii()


def _body_part(value: object) -> str:
    if type(value) is not str or len(value.encode("utf-8")) > _MAX_WIRE:
        _deny()
    if any(ord(c) == 0 or (ord(c) < 32 and c not in "\r\n\t")
           or 0x7f <= ord(c) <= 0x9f for c in value):
        _deny()
    return value


def _envelope_hash(sender: str, recipients: tuple[str, ...]) -> str:
    # Bcc MUST be bound to the exact approved envelope despite never
    # appearing in the MIME DATA headers or redacted public receipt.
    value=json.dumps(
        [sender,*recipients],ensure_ascii=False,
        separators=(",",":"),allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(value).hexdigest()


@dataclass(frozen=True)
class SyntheticOriginalSMTPWirePlanV10:
    """No PII, recipient, secret or raw MIME in repr or serialized receipt."""

    original_message_sha256: str
    wire_sha256: str
    wire_octets: int
    recipient_count: int
    smtp_utf8_required: bool
    envelope_sha256: str
    # RFC 6531 requires SMTPUTF8 and BODY=8BITMIME on MAIL FROM for
    # internationalized envelope localparts, even with 7bit DATA.
    mail_from_options: tuple[str, ...] = ()
    mime_body_transfer: str = "7bit-quoted-printable"
    network_transport_calls: int = 0
    production_ready: bool = False
    live_cutover_authorized: bool = False
    _wire: bytes = field(default=b"", repr=False, compare=False)
    _sender: str = field(default="", repr=False, compare=False)
    _recipients: tuple[str, ...] = field(default=(), repr=False, compare=False)

    def verify_synthetic_wire_without_network(self) -> bool:
        return (
            self._wire.startswith(b"From:")
            and len(self._wire) == self.wire_octets
            and hashlib.sha256(self._wire).hexdigest() == self.wire_sha256
            and len(self._recipients) == self.recipient_count
            and _envelope_hash(self._sender,self._recipients) == self.envelope_sha256
            and bool(self._sender)
            and self.network_transport_calls == 0
            and self.mail_from_options == (
                ("SMTPUTF8", "BODY=8BITMIME") if self.smtp_utf8_required
                else ()
            )
            and self.production_ready is False
        )


def plan_original_synthetic_smtp_wire(
    *, sender_address: str, message: dict[str, Any],
    simulated_ehlo_extensions: frozenset[str],
    explicit_development_opt_in: bool = False,
    simulated_size_limit: int | None = None,
) -> SyntheticOriginalSMTPWirePlanV10:
    """Prepare a bounded exact synthetic DATA body, never open SMTP.

    Header unicode and UTF-8 body alone MUST NOT require SMTPUTF8:
    RFC 2047 header encoding plus quoted-printable preserve 7-bit DATA.
    Only a non-ASCII envelope localpart needs SMTPUTF8 *and* 8BITMIME.
    IDN domains are converted to IDNA A-labels without changing localparts.
    Bcc stays in the envelope and never appears in MIME headers.
    """
    if (
        explicit_development_opt_in is not True
        or os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"
        or type(message) is not dict
        or set(message) - _ALLOWED_FIELDS
        or type(simulated_ehlo_extensions) is not frozenset
        or any(type(x) is not str or _SMTP_EXTENSION.fullmatch(x) is None
               for x in simulated_ehlo_extensions)
        or (
            simulated_size_limit is not None
            and (type(simulated_size_limit) is not int
                 or not 1 <= simulated_size_limit <= 2**31 - 1)
        )
        or message.get("attachments") not in (None, [])
    ):
        _deny()
    try:
        sender, needs_utf8 = _mailbox(sender_address)
        addrs: dict[str, tuple[str, ...]] = {}
        all_recipients: list[str] = []
        for field_name in ("to", "cc", "bcc"):
            values = message.get(field_name, [])
            if type(values) is not list:
                _deny()
            normalized = []
            for item in values:
                address, address_utf8 = _mailbox(item)
                needs_utf8 = needs_utf8 or address_utf8
                normalized.append(address)
                all_recipients.append(address)
            addrs[field_name] = tuple(normalized)
        if not addrs["to"] or not 1 <= len(all_recipients) <= _MAX_RECIPIENTS:
            _deny()
        if len(set(all_recipients)) != len(all_recipients):
            _deny()
        if needs_utf8 and not {"SMTPUTF8", "8BITMIME"}.issubset(
            simulated_ehlo_extensions
        ):
            _deny()
        subject = message.get("subject")
        if (
            type(subject) is not str or not subject.strip()
            or len(subject.encode("utf-8")) > 998
            or any(ord(c) < 32 or ord(c) == 127
                   or 0x80 <= ord(c) <= 0x9f for c in subject)
        ):
            _deny()
        body = _body_part(message.get("body", ""))
        html_value = message.get("body_html")
        amp_value = message.get("body_amp")
        html = "" if html_value is None else _body_part(html_value)
        amp = "" if amp_value is None else _body_part(amp_value)
        if not (body or html or amp):
            _deny()
        canonical = json.dumps(
            message, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        if len(canonical) > _MAX_WIRE:
            _deny()
        boundary = "=_pm10_" + hashlib.sha256(canonical).hexdigest()[:40]
        message_hash = hashlib.sha256(canonical).hexdigest()
        policy = SMTP.clone(utf8=needs_utf8, max_line_length=78,
                            cte_type="7bit")
        msg = EmailMessage(policy=policy)
        msg["From"] = sender
        msg["To"] = ", ".join(addrs["to"])
        if addrs["cc"]:
            msg["Cc"] = ", ".join(addrs["cc"])
        msg["Subject"] = subject
        msg.set_content(body, charset="utf-8", cte="quoted-printable")
        if html:
            msg.add_alternative(
                html, subtype="html", charset="utf-8",
                cte="quoted-printable",
            )
        if amp:
            msg.add_alternative(
                amp, subtype="x-amp-html", charset="utf-8",
                cte="quoted-printable",
            )
        if msg.is_multipart():
            msg.set_boundary(boundary)
        wire = msg.as_bytes(policy=policy)
        if not 0 < len(wire) <= _MAX_WIRE:
            _deny()
        if simulated_size_limit is not None and len(wire) > simulated_size_limit:
            _deny()
        if b"\r\n\r\n" not in wire:
            _deny()
        head, data = wire.split(b"\r\n\r\n", 1)
        if (
            any(line.lower().startswith(b"bcc:") for line in head.split(b"\r\n"))
            or any(len(line) > 998 for line in wire.split(b"\r\n"))
            or b"\n" in wire.replace(b"\r\n", b"")
            or any(value >= 128 for value in data)
            or (not needs_utf8 and any(value >= 128 for value in head))
        ):
            _deny()
        return SyntheticOriginalSMTPWirePlanV10(
            original_message_sha256=message_hash,
            wire_sha256=hashlib.sha256(wire).hexdigest(),
            wire_octets=len(wire),
            recipient_count=len(all_recipients),
            smtp_utf8_required=needs_utf8,
            envelope_sha256=_envelope_hash(sender,tuple(all_recipients)),
            mail_from_options=(
                ("SMTPUTF8", "BODY=8BITMIME") if needs_utf8 else ()
            ),
            _wire=wire, _sender=sender,
            _recipients=tuple(all_recipients),
        )
    except (UnicodeError, ValueError, TypeError, OverflowError):
        _deny()


__all__ = [
    "V10SyntheticSMTPWireDenied",
    "SyntheticOriginalSMTPWirePlanV10",
    "plan_original_synthetic_smtp_wire",
]

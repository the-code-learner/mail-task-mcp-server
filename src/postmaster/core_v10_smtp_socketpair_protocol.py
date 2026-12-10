"""Real SMTP protocol dialogue over a strictly offline AF_UNIX socketpair.

This v10 test-only host component exercises smtplib's real SMTP dialogue
against an in-process, fixed, short-lived, synthetic 220/250/354 server.
It NEVER resolves a host, connects to a server, opens IP sockets, performs
TLS/AUTH, handles real credentials, invokes production mail delivery, or
writes to the original v9 installation. In a real original broker child
the caller MUST already have source-pinned consent, the first Core SMTP
in_doubt WAL commit, the second HMAC broker in_doubt WAL commit, and actual
compiled Linux seccomp+Landlock. A fake DATA 250 is NOT external delivery.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import smtplib
import socket
import threading
from typing import Any

from .core_v10_smtp_wire_admission import SyntheticOriginalSMTPWirePlanV10

_MAX_LINE = 1024
_MAX_DATA = 1048576
_ALLOWED = frozenset({"SMTPUTF8", "8BITMIME"})
_OUTCOMES = frozenset({
    "accepted", "recipient_rejected", "data_rejected", "drop_after_data",
})


class V10OfflineSMTPDialogueDenied(RuntimeError):
    """Fixed non-PII transport-refusal reason."""


def _deny() -> None:
    raise V10OfflineSMTPDialogueDenied(
        "offline SMTP socketpair protocol admission denied"
    )


@dataclass(frozen=True)
class OriginalOfflineSMTPDialogueReceiptV10:
    phase: str
    data_started: bool
    fake_provider_accepted: bool
    exact_wire_sha256_verified: bool
    envelope_recipients_verified: bool
    mail_from_options_verified: bool
    real_smtp_imap_transport_calls: int = 0
    automatic_retry_authorized: bool = False
    production_ready: bool = False
    live_cutover_authorized: bool = False


def exercise_original_offline_smtp_socketpair_v10(
    *, plan: SyntheticOriginalSMTPWirePlanV10,
    simulated_ehlo_extensions: frozenset[str],
    simulated_outcome: str = "accepted",
    explicit_development_opt_in: bool = False,
) -> OriginalOfflineSMTPDialogueReceiptV10:
    """Issue real SMTP commands solely on a private preconnected socketpair.

    This cannot be made a live SMTP client by passing an endpoint: no host
    argument, DNS, connector, credentials, SMTP target or arbitrary callback
    exists. The built-in fake has only four finite outcomes; a missing
    post-DATA reply is permanently uncertain at the caller's durable WAL.
    """
    if (
        explicit_development_opt_in is not True
        or os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"
        or type(plan) is not SyntheticOriginalSMTPWirePlanV10
        or not plan.verify_synthetic_wire_without_network()
        or type(simulated_ehlo_extensions) is not frozenset
        or not simulated_ehlo_extensions.issubset(_ALLOWED)
        or type(simulated_outcome) is not str
        or simulated_outcome not in _OUTCOMES
        or not 1 <= plan.wire_octets <= _MAX_DATA
        or (
            plan.smtp_utf8_required
            and not _ALLOWED.issubset(simulated_ehlo_extensions)
        )
    ):
        _deny()
    # The reviewed C kernel permits AF_UNIX socketpair for asyncio's
    # local self-pipes but denies AF_INET/AF_INET6 and arbitrary connect.
    # This test does not use bind/listen/connect even for AF_UNIX.
    try:
        client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(4.0)
        server.settimeout(4.0)
    except OSError as exc:
        raise V10OfflineSMTPDialogueDenied(
            "offline SMTP socketpair unavailable"
        ) from exc
    state: dict[str, Any] = {
        "phase": "not_started",
        "data_started": False,
        "wire_verified": False,
        "envelope_verified": False,
        "options_verified": False,
        "provider_accepted": False,
        "client_accepted": False,
        "error": False,
    }

    def send_reply(value: bytes) -> None:
        if len(value) > _MAX_LINE:
            _deny()
        server.sendall(value + b"\r\n")

    def read_line(file: Any) -> bytes:
        value = file.readline(_MAX_LINE + 1)
        if (
            not value or len(value) > _MAX_LINE
            or not value.endswith(b"\r\n")
        ):
            _deny()
        return value[:-2]

    def fake_server() -> None:
        # The synthetic server never receives the original consent key,
        # JWT, credentials, original DB or full source grant. All results
        # are returned only in fixed categories without SMTP addresses.
        try:
            with server, server.makefile("rb") as file:
                send_reply(b"220 postmaster-offline-socketpair ESMTP")
                ehlo = read_line(file)
                if ehlo.lower() != b"ehlo postmaster-v10-offline.invalid":
                    _deny()
                server.sendall(b"250-offline-synthetic.invalid\r\n")
                for ext in sorted(simulated_ehlo_extensions):
                    server.sendall(b"250-" + ext.encode("ascii") + b"\r\n")
                send_reply(b"250 SIZE 1048576")
                state["phase"] = "ehlo"
                mail = read_line(file)
                expected = b"mail FROM:<" + plan._sender.encode("utf-8") + b">"
                if plan.mail_from_options:
                    expected += b" " + b" ".join(
                        item.encode("ascii") for item in plan.mail_from_options
                    )
                if mail.lower() != expected.lower():
                    _deny()
                state["options_verified"] = True
                send_reply(b"250 2.1.0 sender admitted in synthetic test")
                state["phase"] = "mail_from"
                for index, recipient in enumerate(plan._recipients):
                    request = read_line(file)
                    expected_rcpt = (
                        b"rcpt TO:<" + recipient.encode("utf-8") + b">"
                    )
                    if request.lower() != expected_rcpt.lower():
                        _deny()
                    if simulated_outcome == "recipient_rejected" and index == 0:
                        send_reply(b"550 5.1.1 synthetic recipient rejected")
                        state["phase"] = "recipient_rejected"
                        return
                    send_reply(b"250 2.1.5 recipient admitted in synthetic test")
                state["envelope_verified"] = True
                state["phase"] = "recipients_admitted"
                if read_line(file).lower() != b"data":
                    _deny()
                state["data_started"] = True
                if simulated_outcome == "data_rejected":
                    send_reply(b"554 5.3.0 synthetic DATA refused")
                    state["phase"] = "data_rejected"
                    return
                send_reply(b"354 end synthetic data with CRLF dot CRLF")
                # smtplib.DATA performs RFC 5321 dot-stuffing; undo it
                # before hashing, so even a body line that starts with '.'
                # must match the immutable MIME plan byte-for-byte.
                received = bytearray()
                while True:
                    line = read_line(file)
                    if line == b".":
                        break
                    if line.startswith(b".."):
                        line = line[1:]
                    received.extend(line + b"\r\n")
                    if len(received) > _MAX_DATA:
                        _deny()
                state["wire_verified"] = (
                    hashlib.sha256(received).hexdigest() == plan.wire_sha256
                    and len(received) == plan.wire_octets
                )
                if not state["wire_verified"]:
                    _deny()
                state["phase"] = "data_waiting_ack"
                if simulated_outcome == "drop_after_data":
                    # Exactly the indeterminate SMTP DATA case: the fake
                    # receives the entire message but closes without 250.
                    # NEVER interpret TCP EOF as transport acceptance.
                    return
                send_reply(b"250 2.0.0 synthetic accepted")
                state["provider_accepted"] = True
                state["phase"] = "accepted"
        except (OSError, ValueError, UnicodeError, V10OfflineSMTPDialogueDenied):
            state["error"] = True
            state["phase"] = "protocol_denied"

    runner = threading.Thread(target=fake_server, daemon=True)
    runner.start()
    try:
        # Passing local_hostname prevents smtplib's default
        # socket.getfqdn() path (and any potential resolver call).
        smtp = smtplib.SMTP(
            local_hostname="postmaster-v10-offline.invalid",
            timeout=4.0,
        )
        try:
            smtp.sock = client
            if smtp.getreply()[0] != 220:
                _deny()
            if smtp.ehlo("postmaster-v10-offline.invalid")[0] != 250:
                _deny()
            if plan.smtp_utf8_required:
                if not all(
                    smtp.has_extn(name.lower()) for name in _ALLOWED
                ):
                    _deny()
                smtp.command_encoding = "utf-8"
            if smtp.mail(
                plan._sender, options=list(plan.mail_from_options)
            )[0] != 250:
                _deny()
            for recipient in plan._recipients:
                if smtp.rcpt(recipient)[0] != 250:
                    break
            else:
                status, _ = smtp.data(plan._wire)
                state["client_accepted"] = status == 250
        except (smtplib.SMTPException, OSError, UnicodeError, ValueError):
            # Real SMTP client errors are intentionally never exposed in
            # messages or used to requeue an original scheduled operation.
            pass
        finally:
            smtp.close()
    finally:
        client.close()
        runner.join(5.0)
    if runner.is_alive() or state["error"]:
        _deny()
    accepted = bool(
        state["client_accepted"] and state["provider_accepted"]
        and state["wire_verified"] and state["envelope_verified"]
        and state["options_verified"]
    )
    if accepted != (state["phase"] == "accepted"):
        _deny()
    return OriginalOfflineSMTPDialogueReceiptV10(
        phase=str(state["phase"]),
        data_started=bool(state["data_started"]),
        fake_provider_accepted=accepted,
        exact_wire_sha256_verified=bool(state["wire_verified"]),
        envelope_recipients_verified=bool(state["envelope_verified"]),
        mail_from_options_verified=bool(state["options_verified"]),
    )


__all__ = [
    "V10OfflineSMTPDialogueDenied",
    "OriginalOfflineSMTPDialogueReceiptV10",
    "exercise_original_offline_smtp_socketpair_v10",
]

"""Preproduction FIRST-PARTY authenticated SMTP submission protocol candidate.

Real smtplib SMTP over a host-PRECONNECTED loopback-only TCP socket, with
either RFC3207 mandatory STARTTLS/second EHLO or RFC8314 implicit TLS. The
client checks a short-lived explicitly trusted X.509 CA, fixed hostname SAN,
TLS >=1.2 and post-TLS RFC4954 AUTH PLAIN before emitting ANY credential,
MAIL FROM, Bcc-private RCPT TO or immutable original MIME DATA. Never
reads env credentials, connects, performs DNS or returns secrets.

THIS IS NOT THE OPERATIONAL EGRESS PROVIDER. Strict no-network disposable
nonroot CI-only gate and 127.0.0.1 socket peer; the source-verified signed
original owner/first+second durable HMAC WAL remain in the C-kernel broker,
which cannot open IP sockets. A future remote provider must be reviewed as
a distinct opt-in networked broker and MUST retain the existing WAL fences.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import smtplib
import socket
import ssl
import stat

from .core_v10_smtp_wire_admission import SyntheticOriginalSMTPWirePlanV10

_HOST = "smtp.postmaster-v10-offline.invalid"
_HELO = "postmaster-v10-offline.invalid"
_CAPS = frozenset({"smtputf8", "8bitmime"})
_AUTH_USERNAME = re.compile(r"[A-Za-z0-9._+@-]{1,100}\Z")
_MAX_WIRE = 1048576


class V10OfflineSubmissionDenied(RuntimeError):
    """Fixed redacted rejection of a forbidden synthetic submission."""


def _deny() -> None:
    raise V10OfflineSubmissionDenied(
        "original offline SMTP submission policy denied"
    )


@dataclass(frozen=True)
class OriginalAuthenticatedSubmissionReceiptV10:
    phase: str
    transport_mode: str
    tls_peer_ca_and_san_verified: bool
    post_tls_ehlo_verified: bool
    auth_plain_over_verified_tls: bool
    data_command_armed: bool
    synthetic_submission_accepted: bool
    external_smtp_imap_transport_calls: int = 0
    automatic_retry_authorized: bool = False
    production_ready: bool = False
    live_cutover_authorized: bool = False


def exercise_original_preconnected_submission_v10(
    *,
    plan: SyntheticOriginalSMTPWirePlanV10,
    connected_loopback_socket: socket.socket,
    trusted_synthetic_ca: Path,
    trusted_auth_username: str,
    trusted_auth_password: str,
    mode: str,
    explicit_development_opt_in: bool = False,
) -> OriginalAuthenticatedSubmissionReceiptV10:
    """One bounded RFC3207/RFC8314 submission; caller owns the durable WAL.

    A consumed/dead socket is NEVER reopened, retried or upgraded to live
    networking. Even a negative reply after MAIL can be ambiguous for a
    future provider; the caller must keep both journal claims in_doubt
    unless the exact signed operation is durably accepted once.
    """
    if (
        explicit_development_opt_in is not True
        or os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"
        or type(plan) is not SyntheticOriginalSMTPWirePlanV10
        or not plan.verify_synthetic_wire_without_network()
        or not 1 <= plan.wire_octets <= _MAX_WIRE
        or type(mode) is not str
        or mode not in ("starttls", "implicit_tls")
        or type(connected_loopback_socket) is not socket.socket
        or connected_loopback_socket.family != socket.AF_INET
        or connected_loopback_socket.type & 0xF != socket.SOCK_STREAM
        or not isinstance(trusted_synthetic_ca, Path)
        or not trusted_synthetic_ca.is_absolute()
        or trusted_synthetic_ca.is_symlink()
        or not trusted_synthetic_ca.is_file()
        or trusted_synthetic_ca.parent.is_symlink()
        or not trusted_synthetic_ca.parent.is_relative_to(Path("/tmp"))
        or stat.S_IMODE(trusted_synthetic_ca.parent.stat().st_mode) != 0o700
        or trusted_synthetic_ca.parent.stat().st_uid != os.geteuid()
        or stat.S_IMODE(trusted_synthetic_ca.stat().st_mode) != 0o600
        or trusted_synthetic_ca.stat().st_uid != os.geteuid()
        or not 0 < trusted_synthetic_ca.stat().st_size <= 12000
        or type(trusted_auth_username) is not str
        or _AUTH_USERNAME.fullmatch(trusted_auth_username) is None
        or type(trusted_auth_password) is not str
        or not 16 <= len(trusted_auth_password) <= 256
        or not trusted_auth_password.isascii()
        or any(ord(char) < 33 or ord(char) > 126
               for char in trusted_auth_password)
    ):
        _deny()
    try:
        # The HOST created a real loopback TCP connection in an entirely
        # --network none Linux OCI. This module NEVER creates a TCP or
        # resolver connection, nor opens live MX/SMTP/IMAP endpoints.
        if (
            connected_loopback_socket.getpeername()[0] != "127.0.0.1"
            or connected_loopback_socket.getsockname()[0] != "127.0.0.1"
            or connected_loopback_socket.fileno() < 3
        ):
            _deny()
    except OSError as exc:
        raise V10OfflineSubmissionDenied(
            "original SMTP preconnected loopback identity denied"
        ) from exc
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,cafile=str(trusted_synthetic_ca)
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        _deny()
    tls_ok = False
    post_ehlo = False
    authenticated = False
    data_armed = False
    phase = "transport_denied"
    smtp = smtplib.SMTP(local_hostname=_HELO,timeout=4.0)
    sock = connected_loopback_socket
    try:
        sock.settimeout(4.0)
        if mode == "implicit_tls":
            try:
                # The FIRST byte to leave the submission client is a TLS
                # ClientHello. Plain greeting/EHLO/AUTH are impossible.
                wrapped = context.wrap_socket(sock,server_hostname=_HOST)
            except (ssl.SSLError,OSError):
                phase = "tls_denied"
            else:
                smtp.sock = wrapped
                smtp._host = _HOST
                if (
                    not wrapped.getpeercert()
                    or wrapped.version() not in ("TLSv1.2","TLSv1.3")
                ):
                    _deny()
                tls_ok = True
                if smtp.getreply()[0] != 220:
                    _deny()
        else:
            smtp.sock = sock
            smtp._host = _HOST
            if smtp.getreply()[0] != 220 or smtp.ehlo(_HELO)[0] != 250:
                _deny()
            if not smtp.has_extn("starttls"):
                phase = "starttls_missing"
            else:
                try:
                    code,_ = smtp.starttls(context=context)
                except (ssl.SSLError,OSError):
                    phase = "tls_denied"
                else:
                    if (
                        code != 220
                        or not isinstance(smtp.sock,ssl.SSLSocket)
                        or not smtp.sock.getpeercert()
                        or smtp.sock.version() not in ("TLSv1.2","TLSv1.3")
                    ):
                        _deny()
                    tls_ok = True
        if tls_ok:
            # STARTTLS resets the SMTP extension list, including any
            # malicious pre-TLS AUTH PLAIN or SMTPUTF8 advert. Explicitly
            # re-EHLO for BOTH submission modes under VERIFIED TLS.
            if smtp.ehlo(_HELO)[0] != 250:
                _deny()
            post_ehlo = True
            auth_mechanisms = smtp.esmtp_features.get("auth","").upper().split()
            if "PLAIN" not in auth_mechanisms:
                phase = "post_tls_auth_missing"
            elif plan.smtp_utf8_required and not all(
                smtp.has_extn(cap) for cap in _CAPS
            ):
                phase = "post_tls_smtputf8_missing"
            else:
                phase = "auth_denied"
                # Reject *any* TLS downgrade or other SASL mechanism.
                # AUTH PLAIN is permitted only after cert+SAN and post-EHLO.
                # The single auth object is invoked ONLY on SMTP 334
                # challenge and never appears in repr/receipts/logs.
                code,_ = smtp.auth(
                    "PLAIN",
                    lambda challenge=None: (
                        "\x00"+trusted_auth_username+"\x00"+trusted_auth_password
                    ),
                    initial_response_ok=False,
                )
                if code == 235:
                    authenticated = True
                    phase = "mail_rejected"
                    if plan.smtp_utf8_required:
                        smtp.command_encoding = "utf-8"
                    if smtp.mail(
                        plan._sender,options=list(plan.mail_from_options)
                    )[0] == 250:
                        phase = "recipient_rejected"
                        for addr in plan._recipients:
                            if smtp.rcpt(addr)[0] != 250:
                                break
                        else:
                            # Irreversible / may become remote delivery.
                            # Without final 250 NEVER authorize replay.
                            data_armed = True
                            phase = "data_waiting_ack"
                            status,_ = smtp.data(plan._wire)
                            if status == 250:
                                phase = "accepted"
                            else:
                                phase = "data_rejected"
    except (smtplib.SMTPException,OSError,ssl.SSLError,UnicodeError,ValueError):
        # No SMTP response, password, sender, Bcc or server-supplied bytes
        # are ever included in public receipt or exception repr.
        if not data_armed and phase not in (
            "tls_denied","starttls_missing","post_tls_auth_missing",
            "post_tls_smtputf8_missing","auth_denied",
            "mail_rejected","recipient_rejected",
        ):
            phase = "transport_denied"
    finally:
        smtp.close()
        sock.close()
    return OriginalAuthenticatedSubmissionReceiptV10(
        phase=phase,transport_mode=mode,
        tls_peer_ca_and_san_verified=tls_ok,
        post_tls_ehlo_verified=post_ehlo,
        auth_plain_over_verified_tls=authenticated,
        data_command_armed=data_armed,
        synthetic_submission_accepted=(
            phase == "accepted" and tls_ok and post_ehlo and authenticated
            and data_armed
        ),
    )


__all__ = [
    "V10OfflineSubmissionDenied",
    "OriginalAuthenticatedSubmissionReceiptV10",
    "exercise_original_preconnected_submission_v10",
]

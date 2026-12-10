"""ACTUAL encrypted SMTP STARTTLS handshake on a strictly local socketpair.

Preproduction developer-only synthetic test. Generates a brand-new short-lived
private ECDSA issuer + server X.509 certificate in a source-owned 0700
disposable fixture root. A standard smtplib SMTP client checks CA, SAN host
and TLS >=1.2, performs mandatory SECOND EHLO *after* STARTTLS, then sends
the exact original signed MIME/envelope only if the post-TLS capabilities
are sufficient. The peer is ONE fixed AF_UNIX socketpair fake, not a TCP
host/relay, socket connect, arbitrary cert, credentials or live provider.
Real source/owner permission and both irreversible HMAC WAL claims are the
responsibility of the enclosing original kernel-confined broker.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import smtplib
import socket
import ssl
import stat
import tempfile
import threading
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .core_v10_smtp_wire_admission import SyntheticOriginalSMTPWirePlanV10

_HOST = "smtp.postmaster-v10-offline.invalid"
_HELO = "postmaster-v10-offline.invalid"
_EXTENSIONS = frozenset({"SMTPUTF8", "8BITMIME"})
_OUTCOMES = frozenset({
    "accepted", "drop_after_data", "recipient_rejected", "data_rejected",
})
_FAULTS = frozenset({
    "none", "no_starttls", "untrusted_ca", "wrong_hostname",
    "expired_certificate", "not_yet_valid_certificate",
    "pre_tls_only_smtputf8", "post_tls_no_smtputf8",
    "post_tls_no_8bitmime",
})
_MAX_LINE = 1024
_MAX_WIRE = 1048576


class V10OfflineSTARTTLSDenied(RuntimeError):
    """Fixed redacted original SMTP TLS protocol failure category."""


def _deny() -> None:
    raise V10OfflineSTARTTLSDenied(
        "offline original SMTP STARTTLS identity/protocol admission denied"
    )


@dataclass(frozen=True)
class OriginalOfflineSTARTTLSReceiptV10:
    phase: str
    tls_certificate_verified: bool
    tls_hostname_verified: bool
    post_tls_ehlo_verified: bool
    exact_wire_sha256_verified: bool
    private_envelope_verified: bool
    data_started: bool
    fake_provider_accepted: bool
    real_smtp_imap_transport_calls: int = 0
    automatic_retry_authorized: bool = False
    production_ready: bool = False
    live_cutover_authorized: bool = False


def _write_private(folder: Path, name: str, data: bytes) -> Path:
    if not 0 < len(data) <= 12000:
        _deny()
    target = folder / name
    fd = os.open(
        target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
    )
    try:
        if os.write(fd, data) != len(data):
            _deny()
    finally:
        os.close(fd)
    return target


def _ephemeral_ca_and_leaf(
    folder: Path, *, fault: str
) -> tuple[Path, Path, Path]:
    """Every trust root and leaf is generated at runtime, never committed."""
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, "Postmaster v10 offline SMTP disposable CA"
    )])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        # Modern OpenSSL X509_STRICT requires SKI on CA and AKI on leaf.
        # Never disable strict verification to accommodate a synthetic cert.
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ), critical=False,
        )
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_subject = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, "non-authoritative offline SMTP test"
    )])
    expected_dns = "untrusted-host.postmaster-v10.invalid" if (
        fault == "wrong_hostname"
    ) else _HOST
    start, end = now - timedelta(minutes=2), now + timedelta(minutes=30)
    if fault == "expired_certificate":
        start, end = now - timedelta(days=3), now - timedelta(days=2)
    if fault == "not_yet_valid_certificate":
        start, end = now + timedelta(days=2), now + timedelta(days=3)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_subject).issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(end)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(expected_dns)]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ), critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    if fault == "untrusted_ca":
        # The client trusts another entirely independent issuer. Never
        # bypass SSL certificate verification even for synthetic tests.
        other_key = ec.generate_private_key(ec.SECP256R1())
        other_name = x509.Name([x509.NameAttribute(
            NameOID.COMMON_NAME, "independent untrusted synthetic CA"
        )])
        other = (
            x509.CertificateBuilder()
            .subject_name(other_name).issuer_name(other_name)
            .public_key(other_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=2))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0), critical=True
            )
            .sign(other_key, hashes.SHA256())
        )
        ca_pem = other.public_bytes(serialization.Encoding.PEM)
    return (
        _write_private(folder, "synthetic-root.pem", ca_pem),
        _write_private(
            folder, "synthetic-leaf.pem",
            leaf.public_bytes(serialization.Encoding.PEM),
        ),
        _write_private(
            folder, "synthetic-leaf.key",
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        ),
    )


def exercise_original_offline_starttls_socketpair_v10(
    *, plan: SyntheticOriginalSMTPWirePlanV10,
    private_fixture_root: Path,
    simulated_outcome: str = "accepted",
    simulated_tls_fault: str = "none",
    explicit_development_opt_in: bool = False,
) -> OriginalOfflineSTARTTLSReceiptV10:
    """Real CA+SAN-validated TLS handshake and SECOND EHLO, without IP."""
    if (
        explicit_development_opt_in is not True
        or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
        or type(plan) is not SyntheticOriginalSMTPWirePlanV10
        or not plan.verify_synthetic_wire_without_network()
        or not isinstance(private_fixture_root, Path)
        or not private_fixture_root.is_absolute()
        or private_fixture_root.is_symlink()
        or not private_fixture_root.is_relative_to(Path("/tmp"))
        or not private_fixture_root.is_dir()
        or stat.S_IMODE(private_fixture_root.stat().st_mode) != 0o700
        or private_fixture_root.stat().st_uid != os.geteuid()
        or type(simulated_outcome) is not str
        or simulated_outcome not in _OUTCOMES
        or type(simulated_tls_fault) is not str
        or simulated_tls_fault not in _FAULTS
        or not 1 <= plan.wire_octets <= _MAX_WIRE
    ):
        _deny()

    # Fixed local-only socketpair. The real original broker's C seccomp
    # already denies socket(AF_INET/AF_INET6), bind, connect, listen, etc.
    with tempfile.TemporaryDirectory(
        prefix="v10-smtp-starttls-", dir=private_fixture_root
    ) as tmp:
        ca, cert, key = _ephemeral_ca_and_leaf(
            Path(tmp), fault=simulated_tls_fault,
        )
        client_ctx = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH, cafile=str(ca)
        )
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if client_ctx.verify_mode != ssl.CERT_REQUIRED or (
            not client_ctx.check_hostname
        ):
            _deny()
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        try:
            client, server = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_STREAM
            )
            client.settimeout(4.0)
            server.settimeout(4.0)
        except OSError as exc:
            raise V10OfflineSTARTTLSDenied(
                "local original SMTP TLS socketpair unavailable"
            ) from exc
        state: dict[str, Any] = {
            "server_phase": "not_started",
            "server_error": False,
            "client_tls": False,
            "tls_denied": False,
            "post_ehlo": False,
            "client_accepted": False,
            "server_accepted": False,
            "wire_ok": False,
            "envelope_ok": False,
            "data_started": False,
            "capability_denied": False,
        }

        def send(conn: socket.socket, line: bytes) -> None:
            if len(line) > _MAX_LINE:
                _deny()
            conn.sendall(line + b"\r\n")

        def read_line(conn: socket.socket, file: Any = None) -> bytes:
            if file is not None:
                line = file.readline(_MAX_LINE + 1)
            else:
                # The pre-STARTTLS channel cannot retain a read-ahead
                # plaintext buffer across socket wrapping.
                line = bytearray()
                while len(line) <= _MAX_LINE:
                    char = conn.recv(1)
                    if not char:
                        break
                    line.extend(char)
                    if line.endswith(b"\r\n"):
                        break
            if (
                not line or len(line) > _MAX_LINE
                or not line.endswith(b"\r\n")
            ):
                _deny()
            return bytes(line[:-2])

        def ehlo_reply(conn: socket.socket, caps: frozenset[str]) -> None:
            send(conn, b"250-offline-synthetic.invalid")
            for ext in sorted(caps):
                send(conn, b"250-" + ext.encode("ascii"))
            send(conn, b"250 SIZE 1048576")

        def fake_server() -> None:
            try:
                with server:
                    send(server, b"220 postmaster-offline-STARTTLS ESMTP")
                    if read_line(server).lower() != (
                        b"ehlo " + _HELO.encode("ascii")
                    ):
                        _deny()
                    state["server_phase"] = "plain_ehlo"
                    before = _EXTENSIONS | (
                        frozenset() if simulated_tls_fault == "no_starttls"
                        else frozenset({"STARTTLS"})
                    )
                    ehlo_reply(server, before)
                    if simulated_tls_fault == "no_starttls":
                        state["server_phase"] = "no_starttls"
                        return
                    if read_line(server).lower() != b"starttls":
                        _deny()
                    send(server, b"220 Ready to start synthetic TLS")
                    state["server_phase"] = "tls_handshake"
                    wrapped = server_ctx.wrap_socket(server, server_side=True)
                    with wrapped, wrapped.makefile("rb") as reader:
                        if read_line(wrapped, reader).lower() != (
                            b"ehlo " + _HELO.encode("ascii")
                        ):
                            _deny()
                        state["server_phase"] = "post_tls_ehlo"
                        after = _EXTENSIONS
                        if simulated_tls_fault in (
                            "post_tls_no_smtputf8", "pre_tls_only_smtputf8"
                        ):
                            after = frozenset({"8BITMIME"})
                        if simulated_tls_fault == "post_tls_no_8bitmime":
                            after = frozenset({"SMTPUTF8"})
                        ehlo_reply(wrapped, after)
                        if plan.smtp_utf8_required and not (
                            _EXTENSIONS.issubset(after)
                        ):
                            # Client must notice post-TLS downgrade and
                            # close, *without transmitting MAIL FROM*.
                            try:
                                next_line = read_line(wrapped, reader)
                            except V10OfflineSTARTTLSDenied:
                                state["server_phase"] = "post_tls_caps_denied"
                                return
                            if next_line:
                                _deny()
                        mail = read_line(wrapped, reader)
                        expected = (
                            b"mail FROM:<" + plan._sender.encode("utf-8") + b">"
                        )
                        if plan.mail_from_options:
                            expected += b" " + b" ".join(
                                word.encode("ascii")
                                for word in plan.mail_from_options
                            )
                        if mail.lower() != expected.lower():
                            _deny()
                        send(wrapped, b"250 2.1.0 sender admitted")
                        for idx, recipient in enumerate(plan._recipients):
                            command = read_line(wrapped, reader)
                            expected_rcpt = (
                                b"rcpt TO:<" + recipient.encode("utf-8") + b">"
                            )
                            if command.lower() != expected_rcpt.lower():
                                _deny()
                            if (
                                simulated_outcome == "recipient_rejected"
                                and idx == 0
                            ):
                                send(wrapped, b"550 5.1.1 rejected in test")
                                state["server_phase"] = "recipient_rejected"
                                return
                            send(wrapped, b"250 2.1.5 recipient admitted")
                        state["envelope_ok"] = True
                        if read_line(wrapped, reader).lower() != b"data":
                            _deny()
                        state["data_started"] = True
                        if simulated_outcome == "data_rejected":
                            send(wrapped, b"554 5.3.0 DATA rejected in test")
                            state["server_phase"] = "data_rejected"
                            return
                        send(wrapped, b"354 send original MIME")
                        received = bytearray()
                        while True:
                            line = read_line(wrapped, reader)
                            if line == b".":
                                break
                            if line.startswith(b".."):
                                line = line[1:]
                            received.extend(line + b"\r\n")
                            if len(received) > _MAX_WIRE:
                                _deny()
                        state["wire_ok"] = (
                            len(received) == plan.wire_octets
                            and hashlib.sha256(received).hexdigest()
                            == plan.wire_sha256
                        )
                        if not state["wire_ok"]:
                            _deny()
                        state["server_phase"] = "data_waiting_ack"
                        if simulated_outcome == "drop_after_data":
                            return
                        send(wrapped, b"250 2.0.0 synthetic accepted")
                        state["server_accepted"] = True
                        state["server_phase"] = "accepted"
            except (
                OSError, ssl.SSLError, ValueError, UnicodeError,
                V10OfflineSTARTTLSDenied,
            ):
                state["server_error"] = True

        worker = threading.Thread(target=fake_server, daemon=True)
        worker.start()
        smtp = smtplib.SMTP(local_hostname=_HELO, timeout=4.0)
        try:
            smtp.sock = client
            # This fixed synthetic hostname is passed to OpenSSL SAN
            # verification; setting a host here does NOT connect to it.
            smtp._host = _HOST
            if smtp.getreply()[0] != 220:
                _deny()
            if smtp.ehlo(_HELO)[0] != 250:
                _deny()
            if not smtp.has_extn("starttls"):
                state["capability_denied"] = True
            else:
                try:
                    code, _ = smtp.starttls(context=client_ctx)
                except (ssl.SSLError, OSError):
                    state["tls_denied"] = True
                else:
                    if (
                        code != 220
                        or not isinstance(smtp.sock, ssl.SSLSocket)
                        or not smtp.sock.getpeercert()
                        or smtp.sock.version() not in ("TLSv1.2", "TLSv1.3")
                    ):
                        _deny()
                    state["client_tls"] = True
                    # Mandatory SECOND EHLO; discard all pre-TLS features.
                    if smtp.ehlo(_HELO)[0] != 250:
                        _deny()
                    state["post_ehlo"] = True
                    if (
                        plan.smtp_utf8_required
                        and not all(smtp.has_extn(x.lower()) for x in _EXTENSIONS)
                    ):
                        state["capability_denied"] = True
                    else:
                        if plan.smtp_utf8_required:
                            smtp.command_encoding = "utf-8"
                        if smtp.mail(
                            plan._sender, options=list(plan.mail_from_options)
                        )[0] != 250:
                            _deny()
                        for rcpt in plan._recipients:
                            if smtp.rcpt(rcpt)[0] != 250:
                                break
                        else:
                            status, _ = smtp.data(plan._wire)
                            state["client_accepted"] = status == 250
        except (smtplib.SMTPException, OSError, UnicodeError, ValueError):
            # SMTP errors never authorize replay or expose server detail.
            pass
        finally:
            smtp.close()
            client.close()
            worker.join(5.0)
        if worker.is_alive():
            _deny()
        # A certificate or capabilities failure MUST always close before
        # MAIL/RCPT/DATA, regardless of what the fake peer advertised.
        if (
            simulated_tls_fault in (
                "untrusted_ca", "wrong_hostname",
                "expired_certificate", "not_yet_valid_certificate"
            )
        ):
            if not state["tls_denied"] or state["data_started"]:
                _deny()
            phase = "tls_denied"
        elif simulated_tls_fault == "no_starttls":
            if (
                not state["capability_denied"]
                or state["client_tls"] or state["data_started"]
            ):
                _deny()
            phase = "starttls_missing"
        elif state["capability_denied"]:
            if (
                not state["client_tls"] or not state["post_ehlo"]
                or state["data_started"]
            ):
                _deny()
            phase = "post_tls_capabilities_denied"
        else:
            if (
                state["server_error"] or not state["client_tls"]
                or not state["post_ehlo"]
            ):
                _deny()
            phase = str(state["server_phase"])
            if phase not in (
                "accepted", "data_waiting_ack", "recipient_rejected",
                "data_rejected"
            ):
                _deny()
        accepted = (
            phase == "accepted"
            and state["server_accepted"] is True
            and state["client_accepted"] is True
            and state["wire_ok"] is True
            and state["envelope_ok"] is True
        )
        if phase == "accepted" and not accepted:
            _deny()
        return OriginalOfflineSTARTTLSReceiptV10(
            phase=phase,
            tls_certificate_verified=bool(state["client_tls"]),
            tls_hostname_verified=bool(state["client_tls"]),
            post_tls_ehlo_verified=bool(state["post_ehlo"]),
            exact_wire_sha256_verified=bool(state["wire_ok"]),
            private_envelope_verified=bool(state["envelope_ok"]),
            data_started=bool(state["data_started"]),
            fake_provider_accepted=bool(accepted),
        )


__all__ = [
    "V10OfflineSTARTTLSDenied",
    "OriginalOfflineSTARTTLSReceiptV10",
    "exercise_original_offline_starttls_socketpair_v10",
]

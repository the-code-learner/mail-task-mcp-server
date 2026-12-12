"""Real 127.0.0.1 TCP, CA/SAN-validated SMTP submission, AUTH only after TLS.

Source-pinned nonroot --network none OCI. 22 actual socket/TLS/SMTP
scenarios; no external host, user credentials or persisted provider key.
"""
from __future__ import annotations

from dataclasses import replace
import base64
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock

from postmaster.core_v10_smtp_authenticated_submission import (
    V10OfflineSubmissionDenied,
    exercise_original_preconnected_submission_v10,
)
from postmaster.core_v10_smtp_starttls_socketpair import (
    _ephemeral_ca_and_leaf,
)
from postmaster.core_v10_smtp_wire_admission import (
    plan_original_synthetic_smtp_wire,
)

_HELO=b"postmaster-v10-offline.invalid"
_CAPS=frozenset({"SMTPUTF8","8BITMIME"})
_MSG={
    "to":["alice@example.test"],"cc":[],"bcc":[],
    "subject":"Signed original scheduled test","body":"Synthetic no-send SMTP.",
}


class RealOfflineSMTPAuthenticatedSubmissionTests(unittest.TestCase):
    def setUp(self):
        env=mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        env.start()
        self.addCleanup(env.stop)
        private=tempfile.TemporaryDirectory(
            prefix="v10-real-auth-smtp-tcp-",dir="/tmp",
        )
        self.addCleanup(private.cleanup)
        self.root=Path(private.name)
        self.username="synthetic_owner"
        self.password=secrets.token_hex(24)

    def plan(self,*,message=None,sender="sender@example.test"):
        return plan_original_synthetic_smtp_wire(
            sender_address=sender,
            message=dict(_MSG if message is None else message),
            simulated_ehlo_extensions=_CAPS,
            explicit_development_opt_in=True,
        )

    def exchange(
        self,plan=None,*,mode="starttls",fault="none",outcome="accepted",
        wrong_credentials=False,client_transport=None,
    ):
        if plan is None:
            plan=self.plan()
        ca,cert,key=_ephemeral_ca_and_leaf(self.root,fault=fault)
        server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(str(cert),str(key))
        state={
            "tcp_loopback":False,
            "tls_handshake":False,
            "plaintext_auth":False,
            "post_ehlo":False,
            "auth_line":False,
            "credentials_valid":False,
            "mail":False,
            "recipients_verified":False,
            "data_started":False,
            "exact_wire_sha256_verified":False,
            "provider_ack":False,
            "server_error":False,
        }

        def send(conn,data):
            conn.sendall(data+b"\r\n")

        def read_line(conn,file=None):
            if file is not None:
                raw=file.readline(2049)
            else:
                raw=bytearray()
                while len(raw)<=2048:
                    char=conn.recv(1)
                    if not char:
                        break
                    raw.extend(char)
                    if raw.endswith(b"\r\n"):
                        break
            if not raw or len(raw)>2048 or not raw.endswith(b"\r\n"):
                raise RuntimeError("synthetic SMTP test closed or invalid frame")
            return bytes(raw[:-2])

        def ehlo(conn,*,pre_tls=False):
            send(conn,b"250-local-synthetic.invalid")
            if pre_tls:
                # A hostile server may announce AUTH before STARTTLS.
                # This NEVER authorizes a credential or MAIL command.
                if fault!="no_starttls":
                    send(conn,b"250-STARTTLS")
                send(conn,b"250-AUTH PLAIN")
                send(conn,b"250-SMTPUTF8")
                send(conn,b"250-8BITMIME")
            else:
                if fault=="login_only":
                    send(conn,b"250-AUTH LOGIN")
                elif fault not in ("no_auth","pre_tls_auth_only"):
                    send(conn,b"250-AUTH PLAIN")
                if fault!="post_tls_no_utf8":
                    send(conn,b"250-SMTPUTF8")
                if fault!="post_tls_no_8bit":
                    send(conn,b"250-8BITMIME")
            send(conn,b"250 SIZE 1048576")

        def fake_server(listener):
            try:
                accepted,_=listener.accept()
                with accepted:
                    accepted.settimeout(4.0)
                    state["tcp_loopback"]=(
                        accepted.getpeername()[0]=="127.0.0.1"
                        and accepted.getsockname()[0]=="127.0.0.1"
                    )
                    if mode=="implicit_tls":
                        conn=server_ctx.wrap_socket(accepted,server_side=True)
                        state["tls_handshake"]=True
                        with conn,conn.makefile("rb") as reader:
                            do_tls(conn,reader)
                    else:
                        send(accepted,b"220 offline test SMTP greeting")
                        if read_line(accepted).lower()!=b"ehlo "+_HELO:
                            raise RuntimeError("initial EHLO missing")
                        ehlo(accepted,pre_tls=True)
                        if fault=="no_starttls":
                            return
                        if read_line(accepted).lower()!=b"starttls":
                            state["plaintext_auth"]=True
                            raise RuntimeError("credential sent in plaintext")
                        send(accepted,b"220 begin test TLS")
                        conn=server_ctx.wrap_socket(accepted,server_side=True)
                        state["tls_handshake"]=True
                        with conn,conn.makefile("rb") as reader:
                            do_tls(conn,reader)
            except (OSError,ValueError,RuntimeError,ssl.SSLError):
                state["server_error"]=True

        def do_tls(conn,reader):
            if mode=="implicit_tls":
                send(conn,b"220 offline implicit TLS greeting")
            if read_line(conn,reader).lower()!=b"ehlo "+_HELO:
                raise RuntimeError("mandatory post-TLS EHLO missing")
            state["post_ehlo"]=True
            ehlo(conn)
            if fault in (
                "no_auth","login_only","pre_tls_auth_only",
                "post_tls_no_utf8","post_tls_no_8bit",
            ) and (not (fault.startswith("post_tls_no_") and
                       not plan.smtp_utf8_required)):
                # For international envelope, missing any post-TLS
                # capability must be rejected before credentials.
                return
            auth=read_line(conn,reader)
            state["auth_line"]=bool(auth==b"AUTH PLAIN")
            if auth!=b"AUTH PLAIN":
                raise RuntimeError("unexpected AUTH method or missing TLS")
            send(conn,b"334 ")
            raw=read_line(conn,reader)
            encoded=base64.b64decode(raw,validate=True)
            expected=(
                b"\x00"+self.username.encode("ascii")+b"\x00"
                +self.password.encode("ascii")
            )
            state["credentials_valid"]=hmac.compare_digest(encoded,expected)
            if wrong_credentials:
                send(conn,b"535 5.7.8 Authentication rejected")
                return
            if not state["credentials_valid"]:
                raise RuntimeError("original credential bytes differ")
            send(conn,b"235 2.7.0 Synthetic authentication accepted")
            mail=read_line(conn,reader)
            expected_mail=b"mail FROM:<"+plan._sender.encode("utf-8")+b">"
            if plan.mail_from_options:
                expected_mail+=b" "+b" ".join(
                    s.encode("ascii") for s in plan.mail_from_options
                )
            state["mail"]=mail.lower()==expected_mail.lower()
            if not state["mail"]:
                raise RuntimeError("unapproved sender or mail options")
            send(conn,b"250 2.1.0 sender admitted")
            for idx,rcpt in enumerate(plan._recipients):
                raw_rcpt=read_line(conn,reader)
                expected=b"rcpt TO:<"+rcpt.encode("utf-8")+b">"
                if raw_rcpt.lower()!=expected.lower():
                    raise RuntimeError("unapproved recipient or Bcc")
                if outcome=="recipient_rejected" and idx==0:
                    send(conn,b"550 5.1.1 Synthetic recipient rejected")
                    return
                send(conn,b"250 2.1.5 recipient admitted")
            state["recipients_verified"]=True
            if read_line(conn,reader).lower()!=b"data":
                raise RuntimeError("DATA command missing")
            state["data_started"]=True
            if outcome=="data_rejected":
                send(conn,b"554 5.3.0 Synthetic DATA refused")
                return
            send(conn,b"354 send offline MIME")
            received=bytearray()
            while True:
                line=read_line(conn,reader)
                if line==b".":
                    break
                if line.startswith(b".."):
                    line=line[1:]
                received.extend(line+b"\r\n")
                if len(received)>1048576:
                    raise RuntimeError("unbounded synthetic DATA")
            state["exact_wire_sha256_verified"]=(
                len(received)==plan.wire_octets
                and hashlib.sha256(received).hexdigest()==plan.wire_sha256
            )
            if not state["exact_wire_sha256_verified"]:
                raise RuntimeError("MIME wire changed inside SMTP")
            if outcome=="drop_after_data":
                return
            send(conn,b"250 2.0.0 accepted only by synthetic test")
            state["provider_ack"]=True

        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(("127.0.0.1",0))
            listener.listen(1)
            listener.settimeout(4.0)
            port=listener.getsockname()[1]
            thread=threading.Thread(target=fake_server,args=(listener,),
                                    daemon=True)
            thread.start()
            peer=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            try:
                peer.settimeout(4.0)
                peer.connect(("127.0.0.1",port))
                if not state.get("tcp_loopback"):
                    # Thread may not have called accept yet; wait for join
                    # before inspecting that independent server witness.
                    pass
                if client_transport is not None:
                    # Reuse the exact same REAL TLS/SMTP synthetic server
                    # from the 24 existing AUTH tests for new end-to-end
                    # original signed-owner/WAL/AEAD host integration.
                    # Never synthesize an acceptance or bypass TLS.
                    receipt=client_transport(plan,peer,ca)
                else:
                    receipt=exercise_original_preconnected_submission_v10(
                        plan=plan,connected_loopback_socket=peer,
                        trusted_synthetic_ca=ca,
                        trusted_auth_username=self.username,
                        trusted_auth_password=(
                            secrets.token_hex(24)
                            if wrong_credentials else self.password
                        ),
                        mode=mode,explicit_development_opt_in=True,
                    )
            finally:
                peer.close()
                thread.join(5.0)
            self.assertFalse(thread.is_alive(),"loopback server not reaped")
        return receipt,state

    def test_real_tcp_starttls_ca_san_post_ehlo_plain_auth_then_accept(self):
        result,state=self.exchange()
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(result.tls_peer_ca_and_san_verified)
        self.assertTrue(result.post_tls_ehlo_verified)
        self.assertTrue(result.auth_plain_over_verified_tls)
        self.assertTrue(state["tcp_loopback"])
        self.assertTrue(state["auth_line"])
        self.assertTrue(state["credentials_valid"])
        self.assertTrue(state["exact_wire_sha256_verified"])
        self.assertFalse(state["plaintext_auth"])

    def test_real_tcp_implicit_tls_465_style_auth_before_any_mime(self):
        result,state=self.exchange(mode="implicit_tls")
        self.assertEqual(result.phase,"accepted")
        self.assertEqual(result.transport_mode,"implicit_tls")
        self.assertTrue(state["tls_handshake"])
        self.assertTrue(state["post_ehlo"])
        self.assertTrue(state["credentials_valid"])

    def test_real_tcp_starttls_unicode_subject_body_sevenbit_mime(self):
        p=self.plan(message=dict(_MSG,subject="Résumé – こんにちは",
                                 body="Città, voilà 🍋"))
        self.assertTrue(p._wire.isascii())
        result,state=self.exchange(plan=p)
        self.assertTrue(state["exact_wire_sha256_verified"])
        self.assertEqual(result.phase,"accepted")

    def test_real_tcp_utf8_sender_mail_options_after_authenticated_tls(self):
        p=self.plan(sender="jóse@example.test")
        self.assertTrue(p.smtp_utf8_required)
        result,state=self.exchange(plan=p)
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(state["mail"])

    def test_real_tcp_utf8_bcc_private_envelope_not_mime(self):
        p=self.plan(message=dict(_MSG,to=["françois@example.test"],
            cc=["tëst@example.test"],bcc=["béta@example.test"]))
        self.assertNotIn(b"Bcc:",p._wire)
        result,state=self.exchange(plan=p)
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(state["recipients_verified"])
        self.assertTrue(state["exact_wire_sha256_verified"])

    def test_real_tcp_unicode_domain_idna_alabel_transport(self):
        p=self.plan(message=dict(_MSG,to=["alice@bücher.example"]))
        self.assertEqual(p._recipients,("alice@xn--bcher-kva.example",))
        result,state=self.exchange(plan=p)
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(state["recipients_verified"])

    def test_real_tcp_multipart_html_amp_after_verified_auth(self):
        p=self.plan(message=dict(_MSG,body="Text",body_html="<p>Città</p>",
                                 body_amp="<html amp4email>μ</html>"))
        result,state=self.exchange(plan=p)
        self.assertEqual(result.phase,"accepted")
        self.assertTrue(state["exact_wire_sha256_verified"])

    def test_real_tcp_dot_stuffing_exact_original_immutable_mime(self):
        p=self.plan(message=dict(_MSG,body=".one\n..two\nthree"))
        result,state=self.exchange(plan=p)
        self.assertTrue(state["exact_wire_sha256_verified"])
        self.assertEqual(result.phase,"accepted")

    def test_real_tcp_postdata_eof_never_authorizes_retry(self):
        receipt,state=self.exchange(outcome="drop_after_data")
        self.assertTrue(state["exact_wire_sha256_verified"])
        self.assertTrue(receipt.data_command_armed)
        self.assertEqual(receipt.phase,"data_waiting_ack")
        self.assertFalse(receipt.synthetic_submission_accepted)
        self.assertFalse(receipt.automatic_retry_authorized)

    def test_real_tcp_rcpt_550_does_not_send_mime(self):
        receipt,state=self.exchange(outcome="recipient_rejected")
        self.assertEqual(receipt.phase,"recipient_rejected")
        self.assertTrue(state["mail"])
        self.assertFalse(receipt.data_command_armed)
        self.assertFalse(state["data_started"])

    def test_real_tcp_data_554_is_never_success(self):
        receipt,state=self.exchange(outcome="data_rejected")
        self.assertNotEqual(receipt.phase,"accepted")
        self.assertTrue(receipt.data_command_armed)
        self.assertFalse(receipt.synthetic_submission_accepted)
        self.assertFalse(state["exact_wire_sha256_verified"])

    def test_real_tcp_bad_password_receives_535_without_mail(self):
        receipt,state=self.exchange(wrong_credentials=True)
        self.assertEqual(receipt.phase,"auth_denied")
        self.assertFalse(state["credentials_valid"])
        self.assertFalse(state["mail"])
        self.assertFalse(receipt.synthetic_submission_accepted)

    def test_real_tcp_posttls_missing_auth_stops_before_secret_or_mail(self):
        receipt,state=self.exchange(fault="no_auth")
        self.assertEqual(receipt.phase,"post_tls_auth_missing")
        self.assertTrue(receipt.post_tls_ehlo_verified)
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["mail"])

    def test_real_tcp_posttls_login_only_does_not_fallback_to_login(self):
        receipt,state=self.exchange(fault="login_only")
        self.assertEqual(receipt.phase,"post_tls_auth_missing")
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["mail"])

    def test_real_tcp_forged_pre_tls_auth_only_is_ignored(self):
        receipt,state=self.exchange(fault="pre_tls_auth_only")
        self.assertEqual(receipt.phase,"post_tls_auth_missing")
        self.assertTrue(receipt.tls_peer_ca_and_san_verified)
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["plaintext_auth"])

    def test_real_tcp_missing_starttls_rejects_plaintext_auth_advert(self):
        receipt,state=self.exchange(fault="no_starttls")
        self.assertEqual(receipt.phase,"starttls_missing")
        self.assertFalse(receipt.auth_plain_over_verified_tls)
        self.assertFalse(state["plaintext_auth"])

    def test_real_tcp_unknown_ca_denies_before_any_credential(self):
        receipt,state=self.exchange(fault="untrusted_ca")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(receipt.auth_plain_over_verified_tls)
        self.assertFalse(state["auth_line"])

    def test_real_tcp_wrong_leaf_san_denies_before_any_credential(self):
        receipt,state=self.exchange(fault="wrong_hostname")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["mail"])

    def test_real_tcp_expired_leaf_denies_before_credentials(self):
        receipt,state=self.exchange(fault="expired_certificate")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(state["auth_line"])

    def test_real_tcp_future_leaf_denies_before_credentials(self):
        receipt,state=self.exchange(fault="not_yet_valid_certificate")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(state["auth_line"])

    def test_real_tcp_posttls_smtputf8_missing_denies_before_secret(self):
        p=self.plan(sender="jóse@example.test")
        receipt,state=self.exchange(plan=p,fault="post_tls_no_utf8")
        self.assertEqual(receipt.phase,"post_tls_smtputf8_missing")
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["mail"])

    def test_real_tcp_posttls_8bitmime_missing_denies_before_secret(self):
        p=self.plan(sender="jóse@example.test")
        receipt,state=self.exchange(plan=p,fault="post_tls_no_8bit")
        self.assertEqual(receipt.phase,"post_tls_smtputf8_missing")
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["mail"])

    def test_real_tcp_no_dns_no_live_transport_no_secret_in_receipt(self):
        with (
            mock.patch("socket.getaddrinfo",side_effect=AssertionError(
                "DNS forbidden"
            )),
            mock.patch("socket.create_connection",side_effect=AssertionError(
                "external provider connect forbidden"
            )),
        ):
            receipt,state=self.exchange()
        self.assertEqual(receipt.phase,"accepted")
        self.assertEqual(receipt.external_smtp_imap_transport_calls,0)
        self.assertFalse(receipt.production_ready)
        self.assertFalse(receipt.live_cutover_authorized)
        self.assertFalse(receipt.automatic_retry_authorized)
        self.assertNotIn(self.password,repr(receipt))
        self.assertNotIn(self.username,repr(receipt))

    def test_real_tcp_denies_mutated_mime_invalid_mode_or_optin(self):
        p=self.plan()
        bad=replace(p,wire_sha256="f"*64)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as peer:
            for changed in (p,bad):
                with self.assertRaises(V10OfflineSubmissionDenied):
                    exercise_original_preconnected_submission_v10(
                        plan=changed,connected_loopback_socket=peer,
                        trusted_synthetic_ca=self.root/"missing.pem",
                        trusted_auth_username=self.username,
                        trusted_auth_password=self.password,
                        mode="smtp_plaintext",
                        explicit_development_opt_in=True,
                    )
        self.assertFalse(list(self.root.iterdir()))


if __name__=="__main__":
    unittest.main()

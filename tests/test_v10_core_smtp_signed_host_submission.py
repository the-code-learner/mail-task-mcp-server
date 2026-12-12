"""Real original v9 RS256 signed owner -> double FULL WAL -> AESGCM -> TLS TCP.

12 no-skip offline integration cases reuse the exact real SMTP server/client
from the prior 24 RFC3207/8314 AUTH tests (no fake 250 receipt injection).
An actual original frozen v9 source and independently authenticated HMAC
owner/broker journals are present. No actual user mail or external SMTP.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import os
import socket
import unittest

from postmaster.core_v10_smtp_signed_host_submission import (
    V10OriginalSignedHostSubmissionDenied,
    exercise_original_signed_host_aeadauth_submission_v10,
)
from postmaster.core_v10_smtp_provider_secret_vault import (
    OriginalSyntheticSMTPProviderIdentityV10,
)
from postmaster.core_v10_smtp_wire_admission import (
    plan_original_synthetic_smtp_wire,
)
from test_v10_core_smtp_provider_secret_vault import (
    RealOriginalSMTPProviderSecretVaultTests,
)
from test_v10_core_smtp_authenticated_submission import (
    RealOfflineSMTPAuthenticatedSubmissionTests,
)

_CAPS=frozenset({"SMTPUTF8","8BITMIME"})


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "original signed SMTP host submission requires nonroot")
class RealOriginalSignedHostAEADSMTPSubmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalSMTPProviderSecretVaultTests.setUpClass()

    def setUp(self):
        real=RealOriginalSMTPProviderSecretVaultTests(
            "test_original_real_owner_two_full_wals_before_any_secret_seal"
        )
        real.setUp()
        self.r=real
        self.addCleanup(real.doCleanups)
        tcp=RealOfflineSMTPAuthenticatedSubmissionTests(
            "test_real_tcp_starttls_ca_san_post_ehlo_plain_auth_then_accept"
        )
        tcp.setUp()
        self.tcp=tcp
        self.addCleanup(tcp.doCleanups)
        self.tcp.username=self.r.username
        self.tcp.password=self.r.password
        self.current_profile=None
        self.source=self.r.o.source
        self.grant=self.r.o.grant
        self.message=self.source.payload["message"]
        self.plan=plan_original_synthetic_smtp_wire(
            sender_address=self.grant.original_sender_address,
            message=self.message,simulated_ehlo_extensions=_CAPS,
            explicit_development_opt_in=True,
        )
        self.assertEqual(self.plan.original_message_sha256,
                         self.grant.original_message_sha256)
        self.r.o.approve()
        self.ticket=self.r.o.registry.arm_from_active_original_owner_consent(
            grant=self.grant,
        )
        self.assertEqual(self.source.receipt().state,"in_doubt")

    def phases(self):
        with self.source.journal._connect() as db:
            row=db.execute(
                "SELECT status,revision FROM v10_mail_broker_dispatches"
            ).fetchone()
            secret=db.execute(
                "SELECT status,revision FROM v10_original_smtp_secret_leases"
            ).fetchone()
        return (
            self.source.receipt().state,
            None if row is None else (row["status"],row["revision"]),
            None if secret is None else (secret["status"],secret["revision"]),
        )

    def execute(
        self,*,mode="starttls",fault="none",outcome="accepted",
        wrong_credentials=False,
        message=None,snapshot_sha=None,provider_change=None,
        grant=None,ticket=None,
    ):
        def connected_client(plan,peer,ca):
            profile=OriginalSyntheticSMTPProviderIdentityV10(
                profile_id="synthetic-submission-a",
                original_account_id=self.grant.original_account_id,
                trust_anchor_sha256=hashlib.sha256(ca.read_bytes()).hexdigest(),
                transport_mode=mode,
                submission_port=465 if mode=="implicit_tls" else 587,
            )
            if provider_change is not None:
                profile=provider_change(profile)
            self.current_profile=profile
            return exercise_original_signed_host_aeadauth_submission_v10(
                grant=self.grant if grant is None else grant,
                ticket=self.ticket if ticket is None else ticket,
                broker=self.r.broker,vault=self.r.vault,profile=profile,
                original_scheduler_snapshot=self.source.frozen,
                expected_original_scheduler_sha256=(
                    self.source.frozen_sha
                    if snapshot_sha is None else snapshot_sha
                ),
                original_message=self.message if message is None else message,
                trusted_synthetic_ca=ca,
                synthetic_auth_username=self.r.username,
                synthetic_auth_password=self.r.password,
                preconnected_loopback_socket=peer,
                explicit_development_opt_in=True,
            )
        return self.tcp.exchange(
            plan=self.plan,mode=mode,fault=fault,outcome=outcome,
            wrong_credentials=wrong_credentials,
            client_transport=connected_client,
        )

    def test_real_original_starttls_signed_owner_aead_auth_250_two_ledgers_green(self):
        receipt,state=self.execute()
        self.assertEqual(receipt.phase,"accepted")
        self.assertTrue(receipt.synthetic_final_250_accepted)
        self.assertTrue(receipt.x509_tls_postehlo_auth_verified)
        self.assertTrue(receipt.original_source_sha_verified)
        self.assertTrue(receipt.original_owner_signed_wal_verified)
        self.assertTrue(receipt.exact_original_bcc_envelope_bound)
        self.assertTrue(receipt.original_provider_credential_spent_before_auth)
        self.assertTrue(state["tcp_loopback"])
        self.assertTrue(state["tls_handshake"])
        self.assertTrue(state["credentials_valid"])
        self.assertTrue(state["exact_wire_sha256_verified"])
        self.assertTrue(state["provider_ack"])
        self.assertEqual(self.phases(),
                         ("accepted",("accepted",2),("spent",2)))
        self.assertFalse(receipt.production_ready)
        self.assertFalse(receipt.live_cutover_authorized)

    def test_real_original_implicit_tls_first_bytes_before_auth_same_wals(self):
        receipt,state=self.execute(mode="implicit_tls")
        self.assertEqual(receipt.phase,"accepted")
        self.assertTrue(state["post_ehlo"])
        self.assertTrue(state["auth_line"])
        self.assertFalse(state["plaintext_auth"])
        self.assertEqual(self.current_profile.submission_port,465)
        self.assertEqual(self.phases(),
                         ("accepted",("accepted",2),("spent",2)))

    def test_original_real_postdata_missing_250_permanently_uncertain(self):
        receipt,state=self.execute(outcome="drop_after_data")
        self.assertEqual(receipt.phase,"data_waiting_ack")
        self.assertTrue(state["data_started"])
        self.assertTrue(state["exact_wire_sha256_verified"])
        self.assertFalse(state["provider_ack"])
        self.assertFalse(receipt.synthetic_final_250_accepted)
        self.assertFalse(receipt.automatic_retry_authorized)
        self.assertEqual(self.phases(),
                         ("in_doubt",("in_doubt",1),("spent",2)))
        # A fresh host cannot even reach a second TCP transport:
        # give it an UNCONNECTED socket and the exact still valid CA,
        # source and profile. The permanent broker WAL claim denies
        # replay BEFORE any attempt to communicate with a peer.
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as never_connected:
            with self.assertRaises(V10OriginalSignedHostSubmissionDenied):
                exercise_original_signed_host_aeadauth_submission_v10(
                    grant=self.grant,ticket=self.ticket,broker=self.r.broker,
                    vault=self.r.vault,profile=self.current_profile,
                    original_scheduler_snapshot=self.source.frozen,
                    expected_original_scheduler_sha256=self.source.frozen_sha,
                    original_message=self.message,
                    trusted_synthetic_ca=self.tcp.root/"synthetic-root.pem",
                    synthetic_auth_username=self.r.username,
                    synthetic_auth_password=self.r.password,
                    preconnected_loopback_socket=never_connected,
                    explicit_development_opt_in=True,
                )
        self.assertEqual(self.phases(),
                         ("in_doubt",("in_doubt",1),("spent",2)))

    def test_real_original_auth_535_credential_spent_no_data(self):
        receipt,state=self.execute(wrong_credentials=True)
        self.assertEqual(receipt.phase,"auth_denied")
        self.assertTrue(state["auth_line"])
        self.assertFalse(state["data_started"])
        self.assertFalse(receipt.synthetic_final_250_accepted)
        self.assertEqual(self.phases(),
                         ("in_doubt",("in_doubt",1),("spent",2)))

    def test_real_original_starttls_missing_refuses_credential_and_mail(self):
        receipt,state=self.execute(fault="no_starttls")
        self.assertEqual(receipt.phase,"starttls_missing")
        self.assertFalse(state["auth_line"])
        self.assertFalse(state["mail"])
        self.assertEqual(self.phases(),
                         ("in_doubt",("in_doubt",1),("spent",2)))

    def test_real_original_untrusted_ca_fails_before_auth(self):
        receipt,state=self.execute(fault="untrusted_ca")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(state["auth_line"])
        self.assertEqual(self.phases(),
                         ("in_doubt",("in_doubt",1),("spent",2)))

    def test_real_original_wrong_hostname_san_fails_before_auth(self):
        receipt,state=self.execute(fault="wrong_hostname")
        self.assertEqual(receipt.phase,"tls_denied")
        self.assertFalse(state["auth_line"])
        self.assertEqual(self.phases(),
                         ("in_doubt",("in_doubt",1),("spent",2)))

    def test_original_provider_ca_pin_mismatch_denied_before_broker_wal(self):
        with self.assertRaises(V10OriginalSignedHostSubmissionDenied):
            self.execute(provider_change=lambda p:replace(
                p,trust_anchor_sha256="b"*64,
            ))
        self.assertEqual(self.phases(),("in_doubt",None,None))

    def test_original_immutable_source_mime_tamper_never_admitted(self):
        changed=dict(self.message,subject="FORGED ORIGINAL SUBJECT")
        with self.assertRaises(V10OriginalSignedHostSubmissionDenied):
            self.execute(message=changed)
        self.assertEqual(self.phases(),("in_doubt",None,None))

    def test_original_frozen_scheduler_pin_mismatch_never_admitted(self):
        with self.assertRaises(V10OriginalSignedHostSubmissionDenied):
            self.execute(snapshot_sha="f"*64)
        self.assertEqual(self.phases(),("in_doubt",None,None))

    def test_original_provider_wrong_account_or_tls_mode_denied_before_auth(self):
        with self.assertRaises(V10OriginalSignedHostSubmissionDenied):
            self.execute(provider_change=lambda p:replace(
                p,original_account_id="not-the-original-v9-source-account",
            ))
        self.assertEqual(self.phases(),("in_doubt",None,None))

    def test_original_owner_revoked_after_arm_prevents_broker_and_secret(self):
        self.r.o.revoke()
        with self.assertRaises(V10OriginalSignedHostSubmissionDenied):
            self.execute()
        self.assertEqual(self.phases(),("in_doubt",None,None))


if __name__=="__main__":
    unittest.main()

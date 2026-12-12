"""20 source-backed actual RFC3464 original signed SMTP DSN observation cases.

No external SMTP/IMAP/network or user mail. HOST-attested synthetic reports
append only signed privacy-preserving evidence; NEVER resolve in_doubt or
trigger an original scheduled email send. Same authentic original owner,
double SQLite FULL/HMAC WAL, one-use spent credential from #357/#359.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import os
import secrets
import sqlite3
import unittest
from unittest import mock

from postmaster.core_v10_smtp_dsn_observation import (
    OriginalSignedSMTPDSNObservationLedgerV10,
    OriginalSyntheticDSNHostAttestationV10,
    V10OriginalDSNObservationDenied,
)
from postmaster.core_v10_smtp_wire_admission import (
    plan_original_synthetic_smtp_wire,
)
from test_v10_core_smtp_provider_secret_vault import (
    RealOriginalSMTPProviderSecretVaultTests,
)

_CAPS=frozenset({"SMTPUTF8","8BITMIME"})


def synthetic_dsn_report(records,*,content_type="message/delivery-status",
                         extra_field="",report_type="delivery-status"):
    """Build only local RFC3464 MIME wire, never fetch a provider email."""
    blocks=[
        "Reporting-MTA: dns; postmaster-offline.invalid",
        *(
            "Final-Recipient: rfc822; "+addr+"\r\n"
            "Action: "+action+"\r\n"
            "Status: "+status
            +(("\r\n"+extra_field) if extra_field else "")
            for addr,action,status in records
        ),
    ]
    text=(
        "From: MAILER-DAEMON@postmaster-offline.invalid\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/report; report-type="+report_type
        +"; boundary=\"pm-v10-dsn-test\"\r\n\r\n"
        "--pm-v10-dsn-test\r\n"
        "Content-Type: text/plain; charset=us-ascii\r\n\r\n"
        "Synthetic delivery notification; no links or addresses.\r\n"
        "--pm-v10-dsn-test\r\n"
        "Content-Type: "+content_type+"\r\n\r\n"
        +"\r\n\r\n".join(blocks)+"\r\n\r\n"
        "--pm-v10-dsn-test--\r\n"
    )
    return text.encode("ascii")


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original RS256/WAL DSN host attestation requires nonroot")
class RealOriginalSignedSMTPDSNObservationTests(unittest.TestCase):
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
        self.r.arm()
        self.r.seal()
        self.r.consume()
        self.assertEqual(self.r.raw()["status"],"spent")
        self.grant=self.r.o.grant
        self.original=self.r.o.source
        self.plan=plan_original_synthetic_smtp_wire(
            sender_address=self.grant.original_sender_address,
            message=self.original.payload["message"],
            simulated_ehlo_extensions=_CAPS,
            explicit_development_opt_in=True,
        )
        self.recipient=self.plan._recipients[0]
        self.mailbox_key=secrets.token_bytes(32)
        self.row_key=secrets.token_bytes(32)
        self.ledger=self.make()
        self.params=dict(
            grant=self.grant,profile=self.r.profile,
            frozen_original_scheduler=self.original.frozen,
            expected_original_scheduler_sha256=self.original.frozen_sha,
            original_message=self.original.payload["message"],
        )

    def make(self,*,mailbox_key=None,row_key=None):
        return OriginalSignedSMTPDSNObservationLedgerV10(
            broker=self.r.broker,vault=self.r.vault,
            host_mailbox_attestation_key=(
                mailbox_key if mailbox_key is not None else self.mailbox_key
            ),
            host_row_hmac_key=(
                row_key if row_key is not None else self.row_key
            ),
            explicit_development_opt_in=True,
        )

    def report(self,action="failed",status="5.1.1",*,recipient=None):
        return synthetic_dsn_report([
            (self.recipient if recipient is None else recipient,action,status)
        ])

    def attestation(self,raw):
        op,source,provider,_,_,_=self.ledger._authenticated_binding(
            **self.params,
        )
        return self.ledger._host_only_attest_synthetic_mailbox_report(
            operation_hash=op,source_hash=source,provider_hash=provider,
            raw_report=raw,
        )

    def submit(self,raw,*,attestation=None,ledger=None,**changes):
        target=ledger or self.ledger
        params=dict(self.params)
        params.update(changes)
        return target.observe_host_attested_original_dsn(
            **params,raw_dsn_mime=raw,
            attestation=self.attestation(raw) if attestation is None
            else attestation,
        )

    def accepted_fake_only(self):
        self.r.broker.confirm_simulated_provider_accepted(
            grant=self.grant,ticket=self.r.ticket,
            explicit_trusted_fake_provider_acceptance=True,
        )
        self.original.journal.confirm_server_accepted(
            ticket=self.r.ticket,
            generation_sha256=self.grant.original_generation_sha256,
        )
        self.assertEqual(self.original.receipt().state,"accepted")

    def count(self):
        return self.ledger.audit_host_only_original_dsn_counts(
            **self.params,
        )

    def test_accepted_original_failed_report_never_revokes_smtp250_or_retries(self):
        self.accepted_fake_only()
        result=self.submit(self.report())
        self.assertEqual(result.reported_failed,1)
        self.assertEqual(result.recipient_observations,1)
        self.assertEqual(result.smtp_core_handoff_state_unchanged,"accepted")
        self.assertEqual(result.smtp_broker_handoff_state_unchanged,"accepted")
        self.assertFalse(result.automatic_retry_authorized)
        self.assertFalse(result.production_ready)
        self.assertEqual(self.original.receipt().state,"accepted")
        self.assertEqual(self.r.broker.audit_original_without_ticket_for_host(
            grant=self.grant,
        ),"accepted")

    def test_delivered_dsn_is_only_observation_not_proof_user_read(self):
        self.accepted_fake_only()
        result=self.submit(self.report("delivered","2.0.0"))
        self.assertEqual(result.reported_delivered_or_relayed,1)
        self.assertEqual(result.observation_state,"host_attested_dsn_recorded")
        self.assertEqual(self.count().reported_delivered_or_relayed,1)
        self.assertEqual(self.original.receipt().state,"accepted")

    def test_relayed_status_is_not_read_or_download_tracking(self):
        result=self.submit(self.report("relayed","2.0.0"))
        self.assertEqual(result.reported_delivered_or_relayed,1)
        self.assertEqual(result.smtp_core_handoff_state_unchanged,"in_doubt")
        self.assertFalse(result.automatic_retry_authorized)

    def test_delayed_report_never_resolves_ambiguous_smtp_in_doubt(self):
        result=self.submit(self.report("delayed","4.4.0"))
        self.assertEqual(result.reported_delayed,1)
        self.assertEqual(self.original.receipt().state,"in_doubt")
        self.assertEqual(self.r.broker.audit_original_without_ticket_for_host(
            grant=self.grant,
        ),"in_doubt")

    def test_repeated_same_report_is_denied_not_double_counted(self):
        raw=self.report()
        self.submit(raw)
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(raw)
        self.assertEqual(self.count().recipient_observations,1)
        self.assertEqual(self.original.receipt().state,"in_doubt")

    def test_tampered_raw_dsn_after_host_mac_is_rejected(self):
        signed=self.attestation(self.report())
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(self.report("failed","5.4.4"),attestation=signed)
        self.assertEqual(self.count().recipient_observations,0)

    def test_missing_host_attestation_never_uses_untrusted_mail_body(self):
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(self.report(),attestation="forged")
        self.assertEqual(self.count().recipient_observations,0)

    def test_forged_host_attestation_mac_never_writes_ledger(self):
        original=self.attestation(self.report())
        bad=replace(original,one_way_host_attestation_hmac="f"*64)
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(self.report(),attestation=bad)
        self.assertEqual(self.count().recipient_observations,0)

    def test_report_for_unapproved_original_recipient_is_denied(self):
        raw=self.report(recipient="unauthorized@external.invalid")
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(raw)
        self.assertEqual(self.count().recipient_observations,0)

    def test_action_and_enhanced_status_class_mismatch_is_denied(self):
        for action,status in (
            ("delivered","5.1.1"),("failed","2.0.0"),
            ("delayed","5.4.0"),("unknown","5.1.1"),
        ):
            with self.subTest(action=action,status=status):
                with self.assertRaises(V10OriginalDSNObservationDenied):
                    self.submit(self.report(action,status))
        self.assertEqual(self.count().recipient_observations,0)

    def test_wrong_report_mime_type_or_mdn_is_refused(self):
        for raw in (
            synthetic_dsn_report(
                [(self.recipient,"failed","5.1.1")],
                content_type="message/disposition-notification",
            ),
            synthetic_dsn_report(
                [(self.recipient,"failed","5.1.1")],
                report_type="disposition-notification",
            ),
        ):
            with self.assertRaises(V10OriginalDSNObservationDenied):
                self.submit(raw)
        self.assertEqual(self.count().recipient_observations,0)

    def test_duplicate_final_recipient_field_in_one_block_denied(self):
        raw=synthetic_dsn_report(
            [(self.recipient,"failed","5.1.1")],
            extra_field="Final-Recipient: rfc822; "+self.recipient,
        )
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(raw)

    def test_duplicate_original_recipient_in_one_report_denied(self):
        raw=synthetic_dsn_report([
            (self.recipient,"failed","5.1.1"),
            (self.recipient,"delayed","4.4.0"),
        ])
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.submit(raw)

    def test_invalid_frozen_source_and_signed_grant_cannot_append_dsn(self):
        raw=self.report()
        for opts in (
            dict(expected_original_scheduler_sha256="f"*64),
            dict(grant=replace(
                self.grant,original_replay_sha256="f"*64,
            )),
            dict(original_message=dict(
                self.original.payload["message"],subject="spoof",
            )),
        ):
            with self.subTest(params=tuple(opts)):
                with self.assertRaises(V10OriginalDSNObservationDenied):
                    self.submit(raw,**opts)
        self.assertEqual(self.count().recipient_observations,0)

    def test_wrong_synthetic_provider_audience_cannot_claim_dsn(self):
        raw=self.report()
        for other in (
            replace(self.r.profile,profile_id="untrusted-profile"),
            replace(self.r.profile,original_account_id="other-account"),
            replace(self.r.profile,trust_anchor_sha256="c"*64),
        ):
            with self.assertRaises(V10OriginalDSNObservationDenied):
                self.submit(raw,profile=other)
        self.assertEqual(self.count().recipient_observations,0)

    def test_row_hmac_tamper_prevents_false_delivery_audit(self):
        self.submit(self.report("delivered","2.0.0"))
        with sqlite3.connect(self.original.journal.path) as db:
            db.execute(
                "UPDATE v10_original_smtp_dsn_reports SET reported_positive=99"
            )
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.count()
        self.assertEqual(self.original.receipt().state,"in_doubt")

    def test_private_recipient_row_mac_tamper_is_detected(self):
        self.submit(self.report())
        with sqlite3.connect(self.original.journal.path) as db:
            db.execute(
                "UPDATE v10_original_smtp_dsn_recipients SET action='delivered'"
            )
        with self.assertRaises(V10OriginalDSNObservationDenied):
            self.count()

    def test_no_plain_recipient_bcc_subject_message_or_url_persisted(self):
        raw=self.report()
        self.submit(raw)
        with sqlite3.connect(self.original.journal.path) as db:
            text=" ".join(
                str(x) for row in db.execute(
                    "SELECT * FROM v10_original_smtp_dsn_reports"
                ).fetchall() for x in row
            )+" ".join(
                str(x) for row in db.execute(
                    "SELECT * FROM v10_original_smtp_dsn_recipients"
                ).fetchall() for x in row
            )
        self.assertNotIn(self.recipient,text)
        self.assertNotIn(self.grant.original_sender_address,text)
        self.assertNotIn(self.r.password,text)
        self.assertNotIn("Synthetic delivery notification",text)
        self.assertNotIn("http",text.lower())
        result=self.count()
        self.assertNotIn(self.recipient,repr(result))

    def test_distinct_delayed_then_failed_reports_append_without_requeue(self):
        self.submit(self.report("delayed","4.4.0"))
        self.submit(self.report("failed","5.1.1"))
        counts=self.count()
        self.assertEqual(counts.recipient_observations,2)
        self.assertEqual(counts.reported_delayed,1)
        self.assertEqual(counts.reported_failed,1)
        self.assertEqual(counts.smtp_core_handoff_state_unchanged,"in_doubt")
        self.assertFalse(counts.automatic_retry_authorized)
        self.assertEqual(self.original.receipt().state,"in_doubt")

    def test_no_dns_external_mail_or_unspent_credential_event(self):
        with (
            mock.patch("socket.getaddrinfo",side_effect=AssertionError(
                "DNS forbidden"
            )),
            mock.patch("socket.create_connection",side_effect=AssertionError(
                "external IMAP/SMTP forbidden"
            )),
        ):
            self.submit(self.report())
            audited=self.count()
        self.assertEqual(audited.real_smtp_imap_transport_calls,0)
        self.assertFalse(audited.production_ready)
        self.assertFalse(audited.live_cutover_authorized)


if __name__=="__main__":
    unittest.main()

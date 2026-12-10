"""ACTUAL original v9 frozen nine-service + RS256 owner signed SMTP broker WAL.

All tests run without mail credentials/network and nonroot against the true
first-party original ScheduledEmailService/SchedulerEngine source fixtures.
The broker's one-use claim is a SECOND irreversible BEGIN IMMEDIATE in the
SAME SMTP/owner consent SQLite WAL, before any provider (even fake) call.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
import sqlite3
import threading
from types import SimpleNamespace
import unittest

from postmaster.core_v10_mail_egress_broker import (
    OriginalMailBrokerDispatchAdmissionV10,
    OriginalMailBrokerIPCProviderV10,
    V10OriginalMailBrokerDenied,
    dispatch_original_source_pinned_offline_request,
)
from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,SMTPHandoffTicketV10,
)
from postmaster.core_v10_authenticated_mail_consent import (
    V10OwnerMailConsentDenied,
)
from test_v10_authenticated_original_smtp_owner_consent import (
    RealRS256OwnerOriginalSMTPWALTests,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original RS256 owner + signed broker WAL requires nonroot")
class RealSourcePinnedMailBrokerHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealRS256OwnerOriginalSMTPWALTests.setUpClass()

    def setUp(self):
        original=RealRS256OwnerOriginalSMTPWALTests(
            "test_real_signed_access_rs256_owner_grant_then_actual_old_process_once"
        )
        original.setUp()
        self.o=original
        self.addCleanup(original.doCleanups)
        self.make(initial=True)

    def make(self,*,initial=False,key=None):
        return OriginalMailBrokerDispatchAdmissionV10(
            journal=DurableSMTPHandoffJournalV10(self.o.source.root),
            host_hmac_key=key or self.o.registry._key,
            expected_original_manifest_sha256=self.o.grant.original_manifest_sha256,
            explicit_development_opt_in=True,
            initialize_from_verified_owner_mode=initial,
        )

    def arm(self):
        self.o.approve()
        return self.o.registry.arm_from_active_original_owner_consent(
            grant=self.o.grant,
        )

    def test_broker_cannot_begin_without_actual_signed_owner_jwt_consent(self):
        forged=SMTPHandoffTicketV10("a"*64,"b"*64)
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().begin_original_provider_dispatch(
                grant=self.o.grant,ticket=forged,
            )
        self.assertEqual(self.o.source.receipt().state,"held")

    def test_real_signed_owner_then_core_wal_then_broker_wal_commits_before_provider(self):
        token=self.arm()
        self.assertEqual(self.o.source.receipt().state,"in_doubt")
        receipt=self.make().begin_original_provider_dispatch(
            grant=self.o.grant,ticket=token,
        )
        self.assertEqual(receipt.phase,"in_doubt")
        self.assertEqual(receipt.revision,1)
        self.assertFalse(receipt.automatic_retry_authorized)
        reopened=self.make()
        self.assertEqual(reopened.audit_dispatch(
            grant=self.o.grant,ticket=token,
        ).phase,"in_doubt")
        with self.assertRaises(V10OriginalMailBrokerDenied):
            reopened.begin_original_provider_dispatch(
                grant=self.o.grant,ticket=token,
            )

    def test_real_fake_provider_explicit_acceptance_marks_broker_and_original_wal(self):
        token=self.arm()
        self.make().begin_original_provider_dispatch(
            grant=self.o.grant,ticket=token,
        )
        ack=self.make().confirm_simulated_provider_accepted(
            grant=self.o.grant,ticket=token,
            explicit_trusted_fake_provider_acceptance=True,
        )
        self.assertEqual(ack.phase,"accepted")
        original=self.o.source.journal.confirm_server_accepted(
            ticket=token,generation_sha256=self.o.source.generation,
        )
        self.assertEqual(original.state,"accepted")
        self.assertEqual(self.make().audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ),"accepted")
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().begin_original_provider_dispatch(
                grant=self.o.grant,ticket=token,
            )

    def test_ambiguous_second_broker_claim_remains_in_doubt_across_real_host_reopen(self):
        token=self.arm()
        self.make().begin_original_provider_dispatch(
            grant=self.o.grant,ticket=token,
        )
        rebooted=self.make()
        self.assertEqual(rebooted.audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ),"in_doubt")
        self.assertEqual(self.o.source.receipt().state,"in_doubt")
        with self.assertRaises(V10OriginalMailBrokerDenied):
            rebooted.begin_original_provider_dispatch(
                grant=self.o.grant,ticket=token,
            )

    def test_broker_refuses_fake_duplicate_or_unknown_ephemeral_ticket(self):
        token=self.arm()
        invalid=SMTPHandoffTicketV10(token.operation_fingerprint,"a"*64)
        for t in (invalid,SMTPHandoffTicketV10("b"*64,token.claim_token)):
            with self.subTest(op=t.operation_fingerprint):
                with self.assertRaises(V10OriginalMailBrokerDenied):
                    self.make().begin_original_provider_dispatch(
                        grant=self.o.grant,ticket=t,
                    )
        self.assertIsNone(self.make().audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ))

    def test_original_owner_revocation_after_core_handoff_prevents_broker_transport(self):
        token=self.arm()
        self.o.revoke()
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().begin_original_provider_dispatch(
                grant=self.o.grant,ticket=token,
            )
        self.assertIsNone(self.make().audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ))
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_broker_owner_revocation_races_real_begin_immediate_and_never_double_claims(self):
        token=self.arm()
        barrier=threading.Barrier(3)
        results=[]
        lock=threading.Lock()
        def broker():
            barrier.wait(timeout=10)
            try:
                self.make().begin_original_provider_dispatch(
                    grant=self.o.grant,ticket=token,
                )
                result="broker"
            except V10OriginalMailBrokerDenied:
                result="blocked"
            with lock:
                results.append(result)
        def revoke():
            barrier.wait(timeout=10)
            try:
                self.o.revoke()
                result="revoked"
            except V10OwnerMailConsentDenied:
                result="revocation_denied"
            with lock:
                results.append(result)
        a=threading.Thread(target=broker,daemon=True)
        b=threading.Thread(target=revoke,daemon=True)
        a.start();b.start();barrier.wait(timeout=10)
        a.join(timeout=15);b.join(timeout=15)
        self.assertFalse(a.is_alive() or b.is_alive())
        self.assertEqual(len(results),2)
        self.assertEqual(results.count("broker"),int(
            self.make().audit_original_without_ticket_for_host(
                grant=self.o.grant,
            ) is not None
        ))
        self.assertLessEqual(results.count("broker"),1)

    def test_concurrent_brokers_claim_same_real_original_wal_at_most_once(self):
        token=self.arm()
        barrier=threading.Barrier(3)
        results=[]
        lock=threading.Lock()
        def attempt():
            barrier.wait(timeout=10)
            try:
                self.make().begin_original_provider_dispatch(
                    grant=self.o.grant,ticket=token,
                )
                status=True
            except V10OriginalMailBrokerDenied:
                status=False
            with lock:
                results.append(status)
        a=threading.Thread(target=attempt,daemon=True)
        b=threading.Thread(target=attempt,daemon=True)
        a.start();b.start();barrier.wait(timeout=10)
        a.join(timeout=15);b.join(timeout=15)
        self.assertEqual(sorted(results),[False,True])

    def test_other_original_source_generation_or_owner_cannot_dispatch(self):
        token=self.arm()
        bad=(
            replace(self.o.grant,original_generation_sha256="f"*64),
            replace(self.o.grant,original_owner_id="different-owner"),
            replace(self.o.grant,original_message_sha256="f"*64),
            replace(self.o.grant,original_replay_sha256="f"*64),
            replace(self.o.grant,original_approved_payload_sha256="f"*64),
        )
        for grant in bad:
            with self.subTest(field=grant.original_owner_id):
                with self.assertRaises((V10OriginalMailBrokerDenied,V10OwnerMailConsentDenied)):
                    self.make().begin_original_provider_dispatch(
                        grant=grant,ticket=token,
                    )
        self.assertIsNone(self.make().audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ))

    def test_host_key_rotation_without_record_migration_denies_original_broker(self):
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make(key=b"wrong-host-broker-key-with-adequate-entropy-00000")

    def test_durable_broker_hmac_tamper_fails_closed_even_after_reopen(self):
        token=self.arm()
        self.make().begin_original_provider_dispatch(
            grant=self.o.grant,ticket=token,
        )
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.execute(
                "UPDATE v10_mail_broker_dispatches SET revision=2 "
                "WHERE status='in_doubt'",
            )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().audit_original_without_ticket_for_host(
                grant=self.o.grant,
            )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().begin_original_provider_dispatch(
                grant=self.o.grant,ticket=token,
            )

    def test_corrupted_original_owner_hmac_denies_even_committed_broker_ticket(self):
        token=self.arm()
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.execute(
                "UPDATE v10_mail_owner_consents SET principal_hash=?",
                ("a"*64,),
            )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().begin_original_provider_dispatch(
                grant=self.o.grant,ticket=token,
            )

    def test_missing_broker_mode_cannot_open_from_existing_journal(self):
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.execute("DELETE FROM v10_mail_broker_mode")
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make()

    def test_fake_provider_confirmation_without_prior_claim_denied(self):
        token=self.arm()
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().confirm_simulated_provider_accepted(
                grant=self.o.grant,ticket=token,
                explicit_trusted_fake_provider_acceptance=True,
            )

    def test_broker_fake_provider_unknown_result_never_claims_server_accepted(self):
        token=self.arm()
        self.make().begin_original_provider_dispatch(
            grant=self.o.grant,ticket=token,
        )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.make().confirm_simulated_provider_accepted(
                grant=self.o.grant,ticket=token,
                explicit_trusted_fake_provider_acceptance=False,
            )
        self.assertEqual(self.make().audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ),"in_doubt")

    def test_ipc_provider_requires_real_guarded_client_and_does_not_send_raw_email(self):
        dummy=SimpleNamespace(
            stdin=object(),stdout=object(),poll=lambda:None,
        )
        provider=OriginalMailBrokerIPCProviderV10(
            policy_client=self.o.source.client,
            broker_process=dummy,
            original_scheduler=self.o.source.frozen,
            expected_original_scheduler_sha256=self.o.source.frozen_sha,
            host_hmac_key=self.o.registry._key,
            explicit_development_opt_in=True,
        )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            provider.send_email(subject="unapproved",to=["victim@example.test"])
        with self.assertRaises(V10OriginalMailBrokerDenied):
            provider.send_original_handoff(
                grant=self.o.grant,
                ticket=SMTPHandoffTicketV10("a"*64,"b"*64),
                message={"to":["victim@example.test"]},
                idempotency_key="scheduled-"+self.o.grant.original_job_id,
            )
        self.assertEqual(self.o.source.receipt().state,"held")

    def test_host_private_ipc_request_cannot_choose_arbitrary_real_provider(self):
        bad={
            "original_job_id":self.o.source.job,
            "original_scheduler":str(self.o.source.frozen),
            "expected_original_scheduler_sha256":self.o.source.frozen_sha,
            "original_manifest_sha256":self.o.grant.original_manifest_sha256,
            "original_replay_sha256":self.o.grant.original_replay_sha256,
            "original_generation_sha256":self.o.grant.original_generation_sha256,
            "idempotency_key":"scheduled-"+self.o.source.job,
            "message":self.o.source.payload["message"],
            "ticket_op":"a"*64,"ticket_nonce":"b"*64,
            "host_hmac_key_hex":self.o.registry._key.hex(),
            "journal_root":str(self.o.source.root),
            "fake_provider_mode":"real-smtp-host-from-plugin",
        }
        with self.assertRaises(V10OriginalMailBrokerDenied):
            dispatch_original_source_pinned_offline_request(
                bad,real_kernel_fenced=True,
                explicitly_fake_provider_accepts=True,
            )
        self.assertEqual(self.o.source.receipt().state,"held")

    def test_real_approved_payload_and_recipient_not_exposed_in_broker_receipts(self):
        token=self.arm()
        receipt=self.make().begin_original_provider_dispatch(
            grant=self.o.grant,ticket=token,
        )
        self.assertFalse(receipt.live_cutover_authorized)
        self.assertFalse(receipt.production_ready)
        rendered=str(receipt)
        self.assertNotIn(self.o.grant.original_owner_id,rendered)
        self.assertNotIn(self.o.grant.original_sender_address,rendered)
        self.assertNotIn(self.o.source.job,rendered)
        with sqlite3.connect(self.o.source.journal.path) as db:
            rows=db.execute(
                "SELECT op_hash,source_grant_hash,claim_token_hash,status,row_hmac "
                "FROM v10_mail_broker_dispatches",
            ).fetchall()
        self.assertEqual(len(rows),1)
        self.assertNotIn(self.o.grant.original_sender_address,str(rows))
        self.assertNotIn(self.o.source.job,str(rows))


if __name__=="__main__":
    unittest.main()

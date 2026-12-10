"""Independent parent Core WAL-ACK proof after synthetic kernel broker IPC.

Seven real original signed RSA owner + immutable v9 frozen scheduler
scenarios. No network, child provider, machine, secrets or production SMTP.
Fake parent stdout alone cannot complete scheduled mail; the Core parent
must reauthenticate its OWN persisted, source-bound HMAC accepted revision 2.
"""
from __future__ import annotations

import hashlib
from io import BytesIO
import json
import os
import sqlite3
from types import SimpleNamespace
import unittest

from postmaster.core_v10_mail_egress_broker import (
    OriginalMailBrokerDispatchAdmissionV10,
    OriginalMailBrokerIPCProviderV10,
    V10OriginalMailBrokerDenied,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from test_v10_authenticated_original_smtp_owner_consent import (
    RealRS256OwnerOriginalSMTPWALTests,
)


@unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid()==0,
                 "actual first-party signed original broker WAL requires nonroot")
class RealOriginalMailBrokerParentAckTests(unittest.TestCase):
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
        self.o.approve()
        self.ticket=self.o.registry.arm_from_active_original_owner_consent(
            grant=self.o.grant,
        )
        self.ledger=OriginalMailBrokerDispatchAdmissionV10(
            journal=DurableSMTPHandoffJournalV10(self.o.source.root),
            host_hmac_key=self.o.registry._key,
            expected_original_manifest_sha256=self.o.grant.original_manifest_sha256,
            explicit_development_opt_in=True,
            initialize_from_verified_owner_mode=True,
        )
        self.assertEqual(self.o.source.receipt().state, "in_doubt")

    def provider(self, response=None, *, key=None, root=None):
        if response is None:
            response = {
                "ok":True,"sent":True,
                "simulated_provider":"CI-only-no-network",
            }
        if isinstance(response,dict):
            response=(json.dumps(response,sort_keys=True)+"\n").encode()
        read_fd,write_fd=os.pipe()
        try:
            os.write(write_fd,response)
        finally:
            os.close(write_fd)
        stdout=os.fdopen(read_fd,"rb",buffering=0)
        self.addCleanup(stdout.close)
        proc=SimpleNamespace(
            stdin=BytesIO(),stdout=stdout,poll=lambda:None,
        )
        provider=OriginalMailBrokerIPCProviderV10(
            policy_client=self.o.source.client,
            broker_process=proc,
            original_scheduler=self.o.source.frozen,
            expected_original_scheduler_sha256=hashlib.sha256(
                self.o.source.frozen.read_bytes()
            ).hexdigest(),
            host_hmac_key=key or self.o.registry._key,
            explicit_development_opt_in=True,
        )
        provider.bind_original_journal_root_once(
            self.o.source.root if root is None else root
        )
        return provider

    def send(self,provider=None):
        p=provider if provider is not None else self.provider()
        return p.send_original_handoff(
            grant=self.o.grant,ticket=self.ticket,
            message=self.o.source.payload["message"],
            idempotency_key="scheduled-"+self.o.source.job,
        )

    def accepted(self):
        self.ledger.begin_original_provider_dispatch(
            grant=self.o.grant,ticket=self.ticket,
        )
        self.ledger.confirm_simulated_provider_accepted(
            grant=self.o.grant,ticket=self.ticket,
            explicit_trusted_fake_provider_acceptance=True,
        )

    def test_forged_affirmative_stdout_without_any_second_wal_cannot_complete(self):
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.send()
        self.assertIsNone(self.ledger.audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ))
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_forged_affirmative_stdout_with_ambiguous_second_wal_cannot_complete(self):
        self.ledger.begin_original_provider_dispatch(
            grant=self.o.grant,ticket=self.ticket,
        )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.send()
        self.assertEqual(self.ledger.audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ),"in_doubt")

    def test_only_real_independently_reopened_hmac_accepted_revision_two_allows_ack(self):
        self.accepted()
        result=self.send()
        self.assertEqual(result["provider_reference"],"CI-only-no-network")
        self.assertTrue(result["sent"] and result["ok"])
        self.assertEqual(self.ledger.audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ),"accepted")
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_wrong_fake_child_report_is_denied_even_if_wal_accepted(self):
        self.accepted()
        for value in (b"{}",b"{}\n",b'{"ok":true,"sent":true,"simulated_provider":"real"}\n'):
            with self.subTest(value=value):
                with self.assertRaises(V10OriginalMailBrokerDenied):
                    self.send(self.provider(value))
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_accepted_wal_hmac_tamper_after_child_response_denies_parent(self):
        self.accepted()
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.execute(
                "UPDATE v10_mail_broker_dispatches SET row_hmac=?",
                ("a"*64,),
            )
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.send()
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_parent_with_wrong_host_signing_key_does_not_trust_child_stdout(self):
        self.accepted()
        with self.assertRaises(V10OriginalMailBrokerDenied):
            self.send(self.provider(
                key=b"wrong-host-key-kept-away-from-broker-123456789",
            ))
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_revocation_after_real_durable_provider_acceptance_cannot_unsend(self):
        self.accepted()
        self.o.revoke()
        receipt=self.send()
        self.assertTrue(receipt["sent"])
        self.assertEqual(self.ledger.audit_original_without_ticket_for_host(
            grant=self.o.grant,
        ),"accepted")
        self.assertEqual(self.o.source.receipt().state,"in_doubt")


if __name__=="__main__":
    unittest.main()

"""Actual source-pinned original v9 nine-service fixture → v10 durable SMTP journal.

Uses original v9 ScheduledEmailService/SchedulerEngine/ReliabilityStore, full
external-v3-manifest original backup and staged upgrade parity; no send.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)
from v10_strict_nine_service_preflight import V10StrictNineServiceDenied
from test_v10_manifest_pinned_nine_service_preflight import (
    FullyPinnedOriginalNineServiceMailPreflightTests,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "source pinned v3 original nonroot filesystem required")
class OriginalV9NineServiceDurableSMTPHandoffTests(unittest.TestCase):
    def setUp(self):
        old=FullyPinnedOriginalNineServiceMailPreflightTests(
            "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.root=old.root/"v10-durable-journal-isolated"
        self.root.mkdir(mode=0o700)
        self.journal=DurableSMTPHandoffJournalV10(
            self.root,explicit_create=True,
        )
        with sqlite3.connect(old.data/"scheduler.db") as db:
            row=db.execute(
                "SELECT id,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' AND status='scheduled'"
            ).fetchone()
        self.assertIsNotNone(row)
        self.job,self.payload=row[0],json.loads(row[1])
        self.generation=hashlib.sha256(
            b"original-v10-isolated-nine-service-development-generation"
        ).hexdigest()

    def prepare_with_original_verified_source(self):
        report=self.old.verify()
        return self.journal.prepare(
            original_job_id=self.job,
            composer_idempotency_key=self.payload["idempotency_key"],
            source_manifest_sha256=self.old.pin,
            scheduled_replay_evidence_sha256=report[
                "original_smtp_replay_fence_evidence_sha256"
            ],
            approved_payload_sha256=hashlib.sha256(
                json.dumps(self.payload,sort_keys=True).encode("utf-8")
            ).hexdigest(),
            generation_sha256=self.generation,
        )

    def test_exact_original_nine_services_and_v3_backup_bind_durable_hold(self):
        report=self.old.verify()
        upgrade=self.old.upgrade(strict_nine_service=True)
        self.assertTrue(
            upgrade["requires_durable_original_smtp_journal_before_mail_egress"]
        )
        self.assertTrue(
            upgrade["requires_original_smtp_operator_reconciliation_on_v9_rollback"]
        )
        self.assertFalse(
            upgrade["durable_smtp_journal_bound_to_real_migrated_runtime"]
        )
        source_before=hashlib.sha256(
            (self.old.backup/"data"/"scheduler.db").read_bytes()
        ).hexdigest()
        row=self.prepare_with_original_verified_source()
        self.assertEqual(row.state,"held")
        self.assertEqual(row.source_manifest_sha256,self.old.pin)
        self.assertEqual(
            row.scheduled_replay_evidence_sha256,
            report["original_smtp_replay_fence_evidence_sha256"],
        )
        self.assertEqual(self.journal.audit_all(
            expected_source_manifest_sha256=self.old.pin,
        )["held"],1)
        self.assertEqual(
            hashlib.sha256((self.old.backup/"data"/"scheduler.db").read_bytes()).hexdigest(),
            source_before,
        )
        self.assertEqual(self.old.reliability.operation_sent(
            "original-committed-smtp-delivery","<original.smtp@example.test>"
        ),True)
        self.assertFalse(row.production_ready)

    def test_original_approved_pending_now_sent_rejected_before_journal_writes(self):
        self.old.reliability.record_attempt(
            operation_id="scheduled-original-duplicate",
            delivery_id=self.old.delivery_id,
            account_id=self.old.account_id,
            recipient=self.old.recipient,
            attempt_number=1,state="sent",
            message_id="<another-confirmed-original@example.test>",
            idempotency_key="scheduled-"+self.job,
        )
        self.old.repin("v10-durable-unsafe-original-already-sent")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.prepare_with_original_verified_source()
        self.assertEqual(self.journal.audit_all(
            expected_source_manifest_sha256=self.old.pin,
        )["operation_count"],0)

    def test_original_late_recipient_suppression_fences_new_smtp_handoff(self):
        self.old.reliability.suppress(
            self.payload["message"]["to"][0],
            reason="unsubscribe",source="original-user-late-unsubscribe",
        )
        self.old.repin("v10-durable-original-late-unsubscribe")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.prepare_with_original_verified_source()
        self.assertEqual(self.journal.audit_all(
            expected_source_manifest_sha256=self.old.pin,
        )["operation_count"],0)

    def test_original_job_stays_in_doubt_across_restart_and_original_mail_idle(self):
        self.prepare_with_original_verified_source()
        self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        restarted=DurableSMTPHandoffJournalV10(self.root)
        self.assertEqual(
            restarted.read_original(original_job_id=self.job).state,
            "in_doubt",
        )
        with self.assertRaises(V10SMTPHandoffDenied):
            restarted.arm_before_any_transport(
                original_job_id=self.job,generation_sha256=self.generation,
                explicit_owner_send_authorized=True,
            )
        self.assertFalse(restarted.audit_all(
            expected_source_manifest_sha256=self.old.pin
        )["auto_retry_allowed"])
        self.assertEqual(self.old.verify()["original_pending_smtp_replay_safe_jobs"],1)

    def test_same_original_job_cannot_switch_pinned_backup_or_new_generation(self):
        self.prepare_with_original_verified_source()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.prepare(
                original_job_id=self.job,
                composer_idempotency_key=self.payload["idempotency_key"],
                source_manifest_sha256="b"*64,
                scheduled_replay_evidence_sha256="c"*64,
                approved_payload_sha256="d"*64,
                generation_sha256="e"*64,
            )
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.audit_all(expected_source_manifest_sha256="b"*64)


if __name__=="__main__":
    unittest.main()

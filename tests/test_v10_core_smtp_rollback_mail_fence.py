"""Legacy v9 rollback must never silently resume mail after v10 SMTP WAL.

These use ACTUAL original nine-service v9 immutable V3 backups and the real
new durable SQLite journal, with no SMTP/IMAP/network or user data.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import unittest

from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)
from postmaster.core_v10_smtp_rollback_mail_fence import (
    audit_v10_legacy_mail_rollback_quarantine,V10LegacyMailRollbackDenied,
)
from test_v10_manifest_pinned_nine_service_preflight import (
    FullyPinnedOriginalNineServiceMailPreflightTests,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "original v9 source-pinned rollback requires nonroot")
class OriginalV9RollbackSMTPQuarantineTests(unittest.TestCase):
    def setUp(self):
        old=FullyPinnedOriginalNineServiceMailPreflightTests(
            "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.nine=old.verify()
        self.pin=old.pin
        self.replay=self.nine["original_smtp_replay_fence_evidence_sha256"]
        self.backup_scheduler=old.backup/"data"/"scheduler.db"
        self.original_scheduler_sha=hashlib.sha256(
            self.backup_scheduler.read_bytes()
        ).hexdigest()
        self.root=old.root/"isolated-original-v9-rollback-mail-journal"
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
        self.generation="4"*64
        self.journal.prepare(
            original_job_id=self.job,
            composer_idempotency_key=self.payload["idempotency_key"],
            source_manifest_sha256=self.pin,
            scheduled_replay_evidence_sha256=self.replay,
            approved_payload_sha256=hashlib.sha256(
                json.dumps(self.payload,sort_keys=True).encode()
            ).hexdigest(),
            generation_sha256=self.generation,
        )

    def evaluate(self,**changes):
        kwargs={
            "original_scheduler":self.backup_scheduler,
            "expected_original_scheduler_sha256":self.original_scheduler_sha,
            "independently_pinned_original_v3_manifest_sha256":self.pin,
            "independently_verified_original_replay_sha256":self.replay,
            "journal":self.journal,
        }
        kwargs.update(changes)
        return audit_v10_legacy_mail_rollback_quarantine(**kwargs)

    def test_original_pending_v9_and_unarmed_v10_already_refuse_auto_resume(self):
        report=self.evaluate()
        self.assertTrue(report.original_scheduler_snapshot_sha256_verified)
        self.assertFalse(report.full_original_v9_backup_verified_by_this_audit)
        preflight=self.old.upgrade(strict_nine_service=True)
        self.assertFalse(preflight["v9_autonomous_scheduler_restart_authorized"])
        self.assertTrue(
            preflight["requires_source_bound_durable_mail_rollback_quarantine"]
        )
        self.assertEqual(report.legacy_mail_jobs,1)
        self.assertEqual(report.pending_original_scheduled_mail_jobs,1)
        self.assertEqual(report.joined_original_v10_journal_jobs,1)
        self.assertEqual(report.pending_original_mail_unjournaled,0)
        self.assertEqual(report.orphan_v10_journal_operations,0)
        self.assertEqual(report.joined_original_in_doubt,0)
        self.assertFalse(report.v9_autonomous_scheduler_restart_authorized)
        self.assertFalse(report.v10_automatic_smtp_retry_authorized)
        self.assertFalse(report.restore_of_original_v9_code_and_files_authorized)
        self.assertFalse(report.production_ready)
        self.assertFalse(report.live_cutover_authorized)

    def test_actual_committed_v10_smtp_handoff_during_v9_rollback_is_quarantined(self):
        self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        reopened=DurableSMTPHandoffJournalV10(self.root)
        receipt=self.evaluate(journal=reopened)
        self.assertEqual(receipt.joined_original_in_doubt,1)
        self.assertEqual(receipt.original_smtp_in_doubt_jobs,0)
        self.assertFalse(receipt.v9_autonomous_scheduler_restart_authorized)
        with self.assertRaises(V10SMTPHandoffDenied):
            reopened.arm_before_any_transport(
                original_job_id=self.job,generation_sha256=self.generation,
                explicit_owner_send_authorized=True,
            )

    def test_actual_remote_smtp_accepted_v10_must_not_replay_old_scheduled_v9(self):
        ticket=self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        self.journal.confirm_server_accepted(
            ticket=ticket,generation_sha256=self.generation,
        )
        report=self.evaluate()
        self.assertEqual(report.joined_original_accepted,1)
        self.assertEqual(report.pending_original_scheduled_mail_jobs,1)
        self.assertFalse(report.v9_autonomous_scheduler_restart_authorized)

    def test_irreversible_original_operator_review_survives_rollback_restart(self):
        self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        self.journal.hold_for_operator_review(
            original_job_id=self.job,manual_evidence_sha256="5"*64,
            explicit_operator_review=True,
        )
        report=self.evaluate(journal=DurableSMTPHandoffJournalV10(self.root))
        self.assertEqual(report.joined_original_operator_review,1)
        self.assertFalse(report.v9_autonomous_scheduler_restart_authorized)

    def test_original_unjournaled_v9_pending_operation_never_auto_starts(self):
        other=self.old.root/"missing-old-mail-journal"
        other.mkdir(mode=0o700)
        journal=DurableSMTPHandoffJournalV10(
            other,explicit_create=True,
        )
        report=self.evaluate(journal=journal)
        self.assertEqual(report.joined_original_v10_journal_jobs,0)
        self.assertEqual(report.pending_original_mail_unjournaled,1)
        self.assertFalse(report.v9_autonomous_scheduler_restart_authorized)

    def test_new_v10_mail_absent_from_original_v9_backup_is_not_lost_on_rollback(self):
        self.journal.prepare(
            original_job_id="new-post-migration-v10-email-operation",
            composer_idempotency_key="new-post-migration-v10-composer",
            source_manifest_sha256=self.pin,
            scheduled_replay_evidence_sha256=self.replay,
            approved_payload_sha256="3"*64,
            generation_sha256=self.generation,
        )
        receipt=self.evaluate()
        self.assertEqual(receipt.orphan_v10_journal_operations,1)
        self.assertEqual(receipt.joined_original_v10_journal_jobs,1)
        self.assertFalse(receipt.v9_autonomous_scheduler_restart_authorized)

    def test_wrong_independently_pinned_v3_original_source_is_denied(self):
        with self.assertRaises(V10LegacyMailRollbackDenied):
            self.evaluate(
                independently_pinned_original_v3_manifest_sha256="f"*64,
            )

    def test_wrong_original_preupgrade_smtp_replay_evidence_is_denied(self):
        with self.assertRaises(V10LegacyMailRollbackDenied):
            self.evaluate(
                independently_verified_original_replay_sha256="a"*64,
            )

    def test_original_scheduler_manifest_digest_mismatch_fails_closed(self):
        with self.assertRaises(V10LegacyMailRollbackDenied):
            self.evaluate(expected_original_scheduler_sha256="a"*64)

    def test_rollback_audit_never_modifies_original_scheduler_or_v10_journal(self):
        original_before=hashlib.sha256(self.backup_scheduler.read_bytes()).digest()
        audit_before=self.journal.audit_all(expected_source_manifest_sha256=self.pin)
        self.evaluate()
        self.evaluate()
        self.assertEqual(original_before,
                         hashlib.sha256(self.backup_scheduler.read_bytes()).digest())
        self.assertEqual(audit_before,
                         self.journal.audit_all(expected_source_manifest_sha256=self.pin))
        self.assertNotIn("sender@example.test",repr(self.evaluate()))
        self.assertNotIn("receiver@example.test",repr(self.evaluate()))


if __name__=="__main__":
    unittest.main()

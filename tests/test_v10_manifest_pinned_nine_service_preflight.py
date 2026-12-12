"""Entire original v9 ReliabilityStore suppression/SMTP history through FULL V3.

These are real original delivery, contact, knowledge, FileStore, mail
account and scheduler fixtures in a disposable two-volume source. The
host pins the complete V3 manifest BEFORE staging. No background worker,
SMTP/IMAP/network or real v9 machine is ever touched.
"""
from __future__ import annotations

from contextlib import closing,redirect_stdout
from io import StringIO
import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import test_v10_manifest_pinned_eight_store_preflight as legacy_eight
from postmaster.delivery_reliability import ReliabilityStore
from test_v10_core_candidate_copy_parity import _edit_frozen
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade
from v10_external_config_audit import read_private_env_values
from v10_install_preflight import main,preflight_upgrade
from v10_strict_nine_service_preflight import (
    V10StrictNineServiceDenied,audit_strict_nine_service_v10_backup,
)


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "actual original POSIX V3 snapshot ownership needs nonroot")
class FullyPinnedOriginalNineServiceMailPreflightTests(unittest.TestCase):
    def setUp(self):
        previous=legacy_eight.ActualEightStoreMailAndContactUpgradeTests(
            "test_exact_v3_source_eight_stores_preserves_all_original_mail_and_secrets"
        )
        previous.setUp()
        self.previous=previous
        self.addCleanup(previous.doCleanups)
        self.root=previous.root
        self.data=previous.data
        self.code=previous.code
        self.analytics=self.data/"analytics.db"
        self.reliability=ReliabilityStore(db_path=str(self.analytics))
        self.reliability.suppress(
            "unsubscribed.person@example.test",
            reason="unsubscribe",source="original-one-click-unsubscribe",
        )
        self.reliability.suppress(
            "manual.person@example.test",
            reason="manual",source="original-webgui",
        )
        self.reliability.unsuppress(
            "manual.person@example.test",source="original-webgui",
        )
        with closing(sqlite3.connect(self.analytics)) as db:
            row=db.execute(
                "SELECT id,account_id,recipient FROM tracking_deliveries LIMIT 1"
            ).fetchone()
            self.delivery_id,self.account_id,self.recipient=row
        self.reliability.record_bounce(
            recipient=self.recipient,
            classification="mailbox_full",
            delivery_id=self.delivery_id,status="4.2.2",
            diagnostic="original fixture soft bounce",
            confidence="medium",
        )
        self.reliability.record_attempt(
            operation_id="original-committed-smtp-delivery",
            delivery_id=self.delivery_id,
            account_id=self.account_id,
            recipient=self.recipient,
            attempt_number=1,state="sent",
            message_id="<original.smtp@example.test>",
            idempotency_key="original-one-send-idempotency",
        )
        self.original_env=previous.old_env
        self.candidate_env=previous.new_env
        # The ORIGINAL v9 test process is now quiescent, *before* any
        # immutable DATA+CODE V3 source snapshot is taken. ReliabilityStore
        # uses "with connection" for commits, which does NOT close the
        # sqlite3.Connection on context exit. Collect unreachable fixture
        # connections and let SQLite finish any legitimate WAL checkpoint
        # BEFORE source hashes/backup are frozen. Do not mask mutations in
        # subsequent original source/rollback assertions.
        gc.collect()
        self.repin("nine-complete-v3-source")

    def repin(self,tag):
        self.backup=self.root/(tag+"-original-backup")
        self.stage=self.root/(tag+"-verified-stage")
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.manifest=self.backup/"postmaster-v9-backup-manifest.json"
        self.pin=hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pin,
            protected=(self.data,self.code),
        )

    def verify(self,**kwargs):
        return audit_strict_nine_service_v10_backup(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin,
            old_environment=read_private_env_values(self.original_env),
            candidate_environment=read_private_env_values(self.candidate_env),
            **kwargs,
        )

    def upgrade(self,**kwargs):
        return preflight_upgrade(
            staged=self.stage,original_backup=self.backup,
            pinned_manifest_sha256=self.pin,
            old_environment=self.original_env,
            candidate_environment=self.candidate_env,
            runtime_uid=os.getuid(),
            **kwargs,
        )

    def test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores(self):
        report=self.verify()
        self.assertTrue(report["strict_four_store_source_pinned"])
        self.assertTrue(report["strict_five_store_source_pinned"])
        self.assertTrue(report["strict_eight_store_source_pinned"])
        self.assertTrue(report["strict_nine_service_source_pinned"])
        self.assertEqual(report["original_mail_accounts"],2)
        self.assertEqual(report["knowledge_original_items"],3)
        self.assertEqual(report["mailbox_original_messages"],1)
        self.assertEqual(report["contacts_original_saved"],1)
        self.assertEqual(report["original_active_suppressed_recipients"],1)
        self.assertEqual(report["original_recipient_suppression_rows"],3)
        self.assertEqual(
            report["original_unsubscribe_and_suppression_history_events"],3
        )
        self.assertEqual(report["original_smtp_attempt_history_rows"],1)
        self.assertEqual(report["original_already_sent_smtp_attempts"],1)
        self.assertEqual(report["original_inbound_conversation_history_events"],1)
        self.assertEqual(len(report["original_reliability_semantic_sha256"]),64)
        self.assertTrue(report["strict_original_smtp_replay_fence_source_pinned"])
        self.assertEqual(report["original_pending_smtp_replay_safe_jobs"],1)
        self.assertGreaterEqual(
            report["original_pending_smtp_replay_safe_recipient_bindings"],1,
        )
        self.assertEqual(
            report["original_smtp_delivery_attempt_rows_cross_checked"],1,
        )
        self.assertEqual(len(report["original_smtp_replay_fence_evidence_sha256"]),64)
        self.assertFalse(report["live_cutover_authorized"])
        self.assertEqual(report,self.verify())
        self.assertNotIn("unsubscribed.person@example.test",repr(report))

    def test_unified_cli_requires_ninth_service_and_implies_every_prior_store(self):
        result=self.upgrade(strict_nine_service=True)
        for key in ("strict_four_store_source_pinned",
                    "strict_five_store_source_pinned",
                    "strict_eight_store_source_pinned",
                    "strict_nine_service_source_pinned"):
            self.assertTrue(result[key],key)
        for key in ("requires_strict_four_store_or_versioned_legacy_adapter",
                    "requires_strict_five_store_or_versioned_legacy_adapter",
                    "requires_strict_eight_store_or_versioned_legacy_adapter",
                    "requires_strict_nine_service_or_versioned_legacy_adapter"):
            self.assertFalse(result[key],key)
        self.assertEqual(result["strict_nine_service_active_suppressions"],1)
        self.assertEqual(result["strict_nine_service_suppression_history_events"],3)
        self.assertEqual(result["strict_nine_service_already_sent_smtp_attempts"],1)
        self.assertEqual(len(result["strict_nine_service_original_reliability_sha256"]),64)
        self.assertTrue(result["strict_original_smtp_replay_fence_source_pinned"])
        self.assertFalse(
            result["requires_strict_smtp_replay_reconciliation_or_legacy_adapter"]
        )
        self.assertEqual(result["original_pending_smtp_replay_safe_jobs"],1)
        self.assertFalse(result["live_cutover_authorized"])

    def test_plain_eight_store_does_not_claim_verified_recipient_suppression(self):
        report=self.upgrade(strict_eight_store=True)
        self.assertTrue(report["strict_eight_store_source_pinned"])
        self.assertFalse(report["strict_nine_service_source_pinned"])
        self.assertFalse(report["strict_original_smtp_replay_fence_source_pinned"])
        self.assertTrue(
            report["requires_strict_smtp_replay_reconciliation_or_legacy_adapter"]
        )
        self.assertTrue(report["requires_strict_nine_service_or_versioned_legacy_adapter"])
        self.assertEqual(report["strict_nine_service_active_suppressions"],0)
        self.assertEqual(report["strict_nine_service_already_sent_smtp_attempts"],0)
        self.assertIsNone(report["strict_nine_service_original_reliability_sha256"])
        self.assertFalse(report["live_cutover_authorized"])

    def test_full_original_ninth_service_cli_contains_no_addresses_or_notes(self):
        output=StringIO()
        with redirect_stdout(output):
            rc=main([
                "--upgrade","--strict-nine-service",
                "--staged",str(self.stage),
                "--original-backup",str(self.backup),
                "--backup-manifest-sha256",self.pin,
                "--old-private-env",str(self.original_env),
                "--candidate-env",str(self.candidate_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,0,output.getvalue())
        payload=json.loads(output.getvalue())
        self.assertTrue(payload["strict_nine_service_source_pinned"])
        self.assertFalse(payload["live_cutover_authorized"])
        for secret in (
            "unsubscribed.person@example.test",
            "manual.person@example.test",
            "original-one-click-unsubscribe",
            "original-committed-smtp-delivery",
            "original fixture soft bounce",
            "Private original v9 contact note",
            "receiver@example.test",
            str(self.root),
        ):
            self.assertNotIn(secret,output.getvalue())

    def _original_pending_scheduler_job(self):
        with closing(sqlite3.connect(self.data/"scheduler.db")) as db:
            row=db.execute(
                "SELECT id,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' AND status='scheduled'"
            ).fetchone()
        self.assertIsNotNone(row)
        return row[0],json.loads(row[1])

    def test_original_pending_smtp_sent_attempt_cannot_be_requeued_after_repin(self):
        # Both independent ORIGINAL services are semantically healthy and
        # exact backup/target byte parity passes. ONLY the cross-ledger
        # reconciliation can spot that scheduled has in fact been sent.
        job,_=self._original_pending_scheduler_job()
        self.reliability.record_attempt(
            operation_id="original-scheduled-smtp-handoff",
            delivery_id=self.delivery_id,
            account_id=self.account_id,recipient=self.recipient,
            attempt_number=1,state="sent",message_id="<original-cross@example.test>",
            idempotency_key="scheduled-"+job,
        )
        self.repin("scheduled-already-sent-replay-source")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()
        with self.assertRaises(V10StrictNineServiceDenied):
            self.upgrade(strict_nine_service=True)

    def test_original_pending_smtp_submitted_attempt_is_uncertain_not_requeued(self):
        job,_=self._original_pending_scheduler_job()
        self.reliability.record_attempt(
            operation_id="original-smtp-in-flight",
            delivery_id=self.delivery_id,
            account_id=self.account_id,recipient=self.recipient,
            attempt_number=1,state="submitted",message_id="",
            idempotency_key="scheduled-"+job,
        )
        self.repin("scheduled-in-flight-replay-source")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_original_pending_mail_new_unsubscribe_blocks_strict_migration(self):
        _,payload=self._original_pending_scheduler_job()
        recipient=payload["message"]["to"][0]
        self.reliability.suppress(
            recipient,reason="unsubscribe",source="original-user-late-unsubscribe",
        )
        self.repin("scheduled-recipient-unsubscribed-source")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()
        with self.assertRaises(V10StrictNineServiceDenied):
            self.upgrade(strict_nine_service=True)

    def test_strict_original_cross_ledger_proof_never_exports_recipient_data(self):
        receipt=self.verify()
        response=self.upgrade(strict_nine_service=True)
        for record in (repr(receipt),repr(response)):
            for secret in (
                "unsubscribed.person@example.test",
                "manual.person@example.test",
                "original-committed-smtp-delivery",
                "receiver@example.test",
                "Private original v9 contact note",
            ):
                self.assertNotIn(secret,record)
        self.assertFalse(receipt["live_cutover_authorized"])
        self.assertFalse(response["live_cutover_authorized"])

    def test_reopened_original_v9_reliability_preserves_exclusion_after_restore(self):
        restored=self.root/"reopened-staged-reliability"
        restored.mkdir(mode=0o700)
        from shutil import copyfile
        copyfile(self.stage/"data"/"analytics.db",restored/"analytics.db")
        live=ReliabilityStore(db_path=str(restored/"analytics.db"))
        self.assertEqual(len(live.blocked_recipients([
            "unsubscribed.person@example.test",
            "manual.person@example.test",
            self.recipient,
        ])),1)
        self.assertTrue(live.operation_sent(
            "original-committed-smtp-delivery",
            "<original.smtp@example.test>",
        ))
        self.assertEqual(live.get_suppression(
            "unsubscribed.person@example.test"
        )["reason"],"unsubscribe")
        self.assertTrue(self.verify()["strict_nine_service_source_pinned"])

    def test_target_deleted_original_active_unsubscribe_cannot_pass_even_with_same_kpis(self):
        with _edit_frozen(self.stage/"data"/"analytics.db") as db:
            db.execute(
                "DELETE FROM recipient_suppressions "
                "WHERE recipient='unsubscribed.person@example.test'"
            )
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_target_loses_original_unsuppress_event_denied(self):
        with _edit_frozen(self.stage/"data"/"analytics.db") as db:
            db.execute("DELETE FROM suppression_events WHERE action='unsuppress'")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_target_original_sent_attempt_no_longer_marked_sent_denied(self):
        with _edit_frozen(self.stage/"data"/"analytics.db") as db:
            db.execute(
                "UPDATE delivery_attempts SET state='retrying' WHERE state='sent'"
            )
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_target_duplicates_original_smtp_delivery_denied(self):
        with _edit_frozen(self.stage/"data"/"analytics.db") as db:
            db.execute(
                """
                INSERT INTO delivery_attempts(
                    operation_id,delivery_id,account_id,recipient,
                    attempt_number,state,message_id,idempotency_key,started_at
                )
                SELECT operation_id,delivery_id,account_id,recipient,
                    attempt_number+1,state,message_id,idempotency_key,started_at
                FROM delivery_attempts WHERE state='sent'
                """
            )
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_source_pinned_full_v3_backup_already_had_broken_active_unsuppress_history_denied(self):
        # A manifest can correctly pin an internally inconsistent
        # original database. Exact byte equality alone is insufficient.
        with closing(sqlite3.connect(self.analytics)) as db:
            db.execute(
                "UPDATE recipient_suppressions SET active=0 "
                "WHERE recipient='unsubscribed.person@example.test'"
            )
            db.commit()
        self.repin("original-source-already-inconsistent-suppress")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_source_correctly_pinned_duplicate_sent_smtp_attempt_denied(self):
        with closing(sqlite3.connect(self.analytics)) as db:
            db.execute(
                """
                INSERT INTO delivery_attempts(
                    operation_id,delivery_id,account_id,recipient,
                    attempt_number,state,message_id,idempotency_key,started_at
                )
                SELECT operation_id,delivery_id,account_id,recipient,
                    attempt_number+1,state,message_id,idempotency_key,started_at
                FROM delivery_attempts WHERE state='sent'
                """
            )
            db.commit()
        self.repin("original-source-already-duplicate-sent")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_source_pinned_but_original_dsn_json_corrupt_denied(self):
        with closing(sqlite3.connect(self.analytics)) as db:
            db.execute("UPDATE conversation_events SET observed='not-json'")
            db.commit()
        self.repin("original-source-corrupt-dsn")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_original_missing_reliability_schema_requires_versioned_adapter(self):
        # Simulate an older original v8 tracking database which never
        # had the new suppression/attempt tables. Other original
        # eight-store data is still complete and copied losslessly.
        with closing(sqlite3.connect(self.analytics)) as db:
            for table in (
                "recipient_suppressions","suppression_events",
                "delivery_attempts","conversation_events",
            ):
                db.execute("DROP TABLE "+table)
            db.commit()
        self.repin("original-version-without-reliability-tables")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_original_source_manifest_not_replaceable_by_candidate_self_pin(self):
        self.pin="0"*64
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_original_uncheckpointed_analytics_stage_wal_denied(self):
        path=self.stage/"data"/"analytics.db-wal"
        path.write_bytes(b"unfinished-transaction")
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_original_incomplete_resource_budget_denied_not_partial_healthy(self):
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify(max_rows=4)

    def test_untrusted_tracking_db_environment_path_requires_adapter(self):
        previous=self.previous
        source=dict(previous.old)
        candidate=dict(previous.new)
        source["EMAIL_ANALYTICS_DB_PATH"]="/data/nonexistent-analytics.db"
        candidate["EMAIL_ANALYTICS_DB_PATH"]=source["EMAIL_ANALYTICS_DB_PATH"]
        previous.prev.prev._write_env(self.original_env,source)
        previous.prev.prev._write_env(self.candidate_env,candidate)
        with self.assertRaises(V10StrictNineServiceDenied):
            self.verify()

    def test_fresh_install_refuses_v9_suppression_reliability_flag(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--fresh","--strict-nine-service",
                "--staged",str(self.stage),
                "--candidate-env",str(self.candidate_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,2)
        self.assertFalse(json.loads(out.getvalue())["live_cutover_authorized"])


if __name__=="__main__":
    unittest.main()

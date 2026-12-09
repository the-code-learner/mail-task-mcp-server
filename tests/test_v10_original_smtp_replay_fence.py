"""Original v9 scheduled email ↔ SMTP reliability ↔ unsubscribe replay safety.

Offline SQLite fixtures exercise the NEW source-pinned cross-ledger gate.
No SMTP/IMAP/network, new mutable v9 constructors or real data are used.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_original_smtp_replay_fence import (
    V10OriginalSMTPReplayDenied,audit_original_smtp_replay_fence_v10,
)

_MAIL={
    "account_id":"original-sender","sender_address":"sender@example.test",
    "authorization":"explicit_schedule",
    "idempotency_key":"composer-once-01",
    "message":{
        "to":["alice@example.test"],"cc":["cc@example.test"],
        "bcc":["hidden@example.test"],"subject":"synthetic original",
        "body":"do not send anything",
    },
}


class OriginalV9DualSMTPReplayFenceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix="v10-original-smtp-fence-")
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.scheduler=root/"scheduler.db"
        self.analytics=root/"analytics.db"
        with sqlite3.connect(self.scheduler) as db:
            db.execute("""
                CREATE TABLE jobs(
                    id TEXT PRIMARY KEY,action_type TEXT,status TEXT,
                    approval_mode TEXT,schedule_type TEXT,
                    next_run_utc TEXT,payload_json TEXT
                )
            """)
            db.execute("""
                CREATE TABLE job_history(
                    id INTEGER PRIMARY KEY,
                    job_id TEXT,event_type TEXT
                )
            """)
            db.execute(
                "INSERT INTO jobs VALUES(?,?,?,?,?,?,?)",(
                    "job_original","scheduled_email_send","scheduled",
                    "automatic","once","2999-01-01T10:00:00+00:00",
                    json.dumps(_MAIL),
                ),
            )
            db.execute(
                "INSERT INTO job_history(job_id,event_type) VALUES(?,?)",
                ("job_original","email_send_scheduled"),
            )
        with sqlite3.connect(self.analytics) as db:
            db.execute("""
                CREATE TABLE recipient_suppressions(
                    recipient TEXT PRIMARY KEY,active INTEGER,reason TEXT
                )
            """)
            db.execute("""
                CREATE TABLE delivery_attempts(
                    id INTEGER PRIMARY KEY,
                    operation_id TEXT,idempotency_key TEXT,
                    recipient TEXT,account_id TEXT,
                    attempt_number INTEGER,state TEXT,message_id TEXT
                )
            """)

    def visit(self,*,budget=150000):
        return audit_original_smtp_replay_fence_v10(
            scheduler=self.scheduler,reliability=self.analytics,max_rows=budget,
        )

    def attempt(self,*,key="scheduled-job_original",op="smtp-real-operation",
                state="sent",recipient="alice@example.test"):
        with sqlite3.connect(self.analytics) as db:
            db.execute(
                "INSERT INTO delivery_attempts("
                "operation_id,idempotency_key,recipient,account_id,"
                "attempt_number,state,message_id) VALUES(?,?,?,?,?,?,?)",
                (op,key,recipient,"original-sender",1,state,
                 "<synthetic@example.test>"),
            )

    def suppress(self,recipient="alice@example.test",active=1):
        with sqlite3.connect(self.analytics) as db:
            db.execute("INSERT INTO recipient_suppressions VALUES(?,?,?)",
                       (recipient,active,"unsubscribe"))

    def payload(self,**changes):
        value=json.loads(json.dumps(_MAIL))
        value.update(changes)
        with sqlite3.connect(self.scheduler) as db:
            db.execute(
                "UPDATE jobs SET payload_json=? WHERE id='job_original'",
                (json.dumps(value),),
            )

    def test_exact_original_pending_safe_no_send_preserves_file_bytes(self):
        before=(hashlib.sha256(self.scheduler.read_bytes()).digest(),
                hashlib.sha256(self.analytics.read_bytes()).digest())
        row=self.visit()
        self.assertEqual(row.pending_scheduled_mail_jobs,1)
        self.assertEqual(row.pending_mail_recipient_bindings,3)
        self.assertEqual(row.original_smtp_delivery_attempt_rows,0)
        self.assertEqual(row.active_original_recipient_suppressions,0)
        self.assertEqual(row.original_claimed_mail_jobs,0)
        self.assertTrue(row.original_reliability_cross_ledger_verified)
        self.assertFalse(row.production_ready)
        self.assertFalse(row.live_cutover_authorized)
        self.assertEqual(len(row.replay_fence_evidence_sha256),64)
        self.assertEqual(before,(
            hashlib.sha256(self.scheduler.read_bytes()).digest(),
            hashlib.sha256(self.analytics.read_bytes()).digest(),
        ))
        self.assertNotIn("alice@example.test",repr(row))
        self.assertNotIn("hidden@example.test",repr(row))

    def test_original_smtp_sent_attempt_blocks_apparent_pending_job(self):
        self.attempt(state="sent")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_smtp_submitted_attempt_blocks_even_without_sent_receipt(self):
        self.attempt(state="submitted")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_smtp_retrying_attempt_is_uncertain_not_requeued(self):
        self.attempt(state="retrying")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_attempt_operation_id_catches_missing_idempotency(self):
        self.attempt(key="",op="scheduled-job_original")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_composer_original_key_is_second_conservative_replay_identity(self):
        self.attempt(key="composer-once-01")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_different_original_campaign_attempt_stays_historical(self):
        self.attempt(key="independent-campaign-987",op="other-smtp-operation")
        row=self.visit()
        self.assertEqual(row.pending_scheduled_mail_jobs,1)
        self.assertEqual(row.original_smtp_delivery_attempt_rows,1)

    def test_original_claim_history_stops_replay_even_without_attempt_row(self):
        with sqlite3.connect(self.scheduler) as db:
            db.execute(
                "INSERT INTO job_history(job_id,event_type) VALUES(?,?)",
                ("job_original","email_send_claimed"),
            )
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_in_doubt_sending_job_stops_all_mail_promotion(self):
        with sqlite3.connect(self.scheduler) as db:
            db.execute("UPDATE jobs SET status='sending'")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_late_unsubscribe_blocks_pending_primary_recipient(self):
        self.suppress(active=1)
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_late_unsubscribe_blocks_hidden_bcc_recipient(self):
        self.suppress("hidden@example.test")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_late_unsubscribe_blocks_cc_case_insensitively(self):
        self.suppress("CC@EXAMPLE.TEST")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_inactive_original_unsubscribe_remains_historical_and_safe(self):
        self.suppress(active=0)
        row=self.visit()
        self.assertEqual(row.active_original_recipient_suppressions,0)

    def test_original_pending_message_missing_or_wrong_recipient_schema_denied(self):
        for bad in ({"to":[]},{"to":"alice@example.test"},{"to":[43]},
                    {"to":["a\nb@example.test"]},{"to":["alice@example.test"],
                     "bcc":"hidden@example.test"}):
            self.payload(message=bad)
            with self.subTest(message=repr(bad)[:40]):
                with self.assertRaises(V10OriginalSMTPReplayDenied):
                    self.visit()

    def test_original_pending_authorization_and_sender_not_invented(self):
        for changes in ({"authorization":"manual"}, {"account_id":""},
                        {"sender_address":"no-address"},
                        {"idempotency_key":""}):
            self.payload(**changes)
            with self.subTest(changes=changes):
                with self.assertRaises(V10OriginalSMTPReplayDenied):
                    self.visit()

    def test_trustable_snapshot_needs_timezones_and_original_job_schema(self):
        with sqlite3.connect(self.scheduler) as db:
            db.execute("UPDATE jobs SET next_run_utc='2999-01-01T10:00:00'")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()
        with sqlite3.connect(self.scheduler) as db:
            db.execute("DROP TABLE job_history")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_original_reliability_attempt_or_suppression_table_absent_denied(self):
        with sqlite3.connect(self.analytics) as db:
            db.execute("DROP TABLE delivery_attempts")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()
        with sqlite3.connect(self.analytics) as db:
            db.execute("CREATE TABLE delivery_attempts(id INTEGER PRIMARY KEY)")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()

    def test_total_bounded_rows_refuse_partial_original_mail_history(self):
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit(budget=1)

    def test_staged_sqlite_sidecar_wal_and_symlink_are_refused(self):
        sidecar=Path(str(self.scheduler)+"-wal")
        sidecar.write_bytes(b"fake WAL")
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            self.visit()
        sidecar.unlink()
        twin=self.scheduler.with_name("scheduler-symlink.db")
        twin.symlink_to(self.scheduler)
        with self.assertRaises(V10OriginalSMTPReplayDenied):
            audit_original_smtp_replay_fence_v10(
                scheduler=twin,reliability=self.analytics,
            )

    def test_no_scheduled_jobs_preserves_unrelated_original_campaign_history(self):
        self.attempt(key="campaign-unrelated")
        with sqlite3.connect(self.scheduler) as db:
            db.execute("UPDATE jobs SET status='completed',next_run_utc=NULL")
        row=self.visit()
        self.assertEqual(row.pending_scheduled_mail_jobs,0)
        self.assertEqual(row.original_smtp_delivery_attempt_rows,1)


if __name__=="__main__":
    unittest.main()

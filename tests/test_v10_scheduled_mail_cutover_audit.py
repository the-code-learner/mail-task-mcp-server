"""Prevent duplicate autonomous email sends when v9 stops for v10 cutover."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_scheduled_mail_cutover_audit import audit_legacy_scheduled_mail_handoff
from v10_cutover_audit import V10DataAuditDenied


def payload(key):
    return json.dumps({
        "account_id":"original-mail-account",
        "sender_address":"sender@example.test",
        "authorization":"explicit_schedule",
        "idempotency_key":key,
        "message":{"to":["recipient@example.test"],"subject":"test","body":"body"},
        "send_at":"2999-01-01T10:00:00+00:00",
    })


class OriginalScheduledMailHandoff(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"data"
        self.data.mkdir()
        self.db=self.data/"scheduler.db"
        with sqlite3.connect(self.db) as db:
            db.execute("""CREATE TABLE jobs(
                id TEXT PRIMARY KEY,action_type TEXT,status TEXT,
                approval_mode TEXT,schedule_type TEXT,
                next_run_utc TEXT,payload_json TEXT
            )""")
            db.execute("""CREATE TABLE job_history(
                id INTEGER PRIMARY KEY,job_id TEXT,event_type TEXT
            )""")
            db.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",(
                "job_original","scheduled_email_send","scheduled","automatic",
                "once","2999-01-01T10:00:00+00:00",payload("one-time-key"),
            ))
        self.old={"SCHEDULER_DB_PATH":b"/data/scheduler.db"}

    def audit(self):
        return audit_legacy_scheduled_mail_handoff(
            self.old,self.old,self.data,
        )

    def test_pending_one_time_mail_is_preserved_without_mutations(self):
        original=self.db.read_bytes()
        result=self.audit()
        self.assertEqual(result["pending_scheduled_mail_count"],1)
        self.assertEqual(result["past_due_scheduled_mail_count"],0)
        self.assertEqual(result["ambiguous_smtp_handoffs"],0)
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(self.db.read_bytes(),original)

    def test_uncertain_sending_status_blocks_requeue_without_modifying_it(self):
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE jobs SET status='sending'")
        with self.assertRaises(V10DataAuditDenied):
            self.audit()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM jobs").fetchone()[0],
                             "sending")

    def test_previously_claimed_scheduled_mail_is_not_resent(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO job_history(job_id,event_type) VALUES (?,?)",
                       ("job_original","email_send_claimed"))
        with self.assertRaises(V10DataAuditDenied):
            self.audit()

    def test_duplicate_idempotency_key_denied(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)",(
                "job_duplicate","scheduled_email_send","completed","automatic",
                "once",None,payload("one-time-key"),
            ))
        with self.assertRaises(V10DataAuditDenied):
            self.audit()

    def test_lost_original_authorization_denied(self):
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE jobs SET approval_mode='manual_only'")
        with self.assertRaises(V10DataAuditDenied):
            self.audit()

    def test_old_schema_needs_adapter_instead_of_data_loss(self):
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TABLE jobs")
            db.execute("CREATE TABLE old_tasks(id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO old_tasks VALUES('historical')")
        result=self.audit()
        self.assertTrue(result["legacy_scheduler_schema_needs_adapter"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_unknown_legacy_jobs_columns_need_adapter(self):
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TABLE jobs")
            db.execute("CREATE TABLE jobs(id TEXT PRIMARY KEY,status TEXT)")
        self.assertTrue(self.audit()["legacy_scheduler_schema_needs_adapter"])

    def test_missing_database_does_not_create_new_queue(self):
        self.db.unlink()
        self.assertFalse(self.audit()["scheduler_database_present"])
        self.assertFalse(self.db.exists())

    def test_missing_claim_history_for_pending_email_denied(self):
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TABLE job_history")
        with self.assertRaises(V10DataAuditDenied):
            self.audit()

    def test_past_due_pending_email_requires_operator_review(self):
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE jobs SET next_run_utc='2000-01-01T00:00:00+00:00'")
        result=self.audit()
        self.assertEqual(result["past_due_scheduled_mail_count"],1)
        self.assertTrue(result["requires_no_send_dry_run"])


if __name__=="__main__":
    unittest.main()

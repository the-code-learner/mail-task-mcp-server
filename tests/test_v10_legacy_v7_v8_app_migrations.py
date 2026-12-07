"""Legacy pre-v9 app migration proof using real Postmaster store code.

The previous original v9 snapshot tests cover the current schema. These
fixtures exercise the historical v7 single-account environment import and
v8-era account/scheduler schemas through their real additive migrations.

Only synthetic disposable SQLite/filesystem paths are used. No network,
SMTP, Docker, real accounts, original v9 storage or production schema writes.
"""
from __future__ import annotations

from contextlib import contextmanager
from cryptography.fernet import Fernet
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
from postmaster.account_store import MailAccountStore
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from v10_scheduled_mail_cutover_audit import audit_legacy_scheduled_mail_handoff
from v10_cutover_audit import V10DataAuditDenied


@contextmanager
def _offline_env(settings:dict[str,str]):
    def refused(*args,**kwargs):
        raise AssertionError("historical account migration must not use a network")
    with (
        patch.dict(os.environ,settings,clear=True),
        patch("socket.socket",side_effect=refused),
        patch("socket.create_connection",side_effect=refused),
        patch("smtplib.SMTP",side_effect=refused),
        patch("smtplib.SMTP_SSL",side_effect=refused),
        patch("imaplib.IMAP4",side_effect=refused),
        patch("imaplib.IMAP4_SSL",side_effect=refused),
    ):
        yield


class PreviousVersionOriginalStoreSchemaCompatibility(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"isolated-old-data"
        self.data.mkdir(mode=0o700)

    def test_v7_single_account_env_imports_once_and_encrypts_original_password(self):
        # Before multi-account DBs, Postmaster accepted an external
        # MAIL_EMAIL/MAIL_PASSWORD pair. This is a real legacy constructor
        # import path; it runs ONLY inside a disposable test folder.
        legacy_env={
            "MAIL_EMAIL":"ci-legacy-v7@example.invalid",
            "MAIL_PASSWORD":"private-v7-test-password",
            "IMAP_HOST":"imap.example.invalid",
            "SMTP_HOST":"smtp.example.invalid",
            "SMTP_PORT":"465",
            "IMAP_PORT":"993",
        }
        account_db=self.data/"mail_accounts.db"
        account_key=self.data/"mail_accounts.key"
        with _offline_env(legacy_env):
            original=MailAccountStore(
                db_path=str(account_db),key_path=str(account_key),
            )
            rows=original.list_accounts()
            self.assertEqual(len(rows),1)
            original_id=rows[0]["id"]
            self.assertTrue(rows[0]["is_default"])
            self.assertEqual(rows[0]["email_address"],legacy_env["MAIL_EMAIL"])
            actual=original.get_account(original_id,include_secrets=True)
            self.assertEqual(actual["imap_password"],legacy_env["MAIL_PASSWORD"])
            self.assertEqual(actual["smtp_password"],legacy_env["MAIL_PASSWORD"])
            saved_key=account_key.read_bytes()
            # Repeated container startup MUST NOT create another account,
            # rotate the encryption key or change account identity.
            again=MailAccountStore(
                db_path=str(account_db),key_path=str(account_key),
            )
            self.assertEqual([x["id"] for x in again.list_accounts()],[original_id])
            self.assertEqual(account_key.read_bytes(),saved_key)
            self.assertEqual(
                again.get_account(original_id,include_secrets=True)["smtp_password"],
                legacy_env["MAIL_PASSWORD"],
            )
            with sqlite3.connect(account_db) as db:
                original_token=db.execute(
                    "SELECT imap_password_enc FROM mail_accounts WHERE id=?",
                    (original_id,),
                ).fetchone()[0]
            self.assertNotEqual(original_token,legacy_env["MAIL_PASSWORD"])
            self.assertTrue(original_token.startswith("gAAAA"))
        # No original v7 Portainer settings are deleted by this test;
        # the external-config migration gate preserves the old env pair.

    def test_v8_account_schema_additive_amp_columns_preserve_encrypted_identity(self):
        old_db=self.data/"mail_accounts.db"
        key_file=self.data/"mail_accounts.key"
        key=Fernet.generate_key()
        key_file.write_bytes(key)
        key_file.chmod(0o600)
        encrypted_imap=Fernet(key).encrypt(b"original-imap-secret").decode()
        encrypted_smtp=Fernet(key).encrypt(b"original-smtp-secret").decode()
        conn=sqlite3.connect(old_db)
        try:
            conn.execute(
                "CREATE TABLE mail_accounts ("
                "id TEXT PRIMARY KEY COLLATE NOCASE,"
                "label TEXT,email_address TEXT,imap_host TEXT,"
                "imap_password_enc TEXT NOT NULL,smtp_host TEXT,"
                "smtp_password_enc TEXT NOT NULL,"
                "enabled INTEGER NOT NULL DEFAULT 1,"
                "is_default INTEGER NOT NULL DEFAULT 0,"
                "created_at TEXT,updated_at TEXT)"
            )
            conn.execute(
                "INSERT INTO mail_accounts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "original-v8-id","Original v8 mailbox","v8@example.invalid",
                    "imap.example.invalid",encrypted_imap,"smtp.example.invalid",
                    encrypted_smtp,1,1,
                    "2024-01-01T10:00:00+00:00",
                    "2024-01-01T10:00:00+00:00",
                ),
            )
            conn.commit()
        finally:
            conn.close()
        with _offline_env({}):
            migrated=MailAccountStore(
                db_path=str(old_db),key_path=str(key_file),
            )
            result=migrated.get_account(
                "original-v8-id",include_secrets=True,
            )
            self.assertEqual(result["id"],"original-v8-id")
            self.assertTrue(result["is_default"])
            self.assertEqual(result["imap_password"],"original-imap-secret")
            self.assertEqual(result["smtp_password"],"original-smtp-secret")
            self.assertFalse(result["amp_enabled"])
            self.assertFalse(result["tracking_default"])
        con=sqlite3.connect(old_db)
        try:
            cols={r[1] for r in con.execute("PRAGMA table_info(mail_accounts)")}
            self.assertTrue({
                "amp_enabled","amp_tested","amp_registered",
                "amp_review_sent_at","amp_notes","tracking_default",
            }.issubset(cols))
            tokens=con.execute(
                "SELECT imap_password_enc,smtp_password_enc "
                "FROM mail_accounts WHERE id='original-v8-id'"
            ).fetchone()
            self.assertEqual(tokens,(encrypted_imap,encrypted_smtp))
            self.assertEqual(
                con.execute("SELECT COUNT(*) FROM mail_accounts").fetchone()[0],1,
            )
        finally:
            con.close()
        self.assertEqual(key_file.read_bytes(),key)

    def test_early_scheduler_additive_job_date_migration_keeps_in_doubt_sending(self):
        # Historical scheduler tables predate scheduled_for_utc and
        # completed_at_utc. Actual SchedulerEngine must ADD those fields
        # without resetting an already handed-off SMTP job to scheduled.
        db_path=self.data/"scheduler.db"
        con=sqlite3.connect(db_path)
        try:
            con.execute(
                "CREATE TABLE jobs ("
                "id TEXT PRIMARY KEY, owner_id TEXT, project_id TEXT,"
                "title TEXT, description TEXT DEFAULT '', action_type TEXT,"
                "execution_profile_id TEXT,payload_json TEXT,"
                "schedule_type TEXT,schedule_value TEXT,timezone TEXT,"
                "approval_mode TEXT,status TEXT,next_run_utc TEXT,"
                "created_at TEXT,updated_at TEXT,last_run_utc TEXT,last_error TEXT)"
            )
            con.execute(
                "CREATE TABLE job_history ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                "job_id TEXT,occurred_at_utc TEXT,event_type TEXT,"
                "result_json TEXT DEFAULT '{}')"
            )
            payload={
                "account_id":"original-account",
                "sender_address":"sender@example.invalid",
                "authorization":"explicit_schedule",
                "idempotency_key":"old-at-most-once-send",
                "message":{
                    "to":["recipient@example.invalid"],
                    "subject":"original","body":"message",
                },
            }
            con.execute(
                "INSERT INTO jobs("
                "id,owner_id,project_id,title,description,action_type,"
                "execution_profile_id,payload_json,schedule_type,schedule_value,"
                "timezone,approval_mode,status,next_run_utc,created_at,"
                "updated_at,last_run_utc,last_error"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "original-in-doubt","default","historic","Old scheduled send",
                    "","scheduled_email_send",None,
                    __import__("json").dumps(payload),"once",
                    "2024-05-01T10:00:00+00:00","Europe/Rome",
                    "automatic","sending",None,
                    "2024-04-01T10:00:00+00:00",
                    "2024-05-01T10:00:00+00:00",
                    "2024-05-01T10:00:00+00:00",None,
                ),
            )
            con.execute(
                "INSERT INTO job_history(job_id,occurred_at_utc,event_type,"
                "result_json) VALUES (?,?,?,?)",
                (
                    "original-in-doubt","2024-05-01T10:00:00+00:00",
                    "email_send_claimed",'{"at_utc":"2024-05-01T10:00:00+00:00"}',
                ),
            )
            con.commit()
        finally:
            con.close()
        with _offline_env({}):
            engine=SchedulerEngine(SchedulerSettings(
                db_path=str(db_path),
                seed_tinkerer_project=False,seed_tinkerer_profile=False,
                allow_automatic_email_jobs=False,
            ))
            job=engine.get_job("original-in-doubt")
            self.assertEqual(job["status"],"sending")
            self.assertEqual(job["action_type"],"scheduled_email_send")
            self.assertEqual(job["id"],"original-in-doubt")
            self.assertFalse(engine.status()["autonomous_execution"])
        con=sqlite3.connect(db_path)
        try:
            cols={x[1] for x in con.execute("PRAGMA table_info(jobs)")}
            self.assertTrue({
                "scheduled_for_utc","completed_at_utc",
            }.issubset(cols))
            self.assertEqual(
                con.execute(
                    "SELECT COUNT(*) FROM job_history WHERE job_id=? AND "
                    "event_type='email_send_claimed'",
                    ("original-in-doubt",),
                ).fetchone()[0],1,
            )
            self.assertEqual(
                con.execute("SELECT status FROM jobs").fetchone()[0],"sending",
            )
        finally:
            con.close()
        # The independent v10 preflight must still refuse this in-doubt
        # job: an additive schema upgrade does not authorize SMTP replay.
        with self.assertRaises(V10DataAuditDenied):
            audit_legacy_scheduled_mail_handoff(
                {"SCHEDULER_DB_PATH":b"/data/scheduler.db"},
                {"SCHEDULER_DB_PATH":b"/data/scheduler.db"},
                self.data,
            )


if __name__=="__main__":
    unittest.main()

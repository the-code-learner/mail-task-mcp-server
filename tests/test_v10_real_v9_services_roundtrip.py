"""Real original v9 store constructors on an ISOLATED snapshot clone only.

No mock app-state constructors: original MailAccountStore, FileStore,
EmailAnalyticsStore and SchedulerEngine create an actual v9 dataset, which
passes the v10 offline backup/reconstruction and is REOPENED using real v9
service APIs with all network/SMTP/IMAP creation forbidden.

This is strong legacy-recovery evidence, not a v10 OCI acceptance or live
Portainer rollback claim. Nothing touches actual installed source storage.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"src"))

from postmaster.account_store import MailAccountStore
from postmaster.file_store import FileStore
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from v10_migration_safety import create_offline_backup,verify_backup
from v10_state_transition import prepare_fresh
from v10_v9_restore_rehearsal import rehearse_v9_restore


@contextmanager
def _no_network():
    """Never allow the fixture to reach IMAP, SMTP, HTTP or any external host."""
    def forbidden(*args,**kwargs):
        raise AssertionError("offline v9 recovery test attempted network access")
    with (
        patch("socket.socket",side_effect=forbidden),
        patch("socket.create_connection",side_effect=forbidden),
        patch("smtplib.SMTP",side_effect=forbidden),
        patch("smtplib.SMTP_SSL",side_effect=forbidden),
        patch("imaplib.IMAP4",side_effect=forbidden),
        patch("imaplib.IMAP4_SSL",side_effect=forbidden),
        # A harmless synthetic URL is mandatory for the original v9
        # analytics.status() API; this does NOT open any outbound socket.
        patch.dict(os.environ,{
            "PUBLIC_EMAIL_BASE_URL":"https://postmaster-ci.example.invalid",
        },clear=True),
    ):
        yield


def _build_stores(data:Path):
    """The actual v9 constructors MUST only see isolated disposable data."""
    assert str(data).startswith("/tmp/") or "Actions" in str(data), "test fixture only"
    accounts=MailAccountStore(
        db_path=str(data/"mail_accounts.db"),
        key_path=str(data/"mail_accounts.key"),
    )
    files=FileStore(
        db_path=str(data/"files.db"),
        root=str(data/"files"),
    )
    # The original v9 analytics constructor strips binary keys on REOPEN.
    # An otherwise valid random 32-byte key can begin/end with a tab, LF
    # or space and then fail on the original v9 restart. Keep this legacy
    # compatibility fixture deterministic; a separate raw-key migration
    # regression exercises boundary whitespace without mutating v9 code.
    with patch("postmaster.email_analytics.secrets.token_bytes",
               return_value=b"K"*32):
        analytics=EmailAnalyticsStore(
            db_path=str(data/"email_analytics.db"),
            key_path=str(data/"email_analytics.key"),
        )
    scheduler=SchedulerEngine(SchedulerSettings(
        db_path=str(data/"scheduler.db"),
        seed_tinkerer_project=False,seed_tinkerer_profile=False,
        allow_automatic_email_jobs=False,
    ))
    return accounts,files,analytics,scheduler


class ActualV9OfflineRecovery(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"real-original-v9-data"
        self.code=self.root/"real-original-v9-code"
        self.data.mkdir(mode=0o700)
        self.code.mkdir(mode=0o700)
        (self.code/".postmaster-runtime-control.json").write_text(json.dumps({
            "release_channel":"stable_beta",
            "selector":"v9.8.12-beta.3",
        }))
        with _no_network():
            accounts,files,analytics,scheduler=_build_stores(self.data)
            accounts.save_account(
                account_id="migration-mail-account",label="Private Account",
                email_address="user@example.test",
                imap_host="imap.example.test",imap_port=993,
                imap_security="ssl",imap_username="user@example.test",
                imap_password="private-fixture-imap-SECRET",
                smtp_host="smtp.example.test",smtp_port=465,
                smtp_security="ssl",smtp_username="user@example.test",
                smtp_password="private-fixture-smtp-SECRET",
                sent_mailbox="Sent",draft_mailbox="Drafts",
                inbox_mailbox="INBOX",junk_mailbox="Junk",
                enabled=True,make_default=True,
            )
            result=files.save_bytes(
                owner_id="original-owner",project_id="original-project",
                filename="proof.bin",data=b"customer original file\x00\xff",
                file_id="original-file-id-preserved",
            )
            self.digest=result["sha256"]
            campaign=analytics.create_campaign(
                account_id="migration-mail-account",
                sender="user@example.test",subject="private test",
                track_opens=True,amp_used=False,
                campaign_id="original-tracking-campaign",
            )
            delivery=analytics.create_delivery(
                campaign_id=campaign["id"],
                account_id="migration-mail-account",
                recipient="recipient@example.test",recipient_role="to",
            )
            self.delivery_id=delivery["id"]
            self.delivery_token=delivery["tracking_token"]
            analytics.mark_sent(self.delivery_id,"<message-original@example.test>")
            # This uses the real SchedulerEngine schema and a real existing
            # owner/project. No autonomous mail service is ever constructed.
            with scheduler._connect() as db:
                db.execute(
                    "INSERT INTO projects(id,owner_id,name,created_at) "
                    "VALUES (?,?,?,?)",
                    ("scheduled-migration-project","default",
                     "Migration fixture",datetime.now(timezone.utc).isoformat()),
                )
                frozen={
                    "account_id":"migration-mail-account",
                    "sender_address":"user@example.test",
                    "authorization":"explicit_schedule",
                    "idempotency_key":"original-no-double-send-key",
                    "send_at":"2999-01-01T10:00:00+00:00",
                    "message":{
                        "to":["recipient@example.test"],
                        "subject":"future original queued email","body":"private",
                    },
                }
                db.execute(
                    "INSERT INTO jobs("
                    "id,owner_id,project_id,title,action_type,payload_json,"
                    "schedule_type,schedule_value,timezone,approval_mode,"
                    "status,next_run_utc,created_at,updated_at"
                    ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "job_original_mail_send","default","scheduled-migration-project",
                        "Original pending mail","scheduled_email_send",
                        json.dumps(frozen,sort_keys=True),"once",
                        "2999-01-01T10:00:00+00:00","Europe/Rome",
                        "automatic","scheduled","2999-01-01T10:00:00+00:00",
                        datetime.now(timezone.utc).isoformat(),
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                db.execute(
                    "INSERT INTO job_history(job_id,occurred_at_utc,"
                    "event_type,result_json) VALUES(?,?,?,?)",
                    ("job_original_mail_send",datetime.now(timezone.utc).isoformat(),
                     "email_send_scheduled",json.dumps({
                         "next_run_utc":"2999-01-01T10:00:00+00:00",
                     })),
                )
            # Python sqlite3.Connection's with-statement commits but does
            # NOT close. An open WAL connection means the original v9
            # writers are not quiescent; the backup must refuse to proceed.
            db.close()
        self.account_key_hash=hashlib.sha256(
            (self.data/"mail_accounts.key").read_bytes()
        ).hexdigest()
        self.backup=self.root/"verified-offline-v9-snapshot"
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.pin=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        self.restore=self.root/"isolated-restored-v9"

    def test_real_v9_services_reopen_original_data_after_recovery(self):
        replay=rehearse_v9_restore(
            self.backup,self.restore,
            expected_manifest_sha256=self.pin,
            protected=(self.data,self.code),
        )
        self.assertTrue(replay["original_v9_data_and_code_roots_restored"])
        data=self.restore/"data"
        with _no_network():
            accounts,files,analytics,scheduler=_build_stores(data)
            row=accounts.get_account(
                "migration-mail-account",include_secrets=True,
            )
            self.assertEqual(row["imap_password"],"private-fixture-imap-SECRET")
            self.assertEqual(row["smtp_password"],"private-fixture-smtp-SECRET")
            self.assertTrue(row["is_default"])
            self.assertEqual(len(accounts.list_accounts()),1)

            info=files.get_info("original-file-id-preserved")
            self.assertEqual(info["owner_id"],"original-owner")
            self.assertEqual(info["project_id"],"original-project")
            self.assertEqual(info["sha256"],self.digest)
            original=files.read_base64("original-file-id-preserved")
            self.assertEqual(
                base64.b64decode(original["content_base64"]),
                b"customer original file\x00\xff",
            )

            campaign=analytics.get_campaign("original-tracking-campaign")
            self.assertEqual(campaign["account_id"],"migration-mail-account")
            delivery=analytics.get_delivery(self.delivery_id)
            self.assertEqual(delivery["tracking_token"],self.delivery_token)
            self.assertEqual(
                analytics.get_delivery_by_tracking_token(
                    self.delivery_token
                )["id"],self.delivery_id,
            )
            job=scheduler.get_job("job_original_mail_send")
            self.assertEqual(job["status"],"scheduled")
            self.assertEqual(job["action_type"],"scheduled_email_send")
            self.assertEqual(job["next_run_utc"],"2999-01-01T10:00:00+00:00")
            self.assertFalse(scheduler.status()["autonomous_execution"])
        # Opening the restored clone is allowed to perform v9-specific
        # additive schema migrations; original snapshot remains immutable.
        self.assertTrue(verify_backup(self.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (self.data/"mail_accounts.key").read_bytes()
        ).hexdigest(),self.account_key_hash)

    def test_first_time_empty_volume_constructs_stores_without_legacy_data(self):
        fresh=self.root/"fresh-v10-development-stage"
        prepare_fresh(fresh,protected=(self.data,self.code))
        with _no_network():
            accounts,files,analytics,scheduler=_build_stores(fresh/"data")
            self.assertEqual(accounts.list_accounts(),[])
            self.assertEqual(files.status()["files"],0)
            self.assertEqual(analytics.status()["campaigns"],0)
            self.assertFalse(scheduler.status()["autonomous_execution"])
        # This verifies today's v9 service bootstrap only; it does NOT
        # imply a deployable complete v10 Core or plugin runtime.
        self.assertTrue((fresh/"data"/"mail_accounts.key").exists())
        self.assertFalse((fresh/"data"/"mail-accounts.key").exists())


if __name__=="__main__":
    unittest.main()

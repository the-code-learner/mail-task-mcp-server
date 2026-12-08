"""Frozen source scheduler/telemetry proofs using the ORIGINAL v9-compatible services.

No network, Portainer, actual mail delivery, live user disk or active worker.
Every original service is instantiated only against brand-new fixture paths.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from datetime import datetime,timedelta,timezone
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from postmaster.core_candidate_operational_probes_v10 import (
    FrozenOperationalStateDenied,
    audit_original_frozen_scheduler_v10,
    audit_original_frozen_tracking_v10,
)
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.link_tracking import LinkTrackingStore
from postmaster.generic_tracking_v983 import GenericTrackedLinkStoreV983


def _copy_sqlite(source:Path,dest:Path)->None:
    with closing(sqlite3.connect(source)) as live:
        with closing(sqlite3.connect(dest)) as target:
            live.backup(target)
            target.execute("PRAGMA journal_mode=DELETE")


@contextmanager
def _edit_frozen(database:Path):
    # Re-seal the *test-only* SQLite copy after crafting corrupt states.
    # Audit itself must NEVER create or remove journal files.
    with closing(sqlite3.connect(database)) as conn:
        try:
            yield conn
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("PRAGMA journal_mode=DELETE")
        except BaseException:
            conn.rollback()
            raise


class Client:
    def __init__(self):
        self.settings=SimpleNamespace(
            email_address="sender@example.test",tracking_default=True,
        )
        self.sent=[]
    def _validate_recipients(self,recipients):
        return list(recipients)
    def suppressed_recipients(self,recipients):
        return []
    def send_email(self,**kwargs):
        raise AssertionError("offline host probe MUST NEVER send email")


class SchedulerProofTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        source=self.root/"source-scheduler.db"
        settings=SchedulerSettings(
            db_path=str(source),default_owner_id="dev",
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
        )
        self.registry=SchedulerEngine(settings)
        self.client=Client()
        self.service=ScheduledEmailService(
            self.registry,lambda _:self.client,
        )
        self.future=(datetime.now(timezone.utc)+timedelta(days=5)).isoformat()
        self.message={
            "to":["receiver@example.test"],"subject":"synthetic approved mail",
            "body":"This is an isolated scheduling record, not a send",
            "track_opens":True,
        }
        self.scheduled=self.service.schedule(
            account_id="fixture",send_at=self.future,
            message=self.message,idempotency_key="cutover-fixture-key",
        )
        self.job_id=self.scheduled["id"]
        self.db=self.root/"offline-scheduler.db"
        _copy_sqlite(source,self.db)

    def audit(self,**kw):
        return audit_original_frozen_scheduler_v10(database=self.db,**kw)

    def test_real_original_scheduler_rows_and_pinned_byte_digest(self):
        before=self.db.read_bytes()
        first=self.audit()
        second=self.audit()
        self.assertEqual(first,second)
        self.assertEqual(first.service,"scheduler")
        self.assertTrue(first.synthetic_offline_only)
        self.assertEqual(dict(first.record_counts)["jobs"],1)
        self.assertGreater(dict(first.record_counts)["job_history"],0)
        self.assertEqual(len(first.as_scheduler_data_digest()),64)
        self.assertEqual(self.db.read_bytes(),before)
        self.assertFalse((self.db.with_name(self.db.name+"-wal")).exists())
        self.assertEqual(self.client.sent,[])

    def test_real_in_doubt_smtp_claim_denied_without_retry(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE jobs SET status='sending' WHERE id=?",(self.job_id,))
            db.execute(
                "INSERT INTO job_history(job_id,occurred_at_utc,event_type,result_json)"
                " VALUES (?,?,?,?)",
                (self.job_id,datetime.now(timezone.utc).isoformat(),"email_send_claimed","{}"),
            )
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"in-doubt"):
            self.audit()
        self.assertEqual(self.client.sent,[])

    def test_claimed_job_requeued_is_never_accepted(self):
        with _edit_frozen(self.db) as db:
            db.execute(
                "INSERT INTO job_history(job_id,occurred_at_utc,event_type,result_json)"
                " VALUES (?,?,?,?)",
                (self.job_id,datetime.now(timezone.utc).isoformat(),"email_send_claimed","{}"),
            )
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"claimed"):
            self.audit()

    def test_duplicate_persistent_idempotency_is_denied(self):
        with _edit_frozen(self.db) as db:
            db.execute(
                "INSERT INTO jobs SELECT 'dup-job',owner_id,project_id,title,description,"
                "action_type,execution_profile_id,payload_json,schedule_type,schedule_value,"
                "timezone,approval_mode,'completed',NULL,scheduled_for_utc,completed_at_utc,"
                "created_at,updated_at,last_run_utc,last_error FROM jobs WHERE id=?",
                (self.job_id,),
            )
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"idempotency"):
            self.audit()

    def test_pending_mail_cannot_drop_original_authorization(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE jobs SET approval_mode='manual_only' WHERE id=?",
                       (self.job_id,))
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"approval"):
            self.audit()

    def test_pending_mail_cannot_change_exact_original_send_time(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE jobs SET next_run_utc='2999-01-01T10:00:00+00:00'"
                       " WHERE id=?",(self.job_id,))
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"due time"):
            self.audit()

    def test_pending_mail_cannot_lose_message_subject_or_address(self):
        import json
        with _edit_frozen(self.db) as db:
            raw=db.execute("SELECT payload_json FROM jobs WHERE id=?",
                           (self.job_id,)).fetchone()[0]
            payload=json.loads(raw)
            payload["message"]["to"]=[]
            db.execute("UPDATE jobs SET payload_json=? WHERE id=?",
                       (json.dumps(payload),self.job_id))
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"approval"):
            self.audit()

    def test_snapshot_preserves_completed_mail_without_new_send(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE jobs SET status='completed',next_run_utc=NULL"
                       " WHERE id=?",(self.job_id,))
            db.execute(
                "INSERT INTO job_history(job_id,occurred_at_utc,event_type,result_json)"
                " VALUES (?,?,?,?)",
                (self.job_id,datetime.now(timezone.utc).isoformat(),"email_send_claimed","{}"),
            )
        self.assertEqual(dict(self.audit().record_counts)["jobs"],1)

    def test_other_original_tasks_remain_passive_and_preserved(self):
        self.registry.create_project(
            owner_id="dev",project_id="synthetic-tasks",name="Other tasks",
        )
        result=self.registry.create_job(
            owner_id="dev",project_id="synthetic-tasks",title="Buy notebook",
            description="passive reminder",action_type="reminder",
            execution_profile_id=None,payload={"note":"read-only task"},
            schedule_type="once",schedule_value=self.future,
            timezone="UTC",approval_mode="manual_only",
        )
        _copy_sqlite(Path(self.registry.settings.db_path),self.db)
        self.assertEqual(dict(self.audit().record_counts)["jobs"],2)
        self.assertEqual(self.client.sent,[])

    def test_original_project_scope_inconsistency_denied(self):
        with _edit_frozen(self.db) as db:
            db.execute(
                "UPDATE projects SET owner_id='unrelated-owner'"
                " WHERE id=(SELECT project_id FROM jobs WHERE id=?)",
                (self.job_id,),
            )
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit()

    def test_missing_original_scheduler_table_denied(self):
        with _edit_frozen(self.db) as db:
            db.execute("DROP TABLE job_history")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"tables"):
            self.audit()

    def test_oversized_snapshot_and_budgeted_rows_denied(self):
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit(max_rows=1)
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit(max_db_bytes=64)

    def test_uncheckpointed_WAL_rejected(self):
        sidecar=self.db.with_name(self.db.name+"-wal")
        sidecar.write_bytes(b"synthetic stale WAL")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"sidecars"):
            self.audit()

    def test_symlinked_scheduler_db_rejected(self):
        other=self.root/"untrusted-scheduler.db"
        other.write_bytes(self.db.read_bytes())
        self.db.unlink()
        self.db.symlink_to(other)
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit()


class TrackingProofTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        source=self.root/"original-analytics.db"
        self.analytics=EmailAnalyticsStore(
            db_path=str(source),key_path=str(self.root/"original-key"),
        )
        self.link_store=LinkTrackingStore(self.analytics)
        self.generic_store=GenericTrackedLinkStoreV983(
            self.analytics,file_store_provider=lambda:None,
        )
        self.campaign=self.analytics.create_campaign(
            account_id="acct-original",sender="owner@example.test",
            subject="sent subject",track_opens=True,amp_used=False,
        )
        self.delivery=self.analytics.create_delivery(
            campaign_id=self.campaign["id"],account_id="acct-original",
            recipient="person@example.test",recipient_role="to",
        )
        self.analytics.record_open(
            self.delivery["tracking_token"],user_agent="synthetic-fixture",
            client_ip="127.0.0.1",
        )
        self.link=self.link_store._insert_link(
            delivery=self.delivery,original_url="https://example.test/a",
            position=0,anchor_text="Read",
        )
        stored=self.link_store.get_by_token(self.link["tracking_token"])
        self.link_store.record_click(stored,user_agent="synthetic",client_ip="127.0.0.1")
        with patch.dict(os.environ,{"PUBLIC_EMAIL_BASE_URL":"https://postmaster.example.test"}):
            generic=self.generic_store.create(
                owner_id="original-owner",project_id="project",
                destination_url="https://example.test/news",label="original link",
                idempotency_key="uniqueness-key",
            )
            self.generic_store.record_click(
                self.generic_store.get_by_token(
                    generic["tracked_url"].split("/")[-1]
                ),user_agent="synthetic",client_ip="127.0.0.1",
            )
        self.db=self.root/"frozen-analytics.db"
        _copy_sqlite(source,self.db)

    def audit(self,**kw):
        return audit_original_frozen_tracking_v10(database=self.db,**kw)

    def test_original_campaign_delivery_open_click_and_generic_events(self):
        original=self.db.read_bytes()
        proof=self.audit()
        counts=dict(proof.record_counts)
        self.assertEqual(proof.service,"tracking")
        self.assertEqual(counts["tracking_campaigns"],1)
        self.assertEqual(counts["tracking_deliveries"],1)
        self.assertEqual(counts["tracking_opens"],1)
        self.assertEqual(counts["tracking_links"],1)
        self.assertEqual(counts["tracking_clicks"],1)
        self.assertEqual(counts["generic_tracking_links"],1)
        self.assertEqual(counts["generic_tracking_clicks"],1)
        self.assertEqual(proof, self.audit())
        self.assertEqual(proof.as_host_tracking_evidence().observed_mode,"read_only")
        self.assertEqual(self.db.read_bytes(),original)
        self.assertNotIn("person@example.test",repr(proof))
        self.assertNotIn("127.0.0.1",repr(proof))

    def test_open_count_missing_original_event_denied(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE tracking_deliveries SET open_count=5")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"aggregate"):
            self.audit()

    def test_open_identity_cannot_cross_account(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE tracking_opens SET account_id='wrong-account'")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"open identity"):
            self.audit()

    def test_campaign_identity_cannot_change(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE tracking_campaigns SET account_id='wrong-account'")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"campaign/account"):
            self.audit()

    def test_link_identity_cannot_cross_delivery(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE tracking_links SET recipient='wrong@example.test'")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"tracked link"):
            self.audit()

    def test_click_identity_cannot_cross_recipient(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE tracking_clicks SET account_id='wrong-account'")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"tracking click"):
            self.audit()

    def test_generic_click_missing_link_fails(self):
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE generic_tracking_clicks SET tracked_link_id='absent'")
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit()

    def test_generic_callback_token_collision_denied(self):
        with _edit_frozen(self.db) as db:
            token=db.execute("SELECT tracking_token FROM tracking_links").fetchone()[0]
            db.execute("UPDATE generic_tracking_links SET tracking_token=?",(token,))
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"callback token"):
            self.audit()

    def test_stored_file_tracked_link_missing_sha_denied(self):
        with _edit_frozen(self.db) as db:
            db.execute(
                "UPDATE generic_tracking_links SET target_type='stored_file',"
                " stored_file_id='file-id',stored_file_sha256=''"
            )
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"target"):
            self.audit()

    def test_frozen_original_analytics_metadata_tampering_changes_digest(self):
        original=self.audit()
        with _edit_frozen(self.db) as db:
            db.execute("UPDATE tracking_campaigns SET subject='changed'")
        modified=self.audit()
        self.assertNotEqual(original.evidence_sha256,modified.evidence_sha256)

    def test_missing_original_tracking_link_table_denied(self):
        with _edit_frozen(self.db) as db:
            db.execute("DROP TABLE tracking_clicks")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"tables"):
            self.audit()

    def test_original_event_budget_requires_full_reconciliation(self):
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit(max_rows=5)

    def test_original_analytics_wal_sidecar_denied(self):
        p=self.db.with_name(self.db.name+"-wal")
        p.write_bytes(b"stale")
        with self.assertRaisesRegex(FrozenOperationalStateDenied,"sidecars"):
            self.audit()

    def test_snapshot_database_symlink_denied(self):
        actual=self.root/"external-copy"
        actual.write_bytes(self.db.read_bytes())
        self.db.unlink()
        self.db.symlink_to(actual)
        with self.assertRaises(FrozenOperationalStateDenied):
            self.audit()


if __name__=="__main__":
    unittest.main()

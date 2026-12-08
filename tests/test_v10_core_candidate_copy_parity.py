"""Lossless OFFLINE three-store parity using real ORIGINAL Postmaster writers.

All fixtures are disposable; no SMTP, Portainer, live v9 disk or network.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from datetime import datetime,timedelta,timezone
import hashlib
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import os

from postmaster.core_candidate_copy_parity_v10 import (
    FrozenMigrationParityDenied,prove_frozen_three_store_parity_v10,
)
from postmaster.file_store import FileStore
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.link_tracking import LinkTrackingStore
from postmaster.generic_tracking_v983 import GenericTrackedLinkStoreV983


def _snapshot(source:Path,target:Path):
    with closing(sqlite3.connect(source)) as live:
        with closing(sqlite3.connect(target)) as frozen:
            live.backup(frozen)
            frozen.execute("PRAGMA journal_mode=DELETE")


@contextmanager
def _edit_frozen(path:Path):
    with closing(sqlite3.connect(path)) as db:
        try:
            yield db
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("PRAGMA journal_mode=DELETE")
        except BaseException:
            db.rollback()
            raise


class _BlockedMail:
    def __init__(self):
        self.settings=SimpleNamespace(
            email_address="sender@example.test",tracking_default=True,
        )
        self.send_calls=0
    def _validate_recipients(self,recipients):
        return list(recipients)
    def suppressed_recipients(self,recipients):
        return []
    def send_email(self,**kwargs):
        self.send_calls+=1
        raise AssertionError("offline migration must not send email")


class FullOriginalToTargetParity(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        src=self.root/"original-live-fixture"
        src.mkdir()
        self.live_files=FileStore(
            db_path=str(src/"files.db"),root=str(src/"files"),
            max_bytes=8*1024*1024,max_total_bytes=32*1024*1024,
        )
        self.content=b"original-bytes-not-a-live-file"*100
        self.f1=self.live_files.save_bytes(
            owner_id="fixture",project_id="a",filename="first.bin",
            data=self.content,
        )
        self.f2=self.live_files.save_bytes(
            owner_id="fixture",project_id="a",filename="second.bin",
            data=self.content,
        )
        self.other=self.live_files.save_bytes(
            owner_id="fixture",project_id=None,filename="other.bin",
            data=b"other-original-binary-data",
        )
        engine=SchedulerEngine(SchedulerSettings(
            db_path=str(src/"scheduler.db"),
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
        ))
        self.mail=_BlockedMail()
        service=ScheduledEmailService(engine,lambda _ : self.mail)
        future=(datetime.now(timezone.utc)+timedelta(days=12)).isoformat()
        self.mail_job=service.schedule(
            account_id="fixture",send_at=future,
            message={"to":["person@example.test"],"subject":"test",
                     "body":"Original SMTP never used","track_opens":True},
            idempotency_key="never-retry-a-scheduled-mail",
        )
        # The original v9 runtime generates raw 32-byte HMAC keys but
        # strips boundary whitespace on a subsequent load. Random bytes
        # can therefore create a rare non-restartable key by chance.
        # Pin a SAFE SYNTHETIC key for this isolated fixture to make the
        # source/restart test deterministic; the real migration verifier
        # still rejects transformed original user key bytes.
        synthetic_tracking_key=src/"analytics.key"
        synthetic_tracking_key.write_bytes(b"K"*32)
        synthetic_tracking_key.chmod(0o600)
        self.analytics=EmailAnalyticsStore(
            db_path=str(src/"analytics.db"),key_path=str(synthetic_tracking_key),
        )
        links=LinkTrackingStore(self.analytics)
        generic=GenericTrackedLinkStoreV983(
            self.analytics,file_store_provider=lambda:self.live_files,
        )
        campaign=self.analytics.create_campaign(
            account_id="fixture",sender="sender@example.test",
            subject="real-original",track_opens=True,amp_used=False,
        )
        delivery=self.analytics.create_delivery(
            campaign_id=campaign["id"],account_id="fixture",
            recipient="person@example.test",recipient_role="to",
        )
        self.analytics.record_open(delivery["tracking_token"],client_ip="127.0.0.1")
        link=links._insert_link(
            delivery=delivery,original_url="https://example.test/a",
            position=0,anchor_text="Read",
        )
        links.record_click(links.get_by_token(link["tracking_token"]),
                           client_ip="127.0.0.1")
        # Original tracked-file authoring needs a synthetic public origin,
        # but the later offline migration audit does not use HTTP/network.
        with patch.dict(os.environ,{"PUBLIC_EMAIL_BASE_URL":"https://postmaster.example.test"}):
            self.tracked_file=generic.create_file(
                owner_id="fixture",project_id="a",file_id=self.f1["id"],
                label="Original downloadable file",
                idempotency_key="file-original-immutable",
            )
        self.original_dir=self.root/"original-frozen"
        self.original_dir.mkdir()
        self.staged_dir=self.root/"proposed-copy"
        self.staged_dir.mkdir()
        sources={
            "file_store":src/"files.db",
            "scheduler":src/"scheduler.db",
            "tracking":src/"analytics.db",
        }
        self.original={
            name:self.original_dir/(name+".db") for name in sources
        }
        self.staged={
            name:self.staged_dir/(name+".db") for name in sources
        }
        for name,path in sources.items():
            _snapshot(path,self.original[name])
            shutil.copyfile(self.original[name],self.staged[name])
        self.original_file_root=self.original_dir/"files"
        self.staged_file_root=self.staged_dir/"files"
        shutil.copytree(src/"files",self.original_file_root)
        shutil.copytree(src/"files",self.staged_file_root)
        self.pin={
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in self.original.items()
        }

    def check(self,**kwargs):
        return prove_frozen_three_store_parity_v10(
            original=self.original,staged=self.staged,
            expected_original_database_sha256=self.pin,
            original_file_root=self.original_file_root,
            staged_file_root=self.staged_file_root,
            **kwargs,
        )

    def test_real_original_three_store_exact_preservation_and_dedup(self):
        original_hashes={
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in self.original.items()
        }
        receipt=self.check()
        self.assertTrue(receipt.three_store_only)
        self.assertFalse(receipt.production_migration_authorized)
        self.assertGreaterEqual(receipt.compared_tables,15)
        self.assertGreater(receipt.compared_rows,10)
        self.assertEqual(receipt.verified_original_file_blobs,2)
        self.assertEqual(receipt.verified_staged_file_blobs,2)
        self.assertEqual(receipt.active_tracked_file_links,1)
        self.assertEqual(len(receipt.logical_parity_sha256),64)
        self.assertEqual(self.check(),receipt)
        self.assertEqual(self.mail.send_calls,0)
        self.assertEqual({
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in self.original.items()
        },original_hashes)

    def test_additive_target_columns_do_not_drop_original_values(self):
        with _edit_frozen(self.staged["scheduler"]) as db:
            db.execute("ALTER TABLE jobs ADD COLUMN v10_optional_note TEXT")
        receipt=self.check()
        self.assertGreater(receipt.compared_rows,10)

    def test_additional_target_tables_are_allowed_without_erasing_source(self):
        with _edit_frozen(self.staged["scheduler"]) as db:
            db.execute("CREATE TABLE v10_extra(id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO v10_extra VALUES('new-v10-only')")
        self.assertTrue(self.check().three_store_only)

    def test_original_job_removed_from_target_rejected_even_without_smtp_side_effect(self):
        with _edit_frozen(self.staged["scheduler"]) as db:
            db.execute("DELETE FROM jobs")
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"lost or changed"):
            self.check()
        self.assertEqual(self.mail.send_calls,0)

    def test_original_scheduled_mail_payload_changed_to_other_valid_content_rejected(self):
        import json
        with _edit_frozen(self.staged["scheduler"]) as db:
            payload=json.loads(db.execute(
                "SELECT payload_json FROM jobs"
            ).fetchone()[0])
            payload["message"]["subject"]="Different still valid subject"
            db.execute("UPDATE jobs SET payload_json=?",(json.dumps(payload),))
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"lost or changed"):
            self.check()

    def test_original_email_history_removed_from_target_rejected(self):
        with _edit_frozen(self.staged["scheduler"]) as db:
            db.execute("DELETE FROM job_history")
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_source_digest_pin_blocks_rewriting_history_before_copy(self):
        with _edit_frozen(self.original["scheduler"]) as db:
            db.execute("UPDATE jobs SET title='tampered-original'")
        shutil.copyfile(self.original["scheduler"],self.staged["scheduler"])
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"source database SHA-256"):
            self.check()

    def test_tracking_click_deleted_even_if_aggregates_remain_consistent(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute("DELETE FROM tracking_clicks")
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"lost or changed"):
            self.check()

    def test_tracking_campaign_subject_modified_still_rejected(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute("UPDATE tracking_campaigns SET subject='rewritten'")
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"lost or changed"):
            self.check()

    def test_original_open_event_removed_and_forged_aggregate_rejected(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute("DELETE FROM tracking_opens")
            db.execute(
                "UPDATE tracking_deliveries SET open_count=0,"
                "first_open_at='',last_open_at=''"
            )
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"lost or changed"):
            self.check()

    def test_original_file_store_blob_missing_from_staged_snapshot(self):
        digest=self.f1["sha256"]
        path=self.staged_file_root/"blobs"/digest[:2]/digest[2:]
        path.unlink()
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_original_file_store_blob_rewritten_in_place_is_rejected(self):
        digest=self.f1["sha256"]
        path=self.staged_file_root/"blobs"/digest[:2]/digest[2:]
        path.write_bytes(b"evil-content")
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_file_index_row_deleted_while_blob_kept_does_not_pass(self):
        with _edit_frozen(self.staged["file_store"]) as db:
            db.execute("DELETE FROM stored_files WHERE id=?",(self.other["id"],))
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_tracked_file_owner_mismatch_is_not_equivalent_to_original(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute(
                "UPDATE generic_tracking_links SET owner_id='other-owner' "
                "WHERE target_type='stored_file'"
            )
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_tracked_file_sha_pin_mismatch_blocks_active_capability(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute(
                "UPDATE generic_tracking_links SET stored_file_sha256=? "
                "WHERE target_type='stored_file'",
                ("f"*64,),
            )
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_original_source_active_link_to_missing_file_requires_review(self):
        with _edit_frozen(self.original["tracking"]) as db:
            db.execute(
                "UPDATE generic_tracking_links SET stored_file_id='deleted' "
                "WHERE target_type='stored_file'"
            )
        self.pin["tracking"]=hashlib.sha256(
            self.original["tracking"].read_bytes()
        ).hexdigest()
        shutil.copyfile(self.original["tracking"],self.staged["tracking"])
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_lost_autoincrement_next_value_is_rejected(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute(
                "UPDATE sqlite_sequence SET seq=0 "
                "WHERE name='tracking_clicks'"
            )
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"autoincrement"):
            self.check()

    def test_deleted_original_table_requires_explicit_adapter(self):
        with _edit_frozen(self.staged["tracking"]) as db:
            db.execute("DROP TABLE tracking_clicks")
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check()

    def test_target_wal_sidecar_not_accepted(self):
        sidecar=self.staged["tracking"].with_name("tracking.db-wal")
        sidecar.write_bytes(b"pending")
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"journal"):
            self.check()

    def test_tracked_file_scope_is_compatible_with_global_file(self):
        # The original owner-global file may be used by a link in any project
        # of that owner; this is established FileStore include_global behavior.
        with _edit_frozen(self.original["tracking"]) as db:
            db.execute(
                "UPDATE generic_tracking_links SET stored_file_id=?,"
                " stored_file_sha256=?,stored_file_created_at=?,"
                " stored_file_size_bytes=? WHERE target_type='stored_file'",
                (self.other["id"],self.other["sha256"],
                 self.other["created_at"],self.other["size_bytes"]),
            )
        self.pin["tracking"]=hashlib.sha256(
            self.original["tracking"].read_bytes()
        ).hexdigest()
        shutil.copyfile(self.original["tracking"],self.staged["tracking"])
        self.assertEqual(self.check().active_tracked_file_links,1)

    def test_reject_partial_snapshot_mapping_or_untrusted_pins(self):
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"three original"):
            prove_frozen_three_store_parity_v10(
                original={k:v for k,v in self.original.items() if k!="tracking"},
                staged=self.staged,
                expected_original_database_sha256=self.pin,
                original_file_root=self.original_file_root,
                staged_file_root=self.staged_file_root,
            )
        self.pin["scheduler"]="0"*64
        with self.assertRaisesRegex(FrozenMigrationParityDenied,"source database SHA-256"):
            self.check()

    def test_record_budget_denial_is_not_a_partial_success(self):
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check(max_rows=8)
        with self.assertRaises(FrozenMigrationParityDenied):
            self.check(max_db_bytes=128)

    def test_no_secret_recipient_or_original_content_in_report(self):
        proof=self.check()
        self.assertNotIn("person@example.test",repr(proof))
        self.assertNotIn("original-bytes",repr(proof))
        self.assertNotIn("never-retry",repr(proof))


if __name__=="__main__":
    unittest.main()

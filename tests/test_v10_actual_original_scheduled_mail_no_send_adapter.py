"""Real frozen original v9 ScheduledEmail × ReliabilityStore mail migration.

One original V3 DATA+CODE source backup, actual stage_verified_upgrade,
genuine SQLite scheduler/reliability rows, HMAC-sealed separate v10 SQLite
holds, full readback and kernel-process races. NEVER calls real SMTP.
"""
from __future__ import annotations

from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from test_v10_original_smtp_replay_fence import (
    OriginalV9DualSMTPReplayFenceTests,_MAIL,
)
from test_v10_manifest_pinned_nine_service_preflight import (
    FullyPinnedOriginalNineServiceMailPreflightTests,
)
from v10_original_db_secret_inventory_gate import (
    audit_strict_original_db_secret_inventory_v10,
)
from v10_external_config_audit import read_private_env_values
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade,verify_upgrade_stage
from v10_original_scheduled_mail_no_send_adapter import (
    V10OriginalScheduledMailAdapterDenied,
    create_original_scheduled_mail_holds,
    verify_original_scheduled_mail_holds,
)


class RealOriginalV9ScheduledMailNoSendMigrationTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot real source-based v9 SMTP no-send migration")
        self.base=OriginalV9DualSMTPReplayFenceTests(
            "test_exact_original_pending_safe_no_send_preserves_file_bytes"
        )
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.root=Path(self.base.scheduler.parent)
        # Rehome actual v9 SQLite fixtures to original /data-equivalent
        # while the full original CODE snapshot stays a sibling root.
        self.data=self.root/"original-v9-data"
        self.data.mkdir(mode=0o700)
        scheduler=self.data/"scheduler.db"
        reliability=self.data/"email-analytics.db"
        self.base.scheduler.rename(scheduler)
        self.base.analytics.rename(reliability)
        self.base.scheduler=scheduler
        self.base.analytics=reliability
        (self.data/"mail-accounts.key").write_bytes(b"synthetic\x00encrypted-v9-account")
        (self.data/"mail-accounts.key").chmod(0o600)
        (self.data/"stored-files").mkdir(mode=0o700)
        (self.data/"stored-files"/"message-asset").write_bytes(b"original\x00file")
        self.code=self.root/"original-v9-code"
        (self.code/"releases"/"9.8.11").mkdir(parents=True)
        (self.code/"releases"/"9.8.11"/"VERSION").write_text("v9.8.11")
        (self.code/"current").symlink_to("releases/9.8.11",target_is_directory=True)
        (self.code/".postmaster-runtime-control.json").write_text(json.dumps({
            "selector":"latest","release_channel":"stable_beta","check_updates_once":False,
        }))
        self.backup=self.root/"verified-original-v9-backup"
        self.stage=self.root/"candidate-v10"
        self.key=os.urandom(32)
        # Exact safe CI source-root name required by the adapter.
        self.sandbox=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-mail-adapter-ci-",dir="/tmp",
        )
        self.addCleanup(self.sandbox.cleanup)
        self.workspace=Path(self.sandbox.name)
        self.stage=self.workspace/"candidate-v10"
        self.backup=self.workspace/"original-v9-backup"
        # Actual original data/code remain under the fixture's distinct root.
        self.before=None
        self.sha=None

    def freeze(self):
        self.before=(
            hashlib.sha256(self.base.scheduler.read_bytes()).digest(),
            hashlib.sha256(self.base.analytics.read_bytes()).digest(),
            hashlib.sha256((self.data/"mail-accounts.key").read_bytes()).digest(),
            hashlib.sha256((self.data/"stored-files"/"message-asset").read_bytes()).digest(),
            hashlib.sha256((self.code/"current"/"VERSION").read_bytes()).digest(),
        )
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.sha=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        result=stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.sha,
            protected=(self.data,self.code),
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["activation_allowed"])
        return self.sha

    def assert_original_untouched(self):
        self.assertIsNotNone(self.before)
        self.assertEqual(self.before,(
            hashlib.sha256(self.base.scheduler.read_bytes()).digest(),
            hashlib.sha256(self.base.analytics.read_bytes()).digest(),
            hashlib.sha256((self.data/"mail-accounts.key").read_bytes()).digest(),
            hashlib.sha256((self.data/"stored-files"/"message-asset").read_bytes()).digest(),
            hashlib.sha256((self.code/"current"/"VERSION").read_bytes()).digest(),
        ))

    def create(self,*,key=None,pin=None):
        return create_original_scheduled_mail_holds(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.sha if pin is None else pin,
            host_integrity_key=self.key if key is None else key,
        )

    def verify(self,*,key=None,pin=None):
        return verify_original_scheduled_mail_holds(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.sha if pin is None else pin,
            host_integrity_key=self.key if key is None else key,
        )

    def add_mail(self,job,status,composer,due="2999-01-01T10:00:00+00:00"):
        payload=dict(_MAIL,idempotency_key=composer)
        with sqlite3.connect(self.base.scheduler) as db:
            db.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",
                (job,"scheduled_email_send",status,"automatic","once",due,
                 json.dumps(payload)),
            )

    def test_real_original_v9_future_job_becomes_hmac_sealed_held_never_send(self):
        self.freeze()
        result=self.create()
        self.assertEqual(result["original_scheduler_mail_jobs_accounted_for"],1)
        self.assertEqual(result["future_scheduled_jobs_held_for_owner_review"],1)
        self.assertFalse(result["automatic_delivery_allowed"])
        self.assertFalse(result["smtp_or_scheduler_worker_launched"])
        self.assertFalse(result["production_ready"])
        self.assertEqual(self.verify(),result)
        self.assertTrue(verify_upgrade_stage(
            self.backup,self.stage,expected_manifest_sha256=self.sha,
        )["entire_original_code_archived"])
        self.assert_original_untouched()

    def test_runtime_and_composer_smtp_identities_are_both_sealed_not_plaintext(self):
        self.freeze()
        self.create()
        ledger=self.stage/"v10-mail-adapter"/"original-v9-mail-holds.sqlite3"
        self.assertNotIn(b"alice@example.test",ledger.read_bytes())
        self.assertNotIn(b"hidden@example.test",ledger.read_bytes())
        self.assertNotIn(b"composer-once-01",ledger.read_bytes())
        self.assertNotIn(b"scheduled-job_original",ledger.read_bytes())
        self.assertNotIn(b"synthetic original",ledger.read_bytes())
        with sqlite3.connect(f"file:{ledger}?mode=ro",uri=True) as db:
            row=db.execute(
                "SELECT job_hmac,runtime_smtp_key_hmac,composer_key_hmac,"
                "no_send_disposition FROM sealed_original_v9_mail"
            ).fetchone()
        self.assertEqual(len(row[0]),64)
        self.assertEqual(len(row[1]),64)
        self.assertEqual(len(row[2]),64)
        self.assertEqual(len({row[0],row[1],row[2]}),3)
        self.assertEqual(row[3],"future_or_due_owner_review_hold")
        self.assert_original_untouched()

    def test_historical_completed_failed_and_cancelled_jobs_never_requeued(self):
        self.add_mail("sent-old","completed","historical-composer-sent")
        self.add_mail("failed-old","failed","historical-composer-failed")
        self.add_mail("cancelled-old","cancelled","historical-composer-cancel")
        self.freeze()
        receipt=self.create()
        self.assertEqual(receipt["original_scheduler_mail_jobs_accounted_for"],4)
        self.assertEqual(receipt["historical_jobs_retained_not_requeued"],3)
        self.assertEqual(self.verify(),receipt)
        self.assert_original_untouched()

    def test_paused_and_waiting_approval_jobs_remain_held_without_new_consent(self):
        self.add_mail("paused-old","paused","composer-paused")
        self.add_mail("waiting-old","waiting_approval","composer-waiting")
        self.freeze()
        result=self.create()
        self.assertEqual(result["paused_or_unapproved_jobs_held"],2)
        self.assertEqual(result["future_scheduled_jobs_held_for_owner_review"],1)
        self.assertFalse(result["automatic_delivery_allowed"])
        self.assert_original_untouched()

    def test_already_past_due_original_scheduled_mail_requires_review_not_send(self):
        with sqlite3.connect(self.base.scheduler) as db:
            db.execute(
                "UPDATE jobs SET next_run_utc='2000-01-01T00:00:00+00:00'"
            )
        self.freeze()
        result=self.create()
        self.assertEqual(result["past_due_jobs_quarantined"],1)
        self.assertEqual(result["future_scheduled_jobs_held_for_owner_review"],0)
        self.assertFalse(result["automatic_delivery_allowed"])
        self.assert_original_untouched()

    def test_frozen_original_review_time_remains_readable_after_due_date_rollover(self):
        self.freeze()
        first=self.create()
        self.assertEqual(first["future_scheduled_jobs_held_for_owner_review"],1)
        # Simulate the ORIGINAL v9 scheduling audit's clock moving beyond
        # the pending delivery date. The v10 no-send HMAC ledger must remain
        # valid, with the originally pinned classification and zero sends.
        class MuchLaterUTC(datetime):
            @classmethod
            def now(cls,tz=None):
                later=cls(4000,1,1,tzinfo=timezone.utc)
                return later if tz is not None else later.replace(tzinfo=None)
        with patch("v10_scheduled_mail_cutover_audit.datetime",MuchLaterUTC):
            reopened=self.verify()
        self.assertEqual(reopened,first)
        self.assertFalse(reopened["automatic_delivery_allowed"])
        self.assert_original_untouched()

    def test_original_submitted_smtp_attempt_fences_before_creating_any_ledger(self):
        self.base.attempt(state="submitted")
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assertFalse((self.stage/"v10-mail-adapter").exists())
        self.assert_original_untouched()

    def test_original_sent_smtp_attempt_fences_apparent_scheduled_job(self):
        self.base.attempt(state="sent")
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_original_claim_history_fences_uncommitted_smtp_handoff(self):
        with sqlite3.connect(self.base.scheduler) as db:
            db.execute(
                "INSERT INTO job_history(job_id,event_type) VALUES (?,?)",
                ("job_original","email_send_claimed"),
            )
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_original_in_doubt_sending_status_must_never_restart_mail(self):
        with sqlite3.connect(self.base.scheduler) as db:
            db.execute("UPDATE jobs SET status='sending'")
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_original_new_unsubscribe_on_hidden_bcc_blocks_import(self):
        self.base.suppress(recipient="hidden@example.test",active=1)
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_missing_original_scheduler_claim_history_requires_versioned_adapter(self):
        with sqlite3.connect(self.base.scheduler) as db:
            db.execute("DROP TABLE job_history")
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_duplicate_original_composer_idempotency_denied_not_silently_dropped(self):
        self.add_mail("reused-composer","completed","composer-once-01")
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_tampered_staged_original_sqlite_rejected_even_with_valid_sealed_ledger(self):
        self.freeze()
        self.create()
        with sqlite3.connect(self.stage/"data"/"scheduler.db") as db:
            db.execute("UPDATE jobs SET status='cancelled' WHERE id='job_original'")
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.verify()
        self.assert_original_untouched()

    def test_tampered_derived_mail_ledger_detected_by_source_bound_hmac(self):
        self.freeze()
        self.create()
        ledger=self.stage/"v10-mail-adapter"/"original-v9-mail-holds.sqlite3"
        with sqlite3.connect(ledger) as db:
            db.execute(
                "UPDATE sealed_original_v9_mail SET "
                "no_send_disposition='historical_closed'"
            )
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.verify()
        self.assert_original_untouched()

    def test_wrong_host_hmac_secret_and_pin_are_unconditionally_refused(self):
        self.freeze()
        self.create()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.verify(key=os.urandom(32))
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.verify(pin="f"*64)
        self.assert_original_untouched()

    def test_existing_or_incomplete_ledger_cannot_be_recreated_or_silently_resumed(self):
        self.freeze()
        self.create()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assertEqual(self.verify()["original_scheduler_mail_jobs_accounted_for"],1)
        self.assert_original_untouched()

    def test_real_two_linux_writers_race_one_creates_signed_mail_hold_ledger(self):
        self.freeze()
        # This is ONLY a random synthetic nonproduction CI key and synthetic
        # original v9 snapshot, never an actual operator HMAC/secret.
        script=r"""
import sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
from v10_original_scheduled_mail_no_send_adapter import (
    create_original_scheduled_mail_holds,V10OriginalScheduledMailAdapterDenied,
)
try:
    create_original_scheduled_mail_holds(
        backup=Path(sys.argv[1]),stage=Path(sys.argv[2]),
        expected_manifest_sha256=sys.argv[3],
        host_integrity_key=bytes.fromhex(sys.argv[4]),
    )
    print("CLAIMED",flush=True)
except V10OriginalScheduledMailAdapterDenied:
    print("DENIED",flush=True)
"""
        params=[
            sys.executable,"-c",script,
            str(self.backup),str(self.stage),self.sha,self.key.hex(),
        ]
        a=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        b=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: a.poll() is None and a.kill())
        self.addCleanup(lambda: b.poll() is None and b.kill())
        outcomes=[p.communicate(timeout=18)[0].decode().strip() for p in (a,b)]
        self.assertEqual(sorted(outcomes),["CLAIMED","DENIED"])
        self.assertEqual((a.returncode,b.returncode),(0,0))
        self.assertEqual(self.verify()["original_scheduler_mail_jobs_accounted_for"],1)
        self.assert_original_untouched()

    def test_real_sigkill_before_sqlite_commit_quarantines_partial_ledger(self):
        self.freeze()
        script=r"""
import os,signal,sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
import v10_original_scheduled_mail_no_send_adapter as adapter
real=adapter._db_open
def kill_before_commit(path):
    os.kill(os.getpid(),signal.SIGKILL)
adapter._db_open=kill_before_commit
adapter.create_original_scheduled_mail_holds(
    backup=Path(sys.argv[1]),stage=Path(sys.argv[2]),
    expected_manifest_sha256=sys.argv[3],
    host_integrity_key=bytes.fromhex(sys.argv[4]),
)
"""
        proc=subprocess.Popen(
            [sys.executable,"-c",script,str(self.backup),str(self.stage),
             self.sha,self.key.hex()],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        )
        self.assertEqual(proc.wait(timeout=16),-signal.SIGKILL)
        self.assertTrue((self.stage/"v10-mail-adapter").is_dir())
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.verify()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def test_malicious_original_db_symlink_and_wal_sidecar_fail_closed(self):
        self.freeze()
        scheduler=self.stage/"data"/"scheduler.db"
        true_source=scheduler.with_name("scheduler-redirect.db")
        scheduler.rename(true_source)
        scheduler.symlink_to(true_source.name)
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        scheduler.unlink()
        true_source.rename(scheduler)
        # Uncheckpointed sidecar must never be treated as a frozen snapshot.
        (self.stage/"data"/"scheduler.db-wal").write_bytes(b"forged WAL")
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create()
        self.assert_original_untouched()

    def _real_original_nine_service(self,*,late_unsubscribe:bool=False):
        actual=FullyPinnedOriginalNineServiceMailPreflightTests(
            "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
        )
        actual.setUp()
        self.addCleanup(actual.doCleanups)
        if late_unsubscribe:
            with sqlite3.connect(actual.data/"scheduler.db") as db:
                row=db.execute(
                    "SELECT id,payload_json FROM jobs "
                    "WHERE action_type='scheduled_email_send' AND status='scheduled'"
                ).fetchone()
                self.assertIsNotNone(row)
                payload=json.loads(row[1])
                # This recipient is already ACTIVE in the ORIGINAL v9
                # ReliabilityStore; the new adapter cannot resurrect send
                # authority by retaining a previously approved job.
                payload["message"]["bcc"]=["unsubscribed.person@example.test"]
                db.execute(
                    "UPDATE jobs SET payload_json=? WHERE id=?",
                    (json.dumps(payload),row[0]),
                )
        backup=self.workspace/"fully-real-v9-nine-service-backup"
        stage=self.workspace/"fully-real-v9-nine-service-stage"
        create_offline_backup(
            {"data":actual.data,"code":actual.code},
            backup,stopped_confirmed=True,
        )
        pin=hashlib.sha256(
            (backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        stage_verified_upgrade(
            backup,stage,expected_manifest_sha256=pin,
            protected=(actual.data,actual.code),
        )
        return actual,backup,stage,pin

    def test_all_real_original_nine_services_eight_sqlite_and_keys_migrate_mail_hold(self):
        actual,backup,stage,pin=self._real_original_nine_service()
        report=audit_strict_original_db_secret_inventory_v10(
            backup=backup,stage=stage,
            expected_manifest_sha256=pin,
            old_environment=read_private_env_values(actual.original_env),
            candidate_environment=read_private_env_values(actual.candidate_env),
        )
        self.assertTrue(report["strict_original_db_secret_inventory_source_pinned"])
        self.assertEqual(report["original_sqlite_databases_classified"],8)
        self.assertEqual(report["original_secret_containers_classified"],3)
        receipt=create_original_scheduled_mail_holds(
            backup=backup,stage=stage,expected_manifest_sha256=pin,
            host_integrity_key=self.key,
            reliability_relative="analytics.db",
        )
        self.assertEqual(receipt["original_scheduler_mail_jobs_accounted_for"],1)
        self.assertEqual(receipt["future_scheduled_jobs_held_for_owner_review"],1)
        self.assertFalse(receipt["automatic_delivery_allowed"])
        self.assertEqual(
            verify_original_scheduled_mail_holds(
                backup=backup,stage=stage,expected_manifest_sha256=pin,
                host_integrity_key=self.key,reliability_relative="analytics.db",
            ),receipt,
        )
        # Original v9 supports configured/non-root key locations. Never
        # invent a universal top-level filename. Reverify the FULL V3
        # DATA+CODE inventory, including every manifest-classified secret.
        self.assertTrue(verify_upgrade_stage(
            backup,stage,expected_manifest_sha256=pin,
        )["entire_original_code_archived"])
        self.assertNotIn("unsubscribed.person@example.test",repr(receipt))

    def test_all_real_original_nine_service_late_unsubscribe_denies_migration(self):
        actual,backup,stage,pin=self._real_original_nine_service(
            late_unsubscribe=True,
        )
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            create_original_scheduled_mail_holds(
                backup=backup,stage=stage,expected_manifest_sha256=pin,
                host_integrity_key=self.key,reliability_relative="analytics.db",
            )
        self.assertFalse((stage/"v10-mail-adapter").exists())
        self.assertTrue((stage/"data"/"scheduler.db").is_file())
        self.assertTrue((stage/"data"/"analytics.db").is_file())
        self.assertTrue(verify_upgrade_stage(
            backup,stage,expected_manifest_sha256=pin,
        )["entire_original_code_archived"])

    def test_requires_explicit_development_only_environment_and_host_key(self):
        self.freeze()
        with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
            self.create(key=b"wrong")
        with patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"0"}):
            with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
                self.create()
        with patch.dict(os.environ,{"SMTP_HOST":"smtp.operator.example"}):
            with self.assertRaises(V10OriginalScheduledMailAdapterDenied):
                self.create()
        self.assertFalse((self.stage/"v10-mail-adapter").exists())
        self.assert_original_untouched()


if __name__=="__main__":
    unittest.main()

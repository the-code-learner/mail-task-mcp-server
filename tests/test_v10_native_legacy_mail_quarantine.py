"""Original v9 scheduled SMTP jobs NEVER become runnable in native v10 Core.

All original job records come from the REAL legacy SchedulerEngine via
complete externally pinned data+code backup and independent rollback clone.
The native quarantine never creates a new scheduler, mail client or socket.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_legacy_mail_quarantine import (
    NativeV10LegacyMailHandoffDenied,
)
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original old v9 SMTP handoff requires nonroot fixture")
class NativeV10LegacySMTPQuarantineTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"native-core-original-smtp-quarantine"
        self.private.mkdir(mode=0o700)
        self.broker_path=self.private/"broker.sqlite"

    def core(self,*,actor="default",tenant="scheduled-migration-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            candidate_environment=f.new_env,
            broker_db=self.broker_path,
            runtime_uid=os.geteuid(),
            principal_id=actor,tenant_id=tenant,
        ))

    def test_original_scheduled_mail_is_quarantined_not_claimed_or_sent(self):
        core=self.core()
        self.assertTrue(core.status()["original_smtp_handoff_quarantined"])
        self.assertFalse(core.status()["mail_send_enabled"])
        report=core.original_smtp_quarantine.scoped_review()
        self.assertTrue(report["ok"])
        self.assertFalse(report["automatic_replay_allowed"])
        self.assertFalse(report["smtp_send_possible"])
        self.assertFalse(report["live_cutover_authorized"])
        self.assertEqual(report["scoped_total"],1)
        self.assertEqual(len(report["original_v9_mail_jobs"]),1)
        row=report["original_v9_mail_jobs"][0]
        self.assertEqual(row["original_job_id"],"job_original_mail_send")
        self.assertEqual(row["original_status"],"scheduled")
        self.assertFalse(row["previously_claimed_by_v9"])
        self.assertEqual(
            row["handoff_state"],"QUARANTINED_NEVER_EXECUTE",
        )
        self.assertFalse(hasattr(core.original_smtp_quarantine,"claim"))
        self.assertFalse(hasattr(core.original_smtp_quarantine,"send"))
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_only_original_owner_project_may_view_quarantine_records(self):
        self.core()
        for actor,tenant in (
            ("original-owner","original-project"),
            ("default","different-project"),
            ("different-owner","scheduled-migration-project"),
        ):
            with self.subTest(actor=actor,tenant=tenant):
                view=self.core(actor=actor,tenant=tenant)
                report=view.original_smtp_quarantine.scoped_review()
                self.assertEqual(report["scoped_total"],0)
                self.assertEqual(report["original_v9_mail_jobs"],[])
                self.assertFalse(report["automatic_replay_allowed"])

    def test_persistent_core_history_contains_sha_only_never_payload_or_key(self):
        self.core()
        raw=self.broker_path.read_bytes()
        for forbidden in (
            b"original-no-double-send-key",
            b"recipient@example.test",
            b"future original queued email",
            b"message-original@example.test",
            b"explicit_schedule",
        ):
            self.assertNotIn(forbidden,raw)
        with sqlite3.connect(self.broker_path) as db:
            row=db.execute(
                "SELECT original_job_id,legacy_status,source_digest,"
                "idempotency_digest,dispatch_state "
                "FROM v10_original_smtp_quarantine"
            ).fetchone()
            self.assertEqual(row[0],"job_original_mail_send")
            self.assertEqual(row[1],"scheduled")
            self.assertEqual(len(row[2]),64)
            self.assertEqual(len(row[3]),64)
            self.assertEqual(row[4],"QUARANTINED_NEVER_EXECUTE")
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_original_smtp_quarantine"
            ).fetchone()[0],1)

    def test_restart_is_exactly_idempotent_no_second_legacy_enqueue(self):
        self.core()
        for _ in range(3):
            again=self.core()
            self.assertEqual(
                again.original_smtp_quarantine.scoped_review()["scoped_total"],1,
            )
        with sqlite3.connect(self.broker_path) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_original_smtp_quarantine"
            ).fetchone()[0],1)

    def test_corrupted_existing_core_quarantine_entry_denies_restart(self):
        self.core()
        with sqlite3.connect(self.broker_path) as db:
            db.execute(
                "UPDATE v10_original_smtp_quarantine "
                "SET source_digest=? WHERE original_job_id=?",
                ("0"*64,"job_original_mail_send"),
            )
        with self.assertRaises(NativeV10LegacyMailHandoffDenied):
            self.core()

    def test_no_original_job_can_disappear_from_local_ledger_on_next_boot(self):
        self.core()
        with sqlite3.connect(self.broker_path) as db:
            db.execute(
                "INSERT INTO v10_original_smtp_quarantine("
                "original_job_id,owner_id,tenant_id,legacy_status,"
                "source_digest,idempotency_digest,previously_claimed,"
                "source_manifest_sha256,admitted_unix,dispatch_state)"
                " VALUES(?,?,?,?,?,?,?,?,?,'QUARANTINED_NEVER_EXECUTE')",
                (
                    "forged-old-job","default","scheduled-migration-project",
                    "scheduled","a"*64,"b"*64,0,self.f.original.pin,0,
                ),
            )
        with self.assertRaises(NativeV10LegacyMailHandoffDenied):
            self.core()

    def test_quarantine_listing_is_bounded_and_contains_no_smtp_content(self):
        core=self.core()
        for limit,offset in ((0,0),(101,0),(1,-1),(True,0),(10,10001)):
            with self.subTest(limit=limit,offset=offset):
                with self.assertRaises(NativeV10LegacyMailHandoffDenied):
                    core.original_smtp_quarantine.scoped_review(
                        limit=limit,offset=offset,
                    )
        raw=json.dumps(
            core.original_smtp_quarantine.scoped_review(limit=1),
            sort_keys=True,
        )
        for forbidden in (
            "recipient@example.test","original-no-double-send-key",
            "future original queued email","payload_json",
            "smtp_password","tracking_token",
        ):
            self.assertNotIn(forbidden,raw)

    def test_legacy_job_state_change_after_pinned_backup_fails_core_preflight(self):
        f=self.f
        db_path=f.stage/"data"/"scheduler.db"
        with sqlite3.connect(db_path) as db:
            db.execute(
                "UPDATE jobs SET status='completed' WHERE id=?",
                ("job_original_mail_send",),
            )
        # The full Core origin gate checks the source snapshot even
        # before this quarantine module imports old scheduler metadata.
        with self.assertRaises(PermissionError):
            self.core()

    def test_fresh_core_has_no_legacy_jobs_never_creates_original_scheduler(self):
        from v10_state_transition import prepare_fresh
        root=self.f.original.root/"new-empty-v10-quarantine"
        prepare_fresh(root)
        e=self.f.original.root/"new-empty-v10-quarantine.env"
        e.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n")
        e.chmod(0o600)
        core=NativeV10Core(settings=NativeV10CoreSettings(
            mode="fresh",staged=root,candidate_environment=e,
            broker_db=self.broker_path,runtime_uid=os.geteuid(),
            principal_id="original-owner",tenant_id="original-project",
        ))
        self.assertEqual(core.original_smtp_quarantine.scoped_review()[
            "original_v9_mail_jobs"],[])
        self.assertFalse((root/"data"/"scheduler.db").exists())
        self.assertFalse(core.status()["mail_send_enabled"])


if __name__=="__main__":
    unittest.main()

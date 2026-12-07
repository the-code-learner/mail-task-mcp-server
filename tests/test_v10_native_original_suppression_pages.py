"""Complete large original v9 suppression/unsuppress history in sealed pages.

ARCHIVE ONLY: even 2,000+ original historical proofs are not silently
promoted to current recipients' opt-out policy. That separately
authenticated projection is a later release blocker; SMTP remains OFF.
"""
from __future__ import annotations

import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.delivery_reliability import ReliabilityStore
from postmaster.v10_core_legacy_suppression_import import (
    NativeV10LegacySuppressionImport,NativeV10LegacySuppressionDenied,
)
from postmaster.v10_core_original_suppression_pages import (
    NativeV10OriginalSuppressionPagesDenied,
)
from postmaster.v10_core_mail_drafts import NativeV10MailDraftDenied
from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import create_offline_backup,verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 source and native private state require nonroot")
class NativeV10OriginalHistoryPagesTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        self.private=f.original.root/"original-suppression-large-pages-private"
        self.private.mkdir(mode=0o700)

        old=ReliabilityStore(
            db_path=str(f.original.data/"email_analytics.db"),
        )
        old.suppress(
            "retained@safe.example",reason="unsubscribe",source="one_click",
        )
        old.suppress(
            "past@safe.example",reason="manual",source="old_operator",
        )
        old.unsuppress("past@safe.example",source="old_operator")
        del old
        # The real original v9 global ReliabilityStore schema now exists.
        # Add historical event rows with the same original v9 shape,
        # without sending SMTP or creating 2,250 network deliveries.
        analytics=f.original.data/"email_analytics.db"
        with sqlite3.connect(analytics) as db:
            db.executemany(
                "INSERT INTO suppression_events("
                "recipient,action,reason,source,related_delivery_id,created_at"
                ") VALUES(?,?,?,?,?,?)",
                (
                    (f"old{index:05d}@safe.example","suppress",
                     "unsubscribe","original_newsletter","",
                     "2026-12-07T21:40:00+00:00")
                    for index in range(2250)
                ),
            )
        # Python's sqlite3.Connection context manager COMMITs but does
        # NOT close. Ensure every original temporary writer is closed
        # before the entire old-v9 source is independently frozen;
        # otherwise SQLite may checkpoint historical WAL pages after
        # the test captures a physical main-file SHA.
        db.close()
        gc.collect()
        stable=sqlite3.connect(analytics)
        try:
            stable.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            stable.close()
        self.resnapshot("huge-original-v9-source")
        self.original_file_sha=hashlib.sha256(
            (f.original.data/"email_analytics.db").read_bytes()
        ).hexdigest()
        self.staged_file_sha=hashlib.sha256(
            (f.stage/"data"/"email_analytics.db").read_bytes()
        ).hexdigest()

    def resnapshot(self,tag):
        f=self.f
        f.original.backup=f.original.root/(tag+"-complete-source-backup")
        create_offline_backup(
            {"data":f.original.data,"code":f.original.code},
            f.original.backup,stopped_confirmed=True,
        )
        f.original.pin=hashlib.sha256(
            (f.original.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        f.stage=f.original.root/(tag+"-candidate-v10")
        f.rollback=f.original.root/(tag+"-separate-v9-rollback")
        f.prepare_all()

    def core(self,*,private=None,operator=True):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",
            staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),
            principal_id="original-owner",tenant_id="original-project",
            operator_mail_metadata_allowed=operator,
        ))

    def cli(self,mode="--host-archive-legacy-suppression-pages",
            *,generation=0,confirmed=True,operator=True,extra=()):
        f=self.f
        command=[
            sys.executable,"-m","postmaster.v10_core_standalone",
            "--upgrade","--stage",str(f.stage),
            "--candidate-env",str(f.new_env),
            "--broker-db",str(self.private/"authority.sqlite"),
            "--runtime-uid",str(os.geteuid()),
            "--tenant","original-project","--principal","original-owner",
            "--backup",str(f.original.backup),
            "--manifest-sha256",f.original.pin,
            "--old-private-env",str(f.old_env),
            "--rollback-rehearsal",str(f.rollback),
        ]
        if operator:
            command.append("--operator-mail-metadata")
        command.append(mode)
        if mode=="--host-archive-legacy-suppression-pages":
            command.extend(["--expected-history-generation",str(generation)])
        if confirmed:
            command.append("--operator-confirmed")
        command.extend(extra)
        return subprocess.run(
            command,capture_output=True,text=True,check=False,timeout=60,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def test_exact_v9_history_beyond_2k_counts_only_audit_and_no_partial_projection(self):
        core=self.core()
        audit=core.original_history_pages.audit()
        self.assertTrue(audit["ok"])
        self.assertEqual(audit["original_v9_source_sha256"],
                         self.staged_file_sha)
        self.assertEqual(audit["original_global_active_count"],1)
        self.assertEqual(audit["original_global_suppress_event_count"],2252)
        self.assertEqual(audit["original_global_unsuppress_event_count"],1)
        self.assertEqual(audit["original_global_rows_scanned"],2255)
        self.assertEqual(audit["encrypted_original_history_page_count"],10)
        self.assertFalse(audit["approved_to_send"])
        self.assertFalse(audit["smtp_send_possible"])
        self.assertTrue(audit["archive_does_not_activate_recipient_suppression"])
        with self.assertRaises(NativeV10LegacySuppressionDenied):
            NativeV10LegacySuppressionImport(
                reader=core.migrated,registry=core.suppression_registry,
                caller=core._caller,
            ).audit(account_id="migration-mail-account")
        c=self.cli(
            "--host-audit-legacy-suppression-pages",confirmed=False,
        )
        self.assertEqual(c.returncode,0,msg=c.stderr)
        self.assertEqual(json.loads(c.stdout)["original_global_rows_scanned"],2255)
        for private in (
            "old00000@safe.example","retained@safe.example","past@safe.example",
            "old_operator","original_newsletter",
        ):
            self.assertNotIn(private,c.stdout+c.stderr)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (self.f.original.data/"email_analytics.db").read_bytes()
        ).hexdigest(),self.original_file_sha)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_genuine_local_cli_encrypted_all_pages_atomic_idempotent_and_copy_recoverable(self):
        core=self.core()
        draft=core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["old00200@safe.example"],cc=["retained@safe.example"],
            bcc=["old02249@safe.example"],subject="Historical not deliverable",
            text_body="NATIVE_ORIGINAL_HUGE_ARCHIVED_ONLY_PRIVATE",
            idempotency_key="native-large-history-archive-no-send-0001",
        )["draft_id"]
        before=core.suppression_registry.check_draft(draft_id=draft)
        self.assertFalse(before["local_suppression_snapshot_configured"])
        self.assertFalse(before["local_suppression_clear"])
        archived=self.cli()
        self.assertEqual(archived.returncode,0,msg=archived.stderr)
        summary=json.loads(archived.stdout)
        self.assertEqual(summary["encrypted_original_history_page_count"],10)
        self.assertEqual(summary["archive_generation"],1)
        self.assertTrue(summary["added_private_history"])
        self.assertFalse(summary["smtp_send_possible"])
        self.assertTrue(summary["archive_does_not_activate_recipient_suppression"])
        raw=(self.private/"authority.sqlite").read_bytes()
        for private in (
            b"old00200@safe.example",b"old02249@safe.example",
            b"original_newsletter",b"retained@safe.example",
        ):
            self.assertNotIn(private,raw)
        second=self.core()
        with second.broker._lock,second.broker._connect() as db:
            row=db.execute(
                "SELECT * FROM v10_core_original_suppression_manifests"
            ).fetchone()
            checked=second.original_history_pages._validated_manifest(db,row)
        self.assertEqual(checked["page_count"],10)
        self.assertEqual(checked["counts"]["total"],2255)
        self.assertFalse(second.suppression_registry.check_draft(
            draft_id=draft,
        )["local_suppression_clear"])
        self.assertEqual(self.cli(generation=0).returncode,2)
        same=self.cli(generation=1)
        self.assertEqual(same.returncode,0,msg=same.stderr)
        self.assertFalse(json.loads(same.stdout)["added_private_history"])
        self.assertEqual(json.loads(same.stdout)["archive_generation"],1)

        snapshot=self.f.original.root/"huge-v9-history-v10-private-snapshot"
        destination=self.f.original.root/"huge-v9-history-v10-restored"
        pin=create_private_snapshot(
            source_core=self.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,destination=destination,
        )["ok"])
        restored=self.core(private=destination)
        with restored.broker._lock,restored.broker._connect() as db:
            manifest=db.execute(
                "SELECT * FROM v10_core_original_suppression_manifests"
            ).fetchone()
            self.assertEqual(restored.original_history_pages._validated_manifest(
                db,manifest,
            )["counts"]["total"],2255)
        self.assertFalse(restored.status()["live_cutover_authorized"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_missing_original_key_in_archive_only_prevents_renegotiation(self):
        self.assertEqual(self.cli().returncode,0)
        key=self.private/"v10-mail-drafts-fernet.key"
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute("DELETE FROM v10_core_mail_draft_key_format")
        key.unlink()
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()
        self.assertFalse(key.exists())
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_suppression_pages"
            ).fetchone()[0],10)

    def test_missing_middle_page_fails_original_core_boot_and_independent_backup(self):
        self.assertEqual(self.cli().returncode,0)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "DELETE FROM v10_core_original_suppression_pages "
                "WHERE page_index=4",
            )
        with self.assertRaises(NativeV10OriginalSuppressionPagesDenied):
            self.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.private,
                destination=self.f.original.root/"missing-large-history-page",
                stopped_confirmed=True,
            )

    def test_wrong_host_or_mixed_imap_never_archives(self):
        for kwargs in (
            {"operator":False},
            {"confirmed":False},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
        ):
            with self.subTest(kwargs=kwargs):
                rejected=self.cli(**kwargs)
                self.assertEqual(rejected.returncode,2)
                self.assertNotIn("old00001@safe.example",rejected.stderr)
        self.assertFalse((self.private/"authority.sqlite").exists())
        self.assertEqual(self.cli(
            "--host-audit-legacy-suppression-pages",confirmed=True,
        ).returncode,2)
        self.assertFalse((self.private/"authority.sqlite").exists())


if __name__=="__main__":
    unittest.main()

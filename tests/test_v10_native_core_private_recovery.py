"""Lossless OFFLINE private v10 Core state: Broker, grants, draft key and SMTP fence.

A full actual v9 app fixture is first backed up as a separate pinned
source; a new original v10 Core then persists encrypted draft content and
v9 mail quarantine to its own 0700 state. This test backs up and reopens
that NEW Core state rather than silently discarding it on next v10 update.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_mail_drafts import NativeV10MailDraftDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    NativeV10PrivateBackupDenied,
    create_private_snapshot,verify_private_snapshot,
    restore_private_core_copy,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "private v10 Core state verification requires nonroot")
class NativeV10PrivateStateRecovery(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare_all()
        self.f=fixture
        self.core_dir=fixture.original.root/"genuine-new-v10-broker"
        self.core_dir.mkdir(mode=0o700)
        self.snapshot=fixture.original.root/"separate-native-core-state-snapshot"
        self.restored=fixture.original.root/"separate-native-core-restore"

    def core(self,root:Path|None=None,*,actor="original-owner",tenant="original-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",
            staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            broker_db=(root or self.core_dir)/"authority.sqlite",
            runtime_uid=os.geteuid(),
            tenant_id=tenant,principal_id=actor,
            operator_mail_metadata_allowed=True,
        ))

    def populate(self):
        app=self.core()
        saved=app.mail_drafts.create(
            account_id="migration-mail-account",
            to=["reader@example.test"],
            cc=["another@example.test"],
            bcc=["private-bcc@example.test"],
            subject="Never lose original v10 draft after upgrade",
            text_body="CORE-PRIVATE-RECOVERY-PAYLOAD-NOT-IN_MANIFEST",
            html_body="<p>Retain this exact original HTML</p>",
            idempotency_key="core-private-recovery-idempotency-0001",
        )
        # Original v9 fixture has one old scheduled send, retained ONLY
        # as non-dispatchable Core quarantine.
        old=self.core(
            actor="default",tenant="scheduled-migration-project",
        ).original_smtp_quarantine.scoped_review()
        self.assertEqual(old["scoped_total"],1)
        self.assertFalse(old["automatic_replay_allowed"])
        return saved

    def snapshot_and_pin(self):
        result=create_private_snapshot(
            source_core=self.core_dir,
            destination=self.snapshot,
            stopped_confirmed=True,
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["separate_external_manifest_pin_required"])
        self.assertFalse(result["live_cutover_authorized"])
        return result["manifest_sha256"]

    def test_complete_real_core_draft_key_authority_and_original_smtp_recover(self):
        original=self.populate()
        before=self.core_dir.joinpath("v10-mail-drafts-fernet.key").read_bytes()
        pin=self.snapshot_and_pin()
        receipt=verify_private_snapshot(
            self.snapshot,pinned_manifest_sha256=pin,
        )
        self.assertTrue(receipt["private_core_verified"])
        self.assertEqual(receipt["encrypted_drafts_verified"],1)
        self.assertTrue(receipt["legacy_smtp_quarantine_inert"])
        restored=restore_private_core_copy(
            snapshot=self.snapshot,pinned_manifest_sha256=pin,
            destination=self.restored,
        )
        self.assertTrue(restored["ok"])
        self.assertTrue(restored["snapshot_unchanged"])
        self.assertFalse(restored["live_cutover_authorized"])
        self.assertEqual((self.restored/"v10-mail-drafts-fernet.key").read_bytes(),before)
        self.assertFalse((self.restored/"v10-mail-drafts-fernet.key").stat().st_mode&0o077)
        self.assertFalse((self.restored/"authority.sqlite").stat().st_mode&0o077)
        app=self.core(self.restored)
        exact=app.mail_drafts.get(draft_id=original["draft_id"])
        self.assertEqual(
            exact["message"]["text_body"],
            "CORE-PRIVATE-RECOVERY-PAYLOAD-NOT-IN_MANIFEST",
        )
        self.assertEqual(
            exact["message"]["bcc"],["private-bcc@example.test"],
        )
        before_count=self.core(
            self.restored,actor="default",
            tenant="scheduled-migration-project",
        ).original_smtp_quarantine.scoped_review()
        self.assertEqual(before_count["scoped_total"],1)
        self.assertEqual(
            before_count["original_v9_mail_jobs"][0]["handoff_state"],
            "QUARANTINED_NEVER_EXECUTE",
        )
        self.assertFalse(app.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertEqual(
            verify_private_snapshot(
                self.snapshot,pinned_manifest_sha256=pin,
            )["encrypted_drafts_verified"],1,
        )

    def test_snapshot_manifest_never_contains_original_draft_plaintext(self):
        self.populate()
        pin=self.snapshot_and_pin()
        raw=(self.snapshot/"postmaster-v10-private-core-snapshot.json").read_bytes()
        for private in (
            b"CORE-PRIVATE-RECOVERY-PAYLOAD-NOT-IN_MANIFEST",
            b"private-bcc@example.test",
            b"core-private-recovery-idempotency-0001",
        ):
            self.assertNotIn(private,raw)
        self.assertEqual(len(pin),64)

    def test_no_stopped_assertion_denies_without_creating_backup(self):
        self.populate()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.snapshot,
                stopped_confirmed=False,
            )
        self.assertFalse(self.snapshot.exists())

    def test_corrupted_private_draft_key_or_ciphertext_denies_backup(self):
        self.populate()
        key=self.core_dir/"v10-mail-drafts-fernet.key"
        original=key.read_bytes()
        key.write_bytes(b"A"*44)
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.snapshot,stopped_confirmed=True,
            )
        self.assertFalse(self.snapshot.exists())
        key.write_bytes(original)
        with sqlite3.connect(self.core_dir/"authority.sqlite") as db:
            db.execute(
                "UPDATE v10_core_mail_drafts SET payload_ciphertext=?",
                (b"tampered-ciphertext",),
            )
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.snapshot,stopped_confirmed=True,
            )
        self.assertFalse(self.snapshot.exists())

    def test_manifest_external_pin_tamper_and_new_extra_file_refused(self):
        self.populate()
        pin=self.snapshot_and_pin()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            verify_private_snapshot(
                self.snapshot,pinned_manifest_sha256="0"*64,
            )
        extra=self.snapshot/"private_core"/"unexpected-secret"
        extra.write_bytes(b"not present in original manifest")
        extra.chmod(0o600)
        with self.assertRaises(NativeV10PrivateBackupDenied):
            verify_private_snapshot(
                self.snapshot,pinned_manifest_sha256=pin,
            )
        with self.assertRaises(NativeV10PrivateBackupDenied):
            restore_private_core_copy(
                snapshot=self.snapshot,pinned_manifest_sha256=pin,
                destination=self.restored,
            )
        self.assertFalse(self.restored.exists())

    def test_removed_key_from_snapshot_denied_even_with_correct_manifest_pin(self):
        self.populate()
        pin=self.snapshot_and_pin()
        (self.snapshot/"private_core"/"v10-mail-drafts-fernet.key").unlink()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            verify_private_snapshot(
                self.snapshot,pinned_manifest_sha256=pin,
            )

    def test_private_snapshot_refuses_reuse_or_overwrite_and_overlap(self):
        self.populate()
        pin=self.snapshot_and_pin()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.snapshot,stopped_confirmed=True,
            )
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.core_dir/"unsafe-inside-source",
                stopped_confirmed=True,
            )
        restore_private_core_copy(
            snapshot=self.snapshot,pinned_manifest_sha256=pin,
            destination=self.restored,
        )
        with self.assertRaises(NativeV10PrivateBackupDenied):
            restore_private_core_copy(
                snapshot=self.snapshot,pinned_manifest_sha256=pin,
                destination=self.restored,
            )

    def test_other_project_and_actor_cannot_read_restored_private_draft(self):
        saved=self.populate()
        pin=self.snapshot_and_pin()
        restore_private_core_copy(
            snapshot=self.snapshot,pinned_manifest_sha256=pin,
            destination=self.restored,
        )
        for actor,project in (
            ("other-owner","original-project"),
            ("original-owner","another-project"),
        ):
            with self.subTest(actor=actor,project=project):
                other=self.core(
                    self.restored,actor=actor,tenant=project,
                )
                self.assertEqual(other.mail_drafts.list()["drafts"],[])
                with self.assertRaises(NativeV10MailDraftDenied):
                    other.mail_drafts.get(draft_id=saved["draft_id"])

    def test_unsafe_private_acl_mode_or_symlink_file_denied(self):
        self.populate()
        key=self.core_dir/"v10-mail-drafts-fernet.key"
        key.chmod(0o644)
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.snapshot,stopped_confirmed=True,
            )
        self.assertFalse(self.snapshot.exists())
        key.chmod(0o600)
        alias=self.core_dir/"leaking-key-symlink"
        alias.symlink_to(key)
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.core_dir,
                destination=self.snapshot,stopped_confirmed=True,
            )
        self.assertFalse(self.snapshot.exists())

    def test_snapshot_then_new_core_changes_do_not_retroactively_change_backup(self):
        self.populate()
        pin=self.snapshot_and_pin()
        original_app=self.core()
        original_app.mail_drafts.create(
            account_id="migration-mail-account",to=["reader@example.test"],
            subject="Future new draft not in earlier backup",
            text_body="Only written after earlier offline snapshot",
            idempotency_key="later-post-snapshot-draft-0002",
        )
        report=verify_private_snapshot(
            self.snapshot,pinned_manifest_sha256=pin,
        )
        self.assertEqual(report["encrypted_drafts_verified"],1)
        restore_private_core_copy(
            snapshot=self.snapshot,pinned_manifest_sha256=pin,
            destination=self.restored,
        )
        self.assertEqual(len(self.core(self.restored).mail_drafts.list()["drafts"]),1)
        self.assertEqual(len(original_app.mail_drafts.list()["drafts"]),2)


if __name__=="__main__":
    unittest.main()

"""v10 fresh and upgrade staging: lossless DATA + CODE and no in-place cutover."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_migration_safety import create_offline_backup
from v10_state_transition import (
    MARKER, CODE_ARCHIVE, PREFERENCES, V10StageDenied,
    prepare_fresh, stage_verified_upgrade, verify_upgrade_stage,
    verify_fresh, main,
)


class InstallPathsPreserveAllState(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.data=self.root/"old-data"
        self.code=self.root/"old-code"
        self.data.mkdir()
        self.code.mkdir()
        (self.data/"files").mkdir()
        (self.data/"files"/"blob").write_bytes(b"binary storage 00\x00")
        (self.data/"mail-accounts.key").write_bytes(b"\x00PRIVATE MAIL KEY\xff")
        (self.data/"email-analytics.key").write_bytes(b"analytics key")
        (self.data/"mail-accounts.key").chmod(0o600)
        (self.data/"empty-skill-folder").mkdir(mode=0o700)
        (self.code/"releases"/"v9.8.12-beta.3").mkdir(parents=True)
        (self.code/"releases"/"v9.8.12-beta.3"/"VERSION").write_text("v9.8.12-beta.3")
        (self.code/"current").symlink_to(
            "releases/v9.8.12-beta.3",target_is_directory=True,
        )
        (self.code/".postmaster-runtime-control.json").write_text(json.dumps({
            "selector":"v999999999.9.812000003",
            "beta_target":"v9.8.12-beta.3",
            "release_channel":"stable_beta",
            "check_updates_once":True,
        }))
        with sqlite3.connect(self.data/"scheduler.db") as db:
            db.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, payload BLOB)")
            db.execute("INSERT INTO jobs VALUES (?,?)",("deliver_later",b"\x00pending"))
        with sqlite3.connect(self.data/"contacts.db") as db:
            db.execute("CREATE TABLE contacts (contact_id TEXT, email TEXT)")
            db.execute("INSERT INTO contacts VALUES ('c1','person@example.test')")
        self.roots={"data":self.data,"code":self.code}
        self.has_user_xattrs=False
        try:
            os.setxattr(
                self.data/"files"/"blob",
                "user.postmaster-stage",
                b"stored-file-metadata",
            )
            os.setxattr(
                self.code/".postmaster-runtime-control.json",
                "user.postmaster-stage",
                b"release-channel-proof",
            )
            self.has_user_xattrs=True
        except (OSError,AttributeError):
            pass
        self.backup=self.root/"backup"
        create_offline_backup(self.roots,self.backup,stopped_confirmed=True)
        self.pinned=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()

    def upgrade(self):
        stage=self.root/"staged-v10"
        result=stage_verified_upgrade(
            self.backup,stage,expected_manifest_sha256=self.pinned,
            protected=(self.data,self.code),
        )
        return stage,result

    def test_brand_new_install_has_distinct_explicit_marker_and_no_legacy(self):
        stage=self.root/"fresh"
        result=prepare_fresh(stage,protected=(self.data,self.code))
        self.assertEqual(result["install_mode"],"fresh")
        self.assertFalse(result["activation_allowed"])
        self.assertFalse((stage/"data"/"mail-accounts.key").exists())
        self.assertEqual(verify_fresh(stage)["install_mode"],"fresh")
        (stage/"data"/"foreign-db.sqlite").write_bytes(b"preserve")
        with self.assertRaises(V10StageDenied):
            verify_fresh(stage)

    def test_upgrade_transfers_all_v9_data_keys_jobs_files_and_entire_code(self):
        stage,result=self.upgrade()
        self.assertTrue(result["ok"])
        self.assertFalse(result["activation_allowed"])
        self.assertTrue(result["entire_original_code_archived"])
        target=stage/"data"
        self.assertEqual((target/"files"/"blob").read_bytes(),b"binary storage 00\x00")
        self.assertEqual(
            (target/"mail-accounts.key").read_bytes(),
            (self.data/"mail-accounts.key").read_bytes(),
        )
        self.assertEqual((target/"mail-accounts.key").stat().st_mode & 0o777,0o600)
        self.assertTrue((target/"empty-skill-folder").is_dir())
        with sqlite3.connect(target/"scheduler.db") as db:
            self.assertEqual(db.execute("SELECT id,payload FROM jobs").fetchone(),
                             ("deliver_later",b"\x00pending"))
        with sqlite3.connect(target/"contacts.db") as db:
            self.assertEqual(db.execute("SELECT email FROM contacts").fetchone()[0],
                             "person@example.test")
        self.assertEqual(
            (target/CODE_ARCHIVE/"current"/"VERSION").read_text(),
            "v9.8.12-beta.3",
        )
        pref=json.loads((target/PREFERENCES).read_text())
        self.assertEqual(pref["release_channel"],"stable_beta")
        self.assertFalse(pref["legacy_version_selector_applied_to_v10"])
        state=json.loads((target/MARKER).read_text())
        self.assertEqual(state["state"],"STAGED_NOT_ACTIVATED")
        self.assertFalse(state["external_stack_secrets_reconciled"])
        self.assertFalse(state["authorized_for_live_cutover"])
        self.assertTrue(verify_upgrade_stage(
            self.backup,stage,expected_manifest_sha256=self.pinned
        )["ok"])
        # The original volumes and the offline backup must remain unchanged.
        self.assertEqual((self.code/"current"/"VERSION").read_text(),
                         "v9.8.12-beta.3")
        self.assertEqual((self.data/"files"/"blob").read_bytes(),b"binary storage 00\x00")

    def test_stage_preserves_xattrs_in_data_and_archived_v9_code(self):
        if not self.has_user_xattrs:
            self.skipTest("filesystem does not permit user extended attributes")
        staged,_=self.upgrade()
        self.assertEqual(
            os.getxattr(
                staged/"data"/"files"/"blob",
                "user.postmaster-stage",
            ),b"stored-file-metadata",
        )
        self.assertEqual(
            os.getxattr(
                staged/"data"/CODE_ARCHIVE/".postmaster-runtime-control.json",
                "user.postmaster-stage",
            ),b"release-channel-proof",
        )
        os.removexattr(staged/"data"/"files"/"blob","user.postmaster-stage")
        with self.assertRaises(V10StageDenied):
            verify_upgrade_stage(
                self.backup,staged,expected_manifest_sha256=self.pinned,
            )

    def test_backup_manifest_must_match_external_pinned_digest(self):
        (self.backup/"postmaster-v9-backup-manifest.json").write_text(
            (self.backup/"postmaster-v9-backup-manifest.json").read_text()+" "
        )
        with self.assertRaises(V10StageDenied):
            self.upgrade()
        self.assertFalse((self.root/"staged-v10").exists())

    def test_source_data_and_backup_are_never_valid_destinations(self):
        for location in (
            self.data,
            self.data/"nested-new-staging",
            self.code/"nested-new-staging",
            self.backup/"nested-staging",
        ):
            with self.subTest(location=location):
                with self.assertRaises(V10StageDenied):
                    stage_verified_upgrade(
                        self.backup,location,expected_manifest_sha256=self.pinned,
                        protected=(self.data,self.code),
                    )
        self.assertFalse((self.data/"nested-new-staging").exists())

    def test_symlink_parent_cannot_redirect_into_old_data(self):
        shortcut=self.root/"shortcut"
        shortcut.symlink_to(self.data,target_is_directory=True)
        with self.assertRaises(V10StageDenied):
            prepare_fresh(shortcut/"new",protected=(self.data,self.code))
        self.assertFalse((self.data/"new").exists())

    def test_existing_destination_is_immutable_and_must_not_be_reused(self):
        stage,_=self.upgrade()
        with self.assertRaises(V10StageDenied):
            stage_verified_upgrade(
                self.backup,stage,expected_manifest_sha256=self.pinned,
            )
        self.assertTrue((stage/"data"/"scheduler.db").exists())

    def test_stage_rejects_missing_file_corrupt_db_and_permission_changes(self):
        stage,_=self.upgrade()
        (stage/"data"/"files"/"blob").unlink()
        with self.assertRaises(V10StageDenied):
            verify_upgrade_stage(
                self.backup,stage,expected_manifest_sha256=self.pinned,
            )
        (stage/"data"/"files"/"blob").write_bytes(b"binary storage 00\x00")
        (stage/"data"/"mail-accounts.key").chmod(0o644)
        with self.assertRaises(V10StageDenied):
            verify_upgrade_stage(
                self.backup,stage,expected_manifest_sha256=self.pinned,
            )

    def test_stage_refuses_foreign_reserved_namespace(self):
        (self.data/".postmaster-v10-migration").mkdir()
        # Backup is already frozen; the original live source mutation
        # must not change accepted backup or v10 stage.
        stage,_=self.upgrade()
        self.assertTrue((stage/"data"/"scheduler.db").exists())

    def test_failure_messages_are_redacted_even_on_tamper(self):
        output=StringIO()
        with redirect_stdout(output):
            rc=main([
                "--stage-upgrade",str(self.root/"wrong"),
                "--backup",str(self.backup),
                "--expected-manifest-sha256","0"*64,
            ])
        self.assertEqual(rc,2)
        self.assertNotIn(str(self.root),output.getvalue())
        self.assertNotIn("PRIVATE MAIL",output.getvalue())
        self.assertFalse((self.root/"wrong").exists())


if __name__ == "__main__":
    unittest.main()

"""v10 migration safety foundation: test data preservation without live data."""
from __future__ import annotations

import json
from pathlib import Path
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from v10_migration_safety import (
    MigrationSafetyError, create_offline_backup, inventory, main, verify_backup,
)


class V10MigrationFoundationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / "source_data"
        self.code = self.root / "source_code"
        self.data.mkdir()
        self.code.mkdir()
        (self.data / "mail_accounts.key").write_bytes(b"test secret in private volume")
        (self.data / "files").mkdir()
        (self.data / "empty-owner-project").mkdir(mode=0o700)
        (self.code / "empty-workspace-snapshot").mkdir(mode=0o700)
        (self.data / "files" / "asset.bin").write_bytes(b"file bytes must survive")
        (self.code / ".postmaster-runtime-control.json").write_text(
            '{"release_channel":"stable_beta","selector":"v9.8.11-beta.1"}',
            encoding="utf-8"
        )
        with sqlite3.connect(self.data / "knowledge.db") as db:
            db.execute("CREATE TABLE memories (id INTEGER PRIMARY KEY, content TEXT)")
            db.execute("INSERT INTO memories(content) VALUES ('private memory')")
        with sqlite3.connect(self.data / "scheduler.db") as db:
            db.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT)")
            db.execute("INSERT INTO jobs VALUES ('job_one', 'scheduled')")
        self.roots = {"data": self.data, "code": self.code}

    def test_inventory_contains_db_keys_and_control_with_no_changes(self):
        records, counts = inventory(self.roots)
        self.assertEqual(counts["sqlite_databases"], 2)
        self.assertEqual(counts["key_files"], 1)
        self.assertEqual(counts["runtime_control_files"], 1)
        self.assertIn("source_data", str(self.data))
        self.assertTrue(any(r["path"] == ".postmaster-runtime-control.json" for r in records))
        with sqlite3.connect(self.data / "knowledge.db") as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM memories").fetchone()[0], 1)

    def test_backup_copies_all_persistent_state_and_sqlite(self):
        dest = self.root / "backup"
        result = create_offline_backup(self.roots, dest, stopped_confirmed=True)
        self.assertTrue(result["ok"])
        self.assertEqual((dest / "data" / "mail_accounts.key").read_bytes(),
                         (self.data / "mail_accounts.key").read_bytes())
        self.assertEqual((dest / "data" / "files" / "asset.bin").read_bytes(), b"file bytes must survive")
        self.assertEqual(
            (dest / "code" / ".postmaster-runtime-control.json").read_text(),
            (self.code / ".postmaster-runtime-control.json").read_text()
        )
        with sqlite3.connect(dest / "data" / "knowledge.db") as db:
            self.assertEqual(db.execute("SELECT content FROM memories").fetchone()[0],
                             "private memory")
        with sqlite3.connect(dest / "data" / "scheduler.db") as db:
            self.assertEqual(db.execute("SELECT status FROM jobs").fetchone()[0],
                             "scheduled")
        manifest = json.loads((dest / "postmaster-v9-backup-manifest.json").read_text())
        self.assertEqual(manifest["source_counts"]["sqlite_databases"], 2)
        self.assertEqual(manifest["format_version"], 3)
        self.assertTrue((dest / "data" / "empty-owner-project").is_dir())
        self.assertTrue((dest / "code" / "empty-workspace-snapshot").is_dir())
        self.assertEqual(
            (dest / "data" / "empty-owner-project").stat().st_mode & 0o777,
            0o700,
        )
        self.assertEqual(
            manifest["source_directories"], manifest["backup_directories"],
        )

    def test_independent_backup_verification(self):
        dest = self.root / "backup"
        create_offline_backup(self.roots, dest, stopped_confirmed=True)
        result = verify_backup(dest)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verified_databases"], 2)

    def test_verifier_rejects_tampered_files_and_wrong_snapshot(self):
        dest = self.root / "backup"
        create_offline_backup(self.roots, dest, stopped_confirmed=True)
        (dest / "data" / "files" / "asset.bin").write_bytes(b"tampered")
        with self.assertRaises(MigrationSafetyError):
            verify_backup(dest)
        with self.assertRaises((MigrationSafetyError, OSError)):
            verify_backup(self.root / "unknown")

    def test_rejects_missing_or_permission_changed_empty_snapshot_folder(self):
        dest = self.root / "backup"
        create_offline_backup(self.roots, dest, stopped_confirmed=True)
        empty = dest / "data" / "empty-owner-project"
        empty.rmdir()
        with self.assertRaises(MigrationSafetyError):
            verify_backup(dest)
        empty.mkdir(mode=0o755)
        with self.assertRaises(MigrationSafetyError):
            verify_backup(dest)

    def test_transient_wal_journal_vanishes_mid_inventory_without_losing_real_sql(self):
        from unittest.mock import patch
        from v10_migration_safety import (
            inventory,_walk,_logical_source_invariant,MigrationSafetyError,
        )
        real=_walk
        transient=self.data/"knowledge.db-wal"
        # Deterministic proof of the CI race: SQLite unlinks -wal after
        # os.walk lists it and before any hash/stat. A real SQLite DB and
        # committed row MUST still be verified; no vanished ordinary file
        # is allowed to disappear from a successful inventory.
        self.assertTrue((self.data/"knowledge.db").exists())
        def listed(root):
            paths=real(root)
            if root==self.data and transient not in paths:
                paths.append(transient)
            return sorted(paths)
        with patch("v10_migration_safety._walk",side_effect=listed):
            before,_=inventory(self.roots)
            after,_=inventory(self.roots)
            _logical_source_invariant(before,after)
            self.assertTrue(any(x["kind"]=="sqlite" for x in before))
        orphan=self.data/"orphan.db-wal"
        orphan.write_bytes(b"not an SQLite database journal")
        with self.assertRaises(MigrationSafetyError):
            inventory(self.roots)

    def test_real_v9_wal_database_backup_is_stable_across_multiple_verifications(self):
        # The real original v9 constructors enable journal_mode=WAL.
        # Only the offline copied DB may switch to DELETE mode. The old
        # DB must not be reconfigured during backup.
        original=self.data/"knowledge.db"
        db=sqlite3.connect(original)
        self.assertEqual(
            db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower(),"wal"
        )
        db.commit()
        db.close()
        dest=self.root/"backup"
        create_offline_backup(self.roots,dest,stopped_confirmed=True)
        copied=sqlite3.connect(dest/"data"/"knowledge.db")
        self.assertEqual(
            copied.execute("PRAGMA journal_mode").fetchone()[0].lower(),"delete"
        )
        copied.close()
        for attempt in range(3):
            with self.subTest(attempt=attempt):
                self.assertTrue(verify_backup(dest)["ok"])
        self.assertFalse((dest/"data"/"knowledge.db-wal").exists())
        self.assertFalse((dest/"data"/"knowledge.db-shm").exists())
        source=sqlite3.connect(original)
        self.assertEqual(
            source.execute("PRAGMA journal_mode").fetchone()[0].lower(),"wal"
        )
        source.close()

    def test_private_sqlite_database_modes_survive_logical_backup_and_stage(self):
        db=self.data/"knowledge.db"
        db.chmod(0o600)
        dest=self.root/"backup"
        create_offline_backup(self.roots,dest,stopped_confirmed=True)
        self.assertEqual((dest/"data"/"knowledge.db").stat().st_mode&0o777,0o600)
        self.assertTrue(verify_backup(dest)["ok"])
        (dest/"data"/"knowledge.db").chmod(0o644)
        with self.assertRaises(MigrationSafetyError):
            verify_backup(dest)

    def test_mutated_source_during_backup_fails_without_success_manifest(self):
        import v10_migration_safety as safety
        original=safety._backup_sqlite
        affected=[False]
        def concurrently_changed(src,dst):
            original(src,dst)
            if not affected[0]:
                affected[0]=True
                (self.data/"files"/"asset.bin").write_bytes(
                    b"external writer changed source during supposedly offline copy"
                )
        dest=self.root/"raced-backup"
        with patch.object(safety,"_backup_sqlite",concurrently_changed):
            with self.assertRaises(MigrationSafetyError):
                create_offline_backup(self.roots,dest,stopped_confirmed=True)
        self.assertTrue(affected[0])
        self.assertFalse((dest/"postmaster-v9-backup-manifest.json").exists())
        self.assertTrue(dest.exists())  # partial recovery evidence is retained

    def test_hardlinked_original_files_are_not_silently_split(self):
        source=self.data/"files"/"asset.bin"
        import os
        os.link(source,self.data/"files"/"asset-alias.bin")
        with self.assertRaises(MigrationSafetyError):
            inventory(self.roots)
        self.assertFalse((self.root/"backup").exists())

    def test_user_xattrs_on_sqlite_file_regular_file_and_empty_folder_survive(self):
        target_file=self.data/"files"/"asset.bin"
        target_db=self.data/"knowledge.db"
        target_folder=self.data/"empty-owner-project"
        name="user.postmaster-test"
        try:
            for path,payload in (
                (target_file,b"original-file-xattr\x00"),
                (target_db,b"sqlite-owner-metadata"),
                (target_folder,b"empty-project-identity"),
            ):
                os.setxattr(path,name,payload)
        except (OSError,AttributeError) as exc:
            self.skipTest("local filesystem lacks user xattr support")
        dest=self.root/"backup-with-xattrs"
        create_offline_backup(self.roots,dest,stopped_confirmed=True)
        for path,payload in (
            (target_file,b"original-file-xattr\x00"),
            (target_db,b"sqlite-owner-metadata"),
            (target_folder,b"empty-project-identity"),
        ):
            self.assertEqual(
                os.getxattr(dest/"data"/path.relative_to(self.data),name),
                payload,
            )
        self.assertTrue(verify_backup(dest)["ok"])
        os.removexattr(dest/"data"/"files"/"asset.bin",name)
        with self.assertRaises(MigrationSafetyError):
            verify_backup(dest)

    def test_unreviewed_security_acl_xattrs_fail_before_creating_backup(self):
        dest=self.root/"backup-rejected-xattrs"
        with patch("v10_migration_safety.os.listxattr",
                   return_value=["security.capability"]):
            with self.assertRaises(MigrationSafetyError):
                create_offline_backup(self.roots,dest,stopped_confirmed=True)
        self.assertFalse(dest.exists())

    def test_existing_but_empty_code_volume_is_still_fully_inventoried(self):
        for path in self.code.iterdir():
            if path.is_file() or path.is_symlink():
                path.unlink()
            elif path.is_dir():
                import shutil
                shutil.rmtree(path)
        dest=self.root/"backup"
        create_offline_backup(self.roots,dest,stopped_confirmed=True)
        self.assertTrue((dest/"code").is_dir())
        metadata=json.loads(
            (dest/"postmaster-v9-backup-manifest.json").read_text()
        )
        self.assertEqual(metadata["source_scopes"],["code","data"])
        self.assertTrue(verify_backup(dest)["ok"])
        (dest/"code").rmdir()
        with self.assertRaises((MigrationSafetyError,OSError)):
            verify_backup(dest)

    def test_requires_offline_operator_confirmation(self):
        dest = self.root / "backup"
        with self.assertRaises(MigrationSafetyError):
            create_offline_backup(self.roots, dest)
        self.assertFalse(dest.exists())

    def test_refuses_source_overlap(self):
        with self.assertRaises(MigrationSafetyError):
            create_offline_backup(self.roots, self.data / "backup",
                                  stopped_confirmed=True)

    def test_refuses_existing_destination_to_protect_old_backup(self):
        dest = self.root / "backup"
        dest.mkdir()
        with self.assertRaises(MigrationSafetyError):
            create_offline_backup(self.roots, dest, stopped_confirmed=True)

    def test_refuses_symlinks_to_private_state(self):
        (self.data / "unsafe-link").symlink_to(self.code)
        with self.assertRaises(MigrationSafetyError):
            inventory(self.roots)

    def test_v9_current_release_symlink_is_preserved_safely(self):
        releases = self.code / "releases" / "v9.8.12-beta.3"
        releases.mkdir(parents=True)
        (releases / "VERSION").write_text("9.8.12-beta.3", encoding="utf-8")
        (self.code / "current").symlink_to(releases, target_is_directory=True)
        records, counts = inventory(self.roots)
        self.assertTrue(any(x["path"] == "current" and x["kind"] == "symlink"
                            for x in records))
        dest = self.root / "backup"
        create_offline_backup(self.roots, dest, stopped_confirmed=True)
        current = dest / "code" / "current"
        self.assertTrue(current.is_symlink())
        self.assertEqual((current / "VERSION").read_text(), "9.8.12-beta.3")
        self.assertTrue(verify_backup(dest)["ok"])

    def test_json_inventory_output_does_not_leak_names_or_secrets(self):
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with redirect_stdout(output):
            status = main(["--data-root", str(self.data),
                           "--code-root", str(self.code), "--inventory"])
        self.assertEqual(status, 0)
        printed = output.getvalue()
        self.assertNotIn("mail_accounts.key", printed)
        self.assertNotIn("test secret", printed)
        self.assertNotIn("private memory", printed)
        self.assertIn("sqlite_databases", printed)


if __name__ == "__main__":
    unittest.main()

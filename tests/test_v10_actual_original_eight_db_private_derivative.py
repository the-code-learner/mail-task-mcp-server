"""True original nine-service v9 → independent v10 writable SQLite copy (no mail).

All 8 source DBs, original DATA+CODE, independent v9 rollback, key parity,
held original SMTP WAL and Ed25519 OCI preview are genuine disposable
nonroot CI fixtures. Never tests operator volumes, Portainer or real SMTP.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from test_v10_actual_original_signed_install_bridge import (
    ActualOriginalOfflineInstallSignedSourceBridgeTests,
)
from v10_original_stage_sqlite_core_mount import (
    open_original_migrated_eight_sqlite_in_core,
)
from v10_original_eight_db_private_derivative import (
    OriginalV10EightDBDerivativeDenied,
    derive_private_original_eight_sqlite,
    _locked_root,
    verify_private_original_eight_sqlite,
)


class RealOriginalEightSQLitePrivateDerivativeTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot signed real v9 eight DB derivative OCI")
        signed=ActualOriginalOfflineInstallSignedSourceBridgeTests(
            "test_real_original_nine_service_upgrade_and_smtp_held_bind_signed_source"
        )
        signed.setUp()
        self.addCleanup(signed.doCleanups)
        signed.base.call()
        self.signed=signed
        self.original=signed.stage("upgrade")
        self.preview=signed.inputs("upgrade")
        self.mount=open_original_migrated_eight_sqlite_in_core(
            offline_install_parameters=self.original,
            explicit_readonly_core_opt_in=True,
        )
        self.addCleanup(self.mount.close)
        self.root=signed.base.workspace/"candidate-derived-v10-sqlite"
        self.root.mkdir(mode=0o700)
        self.key=os.urandom(32)
        self.candidate="candidate-v10-private-001"
        self.before=self.physical_original()

    def physical_original(self):
        return {
            name:hashlib.sha256(item.path.read_bytes()).hexdigest()
            for name,item in self.mount._stores.items()
        }

    def inputs(self,**changes):
        args={
            "mount":self.mount,
            "preview_parameters":self.preview,
            "offline_install_parameters":self.original,
            "root":self.root,
            "candidate_name":self.candidate,
            "host_key":self.key,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return args

    def derive(self,**changes):
        return derive_private_original_eight_sqlite(**self.inputs(**changes))

    def verify(self,**changes):
        return verify_private_original_eight_sqlite(**self.inputs(**changes))

    def unchanged(self):
        self.assertEqual(self.before,self.physical_original())
        self.signed.base.assert_original_untouched()

    def test_all_eight_genuine_original_db_copies_verified_and_writable_isolated(self):
        receipt=self.derive()
        self.assertEqual(receipt["actual_first_party_original_sqlite_copies_verified"],8)
        self.assertTrue(receipt["original_migrated_source_snapshot_preserved"])
        self.assertTrue(receipt["independent_original_v9_backup_untouched"])
        self.assertTrue(receipt["derived_sqlite_private_and_independent_from_source"])
        self.assertTrue(receipt["all_derived_databases_physically_identical_at_initial_handoff"])
        self.assertFalse(receipt["smtp_or_imap_network_enabled"])
        self.assertFalse(receipt["full_v10_writable_runtime_authorized"])
        self.assertFalse(receipt["live_cutover_authorized"])
        self.assertEqual(receipt,self.verify())
        self.assertNotIn(str(self.root),str(receipt))
        self.assertNotIn(str(self.signed.base.old_env),str(receipt))
        self.assertNotIn(self.key.hex(),str(receipt))
        for name,item in self.mount._stores.items():
            copy=self.root/self.candidate/"data"/item.relative
            self.assertTrue(copy.is_file())
            self.assertNotEqual(item.path.stat().st_ino,copy.stat().st_ino)
            self.assertEqual(item.physical_sha256,hashlib.sha256(copy.read_bytes()).hexdigest())
            self.assertEqual(copy.stat().st_mode&0o777,0o600)
        self.unchanged()

    def test_first_writable_candidate_sql_changes_never_change_original(self):
        self.derive()
        src=self.mount._stores["files"]
        target=self.root/self.candidate/"data"/src.relative
        db=sqlite3.connect(str(target))
        try:
            db.execute("CREATE TABLE v10_working_copy_proof (id INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO v10_working_copy_proof (id) VALUES (9)")
            db.commit()
        finally:
            db.close()
        with sqlite3.connect(str(target)) as reader:
            self.assertEqual(reader.execute(
                "SELECT COUNT(*) FROM v10_working_copy_proof"
            ).fetchone()[0],1)
        self.assertNotEqual(
            hashlib.sha256(target.read_bytes()).hexdigest(),src.physical_sha256,
        )
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.verify()
        self.unchanged()

    def test_no_developer_optin_and_wrong_host_key_refused(self):
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive(explicit_development_opt_in=False)
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive(host_key=self.original["admission_host_key"])
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive(host_key=self.preview["host_evidence_key"])
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive(offline_install_parameters={**self.original,"mode":"fresh"})
        self.assertEqual(list(self.root.iterdir()),[])
        self.derive()
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.verify(host_key=os.urandom(32))
        self.assertEqual(self.verify()["actual_first_party_original_sqlite_copies_verified"],8)
        self.unchanged()

    def test_second_derivative_and_crash_partial_never_overwrite(self):
        self.derive()
        first=self.root/self.candidate/"manifest.json"
        baseline=first.read_bytes()
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        self.assertEqual(baseline,first.read_bytes())
        self.unchanged()

    def test_abandoned_partial_is_quarantined_without_deleting_it(self):
        partial=self.root/(self.candidate+".partial-kernel-killed")
        partial.mkdir(mode=0o700)
        (partial/"quarantine.txt").write_text("never auto resume")
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        self.assertTrue((partial/"quarantine.txt").exists())
        self.assertFalse((self.root/self.candidate).exists())
        self.unchanged()

    def test_symlink_or_group_writable_destination_denied_no_copy(self):
        self.root.chmod(0o770)
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        self.root.chmod(0o700)
        self.root.rmdir()
        self.root.symlink_to(self.mount._stage,target_is_directory=True)
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        self.assertEqual(self.before,self.physical_original())
        self.signed.base.assert_original_untouched()

    def test_original_sqlite_sidecar_or_same_bytes_inode_replacement_denied(self):
        item=self.mount._stores["analytics"]
        sidecar=item.path.with_name(item.path.name+"-wal")
        sidecar.write_bytes(b"synthetic stale-original-wal-no-write")
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        sidecar.unlink()
        moved=item.path.with_name(item.path.name+".previous")
        item.path.rename(moved)
        item.path.write_bytes(moved.read_bytes())
        item.path.chmod(0o600)
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        self.assertFalse((self.root/self.candidate).exists())
        self.signed.base.assert_original_untouched()

    def test_real_signed_oci_archive_change_denies_before_any_new_db(self):
        self.signed.archive.write_bytes(
            b"OCI archive mutated after signed source admission"
        )
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.derive()
        self.assertEqual(list(self.root.iterdir()),[])
        self.unchanged()

    def test_kernel_exclusive_directory_lock_refuses_second_derivative_writer(self):
        with _locked_root(self.root,exclusive=True):
            with self.assertRaises(OriginalV10EightDBDerivativeDenied):
                self.derive()
        self.assertEqual(list(self.root.iterdir()),[])
        self.assertEqual(self.derive()[
            "actual_first_party_original_sqlite_copies_verified"
        ],8)
        self.unchanged()

    def test_sealed_derivative_manifest_tamper_fails_closed(self):
        self.derive()
        manifest=self.root/self.candidate/"manifest.json"
        raw=manifest.read_bytes()
        manifest.write_bytes(raw.replace(
            b'"production_ready":false',b'"production_ready":true'
        ))
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            self.verify()
        self.unchanged()


if __name__=="__main__":
    unittest.main()

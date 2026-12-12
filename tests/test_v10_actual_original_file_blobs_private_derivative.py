"""Seven real original StoredFile content-addressed blob copy/no-loss tests.

Original v9 nine-service DATA+CODE, encrypted secrets, SMTP holds, independent
rollback, eight SQLite and genuine first-party StoredFile metadata are
disposable verified stage/OCI data. No operator data, Portainer or mail.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from test_v10_actual_original_eight_db_private_derivative import (
    RealOriginalEightSQLitePrivateDerivativeTests,
)
from postmaster.system_settings_v10 import SystemSettingsV10
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)
from v10_original_eight_db_private_derivative import _locked_root
from v10_original_file_blobs_private_derivative import (
    OriginalV10FileBlobDerivativeDenied,
    derive_private_original_file_blobs,
    verify_private_original_file_blobs,
)


class RealOriginalStoredFilePrivateDerivativeTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot real original file blob derivative CI only")
        stage=RealOriginalEightSQLitePrivateDerivativeTests(
            "test_all_eight_genuine_original_db_copies_verified_and_writable_isolated"
        )
        stage.setUp()
        self.addCleanup(stage.doCleanups)
        self.stage=stage
        stage.derive()
        settings=SystemSettingsV10(
            db_path=str(stage.signed.base.workspace/"private-settings-blob-test.db"),
            environment={},
        )
        self.file_store=OriginalV10MigratedCoreReadOnlyFileStore(
            mount=stage.mount,
            offline_install_parameters=stage.original,
            host_system_settings=settings,
            explicit_development_opt_in=True,
        )
        self.source=self.file_store.prove_migrated_original_source()
        self.assertGreaterEqual(
            self.source["actual_original_migrated_file_store_rows"],1,
        )
        self.root=stage.signed.base.workspace/"candidate-derived-v10-blobs"
        self.root.mkdir(mode=0o700)
        self.blob_key=os.urandom(32)

    def inputs(self,**changes):
        args={
            "store":self.file_store,
            "database_derivative_parameters":self.stage.inputs(),
            "root":self.root,
            "candidate_name":self.stage.candidate,
            "host_key":self.blob_key,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return args

    def derive(self,**changes):
        return derive_private_original_file_blobs(**self.inputs(**changes))

    def verify(self,**changes):
        return verify_private_original_file_blobs(**self.inputs(**changes))

    def unchanged(self):
        self.assertEqual(self.source,self.file_store.prove_migrated_original_source())
        self.stage.unchanged()

    def first_original_blob(self):
        with closing(self.file_store._conn(read_only=True)) as db:
            sha=db.execute(
                "SELECT sha256 FROM stored_files ORDER BY sha256 LIMIT 1"
            ).fetchone()[0]
        self.assertEqual(len(sha),64)
        return sha

    def test_real_original_storedfile_blob_bytes_independently_copied(self):
        proof=self.derive()
        self.assertTrue(proof["source_and_cloned_file_blob_sha256_verified"])
        self.assertTrue(proof["all_stored_file_references_physically_preserved"])
        self.assertTrue(proof["original_eight_db_private_derivative_manifest_bound"])
        self.assertGreaterEqual(proof["physically_independent_original_blob_copies_verified"],1)
        self.assertGreaterEqual(proof["original_first_party_file_rows_verified"],1)
        self.assertFalse(proof["full_v10_writable_runtime_authorized"])
        self.assertFalse(proof["new_file_upload_or_download_mcp_tools_enabled"])
        self.assertFalse(proof["smtp_or_imap_network_enabled"])
        self.assertEqual(proof,self.verify())
        self.assertNotIn(str(self.root),str(proof))
        for sha in {self.first_original_blob()}:
            original=self.file_store._blob_path(sha)
            target=self.root/self.stage.candidate/"blobs"/sha[:2]/sha[2:]
            self.assertTrue(target.is_file())
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(),sha)
            self.assertEqual(original.read_bytes(),target.read_bytes())
            self.assertNotEqual(
                (original.stat().st_dev,original.stat().st_ino),
                (target.stat().st_dev,target.stat().st_ino),
            )
            self.assertEqual(target.stat().st_mode&0o777,0o600)
        self.unchanged()

    def test_private_blob_tamper_refuses_without_mutating_original(self):
        self.derive()
        sha=self.first_original_blob()
        target=self.root/self.stage.candidate/"blobs"/sha[:2]/sha[2:]
        with target.open("ab") as stream:
            stream.write(b"cloned-only-changed-not-original")
            stream.flush()
            os.fsync(stream.fileno())
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.verify()
        self.unchanged()

    def test_reused_original_or_database_host_keys_and_missing_optin_refused(self):
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.derive(explicit_development_opt_in=False)
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.derive(host_key=self.stage.key)
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.derive(host_key=self.stage.original["admission_host_key"])
        self.assertEqual(list(self.root.iterdir()),[])
        self.unchanged()

    def test_incomplete_or_duplicate_blob_copy_remains_quarantined(self):
        partial=self.root/(self.stage.candidate+".partial-killed")
        partial.mkdir(mode=0o700)
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.derive()
        self.assertTrue(partial.is_dir())
        partial.rmdir()
        self.derive()
        manifest=self.root/self.stage.candidate/"manifest.json"
        baseline=manifest.read_bytes()
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.derive()
        self.assertEqual(baseline,manifest.read_bytes())
        self.unchanged()

    def test_original_staged_blob_inode_swap_invalidates_signed_clone(self):
        self.derive()
        sha=self.first_original_blob()
        target=self.file_store._blob_path(sha)
        moved=target.with_name(target.name+".before-swap")
        target.rename(moved)
        target.write_bytes(moved.read_bytes())
        target.chmod(0o600)
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.verify()
        self.stage.signed.base.assert_original_untouched()

    def test_unknown_extra_blob_in_private_copy_is_refused(self):
        self.derive()
        path=self.root/self.stage.candidate/"blobs"/"00"
        path.mkdir(mode=0o700,exist_ok=True)
        stray=path/("0"*62)
        stray.write_bytes(b"unknown-orphan-was-not-in-original-source")
        stray.chmod(0o600)
        with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
            self.verify()
        self.unchanged()

    def test_kernel_directory_lock_blocks_second_blobs_derivative_writer(self):
        with _locked_root(self.root,exclusive=True):
            with self.assertRaises(OriginalV10FileBlobDerivativeDenied):
                self.derive()
        self.assertEqual(list(self.root.iterdir()),[])
        self.assertTrue(self.derive()[
            "source_and_cloned_file_blob_sha256_verified"
        ])
        self.unchanged()


if __name__=="__main__":
    unittest.main()

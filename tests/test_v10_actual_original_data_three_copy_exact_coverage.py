"""Four actual source-backed original nine-service no-data-loss partition tests.

These independently construct original signed OCI/Compose private V3 DATA+CODE,
eight kernel-pinned SQLite clones, first-party original StoredFile blob copies,
AES256-GCM sealed original credential/opaque data, and retain full v9 rollback.
No production service, mail transport, plugin or Portainer can run.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from test_v10_actual_original_opaque_data_sealed_vault import (
    RealOriginalOpaqueDataSealedVaultTests,
)
from v10_original_data_three_copy_exact_coverage import (
    OriginalV10DataThreeCopyCoverageDenied,
    audit_original_v9_data_three_copy_coverage,
)


class RealOriginalDataThreeCopyExactCoverageTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory source-backed nonroot original DATA partition CI")
        data=RealOriginalOpaqueDataSealedVaultTests(
            "test_real_v9_remaining_secret_data_encrypted_and_all_bytes_readback"
        )
        data.setUp()
        self.addCleanup(data.doCleanups)
        data.derive()
        self.data=data

    def audit(self):
        return audit_original_v9_data_three_copy_coverage(
            opaque_derivative_parameters=self.data.inputs(),
            explicit_development_opt_in=True,
        )

    def unchanged(self):
        self.data.unchanged()

    def test_entire_real_original_v9_data_manifest_exact_union_and_modes(self):
        receipt=self.audit()
        self.assertTrue(receipt[
            "all_original_v9_data_manifest_paths_disjoint_and_covered"
        ])
        self.assertTrue(receipt[
            "all_original_v9_data_sha_size_mode_and_link_target_equal"
        ])
        self.assertTrue(receipt[
            "original_empty_directories_and_user_xattrs_inert_metadata_sealed"
        ])
        self.assertEqual(receipt["source_pinned_original_sqlite_files"],8)
        self.assertGreaterEqual(
            receipt["source_pinned_original_storedfile_blob_files"],1
        )
        self.assertGreaterEqual(receipt["source_pinned_original_opaque_files"],1)
        self.assertEqual(
            receipt["original_v9_manifest_data_file_records_covered"],
            sum(receipt[k] for k in (
                "source_pinned_original_sqlite_files",
                "source_pinned_original_storedfile_blob_files",
                "source_pinned_original_opaque_files",
                "source_pinned_inert_original_symlinks",
            )),
        )
        self.assertFalse(receipt["production_ready"])
        self.assertFalse(receipt["live_cutover_authorized"])
        self.assertFalse(receipt["runtime_write_or_plugin_execution_authorized"])
        self.assertNotIn(str(self.data.root),str(receipt))
        self.unchanged()

    def test_absent_original_storedfile_blob_private_copy_denied_without_source_damage(self):
        sha=self.data.parent.first_original_blob()
        target=(
            self.data.parent.root/self.data.name/"blobs"/sha[:2]/sha[2:]
        )
        target.unlink()
        with self.assertRaises(OriginalV10DataThreeCopyCoverageDenied):
            self.audit()
        self.unchanged()

    def test_original_sealed_opaque_manifest_forgery_denied(self):
        manifest=self.data.root/self.data.name/"manifest.json"
        raw=manifest.read_bytes()
        manifest.write_bytes(raw.replace(
            b'"production_ready":false',b'"production_ready":true'
        ))
        with self.assertRaises(OriginalV10DataThreeCopyCoverageDenied):
            self.audit()
        self.unchanged()

    def test_extra_original_v9_manifest_entry_must_never_be_silently_dropped(self):
        from v10_original_data_three_copy_exact_coverage import (
            _pinned_backup_records as original_records,
        )
        def inserted(**kwargs):
            entries=dict(original_records(**kwargs))
            entries["synthetic-extra-unknown-data.bin"]={
                "kind":"file","bytes":6,
                "sha256":hashlib.sha256(b"missing").hexdigest(),
                "mode":0o600,
            }
            return entries
        with patch(
            "v10_original_data_three_copy_exact_coverage._pinned_backup_records",
            side_effect=inserted,
        ):
            with self.assertRaises(OriginalV10DataThreeCopyCoverageDenied):
                self.audit()
        self.unchanged()


if __name__=="__main__":
    unittest.main()

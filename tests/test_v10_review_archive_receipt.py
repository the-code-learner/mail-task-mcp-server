"""Physical OCI review handoff, no Docker or networking in unit cases."""
import hashlib
import unittest

from test_v10_ci_offline_image_archive_gate import RealOfflineImageArchiveAdmissibilityTests,_SOURCE
from v10_offline_image_archive_gate import audit_original_offline_image_archive
from v10_review_archive_receipt import review_receipt


class ReviewArchiveReceiptTests(unittest.TestCase):
    def setUp(self):
        f=self.f=RealOfflineImageArchiveAdmissibilityTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f._create_oci()
        f.archive.chmod(0o600)
        digest=hashlib.sha256(f.archive.read_bytes()).hexdigest()
        r=audit_original_offline_image_archive(archive=f.archive,expected_archive_sha256=digest,
                expected_source_sha=_SOURCE,explicit_development_opt_in=True)
        self.args=dict(archive=f.archive,expected_archive_sha256=digest,
            expected_source_sha=_SOURCE,expected_leaf_sha256=r["actual_oci_image_manifest_sha256"],
            expected_store_id_sha256="d"*64,run_id="123",run_attempt="1",explicit_review_only=True)

    def test_exact_bytes_and_runtime_pins_not_release_authority(self):
        r=review_receipt(**self.args)
        self.assertEqual(r["rootfs_diffids"],self.f.config["rootfs"]["diff_ids"])
        self.assertEqual(r["runtime_config"],self.f.config["config"])
        self.assertEqual(r["archive_sha256"],self.args["expected_archive_sha256"])
        self.assertTrue(r["whole_archive_and_oci_bytes_reaudited"])
        self.assertTrue(r["successful_complete_workflow_must_be_verified_separately"])
        for k in ("store_id_independently_rederived_from_tar","owner_release_signature_verified",
                  "registry_image_uploaded","production_ready","live_cutover_authorized"):
            self.assertFalse(r[k])

    def test_wrong_leaf_source_and_missing_optin_refused(self):
        for changes in ({"expected_leaf_sha256":"e"*64},{"expected_source_sha":"f"*40"},
                        {"explicit_review_only":False},{"run_attempt":"0"}):
            with self.assertRaises(PermissionError):
                review_receipt(**{**self.args,**changes})

    def test_tampered_bytes_and_world_readable_input_refused(self):
        self.f.archive.chmod(0o644)
        with self.assertRaises(PermissionError):
            review_receipt(**self.args)
        self.f.archive.chmod(0o600)
        with self.f.archive.open("ab") as f:
            f.write(b"changed")
        with self.assertRaises(PermissionError):
            review_receipt(**self.args)

"""Physical two-file export pins, no artifact service or network mocked as verified."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from test_v10_review_archive_receipt import ReviewArchiveReceiptTests
from v10_review_archive_receipt import review_receipt
from v10_review_export_pins import export_pins


class ReviewExportPinsTests(unittest.TestCase):
    def setUp(self):
        f=self.f=ReviewArchiveReceiptTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        r=review_receipt(**f.args)
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name).resolve()
        self.archive=self.root/"image.oci.tar"
        self.review=self.root/"review.json"
        shutil.copyfile(f.args["archive"],self.archive)
        self.archive.chmod(0o600)
        self.raw=(json.dumps(r,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
        self.review.write_bytes(self.raw)
        self.review.chmod(0o600)
        self.args=dict(directory=self.root,expected_source_sha=r["source_commit"],
            expected_archive_sha256=r["archive_sha256"],expected_review_sha256=hashlib.sha256(self.raw).hexdigest(),
            run_id=r["github_run_id"],run_attempt=r["github_run_attempt"],
            artifact_id="42",artifact_digest="e"*64,explicit_review_only=True)

    def test_exact_pins_without_claiming_service_verification(self):
        r=export_pins(**self.args)
        self.assertEqual(r["archive_sha256"],self.args["expected_archive_sha256"])
        self.assertEqual(r["review_json_sha256"],self.args["expected_review_sha256"])
        self.assertEqual(r["actions_reported_artifact_id"],"42")
        self.assertTrue(r["local_export_bytes_rechecked_after_upload"])
        self.assertTrue(r["successful_complete_workflow_must_be_verified_separately"])
        for k in ("downloaded_artifact_service_bytes_verified","owner_release_signature_verified",
                  "production_ready","live_cutover_authorized"):
            self.assertFalse(r[k])

    def test_tampered_review_or_archive_refused(self):
        self.review.write_bytes(self.raw+b" ")
        with self.assertRaises(PermissionError):
            export_pins(**self.args)
        self.review.write_bytes(self.raw)
        with self.archive.open("ab") as f:
            f.write(b"altered")
        with self.assertRaises(PermissionError):
            export_pins(**self.args)

    def test_wrong_run_source_or_artifact_metadata_refused(self):
        for changes in ({"run_id":"999"},{"run_attempt":"2"},{"artifact_id":"0"},
                        {"artifact_digest":"bad"},{"expected_source_sha":"f"*40},
                        {"explicit_review_only":False}):
            with self.subTest(changes=changes),self.assertRaises(PermissionError):
                export_pins(**{**self.args,**changes})

    def test_extra_file_or_unsafe_permissions_refused(self):
        (self.root/"unexpected").write_bytes(b"x")
        with self.assertRaises(PermissionError):
            export_pins(**self.args)
        (self.root/"unexpected").unlink()
        self.review.chmod(0o644)
        with self.assertRaises(PermissionError):
            export_pins(**self.args)

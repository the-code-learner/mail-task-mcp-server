"""Exact branch opt-in; no fake CI success or network access."""
import unittest
from v10_review_ref_policy import require_review_source,_REPO,_CANONICAL,_PREFIX


class ReviewRefPolicyTests(unittest.TestCase):
    def setUp(self):
        self.sha="a"*40
        self.args=dict(event="push",repository=_REPO,ref=_PREFIX+self.sha,
            github_sha=self.sha,checkout_sha=self.sha,canonical_sha=self.sha)

    def test_exact_review_ref_and_current_canonical(self):
        self.assertEqual(require_review_source(**self.args),self.sha)

    def test_manual_exact_source_still_supported(self):
        self.assertEqual(require_review_source(**{**self.args,"event":"workflow_dispatch",
            "ref":_CANONICAL,"expected_manual_sha":self.sha}),self.sha)

    def test_noncanonical_stale_fork_or_mismatched_ref_refused(self):
        for changes in ({"canonical_sha":"b"*40},{"checkout_sha":"b"*40},
                        {"repository":"fork/mail-task-mcp-server"},{"ref":_CANONICAL},
                        {"ref":_PREFIX+"b"*40},{"ref":_PREFIX+self.sha+"/extra"},
                        {"event":"pull_request"},{"event":"create"},{"github_sha":"A"*40},
                        {"expected_manual_sha":self.sha}):
            with self.subTest(changes=changes),self.assertRaises(PermissionError):
                require_review_source(**{**self.args,**changes})

    def test_manual_dispatch_needs_independent_exact_pin_and_canonical_ref(self):
        for changes in ({"expected_manual_sha":""},{"expected_manual_sha":"b"*40},
                        {"ref":_PREFIX+self.sha}):
            args={**self.args,"event":"workflow_dispatch","ref":_CANONICAL,
                  "expected_manual_sha":self.sha,**changes}
            with self.assertRaises(PermissionError):
                require_review_source(**args)

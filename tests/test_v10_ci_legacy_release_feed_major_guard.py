"""20 source-backed no-network v9 stable/beta feed publication guards.

The *existing deployed v9 bootstrap* reads all numeric stable tags, even
v10, without a major ceiling. v10 must not land in this legacy feed.
"""
from pathlib import Path
import tempfile
import unittest

from ci.v10_legacy_release_feed_major_guard import (
    V10LegacyFeedPublicationDenied,
    audit_legacy_v9_publication_candidate,
)

_ROOT=Path(__file__).resolve().parents[1]
_REPO="the-code-learner/mail-task-mcp-server"


class LegacyV9ReleaseFeedPrepublicationIsolationTests(unittest.TestCase):
    def audit(self,version="9.8.11",channel="stable",source_root=_ROOT,
              repository=_REPO,optin=True):
        return audit_legacy_v9_publication_candidate(
            version=version,channel=channel,source_root=source_root,
            repository=repository,explicit_legacy_v9_only=optin,
        )

    def assert_denied(self,version,channel):
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit(version,channel)

    def test_existing_real_v9_stable_minor_release_still_allowed(self):
        r=self.audit("9.8.11","stable")
        self.assertEqual(r["candidate_release_major"],9)
        self.assertTrue(r["legacy_v9_publication_allowed"])
        self.assertFalse(r["v10_github_release_in_legacy_feed_allowed"])
        self.assertFalse(r["live_cutover_authorized"])

    def test_existing_v9_beta_real_version_still_allowed(self):
        r=self.audit("9.8.11-beta.2","beta")
        self.assertEqual(r["legacy_stable_or_beta_channel"],"beta")
        self.assertFalse(r["v10_publication_authorized"])

    def test_first_original_v9_stable_release_remains_valid(self):
        self.assertTrue(self.audit("9.0.0")["legacy_v9_publication_allowed"])

    def test_first_v9_beta_remains_valid(self):
        self.assertTrue(self.audit("9.0.0-beta.1","beta")["legacy_v9_publication_allowed"])

    def test_v10_first_stable_major_publication_denied(self):
        self.assert_denied("10.0.0","stable")

    def test_v10_first_beta_major_publication_denied(self):
        self.assert_denied("10.0.0-beta.1","beta")

    def test_v10_future_stable_in_legacy_feed_denied(self):
        self.assert_denied("10.12.3","stable")

    def test_v10_future_beta_in_legacy_feed_denied(self):
        self.assert_denied("10.2.1-beta.81","beta")

    def test_v11_and_any_other_nonv9_major_denied(self):
        for v in ("11.0.0","8.9.9","99.0.0","1.2.3"):
            with self.subTest(v=v):
                self.assert_denied(v,"stable")

    def test_misclassified_v9_beta_as_stable_denied(self):
        self.assert_denied("9.8.11-beta.3","stable")

    def test_misclassified_v9_stable_as_beta_denied(self):
        self.assert_denied("9.8.11","beta")

    def test_synthetic_numeric_transport_tag_never_authenticates(self):
        self.assert_denied("999.9.8011002","stable")

    def test_leading_zero_and_beta_zero_denied(self):
        for version,channel in (
            ("09.8.11","stable"),("9.08.11","stable"),
            ("9.8.011","stable"),("9.8.11-beta.0","beta"),
            ("9.8.11-beta.01","beta"),
        ):
            with self.subTest(version=version):
                self.assert_denied(version,channel)

    def test_tag_prefix_newline_and_shell_substitution_denied(self):
        for version in (
            "v9.8.11","9.8.11\n", "9.8.11;echo-unsafe",
            "9.8.11$(id)", "9.8.11 ",
        ):
            with self.subTest(version=version):
                self.assert_denied(version,"stable")

    def test_unverified_fork_or_new_release_feed_denied(self):
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit(repository="other-owner/other-repo")

    def test_no_explicit_legacy_only_consent_denied(self):
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit(optin=False)

    def _fixture_root(self):
        tmp=tempfile.TemporaryDirectory(
            prefix="v10-legacy-feed-gate-",dir="/tmp",
        )
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        (root/"src/postmaster").mkdir(parents=True)
        for path in ("postmaster-mcp.yml",
                     "src/postmaster/release_channels_v986.py"):
            (root/path).write_bytes((_ROOT/path).read_bytes())
        return root

    def test_mutated_original_v9_bootstrap_resolver_denied(self):
        root=self._fixture_root()
        boot=root/"postmaster-mcp.yml"
        boot.write_text(boot.read_text().replace(
            'POSTMASTER_VERSION: latest',
            'POSTMASTER_VERSION: unreviewed-auto-update',
        ))
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit(source_root=root)

    def test_unpinned_original_beta_updater_source_denied(self):
        root=self._fixture_root()
        updater=root/"src/postmaster/release_channels_v986.py"
        updater.write_text(updater.read_text().replace(
            "STABLE_AND_BETA","UNBOUNDED",
        ))
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit("9.8.11-beta.2","beta",source_root=root)

    def test_symlinked_original_v9_bootstrap_refuses_same_major(self):
        root=self._fixture_root()
        boot=root/"postmaster-mcp.yml"
        hidden=root/"original-v9-bootstrap.yml"
        boot.rename(hidden)
        boot.symlink_to(hidden)
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit(source_root=root)

    def test_missing_original_yaml_or_symlink_denied(self):
        root=self._fixture_root()
        (root/"postmaster-mcp.yml").unlink()
        with self.assertRaises(V10LegacyFeedPublicationDenied):
            self.audit(source_root=root)


if __name__=="__main__":
    unittest.main()

"""Static mandatory source guard for old v9 latest/stable_beta publisher."""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_STABLE=(_ROOT/".github/workflows/stable-release.yml").read_text()
_BETA=(_ROOT/".github/workflows/beta-release.yml").read_text()
_BOOT=(_ROOT/"postmaster-mcp.yml").read_text()
_CHANNEL=(_ROOT/"src/postmaster/release_channels_v986.py").read_text()
_FENCE=(_ROOT/"ci/v10_legacy_release_feed_major_guard.py").read_text()
_TEST=(_ROOT/"tests/test_v10_ci_legacy_release_feed_major_guard.py").read_text()
_CI=(_ROOT/".github/workflows/v10-v9-release-feed-isolation-ci.yml").read_text()


class OriginalLegacyV9PublicationOrderSourceGate(unittest.TestCase):
    def test_exact_20_real_source_backed_legacy_major_cases_required(self):
        self.assertEqual(_TEST.count("    def test_"),20)
        self.assertIn("test_v10_ci_legacy_release_feed_major_guard.py",_CI)

    def test_actual_deployed_v9_latest_has_no_major_ceiling(self):
        self.assertIn("POSTMASTER_VERSION: latest",_BOOT)
        self.assertIn("releases?per_page=100",_BOOT)
        self.assertIn("print(max(candidates, key=lambda item: item[0])[1])",_BOOT)
        self.assertIn("STABLE_AND_BETA",_CHANNEL)
        self.assertIn("def release_tags(",_CHANNEL)

    def test_stable_main_publish_two_independent_v9_major_checks(self):
        self.assertIn("if version.split('.',1)[0] != '9':",_STABLE)
        self.assertIn("Legacy v9 feed may publish major 9 only",_STABLE)
        self.assertIn("--channel stable",_STABLE)

    def test_beta_main_publish_two_independent_v9_major_checks(self):
        self.assertIn('if requested.split(".",1)[0] != "9":',_BETA)
        self.assertIn("Legacy v9 beta feed may publish major 9 only",_BETA)
        self.assertIn("--channel beta",_BETA)

    def test_stable_guard_before_real_tag_and_release_creation(self):
        self.assertLess(_STABLE.index("v10_legacy_release_feed_major_guard.py"),
                        _STABLE.index("Create immutable tag and stable GitHub Release"))
        self.assertLess(_STABLE.index("version.split('.',1)[0] != '9'"),
                        _STABLE.index("gh release create"))

    def test_beta_guard_before_real_transport_tag_and_prerelease(self):
        self.assertLess(_BETA.index("v10_legacy_release_feed_major_guard.py"),
                        _BETA.index("Create immutable beta and numeric transport tags and prerelease"))
        self.assertLess(_BETA.index('requested.split(".",1)[0] != "9"'),
                        _BETA.index('git tag "$TRANSPORT_TAG"'))

    def test_both_release_jobs_use_exact_repository_and_trusted_checkout(self):
        for workflow in (_STABLE,_BETA):
            self.assertIn("actions/checkout@v4",workflow)
            self.assertIn('--repository "$GITHUB_REPOSITORY"',workflow)
            self.assertIn('--repo-root "$PWD"',workflow)
            self.assertIn("--explicit-legacy-v9-only",workflow)

    def test_v10_never_receives_alias_or_default_publisher(self):
        self.assertIn("int(match.group(\"major\"))!=9",_FENCE)
        self.assertIn("repository!=_LEGACY_REPO",_FENCE)
        self.assertIn("V10LegacyFeedPublicationDenied",_FENCE)
        self.assertIn('"v10_publication_authorized":False',_FENCE)

    def test_publication_gate_has_no_fetch_release_or_docker_side_effects(self):
        for forbidden in (
            "urllib.", "requests.", "subprocess.", "docker ",
            "gh release create", "git tag ", "os.system(", "eval(",
        ):
            self.assertNotIn(forbidden,_FENCE)
        self.assertIn("legacy_v9_publication_allowed",_FENCE)


if __name__=="__main__":
    unittest.main()

"""Release-feed safety: deployed v9 latest clients MUST never discover v10.

Pure source/workflow contract tests; no GitHub publish, SMTP, Portainer,
external network, live v9 account or release tag is touched.
"""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
STABLE=ROOT/".github/workflows/stable-release.yml"
BETA=ROOT/".github/workflows/beta-release.yml"


class LegacyV9ReleaseFeedQuarantineTests(unittest.TestCase):
    def test_existing_version_is_v9_and_legacy_bootstrap_is_unchanged(self):
        self.assertTrue((ROOT/"VERSION").read_text().strip().startswith("9."))
        self.assertIn("POSTMASTER_VERSION: latest",(
            ROOT/"postmaster-mcp.yml").read_text())

    def test_stable_publisher_denies_non_v9_before_any_release_candidate(self):
        source=STABLE.read_text()
        guarded='if [[ "$version" != 9.* ]]; then'
        self.assertIn(guarded,source)
        self.assertIn("separate v10 distribution feed",source)
        self.assertLess(source.index(guarded),source.index('echo \'is_stable=true\''))
        self.assertLess(source.index(guarded),source.index('gh release create'))
        # Defense in depth: the publish step rechecks exact major, not only
        # job-level state established before an independently moving ref.
        self.assertIn("re.fullmatch(r'9\\.[0-9]+\\.[0-9]+'",source)

    def test_beta_publisher_denies_v10_prerelease_before_alias_tag(self):
        source=BETA.read_text()
        guarded='if not requested.startswith("9."):'
        self.assertIn(guarded,source)
        self.assertIn("if not declared.startswith(\"9.\"):",source)
        self.assertIn("separate v10 distribution feed",source)
        self.assertLess(source.index(guarded),
                        source.index('bootstrap_transport_tag('))
        self.assertLess(source.index(guarded),source.index('git tag "$RELEASE_TAG"'))

    def test_legacy_client_without_major_ceiling_requires_feed_isolation(self):
        # Intentionally use the real original v9 release selector. If an
        # operator publishes v10 in the same feed, v9 latest chooses it;
        # that is WHY both publishing workflows must enforce the barrier.
        import sys
        sys.path.insert(0,str(ROOT/"src"))
        from postmaster.release_channels_v986 import release_tags
        fixture=[
            {"tag_name":"v9.8.11","draft":False,"prerelease":False},
            {"tag_name":"v10.0.0","draft":False,"prerelease":False},
        ]
        self.assertEqual(release_tags(fixture)[0],"v10.0.0")
        fixture.pop()
        self.assertEqual(release_tags(fixture),["v9.8.11"])
        beta=[
            {"tag_name":"v9.8.11-beta.2","draft":False,"prerelease":True},
            {"tag_name":"v10.0.0-beta.1","draft":False,"prerelease":True},
        ]
        self.assertEqual(release_tags(beta,channel="stable_beta")[0],
                         "v10.0.0-beta.1")


if __name__=="__main__":
    unittest.main()

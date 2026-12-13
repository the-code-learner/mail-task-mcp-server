"""Safety regression: never publish a v10 GitHub Release into v9 feed.

Unmodified old v9 Portainer YAML already installed in the world cannot
be updated retroactively and may use unconstrained latest numeric tag.
Test precisely the v9-only publish gate and all three active publishers.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS=Path(__file__).resolve().parents[1]/"scripts"
ROOT=SCRIPTS.parent
sys.path.insert(0,str(SCRIPTS))
from v9_legacy_release_feed_major_guard import (
    LegacyV9ReleaseFeedDenied,
    permit_legacy_v9_publish_version,
)


class LegacyV9ReleaseFeedIsolationTests(unittest.TestCase):
    def test_exact_v9_stable_and_beta_tags_permitted_without_v10_feed(self):
        for stable in ("9.0.0","9.8.11","9.999.999","9.8.12"):
            self.assertEqual(
                permit_legacy_v9_publish_version(stable,channel="stable"),
                "v"+stable,
            )
        for beta in ("9.0.0-beta.1","9.8.11-beta.2","9.8.12-beta.99"):
            self.assertEqual(
                permit_legacy_v9_publish_version(beta,channel="beta"),
                "v"+beta,
            )

    def test_v10_major_cannot_be_published_even_if_semver_and_notes_exist(self):
        candidates=(
            "10.0.0","v10.0.0","10.0.0-beta.1",
            "v10.0.0-beta.1","11.0.0","0.1.0",
            "9.8.11+v10","9.8.11-rc.1",
            "9.8.11-beta.0","9.8.11-beta.01",
            "9.08.11","09.8.11","9.8.011",
            "9.8.11\n10.0.0","9.8.11;echo signed",
            "9.8.11 ","9.8.11\x00","",
        )
        for channel in ("stable","beta"):
            for value in candidates:
                with self.subTest(channel=channel,value=value):
                    with self.assertRaises(LegacyV9ReleaseFeedDenied):
                        permit_legacy_v9_publish_version(value,channel=channel)
        with self.assertRaises(LegacyV9ReleaseFeedDenied):
            permit_legacy_v9_publish_version("9.8.11-beta.1",channel="stable")
        with self.assertRaises(LegacyV9ReleaseFeedDenied):
            permit_legacy_v9_publish_version("9.8.11",channel="beta")

    def test_version_file_and_offline_cli_refuse_stale_v9_and_foreign_v10(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"VERSION"
            path.write_text("9.8.11\n",encoding="utf-8")
            self.assertEqual(
                permit_legacy_v9_publish_version(
                    "9.8.11",channel="stable",version_file=path,
                ),"v9.8.11",
            )
            with self.assertRaises(LegacyV9ReleaseFeedDenied):
                permit_legacy_v9_publish_version(
                    "9.8.10",channel="stable",version_file=path,
                )
            script=SCRIPTS/"v9_legacy_release_feed_major_guard.py"
            for version,should_work in (
                ("9.8.11",True),("10.0.0",False),
                ("v9.8.11",False),("9.8.10",False),
            ):
                done=subprocess.run(
                    [
                        sys.executable,str(script),"--channel","stable",
                        "--version",version,"--version-file",str(path),
                    ],
                    capture_output=True,text=True,timeout=10,
                    check=False,
                    env={"PATH":os.environ.get("PATH","/usr/bin:/bin")},
                )
                self.assertEqual(done.returncode==0,should_work,(version,done.stderr))
                self.assertNotIn("api.github.com",done.stdout)

    def test_all_three_active_v9_release_publication_paths_have_hard_gate(self):
        workflow=ROOT/".github"/"workflows"
        stable=(workflow/"stable-release.yml").read_text(encoding="utf-8")
        beta=(workflow/"beta-release.yml").read_text(encoding="utf-8")
        trunk=(workflow/"beta-trunk-dispatch.yml").read_text(encoding="utf-8")
        guard="scripts/v9_legacy_release_feed_major_guard.py"
        for name,source in (("stable",stable),("beta",beta),("trunk",trunk)):
            with self.subTest(name=name):
                self.assertIn(guard,source)
                self.assertIn("9\\.",source)
                self.assertIn("v9",source)
        self.assertIn("--channel stable",stable)
        self.assertIn("--channel beta",beta)
        self.assertIn("--channel beta",trunk)
        self.assertIn("Refusing v10 or other non-v9 VERSION",trunk)
        self.assertIn("gh release create",beta)
        self.assertIn("gh release create",stable)
        self.assertIn("gh workflow run beta-release.yml",trunk)
        # This v9 safety PR is intentionally based on *main*: the v10
        # independent OCI signing verifier exists only on the separate
        # preproduction integration branches, not in shipping v9.
        # Assert the cross-major distribution policy, not source modules
        # from a future, unmerged v10 release.
        independent=(ROOT/"docs"/"v9-v10-release-feed-publisher-isolation.md")
        self.assertTrue(independent.is_file())
        self.assertIn("Ed25519",independent.read_text(encoding="utf-8"))
        self.assertIn("physically distinct",
                      independent.read_text(encoding="utf-8"))


if __name__=="__main__":
    unittest.main()

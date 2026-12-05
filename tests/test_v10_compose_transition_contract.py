"""Version-gated v9 legacy and v10 primary Compose contracts.

The actual deployment switch is a single explicit v10 release operation.
Before v10, the primary YAML MUST remain byte-for-byte identical to the
legacy v9 bootstrap after removing only the legacy deprecation banner.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIMARY = ROOT / "postmaster-mcp.yml"
LEGACY = ROOT / "postmaster-mcp-v9-legacy.yml"
CANDIDATE = ROOT / "postmaster-mcp-v10.candidate.yml"


def _v9_payload(text: str) -> str:
    lines = text.splitlines(keepends=True)
    index = 0
    while index < len(lines) and (lines[index].startswith("#") or not lines[index].strip()):
        index += 1
    return "".join(lines[index:])


class ComposeTransitionTests(unittest.TestCase):
    def test_exact_v9_bootstrap_preserved(self):
        old = LEGACY.read_text(encoding="utf-8")
        self.assertIn("DEPRECATED", old.splitlines()[0])
        self.assertIn("v9.x", old.splitlines()[0])
        if self._major() < 10:
            self.assertEqual(_v9_payload(old), PRIMARY.read_text(encoding="utf-8"))
        self.assertIn("POSTMASTER_VERSION: latest", old)
        self.assertIn("mcp_data:", old)
        self.assertIn("mcp_code:", old)
        self.assertNotIn("REPLACE_WITH_VERIFIED_IMAGE_DIGEST", old)

    @staticmethod
    def _major() -> int:
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        match = re.fullmatch(r"(\d+)\.\d+\.\d+(?:-beta\.\d+)?", version)
        if not match:
            raise AssertionError("Invalid version string")
        return int(match.group(1))

    def test_primary_yaml_is_v9_until_v10_is_really_released(self):
        text = PRIMARY.read_text(encoding="utf-8")
        if self._major() < 10:
            self.assertEqual(text, _v9_payload(LEGACY.read_text(encoding="utf-8")))
            self.assertIn("image: python:3.12-slim-bookworm", text)
        else:
            self.assertIn("x-postmaster-deployment:", text)
            self.assertIn("schema: 2", text)
            self.assertNotIn("python:3.12-slim-bookworm", text)
            self.assertNotIn("REPLACE_WITH", text)
            self.assertNotIn("OWNER/postmaster-mcp", text)
            self.assertNotIn("architecture-draft-not-for-production", text)

    def test_v9_publishers_must_not_release_v10_to_old_github_feed(self):
        stable = (ROOT / ".github/workflows/stable-release.yml").read_text(
            encoding="utf-8"
        )
        beta = (ROOT / ".github/workflows/beta-release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('if [[ "$version" != 9.* ]]; then', stable)
        self.assertIn("is_stable=false", stable)
        self.assertIn('if not requested.startswith("9."):', beta)
        self.assertIn("separate v10 distribution feed", beta)

    def test_non_deployable_v10_candidate_cannot_be_mistaken_for_release(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        self.assertIn("NOT DEPLOYABLE", text)
        self.assertIn("x-postmaster-deployment:", text)
        self.assertIn("REPLACE_WITH_VERIFIED_IMAGE_DIGEST", text)
        self.assertIn("REPLACE_WITH_INSPECTED_ACTUAL_MCP_DATA_VOLUME_NAME", text)
        if self._major() >= 10:
            self.assertNotEqual(text, PRIMARY.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import asyncio
import io
import json
import os
import unittest
from unittest.mock import patch

from postmaster import release_notes_preview_v981013 as notes
from postmaster.webgui_versions_v984 import _changelog_excerpt


class ReleaseNotesPreviewTests(unittest.TestCase):
    def setUp(self) -> None:
        notes._CACHE.clear()
        self.addCleanup(notes._CACHE.clear)

    def test_markdown_summary_is_compact_and_exact(self):
        body = """## 9.8.10-beta.12

### Security and Tracking fixes (#101)
- **Private tokens** remain installation-specific; no public URL is published.
- Protects old endpoints, including reference [documentation](https://example.test).
- Maintains the original /t/c links and file behavior.
- This fourth line must not appear.
"""
        title, items = notes._summarize(body)
        self.assertEqual(title, "Security and Tracking fixes (#101)")
        self.assertEqual(len(items), 3)
        self.assertIn("Private tokens remain installation-specific", items[0])
        self.assertIn("documentation", items[1])
        self.assertNotIn("https://example.test", items[1])
        self.assertNotIn("fourth", " ".join(items))

    def test_fetch_exact_published_release_and_safe_github_url(self):
        payload = json.dumps({
            "tag_name": "v9.8.10-beta.12",
            "prerelease": True, "draft": False,
            "body": "### New beta\n- First fix\n- Second fix\n- Third fix\n"
        }).encode()
        with patch("postmaster.release_notes_preview_v981013.urllib.request.urlopen",
                   return_value=io.BytesIO(payload)) as request:
            result = notes._fetch_release_notes(
                "the-code-learner/mail-task-mcp-server", "v9.8.10-beta.12")
        self.assertTrue(result["available"])
        self.assertEqual(result["title"], "New beta")
        self.assertEqual(result["bullets"], ["First fix", "Second fix", "Third fix"])
        self.assertEqual(
            result["url"],
            "https://github.com/the-code-learner/mail-task-mcp-server/releases/tag/v9.8.10-beta.12")
        url = request.call_args.args[0].full_url
        self.assertEqual(url,
            "https://api.github.com/repos/the-code-learner/mail-task-mcp-server/"
            "releases/tags/v9.8.10-beta.12")
        self.assertEqual(request.call_args.kwargs["timeout"], 3)

    def test_draft_and_mismatched_or_unpublished_tag_are_not_displayed(self):
        cases = [
            {"tag_name": "v9.8.10-beta.12", "prerelease": True, "draft": True},
            {"tag_name": "v9.8.10-beta.11", "prerelease": True, "draft": False},
            {"tag_name": "v9.8.10-beta.12", "prerelease": False, "draft": False},
        ]
        for extra in cases:
            with self.subTest(extra=extra):
                payload = {"body": "### Unverified\n- Do not show"}
                payload.update(extra)
                with patch("postmaster.release_notes_preview_v981013.urllib.request.urlopen",
                           return_value=io.BytesIO(json.dumps(payload).encode())):
                    result = notes._fetch_release_notes(
                        "the-code-learner/mail-task-mcp-server", "v9.8.10-beta.12")
                self.assertFalse(result["available"])
                self.assertEqual(result["bullets"], [])

    def test_unavailable_network_never_generates_fake_changelog(self):
        with patch("postmaster.release_notes_preview_v981013.urllib.request.urlopen",
                   side_effect=OSError("No network")):
            result = notes._fetch_release_notes("the-code-learner/mail-task-mcp-server",
                                                 "v9.8.10-beta.12")
        self.assertFalse(result["available"])
        html = _changelog_excerpt(result, "v9.8.10-beta.12")
        self.assertIn("Release notes are temporarily unavailable", html)
        self.assertIn("Read full release notes on GitHub", html)
        self.assertNotIn("New features", html)

    def test_cache_reuses_notes_and_invalid_repository_blocks_fetch(self):
        good = {
            "available": True, "title": "Fixes", "bullets": ["One"],
            "url": "https://github.com/company/tool/releases/tag/v9.8.10",
            "tag": "v9.8.10"
        }
        with patch.dict(os.environ, {"POSTMASTER_REPO": "company/tool"}):
            with patch("postmaster.release_notes_preview_v981013._fetch_release_notes",
                       return_value=good) as fetch:
                first = notes._cached_release_notes("v9.8.10")
                second = notes._cached_release_notes("v9.8.10")
                self.assertEqual(first, second)
                fetch.assert_called_once_with("company/tool", "v9.8.10")
        with patch.dict(os.environ, {"POSTMASTER_REPO": "169.254.0.1/x;other"}):
            with patch("postmaster.release_notes_preview_v981013._fetch_release_notes") as fetch:
                self.assertFalse(notes._cached_release_notes("v9.8.10")["available"])
                fetch.assert_not_called()
        with patch("postmaster.release_notes_preview_v981013._fetch_release_notes") as fetch:
            self.assertFalse(notes._cached_release_notes("https://host.local/")["available"])
            fetch.assert_not_called()

    def test_preview_is_async_nonblocking_and_does_not_change_approval(self):
        data = {
            "available": True, "title": "New release", "bullets": ["Safe changes"],
            "url": "https://github.com/company/tool/releases/tag/v9.8.10",
            "tag": "v9.8.10",
        }
        with patch("postmaster.release_notes_preview_v981013._cached_release_notes",
                   return_value=data) as lookup:
            actual = asyncio.run(notes.release_notes_for_preview("v9.8.10"))
        self.assertEqual(actual, data)
        lookup.assert_called_once_with("v9.8.10")

    def test_html_and_links_are_escaped_no_untrusted_markup(self):
        payload = {
            "available": True,
            "title": "<img src=x onerror=alert(1)>",
            "bullets": ["<svg onload=alert(1)> Important", "Safe & sound"],
            "url": "javascript:alert(1)",
        }
        html = _changelog_excerpt(payload, "v9.8.10-beta.13")
        self.assertNotIn("<img", html)
        self.assertNotIn("<svg", html)
        self.assertNotIn('href="javascript:', html)
        self.assertIn("&lt;img", html)
        self.assertIn("&lt;svg", html)
        self.assertIn("Safe &amp; sound", html)
        self.assertIn("selected release only", html)

    def test_long_release_note_truncation(self):
        long = "A very long release note that must remain readable. " * 20
        title, items = notes._summarize("### Improvements\n- " + long)
        self.assertEqual(title, "Improvements")
        self.assertEqual(len(items), 1)
        self.assertLessEqual(len(items[0]), 205)
        self.assertTrue(items[0].endswith("…"))


if __name__ == "__main__":
    unittest.main()

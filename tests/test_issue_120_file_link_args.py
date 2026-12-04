from __future__ import annotations

import inspect
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.email_file_links_v98112 import (
    AUTO_URL_LABEL, append_email_file_link, reveal_generated_file_url_labels,
)
from postmaster.stored_file_delivery import (
    StoredFileLinkTrackingStore, StoredFileMailError, has_stored_file_links,
)
from postmaster.runtime_mail_v984 import install_runtime_mail_v984
from postmaster import runtime_v950


BASE = "https://postmaster.example.test"


class FakeMCP:
    def __init__(self) -> None:
        self.tools = {}

    def add_tool(self, fn, *, name=None, **_kwargs):
        self.tools[name or fn.__name__] = fn

    def remove_tool(self, name):
        self.tools.pop(name, None)


class NativeFileArgumentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        old = {key: os.environ.get(key) for key in ("PUBLIC_EMAIL_BASE_URL", "PUBLIC_MCP_HOST")}
        os.environ["PUBLIC_EMAIL_BASE_URL"] = BASE
        os.environ["PUBLIC_MCP_HOST"] = ""
        def restore() -> None:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.addCleanup(restore)
        root = Path(self.tmp.name)
        self.analytics = EmailAnalyticsStore(
            db_path=str(root / "analytics.sqlite"), key_path=str(root / "key"),
        )
        self.links = StoredFileLinkTrackingStore(self.analytics)

    def test_file_id_builds_native_anchor_with_custom_escaped_label(self):
        html = append_email_file_link("Hello\nWorld", None,
                                      file_id="stored_123", link_text='Download <CV> & "docs"')
        self.assertIn("Hello", html)
        self.assertIn("World", html)
        self.assertIn('href="postmaster-file:stored_123"', html)
        self.assertIn("Download &lt;CV&gt; &amp;", html)
        self.assertNotIn(AUTO_URL_LABEL, html)
        self.assertTrue(has_stored_file_links(html))

    def test_no_label_defers_actual_url_until_per_recipient_token_exists(self):
        html = append_email_file_link("Please download", None, file_id="stored_123")
        self.assertIn(AUTO_URL_LABEL, html)
        self.assertNotIn("/t/c/", html)
        self.assertIn("postmaster-file:stored_123", html)
        self.assertIsNone(append_email_file_link("plain", None))
        self.assertEqual(append_email_file_link("plain", "<p>Existing</p>"), "<p>Existing</p>")

    def test_malformed_id_and_text_without_id_are_rejected(self):
        for file_id in ("", "..", "a/b", "abc?x=1", "abc\nx"):
            with self.subTest(file_id=file_id):
                with self.assertRaises(StoredFileMailError):
                    append_email_file_link("", None, file_id=file_id)
        with self.assertRaises(StoredFileMailError):
            append_email_file_link("", None, link_text="Download")

    def test_actual_download_url_is_text_for_two_distinct_recipients_and_sent(self):
        campaign = self.analytics.create_campaign(
            account_id="test", sender="sender@example.test", subject="CV",
            track_opens=False, amp_used=False,
        )
        html = append_email_file_link("Please download", None, file_id="stored_123")
        other = append_email_file_link("Please download", None,
                                       file_id="stored_123", link_text="Download PDF")
        seen = []
        for recipient in ("reader1@example.test", "reader2@example.test"):
            delivery = self.analytics.create_delivery(
                campaign_id=campaign["id"], account_id="test",
                recipient=recipient, recipient_role="to",
            )
            for payload, expected_custom in ((html, False), (other, True)):
                rendered, rows, urls = self.links.instrument_html_with_shares(
                    body_html=payload,
                    delivery=delivery,
                    track_web_links=False,
                    stored_file_resolver=lambda fid: {
                        "id": fid, "filename": "cv.pdf",
                        "media_type": "application/pdf",
                    },
                )
                self.assertEqual(len(urls), 1)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["target_type"], "stored_file")
                public_url = urls[0][1]
                self.assertTrue(public_url.startswith(BASE + "/t/c/"))
                self.assertNotIn("stored_123", public_url)
                self.assertNotIn(AUTO_URL_LABEL, rendered)
                sent = self.links.rewrite_stored_file_links_for_sent_copy(payload, urls)
                self.assertNotIn(AUTO_URL_LABEL, sent)
                self.assertIn('href="' + public_url + '"', sent)
                if expected_custom:
                    self.assertIn('>Download PDF</a>', rendered)
                    self.assertIn('>Download PDF</a>', sent)
                else:
                    self.assertIn(">" + public_url + "</a>", rendered)
                    self.assertIn(">" + public_url + "</a>", sent)
                    seen.append(public_url)
        self.assertEqual(len(set(seen)), 2)
        with self.analytics._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tracking_clicks").fetchone()[0], 0)

    def test_substitute_only_exact_generated_anchor_and_never_unrelated_text(self):
        url = BASE + "/t/c/opaque"
        html = (
            '<a href="' + url + '">' + AUTO_URL_LABEL + '</a>'
            '<p>' + AUTO_URL_LABEL + '</p>'
            '<a href="https://other.example.test">' + AUTO_URL_LABEL + '</a>'
        )
        result = reveal_generated_file_url_labels(html, [url])
        self.assertIn(">" + url + "</a>", result)
        self.assertEqual(result.count(AUTO_URL_LABEL), 2)

    def test_mcp_send_reply_followup_accept_fields_without_changing_send_approvals(self):
        old_send = Mock(return_value={"ok": True, "sent": True})
        old_reply = Mock(return_value={"ok": True, "sent": True})
        old_follow = Mock(return_value={"ok": True, "sent": True})
        base = SimpleNamespace(
            account_store=lambda: SimpleNamespace(
                get_account=lambda _account_id: {"id": "test", "tracking_default": True}
            ),
        )
        core = SimpleNamespace(
            mcp=FakeMCP(), send_email=old_send, reply_email=old_reply,
            follow_up_email=old_follow, get_email=Mock(), list_open_events=Mock(),
        )
        install_runtime_mail_v984(
            base, core, lambda: {"ok": True},
            tracking_approval_db=str(Path(self.tmp.name) / "tracking-approvals.sqlite"),
        )
        result = core.send_email(
            to=["reader@example.test"], subject="CV", body="Read",
            account_id="test", track_opens=True, file_id="stored_123",
        )
        self.assertTrue(result["sent"])
        passed = old_send.call_args.kwargs
        self.assertIn(AUTO_URL_LABEL, passed["body_html"])
        self.assertIn("postmaster-file:stored_123", passed["body_html"])
        self.assertIn("Read", passed["body_html"])
        result = core.reply_email(
            mailbox="INBOX", uid="1", account_id="test", track_opens=True,
            file_id="stored_123", link_text="CV",
        )
        self.assertTrue(result["sent"])
        self.assertIn(">CV</a>", old_reply.call_args.kwargs["body_html"])
        result = core.follow_up_email(
            mailbox="Sent", uid="1", account_id="test", track_opens=True,
            file_id="stored_123",
        )
        self.assertTrue(result["sent"])
        self.assertIn(AUTO_URL_LABEL, old_follow.call_args.kwargs["body_html"])
        invalid = core.send_email(
            to=["reader@example.test"], subject="Invalid", account_id="test",
            file_id="path/invalid", track_opens=True,
        )
        self.assertFalse(invalid["ok"])
        self.assertEqual(invalid["error_code"], "invalid_email_file_link")
        self.assertEqual(old_send.call_count, 1)

    def test_draft_tool_signatures_include_file_id_and_link_text(self):
        src = inspect.getsource(runtime_v950.install_runtime_v950)
        for name in ("create_draft", "create_reply_draft", "create_follow_up_draft"):
            start = src.index("    def " + name + "(")
            chunk = src[start:src.index("    core.mcp.remove_tool", start)]
            self.assertIn("file_id: str | None = None", chunk)
            self.assertIn("link_text: str | None = None", chunk)
            self.assertIn("format_draft_html(body, body_html, file_id, link_text)", chunk)
            self.assertLess(chunk.index("format_draft_html"), chunk.index("return base._safe_call"))


if __name__ == "__main__":
    unittest.main()

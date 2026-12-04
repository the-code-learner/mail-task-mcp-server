from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.link_tracking import LinkTrackingStore
from postmaster.mail_bridge import MailBridgeError, Settings
from postmaster.outbound_file_link_guidance_v98112 import (
    EmailNativeFileLinkUsageError,
    is_same_origin_generic_tracking_href,
)
from postmaster.server import _safe_call
from postmaster.stored_file_delivery import has_stored_file_links
from postmaster.tracked_mail import LinkTrackingMailClient


BASE = "https://postmaster.example.test"
GENERIC = BASE + "/t/c/glnk_SyntheticOpaqueTokenForTestsOnly"
INVALID = '<p>CV: <a href="' + GENERIC + '">Download</a></p>'


class NativeEmailLinkErrorRegression(unittest.TestCase):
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
        self.store = LinkTrackingStore(EmailAnalyticsStore(
            db_path=str(root / "analytics.sqlite"),
            key_path=str(root / "fingerprints.key"),
        ))
        self.client = LinkTrackingMailClient(Settings(
            email_address="sender@example.test", email_password="dummy",
            enable_send=False, save_sent_copy=False, account_id="test",
        ))
        patched = patch("postmaster.tracked_mail.link_store", return_value=self.store)
        patched.start()
        self.addCleanup(patched.stop)

    def test_existing_outbound_validation_returns_actionable_error(self) -> None:
        result = _safe_call(self.client._normalize_outbound_html, INVALID)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_code"], "generic_tracking_url_not_email_native_file_link")
        self.assertIn("create_tracked_file_link", result["error"])
        self.assertIn("send_email", result["error"])
        self.assertIn("reply_email", result["error"])
        self.assertIn("follow_up_email", result["error"])
        self.assertIn("body_html", result["error"])
        self.assertIn("postmaster-file:<FILE_ID>", result["error"])
        self.assertIn("save_uploaded_file", result["correction_hint"])
        self.assertIn("file_id=<ORIGINAL_FILE_ID>", result["correction_hint"])
        self.assertIn("link_text='Download document'", result["correction_hint"])
        self.assertIn("recipient-specific HTTPS", result["correction_hint"])
        self.assertIn("Do NOT retry", result["correction_hint"])
        self.assertIn("Do NOT disable tracking", result["correction_hint"])
        self.assertFalse(result["email_sent"])
        self.assertFalse(result["draft_created"])
        self.assertTrue(result["expected_success"]["stored_file_download_links"])
        self.assertIn("target_type=stored_file", result["expected_success"]["deliveries[].links"])
        self.assertIn("Every actual HTTP request", result["expected_success"]["raw_download_events"])
        self.assertNotIn("SyntheticOpaqueTokenForTestsOnly", str(result))
        self.assertNotIn("sender@example.test", str(result))

    def test_example_payload_is_native_and_ready_to_copy_for_each_mcp_tool(self) -> None:
        result = _safe_call(self.client._normalize_outbound_html, INVALID)
        example = result["example"]
        for operation in ("send_email", "reply_email", "follow_up_email"):
            with self.subTest(operation=operation):
                payload = example[operation]
                self.assertEqual(payload["file_id"], "<ORIGINAL_FILE_ID>")
                self.assertEqual(payload["link_text"], "Download document")
                self.assertIn("body", payload)
                self.assertNotIn("/t/c/", str(payload))
        self.assertNotIn("link_text", example["send_email_default_url_text"])
        self.assertEqual(
            example["send_email_default_url_text"]["file_id"], "<ORIGINAL_FILE_ID>"
        )
        self.assertEqual(example["send_email"]["to"], ["recipient@example.test"])
        advanced = example["advanced_body_html"]["body_html"]
        self.assertTrue(has_stored_file_links(advanced))
        self.assertEqual(self.client._normalize_outbound_html(advanced), advanced)
        for operation in ("reply_email", "follow_up_email"):
            self.assertIn("uid", example[operation])
            self.assertIn("mailbox", example[operation])

    def test_send_draft_reply_follow_up_reject_before_network_or_writes(self) -> None:
        # All six actual MCP operations delegate to these same normalization
        # entry points. Invalid HTML fails before SMTP, IMAP or analytics writes.
        operations = (
            lambda: self.client.send_email(to=["reader@example.test"], subject="CV", body_html=INVALID),
            lambda: self.client.create_draft(to=["reader@example.test"], subject="CV", body_html=INVALID),
            lambda: self.client._send_threaded(mode="reply", mailbox="INBOX", uid="1", body_html=INVALID),
            lambda: self.client._send_threaded(mode="follow_up", mailbox="Sent", uid="1", body_html=INVALID),
            lambda: self.client._create_thread_draft(mode="reply", mailbox="INBOX", uid="1", body_html=INVALID),
            lambda: self.client._create_thread_draft(mode="follow_up", mailbox="Sent", uid="1", body_html=INVALID),
        )
        with self.store._connect() as conn:
            before = conn.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0]
        for operation in operations:
            with self.subTest(operation=operation):
                output = _safe_call(operation)
                self.assertEqual(output["error_code"], "generic_tracking_url_not_email_native_file_link")
                self.assertFalse(output["ok"])
        with self.store._connect() as conn:
            after = conn.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0]
        self.assertEqual(before, after)

    def test_unknown_non_generic_token_keeps_original_fail_closed_error(self) -> None:
        other = '<a href="' + BASE + '/t/c/unknownSyntheticToken">Click</a>'
        result = _safe_call(self.client._normalize_outbound_html, other)
        self.assertFalse(result["ok"])
        self.assertIn("Unknown Postmaster tracking-link token", result["error"])
        self.assertNotIn("error_code", result)

    def test_off_origin_generic_token_is_not_identified_as_our_artifact(self) -> None:
        off_origin = '<a href="https://elsewhere.example.test/t/c/glnk_Unrelated">Link</a>'
        self.assertFalse(is_same_origin_generic_tracking_href(off_origin))
        self.assertEqual(self.client._normalize_outbound_html(off_origin), off_origin)

    def test_correct_native_anchor_is_preserved(self) -> None:
        valid = '<a href="postmaster-file:someSyntheticStoredFileId">CV</a>'
        self.assertEqual(self.client._normalize_outbound_html(valid), valid)
        self.assertTrue(has_stored_file_links(valid))
        self.assertIsNone(self.client._normalize_outbound_html(None))

    def test_only_anchors_can_trigger_specialized_error(self) -> None:
        self.assertFalse(is_same_origin_generic_tracking_href("Plain text " + GENERIC))
        self.assertFalse(is_same_origin_generic_tracking_href(
            '<a href="https://example.test/t/c/glnk_Synthetic">Link</a>'
        ))
        self.assertTrue(is_same_origin_generic_tracking_href(INVALID))
        self.assertTrue(issubclass(EmailNativeFileLinkUsageError, MailBridgeError))


if __name__ == "__main__":
    unittest.main()

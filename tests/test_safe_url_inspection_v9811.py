from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlencode

from starlette.requests import Request

from postmaster.inbound_inspection_urls import inspect_url
from postmaster.inbound_inspection_html import inspect_html, urls_from_text
from postmaster.email_inventory_v963 import inventory_message
from postmaster.email_privacy_v963 import safe_email_html
from postmaster.mail_url_redaction_v981014 import hide_urls_in_safe_html, URL_HIDDEN
from postmaster.privacy_cache_v969 import _passive_allowed, rewrite_full_html_v969
from postmaster.tracking_telemetry_v971 import _events_table, account_tracking_overlay, sent_tracking_block
from postmaster import webgui_v963

TRACKED = "https://tracking.example.test/t/c/SyntheticOpaqueToken"
BAD = "https://[broken/image.png"
BODY = (
    '<p>Thank you for your application.</p>'
    '<a href="' + TRACKED + '">amd-careers-logo[1].png</a>'
    '<img width="1" height="1" src="https://tracking.example.test/open/pixel">'
    '<img src="' + BAD + '">'
    '<a href="https://example.test/next">example.org</a>'
)
RAW = b"Subject: Application update\r\nFrom: careers@example.test\r\n\r\nTest body\r\n"


class SafeURLInspectionRegression(unittest.TestCase):
    def test_attachment_filename_is_not_ipv6_or_domain(self):
        for label in ("amd-careers-logo[1].png", "logo.png", "document[2].pdf"):
            with self.subTest(label=label):
                row = inspect_url(TRACKED, visible_text=label)
                self.assertEqual(row["host"], "tracking.example.test")
                self.assertEqual(row["visible_host"], "")
                self.assertFalse(row["anchor_href_mismatch"])
        self.assertTrue(inspect_url(TRACKED, visible_text="example.org")["anchor_href_mismatch"])
        self.assertTrue(inspect_url(TRACKED, visible_text="example.zip")["anchor_href_mismatch"])

    def test_valid_ipv6_and_malformed_visible_authority(self):
        good = "https://[2001:db8::1]:443/path"
        row = inspect_url(good, visible_text="[2001:db8::1]")
        self.assertEqual(row["host"], "2001:db8::1")
        self.assertEqual(row["visible_host"], "2001:db8::1")
        self.assertFalse(row["anchor_href_mismatch"])
        self.assertEqual(urls_from_text("Read " + good + " now")[0]["host"], "2001:db8::1")
        self.assertEqual(inspect_url(TRACKED, visible_text=BAD)["visible_host"], "")

    def test_malformed_url_and_redirect_are_nonfatal(self):
        for value in (BAD, "https://[1]/path", "https://example.test:nope/path",
                      "https://", "https://[2001:db8::1"):
            with self.subTest(value=value):
                row = inspect_url(value)
                self.assertTrue(row["invalid_url"])
                self.assertEqual(row["scheme"], "")
                self.assertFalse(_passive_allowed({"url": value, "source_type": "img src"}))
        redirect = TRACKED + "?" + urlencode({"url": BAD})
        self.assertFalse(inspect_url(redirect)["redirector"])

    def test_inventory_keeps_valid_rows_after_bad_url(self):
        inventory = inventory_message(BODY, "Bad " + BAD + " then https://example.test/last")
        self.assertEqual(inventory["network_requests_performed"], 0)
        self.assertEqual(inventory["tracking_pixel_count"], 1)
        malformed = [row for row in inventory["urls"] if row["url"] == BAD]
        self.assertTrue(malformed)
        self.assertTrue(all(row["classification"] == "invalid URL" for row in malformed))
        self.assertTrue(all(not row["passive_resource"] for row in malformed))
        self.assertTrue(any(row["url"] == "https://example.test/last" for row in inventory["urls"]))
        self.assertTrue(any(row["url"] == "https://example.test/next" for row in inventory["urls"]))
        self.assertEqual(inspect_html(BODY)["link_count"], 2)

    def test_rendered_safe_and_full_html_never_include_bad_resource(self):
        safe = hide_urls_in_safe_html(safe_email_html(BODY))
        self.assertIn("Thank you for your application.", safe)
        self.assertIn("amd-careers-logo[1].png", safe)
        self.assertNotIn("SyntheticOpaqueToken", safe)
        self.assertNotIn("<img", safe)
        full = rewrite_full_html_v969(BODY, {})
        self.assertNotIn(BAD, full)
        self.assertIn("Thank you for your application.", full)

    def _base(self):
        base = Mock()
        base.mailbox_cache_synchronizer.return_value.ensure_body.return_value = {
            "subject": "Application update", "body_html": BODY, "body": "Test body",
        }
        base.mailbox_cache_store.return_value.raw_message.return_value = RAW
        base.mailbox_cache_store.return_value.resource_key.return_value = "key"
        base.mailbox_cache_store.return_value.get_resource.return_value = None
        base.privacy_proxy_store.return_value.status.return_value = {"enabled": True}
        base._csrf_value.return_value = "test-csrf"
        return base

    def _request(self, query=b""):
        return Request({"type": "http", "method": "GET", "path": "/",
                        "query_string": query, "headers": []})

    def test_webgui_reader_opens_synthetic_reproduction(self):
        base = self._base()
        html = webgui_v963._detail(base, {}, "a", "INBOX", "received", "1", self._request())
        self.assertIn("Thank you for your application.", html)
        self.assertIn("amd-careers-logo[1].png", html)
        self.assertIn("invalid URL", html)
        self.assertIn("Email sicura", html)
        self.assertNotIn(TRACKED, html)
        self.assertNotIn(BAD, html)
        self.assertNotIn("Could not open message", html)

    def test_diagnostics_exception_keeps_reader_safe_and_blocks_full_render(self):
        base = self._base()
        with patch.object(webgui_v963, "inventory_message", side_effect=ValueError("private diagnostic")):
            html = webgui_v963._detail(base, {}, "a", "INBOX", "received", "1",
                                       self._request(b"full_html=1&full_html_intent=1"))
        self.assertIn("Thank you for your application.", html)
        self.assertIn("URL inspection unavailable", html)
        self.assertNotIn("private diagnostic", html)
        self.assertNotIn("Visualizza HTML completo", html)
        self.assertNotIn("<iframe", html)
        self.assertNotIn(TRACKED, html)

    def test_legacy_overlay_and_sent_tracking_redact_url_and_diagnostic_fields(self):
        row = {
            "event_kind": "click", "original_url": TRACKED, "subject": "Subject " + TRACKED,
            "recipient": "recipient@example.test", "source_ip": "2001:db8::1",
            "classification_reasons": ["Observed " + TRACKED],
            "user_agent": "Example (" + TRACKED + ")", "event_count": 1,
        }
        for compact in (False, True):
            html = _events_table([row], compact=compact)
            self.assertNotIn(TRACKED, html)
            self.assertNotIn("SyntheticOpaqueToken", html)
            self.assertIn(URL_HIDDEN, html)
            self.assertIn("2001:db8::1", html)
        with patch("postmaster.tracking_telemetry_v971.sensitive_events_for_account", return_value=[row]):
            for html in (account_tracking_overlay(object(), account_id="a"),
                         sent_tracking_block(object(), account_id="a", message_id="m")):
                self.assertNotIn("SyntheticOpaqueToken", html)
                self.assertIn(URL_HIDDEN, html)
        self.assertEqual(row["original_url"], TRACKED)


if __name__ == "__main__":
    unittest.main()

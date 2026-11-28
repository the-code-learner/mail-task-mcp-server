from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

from postmaster.email_privacy_v963 import safe_email_html
from postmaster.mail_url_redaction_v981014 import (
    URL_HIDDEN, hide_url_text, hide_urls_in_safe_html,
)
from postmaster import webgui_v963


TRACKED = "https://example.test/t/c/PrivateOpaqueToken123456"
OTHER = "https://cdn.example.test/file.png"


def request() -> Request:
    return Request({"type": "http", "path": "/dashboard/inbox/reveal-urls",
                    "method": "POST", "query_string": b"", "headers": []})


class Base:
    def __init__(self, form=None, *, csrf_ok=True, account_exists=True,
                 body_cached=True, mailbox_exists=True):
        self.form = form or {
            "account_id": "a", "mailbox": "INBOX.Sent", "uid": "331",
        }
        self.csrf_ok = csrf_ok
        self.get_account = Mock(
            return_value={"id": "a", "enabled": True} if account_exists else None
        )
        self.get_message = Mock(return_value={
            "body_cached": body_cached,
            "body": "Original link " + TRACKED,
            "body_html": (
                '<a href="' + TRACKED + '">Asset</a>'
                '<img src="' + OTHER + '">'
            ),
        })
        self.get_mailboxes = Mock(
            return_value=[{"name": "INBOX.Sent", "role": "sent"}] if mailbox_exists
            else [{"name": "INBOX", "role": "received"}]
        )
        self.account_store = lambda: SimpleNamespace(get_account=self.get_account)
        self.mailbox_cache_store = lambda: SimpleNamespace(
            get_message=self.get_message, list_mailboxes=self.get_mailboxes
        )
        self._csrf_value = lambda: "CSRF-protected-value"

    async def _verified_form(self, _request):
        if not self.csrf_ok:
            return None, Response(status_code=403)
        return self.form, None


class SafeMailURLRedactionTests(unittest.TestCase):
    def test_visible_text_masks_full_link_tokens_without_touching_original(self):
        message = "Open " + TRACKED + " or " + OTHER
        sanitized = hide_url_text(message)
        self.assertNotIn("PrivateOpaqueToken123456", sanitized)
        self.assertNotIn("cdn.example.test", sanitized)
        self.assertEqual(sanitized.count(URL_HIDDEN), 2)
        self.assertEqual(message, "Open " + TRACKED + " or " + OTHER)
        self.assertIn(URL_HIDDEN, hide_url_text("/t/c/Token123"))
        self.assertIn(URL_HIDDEN, hide_url_text("www.example.test/foo"))

    def test_html_redacts_text_and_titles_and_preserves_safe_markup(self):
        html = safe_email_html(
            '<p>Check <a href="' + TRACKED + '" title="' + TRACKED + '">'
            + TRACKED + '</a> and text &amp; data.</p>'
            '<img src="' + OTHER + '" width="1">'
        )
        self.assertNotIn("href=", html)
        redacted = hide_urls_in_safe_html(html)
        self.assertNotIn("PrivateOpaqueToken123456", redacted)
        self.assertNotIn("https://", redacted)
        self.assertIn("<p>", redacted)
        self.assertIn("text &amp; data", redacted)
        self.assertNotIn("<img", redacted)

    def test_diagnostics_hide_urls_in_source_snippets_raw_text_and_observed_fields(self):
        inventory = {"urls": [
            {"url": TRACKED, "source_type": "a href",
             "source_snippet": '<a href="' + TRACKED + '">Asset</a>',
             "anchor_text": TRACKED, "classification": "analytics link",
             "tracking_reasons": ["tracking endpoint " + TRACKED],
             "observed_evidence": ["Request " + OTHER],
             "redirect_location": OTHER, "redirect_status": 302},
        ], "url_count": 1}
        html = webgui_v963._technical_details(inventory, {"enabled": False})
        self.assertIn("URL hidden", html)
        self.assertNotIn(TRACKED, html)
        self.assertNotIn(OTHER, html)
        self.assertNotIn("PrivateOpaqueToken123456", html)
        self.assertIn("analytics link", html)

    def test_explicit_reveal_form_contains_only_identifiers_no_public_link(self):
        html = webgui_v963._url_reveal_form(Base(), "a", "INBOX.Sent", "331")
        self.assertIn('method="post"', html)
        self.assertIn('target="_blank"', html)
        self.assertIn('name="csrf"', html)
        self.assertIn('name="uid" value="331"', html)
        self.assertIn("Reveal original URLs (explicit)", html)
        self.assertNotIn(TRACKED, html)

    def test_reveal_post_is_only_way_original_urls_enter_page(self):
        base = Base()
        response = asyncio.run(webgui_v963.reveal_message_urls(base, request()))
        self.assertIsInstance(response, PlainTextResponse)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.media_type, "text/plain")
        text = response.body.decode()
        self.assertIn(TRACKED, text)
        self.assertIn(OTHER, text)
        self.assertNotIn("<a ", text)
        self.assertNotIn("<img ", text)
        self.assertIn("no URLs were fetched", text)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertIn("default-src 'none'", response.headers["content-security-policy"])
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        base.get_message.assert_called_once_with("a", "INBOX.Sent", "331", include_body=True)

    def test_reveal_does_not_work_without_csrf_or_from_unknown_folder(self):
        for base in (
            Base(csrf_ok=False),
            Base(account_exists=False),
            Base(mailbox_exists=False),
            Base(body_cached=False),
            Base(form={"account_id": "a", "mailbox": "INBOX.Sent", "uid": "../secret"}),
        ):
            with self.subTest(settings=base.form, csrf_ok=base.csrf_ok):
                response = asyncio.run(webgui_v963.reveal_message_urls(base, request()))
                self.assertNotEqual(response.status_code, 200)

    def test_safe_reader_and_list_always_mask_even_without_reveal(self):
        import inspect
        source_detail = inspect.getsource(webgui_v963._detail)
        source_list = inspect.getsource(webgui_v963.render_inbox_v963)
        self.assertIn("hide_urls_in_safe_html(safe_email_html(body_html))", source_detail)
        self.assertIn("escape(hide_url_text(body_text[:100000]))", source_detail)
        self.assertIn("_url_reveal_form(base, account_id, mailbox, uid)", source_detail)
        self.assertIn('hide_url_text(str(row.get("snippet") or "")[:160])', source_list)
        installer = inspect.getsource(webgui_v963.install_webgui_v963)
        self.assertIn('/dashboard/inbox/reveal-urls', installer)


if __name__ == "__main__":
    unittest.main()

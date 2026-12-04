from __future__ import annotations

import inspect
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from postmaster.outbound_file_link_guidance_v98112 import preflight_generic_file_links
from postmaster.runtime_mail_v984 import install_runtime_mail_v984
from postmaster import runtime_v950


KNOWN = "glnk_SyntheticFileToken1234567890"
ORDINARY = "glnk_SyntheticOrdinaryUrlToken"
UNKNOWN = "glnk_SyntheticUnknown"
BASE = "https://postmaster.example.test"
LINK = BASE + "/t/c/" + KNOWN
NATIVE = '<a href="postmaster-file:<FILE_ID>">Download document</a>'


class GenericStore:
    def get_by_token(self, token: str):
        if token == KNOWN:
            return {"target_type": "stored_file", "stored_file_id": "PRIVATE-ID"}
        if token == ORDINARY:
            return {"target_type": "url", "destination_url": "https://example.test"}
        raise KeyError("Unknown tracking token: " + token)


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def add_tool(self, fn, *, name=None, **_kwargs):
        self.tools[name or fn.__name__] = fn

    def remove_tool(self, name):
        self.tools.pop(name, None)


class NativeEmailLinkValidation(unittest.TestCase):
    def setUp(self):
        self.store = GenericStore()

    def check(self, **payload):
        return preflight_generic_file_links(self.store, public_base=BASE, **payload)

    def test_known_file_html_produces_actionable_machine_readable_remediation(self):
        result = self.check(body_html='<a href="' + LINK + '">CV</a>')
        self.assertEqual(result["error_code"], "generic_tracked_file_link_in_email")
        self.assertFalse(result["ok"])
        self.assertFalse(result["email_sent"])
        self.assertIn("create_tracked_file_link", result["error"])
        self.assertIn("body_html", result["correction_hint"])
        self.assertIn("postmaster-file:<FILE_ID>", result["correction_hint"])
        self.assertIn("save_uploaded_file", result["correction_hint"])
        self.assertIn("plain-text", result["correction_hint"])
        self.assertIn("disabling", result["correction_hint"])
        self.assertIn(NATIVE, result["example"]["body_html"])
        self.assertTrue(result["expected_success"]["stored_file_download_links"])
        self.assertNotIn(KNOWN, str(result))
        self.assertNotIn("PRIVATE-ID", str(result))

    def test_plain_body_and_amp_also_rejected(self):
        for argument in ("body", "body_html", "body_amp"):
            with self.subTest(field=argument):
                result = self.check(**{argument: "Download " + LINK})
                self.assertEqual(result["error_code"], "generic_tracked_file_link_in_email")

    def test_unknown_tokens_are_fail_closed_without_existence_leak(self):
        result = self.check(body="Click " + BASE + "/t/c/" + UNKNOWN)
        self.assertEqual(result["error_code"], "unresolved_generic_tracking_link_in_email")
        self.assertNotIn(UNKNOWN, str(result))
        self.assertNotIn("PRIVATE-ID", str(result))
        self.assertFalse(result["email_sent"])

    def test_normal_generic_url_and_external_host_are_not_file_misuse(self):
        self.assertIsNone(self.check(body=BASE + "/t/c/" + ORDINARY))
        self.assertIsNone(self.check(body="https://elsewhere.test/t/c/" + KNOWN))
        self.assertIsNone(self.check(body_html='<a href="postmaster-file:file_example">CV</a>'))
        self.assertIsNone(self.check(body="https://example.test/literature"))

    def test_runtime_wrappers_preflight_before_approvals_or_smtp(self):
        original_send = Mock(side_effect=AssertionError("SMTP must not be called"))
        original_reply = Mock(side_effect=AssertionError("Reply must not be called"))
        original_follow = Mock(side_effect=AssertionError("Follow-up must not be called"))
        core = SimpleNamespace(
            mcp=FakeMCP(), send_email=original_send,
            reply_email=original_reply, follow_up_email=original_follow,
            list_open_events=Mock(), get_email=Mock(),
        )
        base = SimpleNamespace(generic_tracked_link_store_v982=lambda: self.store)
        with patch("postmaster.outbound_file_link_guidance_v98112._safe_base_url", return_value=BASE):
            install_runtime_mail_v984(base, core, lambda: {"ok": True})
            for operation, params in (
                ("send_email", {"to": ["synthetic@example.test"], "subject": "Test"}),
                ("reply_email", {"mailbox": "INBOX", "uid": "1"}),
                ("follow_up_email", {"mailbox": "Sent", "uid": "1"}),
            ):
                with self.subTest(operation=operation):
                    got = getattr(core, operation)(body_html='<a href="' + LINK + '">CV</a>', **params)
                    self.assertEqual(got["error_code"], "generic_tracked_file_link_in_email")
            blocked = core.send_email(
                to=["synthetic@example.test"], subject="scheduled",
                body=LINK, send_at="2027-01-01T10:00:00",
            )
            self.assertEqual(blocked["error_code"], "generic_tracked_file_link_in_email")
        original_send.assert_not_called()
        original_reply.assert_not_called()
        original_follow.assert_not_called()

    def test_draft_wrappers_all_require_preflight_before_creation(self):
        src = inspect.getsource(runtime_v950.install_runtime_v950)
        for marker in ("create_draft", "create_reply_draft", "create_follow_up_draft"):
            index = src.index("    def " + marker + "(")
            chunk = src[index:src.find("    core.mcp.remove_tool", index)]
            self.assertIn("generic_file_link_preflight(body, body_html", chunk)
            self.assertLess(chunk.index("generic_file_link_preflight"), chunk.index("return base._safe_call"))

    def test_success_contract_from_actual_delivery_code(self):
        from postmaster.stored_file_delivery import PostmasterV946MailClient
        src = inspect.getsource(PostmasterV946MailClient._send_individualized)
        self.assertIn('"stored_file_download_links": bool(stored_links)', src)
        self.assertIn('"links": link_meta', src)
        self.assertIn("instrument_html_with_shares", src)


if __name__ == "__main__":
    unittest.main()

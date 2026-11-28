from __future__ import annotations

import asyncio
import unittest
from email.message import EmailMessage
from types import SimpleNamespace
from unittest.mock import patch

from starlette.requests import Request

from postmaster import webgui_v960, webgui_v963
from postmaster.webgui_mail_v986 import modern_compose_markup, MAIL_SCRIPT


FORM = """<details class="card v960-compose" id="v960-compose"><summary>Compose email</summary>
<form method="post" action="/dashboard/compose/send" data-v960-send="1">
<input type="hidden" name="csrf" value="csrf"><input name="thread_mailbox" value="Sent"><input name="thread_uid" value="2">
<div class="v951-formgrid"><label>Sender account <select name="account_id"><option value="mail" selected>Mail</option></select></label>
<label>Action <select name="thread_mode"><option value="send">New message</option><option value="follow_up">Follow up</option></select></label>
<label>To <input name="to" placeholder="recipient@example.com"></label>
<label>Cc <input name="cc" placeholder="cc@example.com"></label>
<label class="wide">Subject <input name="subject" placeholder="Required for new messages"></label>
<label class="wide">Plain text <textarea name="body" rows="8"></textarea></label>
<label class="wide">HTML (optional) <textarea name="body_html" rows="6" placeholder="&lt;p&gt;HTML alternative&lt;/p&gt;"></textarea></label>
<label class="wide">AMP (optional, account capability required) <textarea name="body_amp" rows="5" placeholder="AMP-for-Email document"></textarea></label>
<label class="wide">Stored File attachment IDs <input name="attachment_file_ids" placeholder="file_id_1, file_id_2"></label></div>
<div class="v960-actions"><button name="compose_action" value="send">Send</button></div>
</form></details>"""


def _raw(sent: bool = True, attachment: bool = False) -> bytes:
    msg = EmailMessage()
    msg["From"] = "Me <me@example.test>" if sent else "Alice <alice@example.test>"
    msg["To"] = "Bob <bob@example.test>, Me <me@example.test>" if sent else "Me <me@example.test>"
    msg["Cc"] = "Carol <carol@example.test>"
    msg["Subject"] = "Message"
    msg["Message-ID"] = "<thread@example.test>"
    msg.set_content("Hello from the original email.")
    if attachment:
        msg.add_attachment(b"attached", maintype="application", subtype="octet-stream", filename="hello.bin")
    return msg.as_bytes()


def _base():
    settings = SimpleNamespace(email_address="me@example.test")
    return SimpleNamespace(account_store=lambda: SimpleNamespace(
        settings=lambda account_id: settings,
        list_accounts=lambda **kwargs: [{"id": "mail", "email_address": "me@example.test"}],
    ))


class MailThreadBeta9Tests(unittest.TestCase):
    def _compose(self, *, sent=True, mode="reply", attachment=False):
        raw = _raw(sent=sent, attachment=attachment)
        with patch(
            "postmaster.webgui_mail_files_v971._floating_composer",
            return_value=modern_compose_markup(FORM),
        ):
            return webgui_v963._thread_compose(
                _base(), "mail", "Sent" if sent else "INBOX", "2",
                mode, raw, "Hello from the original email.",
                role="sent" if sent else "received", body_html="<p>Original HTML</p>",
            )

    def test_sent_reply_uses_original_recipients_not_sender(self):
        html = self._compose()
        self.assertIn('name="thread_mode" value="follow_up"', html)
        self.assertIn("bob@example.test", html)
        self.assertIn("carol@example.test", html)
        self.assertNotIn('name="to" value="me@example.test"', html)
        self.assertIn('name="account_id" value="mail"', html)
        self.assertNotIn('Sender account <select', html)
        self.assertIn('data-v986-editor', html)
        self.assertIn('data-v986-code', html)
        self.assertIn('name="attachment_file_ids"', html)
        self.assertIn('/dashboard/compose/send', html)

    def test_inbox_reply_all_preserves_visible_cc_but_no_bcc(self):
        html = self._compose(sent=False, mode="reply_all")
        self.assertIn('name="thread_mode" value="reply"', html)
        self.assertIn("alice@example.test", html)
        self.assertIn("carol@example.test", html)
        self.assertNotIn('name="bcc" value=', html)
        self.assertIn("Reply to all", html)

    def test_forward_keeps_original_quote_and_offers_mime_attachments(self):
        html = self._compose(mode="forward", attachment=True)
        self.assertIn('name="thread_mode" value="forward"', html)
        self.assertIn("Fwd: Message", html)
        self.assertIn("Original HTML", html)
        self.assertIn('data-v986-initial-format="html"', html)
        self.assertIn('name="include_original_attachments"', html)
        self.assertIn("original attachment(s)", html)
        self.assertIn('name="attachment_file_ids"', html)

    def test_every_imap_folder_is_visible_in_navigation(self):
        result = webgui_v963._mailbox_tabs(
            {"ui_view": "inbox"},
            [{"name": "INBOX", "role": "received"}, {"name": "Sent", "role": "sent"},
             {"name": "INBOX.Junk", "role": "other"}, {"name": "Deleted Items", "role": "other"},
             {"name": "Junk", "role": "spam"}, {"name": "Trash", "role": "trash"}],
            "INBOX.Junk",
        )
        self.assertIn("INBOX.Junk", result)
        self.assertIn("Deleted Items", result)
        self.assertIn(">Junk</a>", result)
        self.assertIn(">Trash</a>", result)
        self.assertEqual(result.count('class="active"'), 1)

    def test_js_initializes_each_thread_editor_and_file_picker(self):
        self.assertIn("inbox.querySelectorAll('[data-v986-editor]').forEach(setupEditor);", MAIL_SCRIPT)
        self.assertIn("inbox.querySelectorAll('form[data-v960-send]').forEach(setupAttachments);", MAIL_SCRIPT)
        self.assertIn("editor.dataset.v986InitialFormat", MAIL_SCRIPT)

    def test_forward_send_passes_original_and_selected_file_attachments(self):
        calls = []
        class Base:
            def __init__(self):
                self.mailbox_cache_store = lambda: SimpleNamespace(
                    raw_message=lambda account_id, mailbox, uid: _raw(attachment=True)
                )
                self.send_email = lambda **kwargs: calls.append(kwargs) or {"ok": True}
            async def _verified_form(self, request):
                return ({
                    "thread_mode": "forward", "compose_action": "send",
                    "account_id": "mail", "thread_mailbox": "Sent", "thread_uid": "2",
                    "include_original_attachments": "1",
                    "attachment_file_ids": "file-alpha",
                    "to": "recipient@example.test", "subject": "Fwd: Message",
                    "body": "Forwarded", "body_html": "<p>Forwarded</p>",
                }, None)
        req = Request({"type": "http", "method": "POST", "scheme": "http",
                       "path": "/dashboard/compose/send", "query_string": b"", "headers": []})
        with patch.object(webgui_v960.v951, "_safe_call", side_effect=lambda base, fn, **kw: fn(**kw)):
            response = asyncio.run(webgui_v960.compose_send(Base(), req))
        self.assertEqual(response.status_code, 303)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["to"], ["recipient@example.test"])
        self.assertEqual(
            calls[0]["attachments"],
            [{"file_id": "file-alpha"},
             {"source_mailbox": "Sent", "source_uid": "2", "index": 0}],
        )


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock

from starlette.requests import Request

from postmaster import webgui_v963
from postmaster.mailbox_cache_v963 import MailboxCacheStore
from postmaster.mail_v960 import classify_mailbox_role
from postmaster.webgui_design_v985 import navigation, DESIGN_SCRIPT
from postmaster.webgui_mail_v986 import modern_compose_markup, MAIL_SCRIPT


def request():
    return Request({"type": "http", "method": "POST", "path": "/dashboard/inbox/draft/delete",
                    "query_string": b"", "headers": []})


class FakeBase:
    def __init__(self, form=None, *, catalog=None, message=True, move_ok=True):
        self.form = form or {}
        self.account_store = lambda: SimpleNamespace(
            get_account=lambda aid: {"id": aid, "enabled": True} if aid == "mail-a" else None
        )
        self.catalog = catalog if catalog is not None else [
            {"name": "INBOX", "role": "received"},
            {"name": "Drafts", "role": "drafts"},
            {"name": "Deleted Items", "role": "trash"},
            {"name": "Important/Personal", "role": "other"},
        ]
        self.events = []
        self.move_ok = move_ok
        self.cache = SimpleNamespace(
            list_mailboxes=lambda aid: self.catalog,
            get_message=lambda aid, mailbox, uid, include_body=False: {"uid": uid} if message else None,
            evict_message=lambda aid, mailbox, uid: self.events.append(("evict", aid, mailbox, uid)),
            replace_mailboxes=lambda aid, rows, synced_at: self.events.append(("catalog", aid, rows)),
        )
        self.mailbox_cache_store = lambda: self.cache
        self.mail_client = lambda aid: SimpleNamespace(
            move_email=lambda src, uid, dest: self._move(src, uid, dest),
            mailbox_catalog=lambda: self.catalog,
        )
    async def _verified_form(self, req):
        return self.form, None
    def _move(self, src, uid, dest):
        self.events.append(("move", src, uid, dest))
        return {"ok": self.move_ok}


class MailFoldersDraftsBeta10Tests(unittest.TestCase):
    def test_sidebar_has_trash_and_builds_real_provider_folders_in_both_menus(self):
        html = navigation()
        self.assertIn('data-v985-folder-role="trash"', html)
        self.assertIn(">Trash</span>", html)
        self.assertIn('data-v985-folder-role="drafts"', html)
        self.assertIn("data-v985-dynamic-folder", DESIGN_SCRIPT)
        self.assertIn("data-v963-mailbox-role", DESIGN_SCRIPT)
        self.assertIn("addFolder(entry,desktop,false)", DESIGN_SCRIPT)
        self.assertIn("addFolder(entry,mobile,true)", DESIGN_SCRIPT)
        self.assertIn("label.textContent=entry.label", DESIGN_SCRIPT)
        self.assertIn("alias.dataset.v985Mailbox=entry.name", DESIGN_SCRIPT)
        self.assertIn("pendingMailboxRole=link.dataset.v985FolderRole", DESIGN_SCRIPT)

    def test_localized_nested_provider_special_folders_without_imap_flags(self):
        settings = SimpleNamespace(inbox_mailbox="INBOX", sent_mailbox="Sent",
                                   draft_mailbox="Drafts", junk_mailbox="Junk")
        self.assertEqual(classify_mailbox_role("INBOX.Trash", [], settings), "trash")
        self.assertEqual(classify_mailbox_role("[Gmail]/Trash", [], settings), "trash")
        self.assertEqual(classify_mailbox_role("INBOX.Drafts", [], settings), "drafts")
        self.assertEqual(classify_mailbox_role("Accounts/Deleted Items", [], settings), "trash")
        self.assertEqual(classify_mailbox_role("Personal.TrashBin", [], settings), "other")

    def test_authenticated_folder_tabs_include_role_and_provider_name(self):
        html = webgui_v963._mailbox_tabs(
            {"ui_view": "inbox"},
            [{"name": "INBOX", "role": "received"},
             {"name": "Deleted Items", "role": "trash"},
             {"name": "Invoices & Taxes", "role": "other"},
             {"name": "INBOX.Drafts", "role": "drafts"}],
            "Deleted Items",
        )
        self.assertIn('data-v963-mailbox-role="trash"', html)
        self.assertIn('data-v963-mailbox-role="other"', html)
        self.assertIn("Deleted Items", html)
        self.assertIn("Invoices &amp; Taxes", html)
        self.assertIn('mailbox=Invoices+%26+Taxes', html)

    def test_refresh_folder_catalog_is_explicit_and_does_not_fetch_messages(self):
        base = FakeBase({"account_id": "mail-a", "mailbox": "INBOX", "refresh_catalog": "1"})
        result = asyncio.run(webgui_v963.refresh_inbox(base, request()))
        self.assertEqual(result.status_code, 303)
        self.assertEqual(len(base.events), 1)
        self.assertEqual(base.events[0][:2], ("catalog", "mail-a"))
        self.assertEqual(len(base.events[0][2]), 4)
        self.assertIn("folder+list+refreshed", result.headers["location"].lower())

    def test_saved_draft_deletion_requires_confirmation_and_valid_drafts_role(self):
        form = {"account_id": "mail-a", "mailbox": "Drafts", "uid": "7"}
        base = FakeBase(form)
        response = asyncio.run(webgui_v963.delete_saved_draft(base, request()))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(base.events, [])
        base.form = dict(form, confirm_delete="delete", mailbox="INBOX")
        response = asyncio.run(webgui_v963.delete_saved_draft(base, request()))
        self.assertEqual(response.status_code, 303)
        self.assertFalse(any(event[0] == "move" for event in base.events))
        base.form = dict(form, confirm_delete="delete", account_id="not-authorized")
        asyncio.run(webgui_v963.delete_saved_draft(base, request()))
        self.assertFalse(any(event[0] == "move" for event in base.events))

    def test_success_moves_exact_draft_to_provider_trash_then_evicts_cache(self):
        base = FakeBase({"account_id": "mail-a", "mailbox": "Drafts",
                         "uid": "7", "confirm_delete": "delete"})
        response = asyncio.run(webgui_v963.delete_saved_draft(base, request()))
        self.assertEqual(response.status_code, 303)
        self.assertEqual(base.events, [
            ("move", "Drafts", "7", "Deleted Items"),
            ("evict", "mail-a", "Drafts", "7"),
        ])
        self.assertIn("Saved+draft+moved+to+Trash", response.headers["location"])

    def test_failed_or_unavailable_trash_never_evicts_source(self):
        form = {"account_id": "mail-a", "mailbox": "Drafts", "uid": "8",
                "confirm_delete": "delete"}
        failed = FakeBase(form, move_ok=False)
        asyncio.run(webgui_v963.delete_saved_draft(failed, request()))
        self.assertEqual(failed.events, [("move", "Drafts", "8", "Deleted Items")])
        no_trash = FakeBase(form, catalog=[{"name": "Drafts", "role": "drafts"}])
        asyncio.run(webgui_v963.delete_saved_draft(no_trash, request()))
        self.assertEqual(no_trash.events, [])

    def test_cache_invalidation_is_exact_and_clears_remote_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = MailboxCacheStore(str(Path(tmp) / "mailbox.db"))
            with db._connect() as conn:
                for uid in ("7", "8"):
                    conn.execute(
                        "INSERT INTO mailbox_cache_messages(account_id,mailbox,uid,uid_int,cached_at) "
                        "VALUES('a','Drafts',?,?, '2026-11-28T12:00:00Z')",
                        (uid, int(uid)),
                    )
                    conn.execute(
                        "INSERT INTO mailbox_cache_remote_resources("
                        "cache_key,account_id,mailbox,uid,url,url_hash,fetched_at) "
                        "VALUES(?, 'a', 'Drafts', ?, 'https://example.test/img', 'sha', '2026-11-28T12:00:00Z')",
                        ("resource-" + uid, uid),
                    )
            self.assertTrue(db.evict_message("a", "Drafts", "7"))
            self.assertIsNone(db.get_message("a", "Drafts", "7"))
            self.assertIsNotNone(db.get_message("a", "Drafts", "8"))
            self.assertIsNone(db.get_resource("resource-7"))
            self.assertIsNotNone(db.get_resource("resource-8"))
            self.assertFalse(db.evict_message("a", "INBOX", "8"))

    def test_composer_discard_is_not_a_mail_submission(self):
        html = modern_compose_markup(
            '<label class="wide">Plain text <textarea name="body" rows="8"></textarea></label>'
            '<label class="wide">HTML (optional) <textarea name="body_html" rows="6" '
            'placeholder="&lt;p&gt;HTML alternative&lt;/p&gt;"></textarea></label>'
            '<label class="wide">AMP (optional, account capability required) <textarea name="body_amp" '
            'rows="5" placeholder="AMP-for-Email document"></textarea></label>'
            '<div class="v960-actions"><button type="submit" name="compose_action" value="draft">'
            'Save draft</button></div>'
        )
        self.assertIn('data-v9810-discard', html)
        self.assertIn('type="button" class="v9810-discard"', html)
        self.assertIn("Already saved drafts will not be deleted", MAIL_SCRIPT)
        self.assertIn("form[data-v9810-delete-draft]", MAIL_SCRIPT)
        self.assertIn("Move this saved draft to Trash?", MAIL_SCRIPT)
        self.assertIn("field.value='delete'", MAIL_SCRIPT)


if __name__ == "__main__":
    unittest.main()

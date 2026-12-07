"""RFC5322/MIME preview of ORIGINAL-v9-account anchored encrypted Core drafts.

Preview must be deterministic and offline, with a From header tied only
to the independently verified migrated original account and NO Bcc,
Message-ID, SMTP submission, or date implying accepted delivery.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_mail_drafts import NativeV10MailDraftDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "MIME preview requires original nonroot private v9 stores")
class NativeV10MimePreviewTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"native-rfc5322-mime-core"
        self.private.mkdir(mode=0o700)

    def core(self,*,actor="original-owner",tenant="original-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            candidate_environment=f.new_env,
            broker_db=self.private/"broker.sqlite",
            runtime_uid=os.geteuid(),
            tenant_id=tenant,principal_id=actor,
            operator_mail_metadata_allowed=True,
        ))

    @staticmethod
    def draft(**patch):
        payload={
            "account_id":"migration-mail-account",
            "to":["reader@example.test"],
            "cc":["copy@example.test"],
            "bcc":["hidden@example.test"],
            "subject":"Original v9 sender, deterministic MIME",
            "text_body":"The original plain text version",
            "html_body":"<p>The original HTML version</p>",
            "idempotency_key":"mime-preview-idempotency-0001",
        }
        payload.update(patch)
        return payload

    def test_exact_from_original_sender_and_no_bcc_in_exposed_mime(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        preview=core.mail_drafts.preview_mime(draft_id=draft["draft_id"])
        self.assertTrue(preview["ok"])
        self.assertTrue(preview["preview_only"])
        self.assertFalse(preview["smtp_send_authorized"])
        self.assertFalse(preview["smtp_send_possible"])
        self.assertTrue(preview["excerpt_is_not_safe_html"])
        self.assertEqual(preview["account_id"],"migration-mail-account")
        self.assertEqual(preview["bcc_recipient_count"],1)
        self.assertEqual(preview["revision"],1)
        self.assertTrue(preview["has_html_alternative"])
        self.assertEqual(len(preview["mime_sha256"]),64)
        self.assertGreater(preview["mime_octets"],0)
        mime=preview["mime_text_excerpt"]
        self.assertIn("From: user@example.test",mime)
        self.assertIn("To: reader@example.test",mime)
        self.assertIn("Cc: copy@example.test",mime)
        self.assertIn("multipart/alternative",mime)
        self.assertNotIn("Bcc:",mime)
        self.assertNotIn("hidden@example.test",mime)
        self.assertNotIn("Message-ID:",mime)
        self.assertNotIn("\nDate:",mime)
        self.assertNotIn("Return-Path:",mime)
        self.assertNotIn("private-fixture-smtp-SECRET",mime)
        self.assertNotIn("private-fixture-imap-SECRET",mime)

    def test_repeated_preview_same_exact_mime_sha256_no_implicit_side_effect(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        a=core.mail_drafts.preview_mime(draft_id=draft["draft_id"])
        b=core.mail_drafts.preview_mime(draft_id=draft["draft_id"])
        self.assertEqual(a["mime_sha256"],b["mime_sha256"])
        self.assertEqual(a["mime_text_excerpt"],b["mime_text_excerpt"])
        self.assertEqual(a["mime_octets"],b["mime_octets"])
        self.assertEqual(core.mail_drafts.list()["drafts"][0]["revision"],1)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_render_non_ascii_subject_is_still_deterministic(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft(
            subject="Caffè: aggiornamento e conferma",
            text_body="Buongiorno — prova con accenti é è",
        ))
        a=core.mail_drafts.preview_mime(draft_id=draft["draft_id"])
        b=core.mail_drafts.preview_mime(draft_id=draft["draft_id"])
        self.assertEqual(a["mime_sha256"],b["mime_sha256"])
        self.assertEqual(a["subject"],"Caffè: aggiornamento e conferma")
        self.assertTrue(a["has_html_alternative"])
        # Real Hostinger 8BITMIME-only (NO SMTPUTF8) must still carry
        # Unicode subject/text/html via RFC2047 + 7-bit MIME safely,
        # without sending, assigning approval or leaking Bcc.
        self.assertTrue(a["mime_seven_bit_transport_compatible"])
        self.assertFalse(a["smtp_utf8_envelope_required"])
        self.assertFalse(a["body_8bitmime_required"])
        self.assertTrue(a["mime_only_compatibility_is_not_send_authorization"])
        self.assertFalse(a["smtp_send_possible"])
        self.assertTrue(a["mime_text_excerpt"].isascii())
        self.assertIn("=?utf-8?",a["mime_text_excerpt"].lower())
        self.assertNotIn("hidden@example.test",a["mime_text_excerpt"])

    def test_text_only_and_html_only_mime_previews(self):
        core=self.core()
        text=core.mail_drafts.create(**self.draft(
            html_body="",idempotency_key="mime-text-only-idempotency-0002",
        ))
        plain=core.mail_drafts.preview_mime(draft_id=text["draft_id"])
        self.assertFalse(plain["has_html_alternative"])
        self.assertIn("text/plain",plain["mime_text_excerpt"])
        html=core.mail_drafts.create(**self.draft(
            text_body="",idempotency_key="mime-html-only-idempotency-0003",
        ))
        rich=core.mail_drafts.preview_mime(draft_id=html["draft_id"])
        self.assertTrue(rich["has_html_alternative"])
        self.assertIn("text/html",rich["mime_text_excerpt"])

    def test_mime_digest_changes_on_revision_then_discard_refuses_preview(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        id=draft["draft_id"]
        old=core.mail_drafts.preview_mime(draft_id=id)
        core.mail_drafts.revise(
            draft_id=id,expected_revision=1,
            **{k:v for k,v in self.draft(
                text_body="Different text after explicit editing",
            ).items() if k!="idempotency_key"},
        )
        current=core.mail_drafts.preview_mime(draft_id=id)
        self.assertNotEqual(old["mime_sha256"],current["mime_sha256"])
        self.assertEqual(current["revision"],2)
        core.mail_drafts.discard(draft_id=id,expected_revision=2)
        with self.assertRaises(NativeV10MailDraftDenied):
            core.mail_drafts.preview_mime(draft_id=id)

    def test_foreign_owner_or_group_never_gets_mime(self):
        original=self.core()
        draft=original.mail_drafts.create(**self.draft())
        for wrong in (
            self.core(actor="different-owner"),
            self.core(tenant="different-project"),
        ):
            with self.assertRaises(NativeV10MailDraftDenied):
                wrong.mail_drafts.preview_mime(draft_id=draft["draft_id"])

    def test_long_private_body_has_only_bounded_excerpt_never_raw_full_html(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft(
            text_body="L"*100000,
            html_body="<p>THIS_MUST_NOT_BE_SENT</p>",
            idempotency_key="mime-large-bounded-preview-0004",
        ))
        preview=core.mail_drafts.preview_mime(draft_id=draft["draft_id"])
        self.assertLessEqual(len(preview["mime_text_excerpt"]),4096)
        self.assertTrue(preview["excerpt_is_not_safe_html"])
        self.assertFalse(preview["smtp_send_possible"])
        self.assertNotIn("hidden@example.test",preview["mime_text_excerpt"])


if __name__=="__main__":
    unittest.main()

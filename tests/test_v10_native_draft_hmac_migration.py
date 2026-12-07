"""Upgrade old v10 native draft idempotency keys without losing originals.

The original v9 complete snapshot remains separate. These tests make
actual original-v9-account backed, encrypted v10 drafts and review
intents; simulate a previously generated v10 *development* broker in
which the idempotency column held plaintext, and verify one-time
transactional HMAC conversion without loss of ciphertext/keys/revisions.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import sqlite3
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
from v10_migration_safety import verify_backup


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "one-time native v10 private key migration needs nonroot")
class NativeV10DraftPrivateIdempotencyUpgrade(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare_all()
        self.f=fixture
        self.private=fixture.original.root/"previous-dev-native-v10-drafts"
        self.private.mkdir(mode=0o700)
        self.db=self.private/"broker.sqlite"

    def core(self):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",
            staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            broker_db=self.db,
            runtime_uid=os.geteuid(),
            tenant_id="original-project",
            principal_id="original-owner",
            operator_mail_metadata_allowed=True,
        ))

    @staticmethod
    def draft(**patch):
        payload={
            "account_id":"migration-mail-account",
            "to":["receiver@example.test"],
            "subject":"Native draft key storage privacy",
            "text_body":"ENCRYPTED-ORIGINAL-NATIVE-DRAFT-CONTENT",
            "html_body":"<p>Personal original document</p>",
            "idempotency_key":"PLAINTEXT-HISTORICAL-V10-DRAFT-KEY-001",
        }
        payload.update(patch)
        return payload

    def stored(self):
        with sqlite3.connect(self.db) as db:
            return db.execute(
                "SELECT id,idempotency_key,payload_sha256,payload_ciphertext,"
                "state,revision FROM v10_core_mail_drafts"
            ).fetchall()

    def test_new_native_draft_never_persists_client_idempotency_plaintext(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        rows=self.stored()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][0],draft["draft_id"])
        self.assertRegex(rows[0][1],r"^h1:[0-9a-f]{64}$")
        self.assertNotEqual(rows[0][1],self.draft()["idempotency_key"])
        self.assertNotIn(
            b"PLAINTEXT-HISTORICAL-V10-DRAFT-KEY-001",self.db.read_bytes(),
        )
        repeated=self.core().mail_drafts.create(**self.draft())
        self.assertEqual(repeated["draft_id"],draft["draft_id"])
        self.assertEqual(len(self.stored()),1)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_old_v10_plain_key_migrates_transactionally_keeps_ciphertext(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        review=core.mail_send_review.prepare(
            draft_id=draft["draft_id"],
            expected_draft_revision=1,
            idempotency_key="HUMAN-REVIEW-ONLY-REQUEST-KEY-001",
        )
        before=self.stored()[0]
        key_before=(self.private/"v10-mail-drafts-fernet.key").read_bytes()
        # Simulate EXACT earlier development v10 Core SQL schema, not
        # original v9 plaintext email; preserve all other fields.
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_core_mail_drafts SET idempotency_key=? "
                "WHERE id=?",
                (self.draft()["idempotency_key"],draft["draft_id"]),
            )
            db.execute("DROP TABLE v10_core_mail_draft_key_format")
        upgraded=self.core()
        after=self.stored()[0]
        self.assertEqual(after[0],before[0])
        self.assertRegex(after[1],r"^h1:[0-9a-f]{64}$")
        self.assertEqual(after[2:],before[2:])
        self.assertEqual(
            (self.private/"v10-mail-drafts-fernet.key").read_bytes(),
            key_before,
        )
        exact=upgraded.mail_drafts.get(draft_id=draft["draft_id"])
        self.assertEqual(
            exact["message"]["text_body"],
            "ENCRYPTED-ORIGINAL-NATIVE-DRAFT-CONTENT",
        )
        self.assertEqual(
            upgraded.mail_drafts.create(**self.draft())["draft_id"],
            draft["draft_id"],
        )
        self.assertEqual(
            upgraded.mail_send_review.list()["requests"][0]["request_id"],
            review["request_id"],
        )
        with sqlite3.connect(self.db) as db:
            self.assertEqual(
                db.execute(
                    "SELECT version FROM v10_core_mail_draft_key_format "
                    "WHERE id=1",
                ).fetchone()[0],1,
            )
        self.assertFalse(upgraded.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_missing_format_marker_on_already_hmac_rows_must_not_double_hash(self):
        core=self.core()
        created=core.mail_drafts.create(**self.draft())
        original=self.stored()[0]
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TABLE v10_core_mail_draft_key_format")
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()
        after=self.stored()[0]
        self.assertEqual(after,original)
        # No corruption/silent rotation of encrypted drafts.
        with sqlite3.connect(self.db) as db:
            db.execute(
                "CREATE TABLE v10_core_mail_draft_key_format("
                "id INTEGER PRIMARY KEY CHECK(id=1),"
                "version INTEGER NOT NULL CHECK(version=1))"
            )
            db.execute(
                "INSERT INTO v10_core_mail_draft_key_format VALUES(1,1)"
            )
        self.assertEqual(
            self.core().mail_drafts.create(**self.draft())["draft_id"],
            created["draft_id"],
        )

    def test_format_marked_but_unhashed_row_refuses_core_restart(self):
        self.core().mail_drafts.create(**self.draft())
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_core_mail_drafts SET idempotency_key=?",
                ("NO-LONGER-PRIVATE-CLIENT-KEY",),
            )
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()

    def test_cancelled_and_revised_drafts_retain_revisions_and_terminal_flags(self):
        core=self.core()
        first=core.mail_drafts.create(**self.draft())
        second=core.mail_drafts.create(**self.draft(
            idempotency_key="SECOND-CANCELLED-NATIVE-IDEMPOTENCY-KEY-002",
            subject="Other old v10 draft",
        ))
        core.mail_drafts.revise(
            draft_id=first["draft_id"],expected_revision=1,
            **{k:v for k,v in self.draft(
                subject="Revised before migration",
            ).items() if k!="idempotency_key"},
        )
        core.mail_drafts.discard(
            draft_id=second["draft_id"],expected_revision=1,
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_core_mail_drafts SET idempotency_key=? "
                "WHERE id=?",
                ("PLAINTEXT-HISTORICAL-V10-DRAFT-KEY-001",first["draft_id"]),
            )
            db.execute(
                "UPDATE v10_core_mail_drafts SET idempotency_key=? "
                "WHERE id=?",
                ("SECOND-CANCELLED-NATIVE-IDEMPOTENCY-KEY-002",
                 second["draft_id"]),
            )
            db.execute("DROP TABLE v10_core_mail_draft_key_format")
        after=self.core()
        self.assertEqual(
            after.mail_drafts.get(draft_id=first["draft_id"])["revision"],2,
        )
        self.assertEqual(len(after.mail_drafts.list()["drafts"]),1)
        self.assertEqual(len(self.stored()),2)
        with self.assertRaises(NativeV10MailDraftDenied):
            after.mail_drafts.create(**self.draft(
                idempotency_key="SECOND-CANCELLED-NATIVE-IDEMPOTENCY-KEY-002",
                subject="Other old v10 draft",
            ))

    def test_unrecognized_old_client_key_format_denied_without_partial_rewrite(self):
        core=self.core()
        first=core.mail_drafts.create(**self.draft())
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_core_mail_drafts SET idempotency_key='x'"
            )
            db.execute("DROP TABLE v10_core_mail_draft_key_format")
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()
        self.assertEqual(self.stored()[0][1],"x")


if __name__=="__main__":
    unittest.main()

"""Sealed append-only local opt-outs with original v9/v10 full-state evidence.

The original v9 Sent/ContactBook/tracking data is NOT treated as
consent and local opt-outs do NOT make the native Core SMTP-capable.
"""
from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from postmaster.v10_core_suppression_registry import NativeV10SuppressionDenied
from postmaster.v10_core_mail_drafts import NativeV10MailDraftDenied
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_full_real_app_upgrade_pipeline import CompleteOriginalStateToCandidateUpgrade
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 encrypted account requires nonroot Core")
class NativeV10OptOutEvidenceTests(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare_all()
        self.f=fixture
        self.private=fixture.original.root/"append-only-local-optout-core"
        self.private.mkdir(mode=0o700)

    def core(self,*,actor="original-owner",tenant="original-project",
             private=None,operator=True):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),principal_id=actor,tenant_id=tenant,
            operator_mail_metadata_allowed=operator,
        ))

    @staticmethod
    def draft(core,*,key="local-suppression-native-draft-key-001"):
        return core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["direct@safe.example"],cc=["copy@safe.example"],
            bcc=["hidden@safe.example"],subject="Local opt-out is not consent",
            text_body="NATIVE-SEPARATE-CORE-OPT-OUT-PRIVATE-BODY",
            idempotency_key=key,
        )["draft_id"]

    @staticmethod
    def allow(core):
        return core.recipient_policy.replace_by_host(
            account_id="migration-mail-account",
            allow_emails=[],allow_domains=["safe.example"],deny_emails=[],
            expected_generation=0,
            authorized_operator=core.settings.principal_id,
            operator_confirmed=True,
        )

    @staticmethod
    def append(core,*,emails=None,generation=0,source="explicit_opt_out",
               evidence="confirmed-optout-event-2026-001",operator=None,
               confirmed=True):
        return core.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=emails if emails is not None
                           else ["hidden@safe.example"],
            source_kind=source,evidence_ref=evidence,
            expected_generation=generation,
            authorized_operator=operator or core.settings.principal_id,
            operator_confirmed=confirmed,
        )

    def test_missing_registry_denies_clearance_and_old_sent_is_not_consent(self):
        core=self.core()
        draft=self.draft(core)
        result=core.suppression_registry.check_draft(draft_id=draft)
        self.assertFalse(result["local_suppression_snapshot_configured"])
        self.assertEqual(result["locally_blocked_recipient_count"],0)
        self.assertFalse(result["local_suppression_clear"])
        self.assertFalse(result["authoritative_optout_ingestion_complete"])
        self.assertFalse(result["suppression_policy_verified"])
        self.assertTrue(result["all_roles_checked_including_bcc"])
        self.assertFalse(result["approved_to_send"])
        self.assertFalse(result["smtp_send_possible"])
        self.assertFalse(core.status()["mail_send_enabled"])
        review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="local-suppression-no-policy-review-001",
        )
        self.assertFalse(review["local_suppression_snapshot_still_current"])
        self.assertFalse(review["local_suppression_check_passed"])
        self.assertFalse(review["approved_to_send"])

    def test_bcc_block_is_sealed_no_plaintext_and_duplicate_append_is_idempotent(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        result=self.append(core)
        self.assertEqual(result["suppression_generation"],1)
        self.assertEqual(result["added_block_count"],1)
        self.assertTrue(result["append_only"])
        check=core.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(check["locally_blocked_recipient_count"],1)
        self.assertFalse(check["local_suppression_clear"])
        self.assertFalse(check["authoritative_optout_ingestion_complete"])
        self.assertTrue(core.recipient_policy.check_draft(
            draft_id=draft,
        )["all_recipients_match_current_allowlist"])
        self.assertFalse(core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="bcc-block-no-send-review-002",
        )["local_suppression_check_passed"])
        second=self.append(core,generation=1)
        self.assertEqual(second["suppression_generation"],1)
        self.assertEqual(second["added_block_count"],0)
        with self.assertRaises(NativeV10SuppressionDenied):
            self.append(
                core,generation=1,
                evidence="distinct-second-optout-evidence-2026-002",
            )
        # Different provenance is NOT silently thrown away as a retry.
        self.assertEqual(core.suppression_registry.check_draft(
            draft_id=draft,
        )["suppression_generation"],1)
        raw=(self.private/"authority.sqlite").read_bytes()
        for private in (b"hidden@safe.example",b"confirmed-optout-event-2026-001",
                        b"NATIVE-SEPARATE-CORE-OPT-OUT-PRIVATE-BODY"):
            self.assertNotIn(private,raw)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_monotonic_new_block_invalidates_exact_existing_review(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        earlier=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="local-optout-before-revision-review-003",
        )
        self.assertEqual(earlier["local_suppression_generation_at_review"],0)
        self.assertFalse(earlier["local_suppression_check_passed"])
        self.append(core,emails=["direct@safe.example"])
        stale=core.mail_send_review.list()["requests"][0]
        self.assertEqual(stale["request_id"],earlier["request_id"])
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="local-optout-before-revision-review-003",
            )
        # New opt-out cannot be removed by a later append; new draft
        # revision is necessary before a separate immutable review.
        self.append(core,emails=["hidden@safe.example"],generation=1)
        check=core.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(check["locally_blocked_recipient_count"],2)
        core.mail_drafts.revise(
            draft_id=draft,expected_revision=1,
            account_id="migration-mail-account",
            to=["direct@safe.example"],cc=["copy@safe.example"],
            bcc=["hidden@safe.example"],subject="New review required",
            text_body="New private unsendable revision",
        )
        next_review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=2,
            idempotency_key="local-optout-second-review-004",
        )
        self.assertNotEqual(next_review["request_id"],earlier["request_id"])
        self.assertEqual(next_review["local_suppression_generation_at_review"],2)
        self.assertTrue(next_review["local_suppression_snapshot_still_current"])
        self.assertFalse(next_review["local_suppression_check_passed"])
        self.assertFalse(next_review["approved_to_send"])

    def test_scope_and_strict_host_evidence_no_plugin_mutators(self):
        core=self.core()
        draft=self.draft(core)
        attempts=(
            {"confirmed":False},
            {"operator":"another-owner"},
            {"generation":True},
            {"generation":12},
            {"source":"untrusted_history"},
            {"evidence":"short"},
            {"emails":[]},
            {"emails":["alice\r\nBcc:exfiltrate@safe.example"]},
        )
        for params in attempts:
            with self.subTest(params=params):
                with self.assertRaises(NativeV10SuppressionDenied):
                    self.append(core,**params)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.append(core)
        with self.assertRaises(NativeV10SuppressionDenied):
            self.append(core,generation=0,emails=["another@safe.example"])
        for actor,tenant in (("other-owner","original-project"),
                             ("original-owner","another-project")):
            other=self.core(actor=actor,tenant=tenant)
            self.assertFalse(other.suppression_registry.check_draft(
                draft_id=self.draft(other,key=f"scoped-{actor}-{tenant}-draft-key-2026"),
            )["local_suppression_snapshot_configured"])
            with self.assertRaises(PermissionError):
                other.suppression_registry.check_draft(draft_id=draft)
        self.assertFalse(hasattr(core.suppression_registry,"remove"))
        self.assertFalse(hasattr(core.suppression_registry,"replace"))
        self.assertIsNone(self.core(operator=False).suppression_registry)

    def test_corrupt_encrypted_evidence_fails_core_boot_and_private_snapshot(self):
        core=self.core()
        self.append(core)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "UPDATE v10_core_local_optouts SET entries_ciphertext=?",
                (b"BAD-SUPPRESSION-CIPHERTEXT",),
            )
        with self.assertRaises(NativeV10SuppressionDenied):
            self.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.private,
                destination=self.f.original.root/"invalid-corrupt-local-optout-snapshot",
                stopped_confirmed=True,
            )

    def test_missing_original_fernet_key_never_recreated_with_policy_only_or_optouts(self):
        for kind in ("policy-only","optout-only"):
            with self.subTest(kind=kind):
                private=self.f.original.root/("missing-original-key-"+kind)
                private.mkdir(mode=0o700)
                original=self.core(private=private)
                if kind=="policy-only":
                    self.allow(original)
                else:
                    self.append(original)
                key=private/"v10-mail-drafts-fernet.key"
                self.assertTrue(key.is_file())
                with sqlite3.connect(private/"authority.sqlite") as db:
                    # Remove the old draft key-format marker to prove the
                    # actual sealed recipient/opt-out row independently
                    # prevents a new key even when there are ZERO drafts.
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM v10_core_mail_drafts"
                    ).fetchone()[0],0)
                    db.execute("DELETE FROM v10_core_mail_draft_key_format")
                key.unlink()
                with self.assertRaises(NativeV10MailDraftDenied):
                    self.core(private=private)
                self.assertFalse(key.exists())
                with sqlite3.connect(private/"authority.sqlite") as db:
                    table=("v10_core_recipient_policy" if kind=="policy-only"
                           else "v10_core_local_optouts")
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM "+table
                    ).fetchone()[0],1)

    def test_copying_sealed_optout_into_another_project_fails_scope_hmac(self):
        core=self.core()
        self.append(core)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "INSERT INTO v10_core_local_optouts("
                "owner_id,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix"
                ") SELECT ?,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix "
                "FROM v10_core_local_optouts WHERE owner_id=?",
                ("foreign-owner","original-owner"),
            )
        # Even with a valid original Fernet ciphertext and private tag,
        # relabeling actor/project cannot turn a foreign block into
        # an authenticated local registry.
        with self.assertRaises(NativeV10SuppressionDenied):
            self.core(actor="foreign-owner")

    def test_additive_legacy_v10_review_columns_preserve_old_receipt(self):
        core=self.core()
        draft=self.draft(core)
        prior=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="prior-development-receipt-lossless-005",
        )
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            # Simulate the real earlier unmerged v10 prototype schema,
            # before suppression_generation and suppression_hmac existed.
            db.execute(
                "ALTER TABLE v10_mail_send_review_requests "
                "DROP COLUMN suppression_generation"
            )
            db.execute(
                "ALTER TABLE v10_mail_send_review_requests "
                "DROP COLUMN suppression_hmac"
            )
        after=self.core()
        historical=after.mail_send_review.list()["requests"][0]
        self.assertEqual(historical["request_id"],prior["request_id"])
        self.assertEqual(historical["message_commitment"],prior["message_commitment"])
        self.assertEqual(historical["draft_revision"],1)
        self.assertEqual(historical["local_suppression_generation_at_review"],0)
        self.assertFalse(historical["local_suppression_check_passed"])
        self.assertFalse(historical["approved_to_send"])

    def test_independent_private_backup_recovers_optouts_and_unsendable_review(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        self.append(core)
        original=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="local-optout-private-restore-review-006",
        )
        snapshot=self.f.original.root/"separate-optout-private-snapshot"
        destination=self.f.original.root/"separate-optout-private-restored"
        pin=create_private_snapshot(
            source_core=self.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        result=restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,destination=destination,
        )
        self.assertTrue(result["ok"])
        recovered=self.core(private=destination)
        state=recovered.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(state["suppression_generation"],1)
        self.assertEqual(state["locally_blocked_recipient_count"],1)
        self.assertFalse(state["local_suppression_clear"])
        review=recovered.mail_send_review.list()["requests"][0]
        self.assertEqual(review["request_id"],original["request_id"])
        self.assertTrue(review["local_suppression_snapshot_still_current"])
        self.assertFalse(review["local_suppression_check_passed"])
        self.assertFalse(review["smtp_send_possible"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])


if __name__=="__main__":
    unittest.main()

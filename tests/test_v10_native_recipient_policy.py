"""Real original-v9 encrypted account and safe v10 recipient preflight.

Old Sent/contacts are NEVER implicit permission. The exact human
review remains NON-SENDABLE even if an explicit allowlist succeeds.
"""
from __future__ import annotations

import json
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
from postmaster.v10_core_recipient_policy import NativeV10RecipientPolicyDenied
from test_v10_full_real_app_upgrade_pipeline import CompleteOriginalStateToCandidateUpgrade
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import create_private_snapshot,restore_private_core_copy


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "true migrated original-v9 private account requires nonroot")
class NativeV10RecipientRules(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"native-recipient-rule-security"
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

    def draft(self,core,**override):
        values=dict(account_id="migration-mail-account",
                    to=["alice@safe.example"],cc=["copy@safe.example"],
                    bcc=["secret@safe.example"],subject="No network",
                    text_body="ORIGINAL-NATIVE-PRIVATE-RECIPIENT-BODY",
                    idempotency_key="native-recipient-test-unique-key-001")
        values.update(override)
        return core.mail_drafts.create(**values)["draft_id"]

    def policy(self,core,*,generation=0,allow_domains=None,
               allow_emails=None,deny_emails=None,confirmed=True,actor=None):
        return core.recipient_policy.replace_by_host(
            account_id="migration-mail-account",
            allow_domains=allow_domains if allow_domains is not None else [],
            allow_emails=allow_emails if allow_emails is not None else [],
            deny_emails=deny_emails if deny_emails is not None else [],
            expected_generation=generation,
            authorized_operator=actor or core.settings.principal_id,
            operator_confirmed=confirmed,
        )

    def test_default_deny_including_bcc_and_old_sent_not_approval(self):
        core=self.core()
        draft=self.draft(core)
        result=core.recipient_policy.check_draft(draft_id=draft)
        self.assertFalse(result["policy_configured_by_host"])
        self.assertEqual(result["unapproved_recipient_count"],3)
        self.assertEqual(result["allowlisted_recipient_count"],0)
        self.assertTrue(result["all_roles_checked_including_bcc"])
        self.assertFalse(result["all_recipients_match_current_allowlist"])
        self.assertFalse(result["suppression_policy_verified"])
        self.assertFalse(result["smtp_send_possible"])
        self.assertFalse(core.status()["implicit_old_sent_contact_recipient_approval"])
        old=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="review-no-implicit-approval-001",
        )
        self.assertFalse(old["recipient_allowlist_check_passed"])
        self.assertFalse(old["approved_to_send"])
        self.assertEqual(old["recipient_policy_generation_at_review"],0)

    def test_deny_overrides_domain_while_ciphertext_hides_rules(self):
        core=self.core()
        draft=self.draft(core)
        self.policy(core,allow_domains=["SAFE.EXAMPLE"],
                    deny_emails=["secret@SAFE.example"])
        result=core.recipient_policy.check_draft(draft_id=draft)
        self.assertEqual(result["policy_generation"],1)
        self.assertEqual(result["allowlisted_recipient_count"],2)
        self.assertEqual(result["unapproved_recipient_count"],1)
        self.assertFalse(result["all_recipients_match_current_allowlist"])
        self.assertNotIn("secret@safe.example",json.dumps(result))
        raw=(self.private/"authority.sqlite").read_bytes()
        for value in (b"secret@safe.example",b"safe.example",
                      b"ORIGINAL-NATIVE-PRIVATE-RECIPIENT-BODY"):
            self.assertNotIn(value,raw)

    def test_exact_host_policy_allows_eligibility_but_never_smtp(self):
        core=self.core()
        draft=self.draft(core)
        self.policy(core,allow_domains=["safe.example"])
        result=core.recipient_policy.check_draft(draft_id=draft)
        self.assertTrue(result["all_recipients_match_current_allowlist"])
        self.assertEqual(result["allowlisted_recipient_count"],3)
        review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="review-eligible-but-never-send-002",
        )
        self.assertTrue(review["recipient_policy_still_current"])
        self.assertTrue(review["recipient_allowlist_check_passed"])
        self.assertTrue(review["recipient_suppression_review_still_required"])
        self.assertFalse(review["approved_to_send"])
        self.assertFalse(review["smtp_send_possible"])
        self.assertFalse(core.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_policy_generation_change_invalidates_old_review(self):
        core=self.core()
        draft=self.draft(core)
        self.policy(core,allow_domains=["safe.example"])
        old=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="review-original-policy-generation-003",
        )
        self.assertTrue(old["recipient_allowlist_check_passed"])
        self.policy(core,generation=1,allow_domains=["safe.example"],
                    deny_emails=["secret@safe.example"])
        state=core.mail_send_review.list()["requests"][0]
        self.assertFalse(state["recipient_policy_still_current"])
        self.assertFalse(state["recipient_allowlist_check_passed"])
        self.assertFalse(state["approved_to_send"])
        with self.assertRaises(PermissionError):
            core.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="review-original-policy-generation-003",
            )
        # New user-visible revision gets its OWN new review, not
        # implicit approval or regeneration of previous receipt.
        core.mail_drafts.revise(
            draft_id=draft,expected_revision=1,
            account_id="migration-mail-account",to=["alice@safe.example"],
            cc=["copy@safe.example"],bcc=["secret@safe.example"],
            subject="Revision after policy change",
            text_body="Original user rechecks policy, not auto-send",
        )
        current=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=2,
            idempotency_key="review-new-policy-generation-004",
        )
        self.assertNotEqual(old["request_id"],current["request_id"])
        self.assertEqual(current["recipient_policy_generation_at_review"],2)
        self.assertFalse(current["recipient_allowlist_check_passed"])
        self.assertFalse(current["approved_to_send"])

    def test_owner_project_isolation_no_shared_global_contact_grant(self):
        core=self.core()
        draft=self.draft(core)
        self.policy(core,allow_domains=["safe.example"])
        for actor,tenant in (("other-owner","original-project"),
                             ("original-owner","different-project")):
            other=self.core(actor=actor,tenant=tenant)
            self.assertEqual(other.recipient_policy.check_draft(
                draft_id=self.draft(other),
            )["policy_generation"],0)
            with self.assertRaises(PermissionError):
                other.recipient_policy.check_draft(draft_id=draft)

    def test_invalid_host_confirmation_rules_stale_generation_fail_closed(self):
        core=self.core()
        for kwargs in (
            dict(confirmed=False),dict(actor="other-owner"),
            dict(generation=4),dict(generation=True),
            dict(allow_domains=["*.safe.example"]),
            dict(allow_domains=["sub domain.example"]),
            dict(allow_emails=["alice\r\nCc:bad@safe.example"]),
            dict(deny_emails=["not-an-email"]),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(NativeV10RecipientPolicyDenied):
                    self.policy(core,**kwargs)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_recipient_policy"
            ).fetchone()[0],0)
        self.policy(core,allow_domains=["safe.example"])
        with self.assertRaises(NativeV10RecipientPolicyDenied):
            self.policy(core,generation=0,allow_domains=["another.example"])

    def test_exact_domain_does_not_inherit_nested_subdomain(self):
        core=self.core()
        draft=self.draft(core,to=["nested@sub.safe.example"],cc=[],bcc=[])
        self.policy(core,allow_domains=["safe.example"])
        result=core.recipient_policy.check_draft(draft_id=draft)
        self.assertEqual(result["unapproved_recipient_count"],1)
        self.assertFalse(result["all_recipients_match_current_allowlist"])

    def test_corrupt_encrypted_policy_fails_entire_core_boot(self):
        core=self.core()
        self.policy(core,allow_domains=["safe.example"])
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "UPDATE v10_core_recipient_policy SET rules_ciphertext=?",
                (b"corrupt-private-rule",),
            )
        with self.assertRaises(NativeV10RecipientPolicyDenied):
            self.core()

    def test_new_private_backup_recovers_ciphertext_policy_review_and_key(self):
        core=self.core()
        draft=self.draft(core)
        self.policy(core,allow_domains=["safe.example"])
        old=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="review-private-policy-restore-005",
        )
        source=self.private
        snapshot=self.f.original.root/"separate-recipient-core-backup"
        target=self.f.original.root/"separate-recipient-core-restored"
        pin=create_private_snapshot(
            source_core=source,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        result=restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,destination=target,
        )
        self.assertTrue(result["ok"])
        restored=self.core(private=target)
        self.assertTrue(restored.recipient_policy.check_draft(
            draft_id=draft,
        )["all_recipients_match_current_allowlist"])
        recovered=restored.mail_send_review.list()["requests"][0]
        self.assertEqual(recovered["request_id"],old["request_id"])
        self.assertTrue(recovered["recipient_policy_still_current"])
        self.assertFalse(recovered["smtp_send_possible"])


if __name__=="__main__":
    unittest.main()

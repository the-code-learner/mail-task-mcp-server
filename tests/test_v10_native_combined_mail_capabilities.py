"""Independent integration of native IMAP opt-in and encrypted opt-out policy.

Full ORIGINAL v9 account state is preserved in a verified separate
upgrade candidate. No real network, SMTP, plugin invocation, or v9 writes.
"""
from __future__ import annotations

import os
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,NativeV10CoreDenied,
)
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "private original v9 encrypted mail migration requires nonroot")
class CombinedNativeMailAdmissionTests(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare_all()
        self.fixture=fixture
        self.private=fixture.original.root/"combined-operator-core-private"
        self.private.mkdir(mode=0o700)

    def core(self,*,private=None,operator=True,imap=False):
        f=self.fixture
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",
            staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),
            tenant_id="original-project",principal_id="original-owner",
            operator_mail_metadata_allowed=operator,
            operator_imap_exact_host="imap.example.test" if imap else None,
        ))

    def test_one_host_core_combines_imap_private_policy_optouts_and_restore_no_socket(self):
        def no_network(*args,**kwargs):
            raise AssertionError("combined native Core must not initiate network")

        # Real original v9 Fernet, pinned code/data and original private
        # environment were prepared offline; no service construction can
        # silently connect to IMAP during boot, draft, policy or review.
        with patch.object(socket,"socket",side_effect=no_network), \
             patch.object(socket,"getaddrinfo",side_effect=no_network), \
             patch.object(socket,"create_connection",side_effect=no_network):
            core=self.core(imap=True)
            self.assertTrue(core.status()["explicit_imap_header_read_enabled"])
            self.assertIsNotNone(core.imap_headers)
            self.assertIsNotNone(core.mail_drafts)
            self.assertIsNotNone(core.recipient_policy)
            self.assertIsNotNone(core.suppression_registry)
            self.assertFalse(core.status()["mail_send_enabled"])
            draft=core.mail_drafts.create(
                account_id="migration-mail-account",
                to=["to@safe.example"],cc=["copy@safe.example"],
                bcc=["hidden@safe.example"],subject="Never SMTP",
                text_body="NATIVE_COMBINED_ORIGINAL_FERNET_PRIVATE_CONTENT",
                idempotency_key="combined-local-optout-imap-draft-0001",
            )["draft_id"]
            operator="original-owner"
            core.recipient_policy.replace_by_host(
                account_id="migration-mail-account",
                allow_emails=[],allow_domains=["safe.example"],
                deny_emails=[],expected_generation=0,
                authorized_operator=operator,operator_confirmed=True,
            )
            core.suppression_registry.append_by_host(
                account_id="migration-mail-account",
                blocked_emails=["hidden@safe.example"],
                source_kind="explicit_opt_out",
                evidence_ref="combined-original-bcc-optout-event-2026",
                expected_generation=0,
                authorized_operator=operator,operator_confirmed=True,
            )
            self.assertTrue(core.recipient_policy.check_draft(
                draft_id=draft,
            )["all_recipients_match_current_allowlist"])
            suppressed=core.suppression_registry.check_draft(draft_id=draft)
            self.assertEqual(suppressed["locally_blocked_recipient_count"],1)
            self.assertFalse(suppressed["local_suppression_clear"])
            review=core.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="combined-original-review-closed-001",
            )
            self.assertFalse(review["local_suppression_check_passed"])
            self.assertFalse(review["authoritative_optout_ingestion_complete"])
            self.assertFalse(review["approved_to_send"])
            self.assertFalse(review["smtp_send_possible"])
            self.assertFalse(core.status()["live_cutover_authorized"])

            # Independent *new* v10 state is recoverable with exactly
            # original key+private Broker; historical v9 state remains pinned.
            root=self.fixture.original.root
            snapshot=root/"combined-native-core-snapshot"
            target=root/"combined-native-core-recovered"
            pin=create_private_snapshot(
                source_core=self.private,destination=snapshot,
                stopped_confirmed=True,
            )["manifest_sha256"]
            self.assertTrue(restore_private_core_copy(
                snapshot=snapshot,pinned_manifest_sha256=pin,destination=target,
            )["ok"])
            restored=self.core(private=target,imap=True)
            self.assertTrue(restored.status()["explicit_imap_header_read_enabled"])
            self.assertEqual(restored.suppression_registry.check_draft(
                draft_id=draft,
            )["locally_blocked_recipient_count"],1)
            old_review=restored.mail_send_review.list()["requests"][0]
            self.assertEqual(old_review["request_id"],review["request_id"])
            self.assertFalse(old_review["smtp_send_possible"])
            with self.assertRaises(NativeV10MailReviewDenied):
                restored.mail_send_review.prepare(
                    draft_id=draft,expected_draft_revision=2,
                    idempotency_key="stale-revision-sending-attempt-002",
                )
        self.assertTrue(verify_backup(self.fixture.original.backup)["ok"])

    def test_imap_and_sensitive_mail_features_are_independent_host_optins(self):
        with self.assertRaises(NativeV10CoreDenied):
            self.core(operator=False,imap=True)
        minimal=self.core(operator=False)
        self.assertIsNone(minimal.imap_headers)
        self.assertIsNone(minimal.mail_drafts)
        self.assertIsNone(minimal.recipient_policy)
        self.assertIsNone(minimal.suppression_registry)
        self.assertFalse(minimal.status()["mail_send_enabled"])
        local=self.core(operator=True,imap=False)
        self.assertIsNone(local.imap_headers)
        self.assertIsNotNone(local.suppression_registry)
        self.assertFalse(local.status()["live_cutover_authorized"])


if __name__=="__main__":
    unittest.main()

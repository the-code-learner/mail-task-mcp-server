"""Complete original v9 global sender coverage, actual 2255-row suppressed source.

True disposable MailAccountStore with 2 enabled + 1 disabled original
senders. Full original DATA+CODE backup and isolated rollback. No SMTP.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from postmaster.account_store import MailAccountStore
from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from test_v10_native_original_suppression_pages import NativeV10OriginalHistoryPagesTests
from test_v10_real_v9_services_roundtrip import _no_network
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import create_private_snapshot,restore_private_core_copy


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 old-account coverage requires nonroot")
class NativeV10AllOriginalSenderCoverageTests(unittest.TestCase):
    def setUp(self):
        old=NativeV10OriginalHistoryPagesTests(
            "test_exact_v9_history_beyond_2k_counts_only_audit_and_no_partial_projection"
        )
        old.setUp()
        self.addCleanup(old.doCleanups)
        self.old=old

    def audit_cli(self,*,operator=True,confirmed=False,extra=()):
        return self.old.cli(
            "--host-audit-all-sender-suppression-coverage",
            operator=operator,confirmed=confirmed,extra=extra,
        )

    def bind(self,account_id="migration-mail-account",generation=0):
        return self.old.cli(
            "--host-bind-legacy-suppression-source",
            confirmed=True,extra=(
                "--legacy-suppressions-account-id",account_id,
                "--legacy-history-source-sha256",
                self.old.staged_file_sha,
                "--expected-history-binding-generation",str(generation),
            ),
        )

    def archive(self):
        return self.old.cli(
            "--host-archive-legacy-suppression-pages",
            generation=0,confirmed=True,
        )

    def add_original_account(self,account_id,*,enabled=True):
        target=self.old.f.original.data
        address=account_id+"@safe.example"
        with _no_network():
            accounts=MailAccountStore(
                db_path=str(target/"mail_accounts.db"),
                key_path=str(target/"mail_accounts.key"),
            )
            accounts.save_account(
                account_id=account_id,
                label="Original synthetic source, never sent",
                email_address=address,
                imap_host="imap.example.test",imap_port=993,
                imap_security="ssl",imap_username=address,
                imap_password="private-fixture-imap-SECRET",
                smtp_host="smtp.example.test",smtp_port=465,
                smtp_security="ssl",smtp_username=address,
                smtp_password="private-fixture-smtp-SECRET",
                sent_mailbox="Sent",draft_mailbox="Drafts",
                inbox_mailbox="INBOX",junk_mailbox="Junk",
                # The ORIGINAL v9 save_account() has a return-path
                # bug when immediately creating a disabled account:
                # it inserts correctly then calls get_account(), which
                # filters disabled IDs and raises. Exercise the real
                # original schema by saving enabled first and disabling
                # via an offline, disposable original-v9 source update.
                enabled=True,make_default=False,
            )
        # sqlite3 context commits but does not close; ensure WAL
        # checkpoint and clean original snapshot in disposable fixture.
        conn=sqlite3.connect(target/"mail_accounts.db")
        try:
            if not enabled:
                conn.execute(
                    "UPDATE mail_accounts SET enabled=0 WHERE id=?",
                    (account_id,),
                )
                conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def resnapshot(self,tag):
        self.old.resnapshot(tag)
        self.old.staged_file_sha=hashlib.sha256(
            (self.old.f.stage/"data"/"email_analytics.db").read_bytes()
        ).hexdigest()

    def assert_no_sensitive_strings(self,text):
        for hidden in (
            "old00000@safe.example","old00200@safe.example",
            "retained@safe.example","past@safe.example",
            "private-fixture-imap-SECRET",
            "private-fixture-smtp-SECRET",
            "original_newsletter","old_operator",
            "migration-mail-account","other-original-sender",
            "disabled-original-sender",
        ):
            self.assertNotIn(hidden,text)

    def test_unarchived_source_never_claims_any_original_sender(self):
        result=self.audit_cli()
        self.assertEqual(result.returncode,0,msg=result.stderr)
        check=json.loads(result.stdout)
        self.assertTrue(check["original_v9_account_index_present"])
        self.assertEqual(check["original_accounts_total"],1)
        self.assertEqual(check["enabled_original_senders"],1)
        self.assertEqual(check["original_global_source_rows_scanned"],2255)
        self.assertEqual(check["archived_original_global_sources"],0)
        self.assertFalse(check["staged_global_source_exactly_archived"])
        self.assertEqual(check["enabled_sender_accounts_missing_full_mapping"],1)
        self.assertFalse(check["all_enabled_sender_history_mapped"])
        self.assertFalse(check["authoritative_optout_ingestion_complete"])
        self.assertFalse(check["smtp_send_possible"])
        self.assert_no_sensitive_strings(result.stdout+result.stderr)
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])
        self.assertFalse(self.old.core().status()["mail_send_enabled"])

    def test_archived_only_then_one_exact_sender_binding_is_explicit(self):
        self.assertEqual(self.archive().returncode,0)
        unbound=json.loads(self.audit_cli().stdout)
        self.assertEqual(unbound["archived_original_global_rows"],2255)
        self.assertTrue(unbound["staged_global_source_exactly_archived"])
        self.assertEqual(unbound["enabled_sender_accounts_all_archives_mapped"],0)
        self.assertFalse(unbound["all_enabled_sender_history_mapped"])
        result=self.bind()
        self.assertEqual(result.returncode,0,msg=result.stderr)
        evaluated=self.audit_cli()
        self.assertEqual(evaluated.returncode,0,msg=evaluated.stderr)
        check=json.loads(evaluated.stdout)
        self.assertEqual(check["enabled_sender_accounts_all_archives_mapped"],1)
        self.assertEqual(check["enabled_sender_accounts_missing_full_mapping"],0)
        self.assertTrue(check["all_enabled_sender_history_mapped"])
        self.assertFalse(check["external_provider_optouts_reconciled"])
        self.assertFalse(check["all_sending_accounts_imported"])
        self.assertFalse(check["recipient_authorization_complete"])
        self.assertFalse(check["approved_to_send"])
        self.assertFalse(check["live_cutover_authorized"])
        self.assert_no_sensitive_strings(evaluated.stdout+evaluated.stderr)

    def test_two_enabled_accounts_cannot_be_covered_by_one_binding(self):
        self.add_original_account("other-original-sender")
        self.add_original_account("disabled-original-sender",enabled=False)
        self.resnapshot("all-original-send-accounts-source-frozen")
        accounts=self.old.core().migrated.mail_accounts_list(limit=20)
        self.assertEqual(len(accounts["accounts"]),3)
        self.assertEqual(sum(v["enabled"] for v in accounts["accounts"]),2)
        original=self.old.f.original
        key_sha=hashlib.sha256(
            (original.data/"mail_accounts.key").read_bytes()
        ).hexdigest()
        self.assertEqual(self.archive().returncode,0)
        self.assertEqual(self.bind().returncode,0)
        partly=self.audit_cli()
        self.assertEqual(partly.returncode,0,msg=partly.stderr)
        partial=json.loads(partly.stdout)
        self.assertEqual(partial["original_accounts_total"],3)
        self.assertEqual(partial["enabled_original_senders"],2)
        self.assertEqual(partial["disabled_original_senders"],1)
        self.assertEqual(partial["enabled_sender_accounts_all_archives_mapped"],1)
        self.assertEqual(partial["enabled_sender_accounts_missing_full_mapping"],1)
        self.assertFalse(partial["all_enabled_sender_history_mapped"])
        self.assert_no_sensitive_strings(partly.stdout+partly.stderr)
        second=self.bind("other-original-sender")
        self.assertEqual(second.returncode,0,msg=second.stderr)
        result=self.audit_cli()
        self.assertEqual(result.returncode,0,msg=result.stderr)
        complete=json.loads(result.stdout)
        self.assertEqual(complete["enabled_sender_accounts_all_archives_mapped"],2)
        self.assertEqual(complete["enabled_sender_accounts_missing_full_mapping"],0)
        self.assertEqual(complete["original_account_binding_rows"],2)
        self.assertTrue(complete["all_enabled_sender_history_mapped"])
        self.assertEqual(complete["disabled_original_senders"],1)
        self.assertFalse(complete["authoritative_optout_ingestion_complete"])
        self.assertFalse(complete["smtp_send_possible"])
        self.assert_no_sensitive_strings(result.stdout+result.stderr)
        self.assertTrue(verify_backup(original.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (original.data/"mail_accounts.key").read_bytes()
        ).hexdigest(),key_sha)

    def test_manual_local_proofs_and_private_backup_are_orthogonal(self):
        self.assertEqual(self.archive().returncode,0)
        self.assertEqual(self.bind().returncode,0)
        core=self.old.core()
        result=core.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=["manual-only@safe.example"],
            source_kind="manual_do_not_contact",
            evidence_ref="separate-manual-original-optout-proof-2026",
            expected_generation=0,
            authorized_operator="original-owner",operator_confirmed=True,
        )
        self.assertEqual(result["added_evidence_count"],1)
        check=json.loads(self.audit_cli().stdout)
        self.assertEqual(check["original_accounts_with_local_optout_proofs"],1)
        self.assertEqual(check["orphan_local_optout_rows"],0)
        self.assertTrue(check["all_enabled_sender_history_mapped"])
        self.assertFalse(check["external_provider_optouts_reconciled"])
        snapshot=self.old.f.original.root/"all-sender-private-backup"
        restored=self.old.f.original.root/"all-sender-restored-private"
        pin=create_private_snapshot(
            source_core=self.old.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,
            destination=restored,
        )["ok"])
        recovered=self.old.core(private=restored)
        self.assertTrue(recovered.original_sender_coverage.audit_by_host()[
            "all_enabled_sender_history_mapped"
        ])
        self.assertFalse(recovered.status()["mail_send_enabled"])

    def test_wrong_host_mode_rejected_before_broker_or_private_db(self):
        for kwargs in (
            {"operator":False},
            {"confirmed":True},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
            {"extra":("--legacy-history-source-sha256","0"*64)},
            {"extra":("--legacy-suppressions-account-id","migration-mail-account")},
        ):
            with self.subTest(kwargs=kwargs):
                rejected=self.audit_cli(**kwargs)
                self.assertEqual(rejected.returncode,2)
                self.assertNotIn("old00000@safe.example",rejected.stderr)
        self.assertFalse((self.old.private/"authority.sqlite").exists())

    def test_other_project_cannot_reuse_first_project_complete_mapping(self):
        self.assertEqual(self.archive().returncode,0)
        self.assertEqual(self.bind().returncode,0)
        first=self.old.core()
        self.assertTrue(first.original_sender_coverage.audit_by_host()[
            "all_enabled_sender_history_mapped"
        ])
        s=first.settings
        other=NativeV10Core(settings=NativeV10CoreSettings(
            mode=s.mode,staged=s.staged,
            original_backup=s.original_backup,
            original_environment=s.original_environment,
            rollback_rehearsal=s.rollback_rehearsal,
            pinned_manifest_sha256=s.pinned_manifest_sha256,
            candidate_environment=s.candidate_environment,
            broker_db=s.broker_db,
            runtime_uid=s.runtime_uid,
            principal_id="another-original-owner",
            tenant_id="another-original-project",
            operator_mail_metadata_allowed=True,
        ))
        review=other.original_sender_coverage.audit_by_host()
        self.assertEqual(review["original_accounts_total"],1)
        self.assertEqual(review["archived_original_global_sources"],0)
        self.assertEqual(review["enabled_sender_accounts_missing_full_mapping"],1)
        self.assertFalse(review["all_enabled_sender_history_mapped"])
        self.assertFalse(review["smtp_send_possible"])


if __name__=="__main__":
    unittest.main()

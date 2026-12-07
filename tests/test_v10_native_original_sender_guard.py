"""Exact original-v9 source history -> sender-specific DENY guard regression.

Source: genuine v9 ReliabilityStore, 2255 historic original rows across
10 separately verified HMAC/Fernet pages, all keys original, no network,
no SMTP. No source permission is ever inferred as outbound consent.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import threading
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_original_suppression_pages import (
    NativeV10OriginalSuppressionPagesDenied,
)
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_native_original_suppression_pages import (
    NativeV10OriginalHistoryPagesTests,
)
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "original-v9 history mapping requires nonroot")
class NativeV10LargeV9SenderBindingTests(unittest.TestCase):
    def setUp(self):
        fixture=NativeV10OriginalHistoryPagesTests(
            "test_exact_v9_history_beyond_2k_counts_only_audit_and_no_partial_projection"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.source_sha=fixture.staged_file_sha

    def bind(self,*,generation=0,source_sha=None,
             account="migration-mail-account",confirmed=True,operator=True,
             extra=()):
        return self.fixture.cli(
            "--host-bind-legacy-suppression-source",
            confirmed=confirmed,operator=operator,
            extra=(
                "--legacy-suppressions-account-id",account,
                "--legacy-history-source-sha256",
                source_sha or self.source_sha,
                "--expected-history-binding-generation",
                str(generation),
                *extra,
            ),
        )

    def draft(self,core,*,key="exact-original-v9-history-sender-guard-0001"):
        return core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["old00200@safe.example"],cc=["retained@safe.example"],
            bcc=["past@safe.example"],subject="Historic global optouts remain blocked",
            text_body="NATIVE_V10_ORIGINAL_BIG_HISTORY_DENY_GUARD",
            idempotency_key=key,
        )["draft_id"]

    def test_complete_source_sender_binding_blocks_all_roles_and_stales_review(self):
        f=self.fixture
        original=f.core()
        draft=self.draft(original)
        before=original.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="native-v10-huge-source-review-before-binding-0001",
        )
        self.assertFalse(before["approved_to_send"])
        original_archive=f.cli()
        self.assertEqual(original_archive.returncode,0,msg=original_archive.stderr)
        unbound=original.suppression_registry.check_draft(draft_id=draft)
        self.assertTrue(unbound["historical_archive_present"])
        self.assertEqual(unbound["historical_archive_source_count"],1)
        self.assertEqual(unbound["historical_archive_mapped_source_count"],0)
        self.assertFalse(unbound["historical_archive_mapped_to_sender"])
        self.assertFalse(unbound["local_suppression_clear"])
        self.assertEqual(unbound["historical_blocked_recipient_count"],3)
        self.assertEqual(unbound["locally_blocked_recipient_count"],3)
        self.assertFalse(unbound["authoritative_optout_ingestion_complete"])
        self.assertFalse(unbound["smtp_send_possible"])
        self.assertFalse(unbound["approved_to_send"])
        for secret in (
            "old00200@safe.example","retained@safe.example","past@safe.example",
            "old_operator","one_click",
        ):
            self.assertNotIn(secret,json.dumps(unbound))
        result=self.bind()
        self.assertEqual(result.returncode,0,msg=result.stderr)
        mapped=json.loads(result.stdout)
        self.assertTrue(mapped["new_sender_mapping_added"])
        self.assertEqual(mapped["history_binding_generation"],1)
        self.assertEqual(mapped["verified_original_rows"],2255)
        self.assertEqual(mapped["verified_original_page_count"],10)
        self.assertEqual(mapped["conservative_historical_blocked_count"],2252)
        self.assertTrue(mapped["all_historical_unsuppress_events_remain_non_authorizing"])
        self.assertFalse(mapped["approved_to_send"])
        self.assertFalse(mapped["smtp_send_possible"])
        for secret in (
            "old00200@safe.example","retained@safe.example","past@safe.example",
            "old_operator","one_click",
        ):
            self.assertNotIn(secret,result.stdout+result.stderr)
        core=f.core()
        after=core.suppression_registry.check_draft(draft_id=draft)
        self.assertTrue(after["historical_archive_present"])
        self.assertTrue(after["historical_archive_mapped_to_sender"])
        self.assertEqual(after["historical_archive_mapped_source_count"],1)
        self.assertEqual(after["historical_blocked_recipient_count"],3)
        self.assertEqual(after["locally_blocked_recipient_count"],3)
        self.assertTrue(after["local_suppression_snapshot_configured"])
        self.assertFalse(after["local_suppression_clear"])
        self.assertFalse(after["authoritative_optout_ingestion_complete"])
        stale=core.mail_send_review.list()["requests"][0]
        self.assertEqual(stale["request_id"],before["request_id"])
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="native-v10-huge-source-review-before-binding-0001",
            )
        repeat=self.bind(generation=1)
        self.assertEqual(repeat.returncode,0,msg=repeat.stderr)
        self.assertFalse(json.loads(repeat.stdout)["new_sender_mapping_added"])
        self.assertEqual(json.loads(repeat.stdout)["history_binding_generation"],1)
        self.assertEqual(self.bind(generation=0).returncode,2)
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_suppression_bindings"
            ).fetchone()[0],1)
        self.assertTrue(verify_backup(f.f.original.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (f.f.original.data/"email_analytics.db").read_bytes()
        ).hexdigest(),f.original_file_sha)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_binding_does_not_replace_manual_local_proofs_and_restores_exact_key(self):
        f=self.fixture
        original=f.core()
        draft=original.mail_drafts.create(
            account_id="migration-mail-account",
            to=["manual-only@safe.example"],cc=["old01000@safe.example"],
            bcc=["past@safe.example"],subject="Independent provenance never lost",
            text_body="NATIVE_V10_COMBINED_LOCAL_AND_ORIGINAL_HISTORY",
            idempotency_key="native-large-history-plus-local-proof-0001",
        )["draft_id"]
        manual=original.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=["manual-only@safe.example"],
            source_kind="manual_do_not_contact",
            evidence_ref="separate-manual-original-optout-proof-2026",
            expected_generation=0,
            authorized_operator="original-owner",operator_confirmed=True,
        )
        self.assertEqual(manual["added_evidence_count"],1)
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            first=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()
        self.assertEqual(f.cli().returncode,0)
        self.assertEqual(self.bind().returncode,0)
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            after=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()
        self.assertEqual(first,after)
        core=f.core()
        decision=core.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(decision["locally_blocked_recipient_count"],3)
        self.assertEqual(decision["historical_blocked_recipient_count"],2)
        self.assertFalse(decision["local_suppression_clear"])
        snapshot=f.f.original.root/"bound-history-plus-local-private-backup"
        destination=f.f.original.root/"bound-history-plus-local-restored"
        pin=create_private_snapshot(
            source_core=f.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,
            destination=destination,
        )["ok"])
        recovered=f.core(private=destination)
        restored=recovered.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(restored["locally_blocked_recipient_count"],3)
        self.assertTrue(restored["historical_archive_mapped_to_sender"])
        self.assertFalse(restored["smtp_send_possible"])
        self.assertFalse(recovered.status()["live_cutover_authorized"])
        self.assertTrue(verify_backup(f.f.original.backup)["ok"])

    def test_mapping_is_owner_project_scoped_and_untrusted_process_cannot_bind(self):
        f=self.fixture
        self.assertEqual(f.cli().returncode,0)
        for kwargs in (
            {"confirmed":False},
            {"operator":False},
            {"account":"unknown-original-sender"},
            {"source_sha":"0"*64},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
        ):
            with self.subTest(kwargs=kwargs):
                rejected=self.bind(**kwargs)
                self.assertEqual(rejected.returncode,2)
                self.assertNotIn("old00200@safe.example",rejected.stderr)
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_suppression_bindings"
            ).fetchone()[0],0)
        allowed=self.bind()
        self.assertEqual(allowed.returncode,0,msg=allowed.stderr)
        self.assertEqual(self.bind(generation=0).returncode,2)
        # Another original owner/project cannot borrow the exact
        # first owner's mapping despite sharing one private Core DB.
        settings=f.core().settings
        from postmaster.v10_core_standalone import (
            NativeV10Core,NativeV10CoreSettings,
        )
        other=NativeV10Core(settings=NativeV10CoreSettings(
            mode=settings.mode,staged=settings.staged,
            candidate_environment=settings.candidate_environment,
            original_backup=settings.original_backup,
            original_environment=settings.original_environment,
            rollback_rehearsal=settings.rollback_rehearsal,
            pinned_manifest_sha256=settings.pinned_manifest_sha256,
            broker_db=settings.broker_db,
            runtime_uid=settings.runtime_uid,
            principal_id="another-original-owner",
            tenant_id="another-project-group",
            operator_mail_metadata_allowed=True,
        ))
        self.assertEqual(other.original_history_pages._evaluate_for_sender_in_tx(
            other.broker._connect(),account_id="migration-mail-account",
            recipients=["old00200@safe.example"],
        )["historical_archive_source_count"],0)
        self.assertFalse(other.status()["mail_send_enabled"])

    def test_concurrent_exact_cas_allows_only_one_identical_source_binding(self):
        f=self.fixture
        self.assertEqual(f.cli().returncode,0)
        first=f.core()
        second=f.core()
        barrier=threading.Barrier(2)
        def attempt(core):
            barrier.wait(timeout=15)
            try:
                return core.original_history_pages.bind_for_sender_by_host(
                    account_id="migration-mail-account",
                    source_sha256=self.source_sha,expected_generation=0,
                    authorized_operator="original-owner",
                    operator_confirmed=True,
                )
            except NativeV10OriginalSuppressionPagesDenied:
                return "stale_host_cas_denied"
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(attempt,(first,second)))
        passed=[x for x in outcomes if isinstance(x,dict)]
        refused=[x for x in outcomes if isinstance(x,str)]
        self.assertEqual(len(passed),1)
        self.assertEqual(len(refused),1)
        self.assertEqual(passed[0]["history_binding_generation"],1)
        self.assertEqual(refused[0],"stale_host_cas_denied")
        self.assertFalse(first.status()["mail_send_enabled"])
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_suppression_bindings"
            ).fetchone()[0],1)

    def test_wrong_account_binding_hmac_rejected_at_boot_and_offline_backup(self):
        f=self.fixture
        self.assertEqual(f.cli().returncode,0)
        self.assertEqual(self.bind().returncode,0)
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            db.execute(
                "UPDATE v10_core_original_suppression_bindings "
                "SET account_id='different-original-sender'"
            )
        with self.assertRaises(NativeV10OriginalSuppressionPagesDenied):
            f.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=f.private,
                destination=f.f.original.root/"bad-account-scope-original-archive",
                stopped_confirmed=True,
            )

    def test_changed_original_v9_snapshot_cannot_bypass_existing_mail_quarantine_pin(self):
        f=self.fixture
        self.assertEqual(f.cli().returncode,0)
        self.assertEqual(self.bind().returncode,0)
        original=f.core()
        draft=self.draft(original)
        earlier=original.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="original-history-mapping-before-changed-v9-pin",
        )
        self.assertTrue(original.suppression_registry.check_draft(
            draft_id=draft,
        )["historical_archive_mapped_to_sender"])
        previous_sha=self.source_sha
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            previous_source_hmac=db.execute(
                "SELECT manifest_hmac FROM v10_core_original_suppression_manifests "
                "WHERE source_sha256=?",(previous_sha,),
            ).fetchone()[0]
            old_binding=db.execute(
                "SELECT archive_manifest_hmac,binding_hmac "
                "FROM v10_core_original_suppression_bindings"
            ).fetchone()
        # A second ORIGINAL v9 global backup is legitimate and may
        # contain new suppress events. However the same native Core
        # already pinned its prior original SMTP quarantine ledger to
        # the previous FULL v9 manifest. The existing safety gate MUST
        # NOT permit replacing that source in-place. A future explicit
        # origin/rollback-aware transition protocol is required.
        original_v9_db=f.f.original.data/"email_analytics.db"
        db=sqlite3.connect(original_v9_db)
        try:
            db.execute(
                "INSERT INTO suppression_events("
                "recipient,action,reason,source,related_delivery_id,created_at"
                ") VALUES(?,?,?,?,?,?)",
                (
                    "later@safe.example","suppress","unsubscribe",
                    "another_original_verified_event","",
                    "2026-12-07T22:51:00+00:00",
                ),
            )
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.close()
        gc.collect()
        f.resnapshot("new-original-v9-source-must-stay-quarantined")
        new_sha=hashlib.sha256(
            (f.f.stage/"data"/"email_analytics.db").read_bytes()
        ).hexdigest()
        self.assertNotEqual(new_sha,previous_sha)
        refused=f.cli(
            "--host-archive-legacy-suppression-pages",generation=1,
        )
        self.assertEqual(refused.returncode,2)
        error=json.loads(refused.stderr)
        self.assertEqual(
            error["error_type"],"NativeV10LegacyMailHandoffDenied",
        )
        self.assertFalse(error["live_cutover_authorized"])
        self.assertNotIn("later@safe.example",refused.stderr+refused.stdout)
        # A new source cannot be attached without first being
        # independently admitted by the old pin. No stale mapping
        # or brand-new history is silently treated as complete.
        refused_binding=self.bind(
            generation=1,source_sha=new_sha,
        )
        self.assertEqual(refused_binding.returncode,2)
        self.assertEqual(
            json.loads(refused_binding.stderr)["error_type"],
            "NativeV10LegacyMailHandoffDenied",
        )
        with sqlite3.connect(f.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_suppression_manifests"
            ).fetchone()[0],1)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_suppression_bindings"
            ).fetchone()[0],1)
            self.assertEqual(db.execute(
                "SELECT manifest_hmac FROM v10_core_original_suppression_manifests "
                "WHERE source_sha256=?",(previous_sha,),
            ).fetchone()[0],previous_source_hmac)
            self.assertEqual(db.execute(
                "SELECT archive_manifest_hmac,binding_hmac "
                "FROM v10_core_original_suppression_bindings"
            ).fetchone(),old_binding)
        # The existing reviewed original SOURCE stays byte-identical.
        # It never authorizes contact or SMTP; a NEW original source
        # must take a separately designed audited handoff path.
        old=original.suppression_registry.check_draft(draft_id=draft)
        self.assertTrue(old["historical_archive_mapped_to_sender"])
        self.assertFalse(old["local_suppression_clear"])
        self.assertEqual(earlier["request_id"],
                         original.mail_send_review.list()["requests"][0]["request_id"])
        self.assertFalse(original.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(f.f.original.backup)["ok"])


if __name__=="__main__":
    unittest.main()

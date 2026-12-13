"""Real original v9 ScheduledEmailService.process_once through durable v10 SMTP gate.

Actual original SchedulerEngine and ScheduledEmailService are used; injected
transport is fake, with ZERO network calls. Immutable original nine-service
V3 source and shared ReliabilityStore are independently verified first.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime,timezone,timedelta
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    V10ProtectedSMTPDenied,OriginalScheduledV10GuardedMailClientFactory,
    grant_from_source_pinned_original_job,
)
from v10_original_smtp_cross_wal_startup_review import (
    OriginalV10CrossWalMailReviewDenied,
    review_original_scheduled_mail_cross_wal_by_host,
)
from test_v10_manifest_pinned_nine_service_preflight import (
    FullyPinnedOriginalNineServiceMailPreflightTests,
)


class _FakeOriginalMailClient:
    def __init__(self,address:str):
        self.settings=SimpleNamespace(
            email_address=address,tracking_default=True,
        )
        self.sent=[]
        self.blocked=[]
        self.error=None
        self.result={"ok":True,"sent":True}

    def _validate_recipients(self,recipients):
        if not recipients:
            raise ValueError("invalid recipient collection")
        return list(recipients)

    def suppressed_recipients(self,recipients):
        return list(self.blocked)

    def send_email(self,**kwargs):
        self.sent.append(kwargs)
        if self.error is not None:
            raise self.error
        return dict(self.result)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "actual original v9 source/SQLite needs nonroot UID in offline OCI")
class OriginalV9ActuallyGuardedSchedulerSMTPTests(unittest.TestCase):
    def setUp(self):
        old=FullyPinnedOriginalNineServiceMailPreflightTests(
            "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.old_report=old.verify()
        self.frozen=old.backup/"data"/"scheduler.db"
        self.frozen_sha=hashlib.sha256(self.frozen.read_bytes()).hexdigest()
        with sqlite3.connect(self.frozen) as db:
            row=db.execute(
                "SELECT id,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' AND status='scheduled'"
            ).fetchone()
        self.assertIsNotNone(row)
        self.job,self.payload=row[0],json.loads(row[1])
        self.generation=hashlib.sha256(
            b"guarded-scheduled-mail-in-test-only-v10-generation"
        ).hexdigest()
        self.grant=grant_from_source_pinned_original_job(
            scheduler_snapshot=self.frozen,
            expected_original_scheduler_sha256=self.frozen_sha,
            original_job_id=self.job,
            original_manifest_sha256=old.pin,
            original_replay_sha256=self.old_report[
                "original_smtp_replay_fence_evidence_sha256"
            ],
            original_generation_sha256=self.generation,
        )
        self.root=old.root/"isolated-actual-scheduled-v10-executor"
        self.root.mkdir(mode=0o700)
        self.journal=DurableSMTPHandoffJournalV10(
            self.root,explicit_create=True,
        )
        self.journal.prepare(
            original_job_id=self.job,
            composer_idempotency_key=self.grant.original_composer_idempotency_key,
            source_manifest_sha256=old.pin,
            scheduled_replay_evidence_sha256=self.grant.original_replay_sha256,
            approved_payload_sha256=self.grant.original_approved_payload_sha256,
            generation_sha256=self.generation,
        )
        self.copy=old.root/"isolated-actual-v9-scheduler.db"
        shutil.copyfile(self.frozen,self.copy)
        self.copy.chmod(0o600)
        self.scheduler=SchedulerEngine(SchedulerSettings(
            db_path=str(self.copy),default_owner_id="test-owner",
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
        ))
        self.client=_FakeOriginalMailClient(self.grant.original_sender_address)
        self.authorized=True
        env=patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        env.start()
        self.addCleanup(env.stop)
        self.factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=lambda _:self.client,
            journal=self.journal,
            original_grants={self.job:self.grant},
            owner_authorization=lambda _:self.authorized,
            original_generation_sha256=self.generation,
            explicit_development_opt_in=True,
        )
        self.worker=ScheduledEmailService(self.scheduler,self.factory)

    def due(self):
        now=(datetime.now(timezone.utc)-timedelta(seconds=5)).isoformat()
        with self.scheduler._connect() as db:
            db.execute("UPDATE jobs SET next_run_utc=? WHERE id=?",(now,self.job))

    def status(self):
        return self.scheduler.get_job(self.job)["status"]

    def receipt(self):
        return self.journal.read_original(original_job_id=self.job)

    def review_original_crash(self,*,grant=None,journal=None):
        return review_original_scheduled_mail_cross_wal_by_host(
            scheduler=self.scheduler,
            journal=journal or self.journal,
            original_scheduler_snapshot=self.frozen,
            expected_original_scheduler_sha256=self.frozen_sha,
            expected_original_manifest_sha256=self.old.pin,
            expected_original_replay_sha256=self.grant.original_replay_sha256,
            expected_original_generation_sha256=self.generation,
            verified_original_grants={
                self.job:self.grant if grant is None else grant,
            },
            independent_review_hmac_key=b"original-test-only-cross-wal-report-key-2026",
            explicit_development_opt_in=True,
        )

    def test_cross_wal_restart_held_remains_held_without_any_provider(self):
        before=self.frozen.read_bytes()
        result=self.review_original_crash()
        self.assertEqual(result.held_without_transport,1)
        self.assertEqual(result.ambiguous_manual_quarantine,0)
        self.assertEqual(result.acknowledged_read_only,0)
        self.assertFalse(result.automatic_replay_allowed)
        self.assertTrue(result.no_cross_sqlite_atomicity_claimed)
        self.assertEqual(len(result.private_recovery_hmac_sha256),64)
        self.assertEqual(before,self.frozen.read_bytes())
        self.assertEqual(self.client.sent,[])

    def test_cross_wal_restart_sending_plus_held_is_manual_quarantine(self):
        with self.scheduler._connect() as db:
            db.execute(
                "UPDATE jobs SET status='sending' WHERE id=?",
                (self.job,),
            )
        reopened=DurableSMTPHandoffJournalV10(self.root)
        result=self.review_original_crash(journal=reopened)
        self.assertEqual(result.held_without_transport,0)
        self.assertEqual(result.ambiguous_manual_quarantine,1)
        self.assertFalse(result.automatic_replay_allowed)
        self.assertEqual(self.client.sent,[])
        self.assertEqual(self.frozen_sha,hashlib.sha256(
            self.frozen.read_bytes(),
        ).hexdigest())

    def test_cross_wal_restart_sending_plus_in_doubt_never_rearms(self):
        with self.scheduler._connect() as db:
            db.execute(
                "UPDATE jobs SET status='sending' WHERE id=?",
                (self.job,),
            )
        self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        reopened=DurableSMTPHandoffJournalV10(self.root)
        result=self.review_original_crash(journal=reopened)
        self.assertEqual(result.ambiguous_manual_quarantine,1)
        self.assertEqual(result.acknowledged_read_only,0)
        self.assertFalse(result.automatic_replay_allowed)
        self.assertEqual(self.client.sent,[])
        with self.assertRaises(V10SMTPHandoffDenied):
            reopened.arm_before_any_transport(
                original_job_id=self.job,generation_sha256=self.generation,
                explicit_owner_send_authorized=True,
            )

    def test_cross_wal_restart_accepted_requires_durable_ack_but_no_replay(self):
        self.due()
        self.assertTrue(self.worker.process_once())
        self.assertEqual(self.receipt().state,"accepted")
        reopened=DurableSMTPHandoffJournalV10(self.root)
        result=self.review_original_crash(journal=reopened)
        self.assertEqual(result.acknowledged_read_only,1)
        self.assertEqual(result.ambiguous_manual_quarantine,0)
        self.assertFalse(result.automatic_replay_allowed)
        self.assertFalse(self.worker.process_once())
        self.assertEqual(len(self.client.sent),1)

    def test_cross_wal_restart_changed_working_payload_is_denied(self):
        with self.scheduler._connect() as db:
            db.execute(
                "UPDATE jobs SET payload_json='{}' WHERE id=?",
                (self.job,),
            )
        with self.assertRaises(OriginalV10CrossWalMailReviewDenied):
            self.review_original_crash()
        self.assertEqual(self.client.sent,[])
        self.assertEqual(self.frozen_sha,hashlib.sha256(
            self.frozen.read_bytes(),
        ).hexdigest())

    def test_cross_wal_restart_foreign_original_source_grant_is_denied(self):
        bad=replace(self.grant,original_sender_address="other@example.invalid")
        with self.assertRaises(OriginalV10CrossWalMailReviewDenied):
            self.review_original_crash(grant=bad)
        self.assertEqual(self.client.sent,[])
        self.assertEqual(self.frozen_sha,hashlib.sha256(
            self.frozen.read_bytes(),
        ).hexdigest())

    def test_exact_original_process_once_commits_wal_before_fake_smtp_and_marks_accepted(self):
        def fake_send(**kw):
            # PROOF: original fake mail transport only becomes callable AFTER
            # this actual journal transaction has committed in the database.
            reloaded=DurableSMTPHandoffJournalV10(self.root)
            row=reloaded.read_original(original_job_id=self.job)
            self.assertEqual(row.state,"in_doubt")
            self.assertEqual(row.attempt_count,1)
            self.client.sent.append(kw)
            return {"ok":True,"sent":True}
        self.client.send_email=fake_send
        self.due()
        self.assertTrue(self.worker.process_once())
        self.assertEqual(self.status(),"completed")
        self.assertEqual(self.receipt().state,"accepted")
        self.assertEqual(self.receipt().event_count,3)
        self.assertEqual(self.client.sent[0]["idempotency_key"],"scheduled-"+self.job)
        self.assertFalse(self.worker.process_once())
        self.assertEqual(len(self.client.sent),1)
        self.assertEqual(self.frozen_sha,hashlib.sha256(self.frozen.read_bytes()).hexdigest())

    def test_provider_timeout_after_handoff_stays_permanently_uncertain(self):
        self.client.error=TimeoutError("fake ambiguous remote send")
        self.due()
        self.assertTrue(self.worker.process_once())
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.receipt().state,"in_doubt")
        self.assertEqual(self.receipt().attempt_count,1)
        self.assertEqual(len(self.client.sent),1)
        self.assertFalse(self.worker.process_once())
        self.assertEqual(len(self.client.sent),1)

    def test_provider_opaque_ack_never_marks_confirmed_or_autoretries(self):
        self.client.result={"ok":True}
        self.due()
        self.worker.process_once()
        self.assertEqual(self.receipt().state,"in_doubt")
        self.assertEqual(self.status(),"failed")
        self.assertFalse(self.worker.process_once())

    def test_duplicate_after_prior_crash_cannot_enter_smtp_again(self):
        self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        self.due()
        self.worker.process_once()
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.receipt().state,"in_doubt")
        self.assertEqual(self.client.sent,[])

    def test_old_scheduled_even_if_v10_already_accepted_never_sends_twice(self):
        ticket=self.journal.arm_before_any_transport(
            original_job_id=self.job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        self.journal.confirm_server_accepted(
            ticket=ticket,generation_sha256=self.generation,
        )
        self.due()
        self.worker.process_once()
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.receipt().state,"accepted")
        self.assertEqual(self.client.sent,[])

    def test_current_owner_revoked_fails_before_pretransport_commit(self):
        self.authorized=False
        self.due()
        self.worker.process_once()
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_current_owner_resolver_exception_fails_closed_before_commit(self):
        def refuse(_):
            raise KeyError("host revoked original permission")
        self.factory._owner=refuse
        self.due()
        self.worker.process_once()
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_late_suppression_original_scheduler_refuses_smtp_before_claim(self):
        self.client.blocked=[{"recipient":"test-original"}]
        self.due()
        self.worker.process_once()
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_original_sender_changed_before_delivery_is_never_transmitted(self):
        self.client.settings.email_address="changed-sender@example.test"
        self.due()
        self.worker.process_once()
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.client.sent,[])

    def test_original_message_body_mutation_after_v9_backup_fails_closed(self):
        payload=json.loads(json.dumps(self.payload))
        payload["message"]["subject"]="unapproved changed subject"
        with self.scheduler._connect() as db:
            db.execute("UPDATE jobs SET payload_json=? WHERE id=?",
                       (json.dumps(payload),self.job))
        self.due()
        self.worker.process_once()
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_original_recipient_mutation_after_v9_backup_fails_closed(self):
        payload=json.loads(json.dumps(self.payload))
        payload["message"]["to"]=["new-victim@example.test"]
        with self.scheduler._connect() as db:
            db.execute("UPDATE jobs SET payload_json=? WHERE id=?",
                       (json.dumps(payload),self.job))
        self.due()
        self.worker.process_once()
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_direct_unpinned_mail_dispatch_never_permitted(self):
        proxy=self.factory(self.grant.original_account_id)
        with self.assertRaises(V10ProtectedSMTPDenied):
            proxy.send_email(to=["x@example.test"],subject="unbound",body="X",
                             idempotency_key="scheduled-nonexistent")
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_sender_account_change_cannot_claim_original_grant(self):
        proxy=self.factory("unapproved-other-sender")
        with self.assertRaises(V10ProtectedSMTPDenied):
            proxy.send_email(**self.payload["message"],
                             idempotency_key="scheduled-"+self.job)
        self.assertEqual(self.receipt().state,"held")
        self.assertEqual(self.client.sent,[])

    def test_provider_client_that_lacks_suppression_is_refused(self):
        with self.assertRaises(V10ProtectedSMTPDenied):
            OriginalScheduledV10GuardedMailClientFactory(
                provider_factory=lambda _:SimpleNamespace(settings=self.client.settings),
                journal=self.journal,original_grants={self.job:self.grant},
                owner_authorization=lambda _:True,
                original_generation_sha256=self.generation,
                explicit_development_opt_in=True,
            )(self.grant.original_account_id)
        self.assertEqual(self.receipt().state,"held")

    def test_factory_refuses_worker_without_explicit_development_opt_in(self):
        with self.assertRaises(V10ProtectedSMTPDenied):
            OriginalScheduledV10GuardedMailClientFactory(
                provider_factory=lambda _:self.client,journal=self.journal,
                original_grants={self.job:self.grant},
                owner_authorization=lambda _:True,
                original_generation_sha256=self.generation,
                explicit_development_opt_in=False,
            )

    def test_factory_refuses_unmatched_original_generation(self):
        with self.assertRaises(V10ProtectedSMTPDenied):
            OriginalScheduledV10GuardedMailClientFactory(
                provider_factory=lambda _:self.client,journal=self.journal,
                original_grants={self.job:self.grant},
                owner_authorization=lambda _:True,
                original_generation_sha256="f"*64,
                explicit_development_opt_in=True,
            )

    def test_unprepared_v10_journal_cannot_fabricate_mail_authorization(self):
        other=self.root.parent/"empty-journal"
        other.mkdir(mode=0o700)
        fresh=DurableSMTPHandoffJournalV10(other,explicit_create=True)
        factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=lambda _:self.client,journal=fresh,
            original_grants={self.job:self.grant},
            owner_authorization=lambda _:True,
            original_generation_sha256=self.generation,
            explicit_development_opt_in=True,
        )
        worker=ScheduledEmailService(self.scheduler,factory)
        self.due()
        worker.process_once()
        self.assertEqual(self.status(),"failed")
        self.assertEqual(self.client.sent,[])
        self.assertEqual(fresh.audit_all(
            expected_source_manifest_sha256=self.old.pin
        )["operation_count"],0)

    def test_source_pinned_original_snapshot_can_never_be_overridden_by_wrong_sha(self):
        with self.assertRaises(V10ProtectedSMTPDenied):
            grant_from_source_pinned_original_job(
                scheduler_snapshot=self.frozen,
                expected_original_scheduler_sha256="f"*64,
                original_job_id=self.job,
                original_manifest_sha256=self.old.pin,
                original_replay_sha256=self.grant.original_replay_sha256,
                original_generation_sha256=self.generation,
            )

    def test_original_pending_source_copy_never_promotes_wal_sidecar_or_symlink(self):
        copied=self.root.parent/"original-job-symlink.db"
        copied.symlink_to(self.frozen)
        self.addCleanup(lambda:copied.unlink(missing_ok=True))
        with self.assertRaises(V10ProtectedSMTPDenied):
            grant_from_source_pinned_original_job(
                scheduler_snapshot=copied,
                expected_original_scheduler_sha256=self.frozen_sha,
                original_job_id=self.job,
                original_manifest_sha256=self.old.pin,
                original_replay_sha256=self.grant.original_replay_sha256,
                original_generation_sha256=self.generation,
            )

    def test_current_durable_journal_chain_tamper_refuses_original_send(self):
        with sqlite3.connect(self.journal.path) as db:
            db.execute("UPDATE smtp_handoff_events SET event_hash=?",
                       ("f"*64,))
        self.due()
        self.worker.process_once()
        self.assertEqual(self.client.sent,[])
        self.assertEqual(self.status(),"failed")


if __name__=="__main__":
    unittest.main()

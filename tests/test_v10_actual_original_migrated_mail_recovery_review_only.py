"""10 real ORIGINAL v9 DATA+CODE nine-service recovery supervision cases.

Reuses the original unmodified 31-case full v9 offline upgrade
fixture (the REAL source SQLite SchedulerEngine and adopted SMTP WAL,
signed Core RS256 owner and immutable rollback), not fabricated
mail/receipt states. OS fork/SIGKILL and held recovery kernel flock
are real. SMTP is ONLY the original existing fake fixture and is never
imported, instantiated or called by the new recovery supervisor.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import tempfile
import unittest

import test_v10_actual_original_migrated_mail_owner_runtime as _source_fixture
from v10_original_v9_sqlite_physical_freeze_gate import (
    OriginalV9SQLitePhysicalFreezeGateV10,
)
from v10_original_migrated_mail_recovery_os_lease import (
    OriginalCoreRecoveryOSDenied,
    acquire_original_core_mail_recovery_readonly_lease_v10,
)
from v10_original_migrated_mail_recovery_review_only_supervisor import (
    OriginalMigratedMailRecoverySourceV10,
    OriginalCoreMailRecoveryOwnerReviewOnlyV10,
    OriginalCoreRecoveryReviewOnlyDenied,
)


class RealOriginalMigratedMailSourceUnderOSRecoveryTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0 or not hasattr(os,"fork")
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot original v9 DATA+CODE OCI-style source test mandatory")
        self.fixture=_source_fixture.RealOriginalMigratedCoreOwnerMailRuntimeTests(
            "test_readonly_restart_audit_clean_pending_and_signed_approved_unclaimed"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.runtime=self.fixture.build()
        temp=tempfile.TemporaryDirectory(prefix="v10-original-recovery-gate-",dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.lock_root=Path(temp.name).resolve()
        os.chmod(self.lock_root,0o700)
        self.source=self.fixture.source
        self.mail_source=OriginalMigratedMailRecoverySourceV10(
            workspace=self.source.workspace,job_id=self.source.job,
            original_backup=self.source.backup,
            original_v9_data_root=self.source.old.data,
            pinned_manifest_sha256=self.source.pin,
            old_environment=self.source.old_env,
            candidate_environment=self.source.candidate_env,
            admission_host_key=self.source.key,
            no_send_host_key=self.source.no_send_key,
            adoption_host_key=self.source.adoption_key,
            runtime_generation_sha256=self.source.generation,
            owner_host_hmac_key=self.fixture.owner_key,
            access_bridge=self.fixture.core.fixture.bridge,
            original_owner_for_verified_identity=lambda ctx:
                self.fixture.owner if (
                    ctx.caller.principal_id==self.fixture.ctx.caller.principal_id
                    and ctx.caller.tenant_id==self.fixture.ctx.caller.tenant_id
                ) else None,
            reliability_relative="analytics.db",
        )
        self.frozen_original_source=OriginalV9SQLitePhysicalFreezeGateV10(
            original_v9_data_root=self.source.old.data,
            independent_host_hmac_key=os.urandom(32),
            explicit_original_writers_stopped=True,
            explicit_core_development_review_only=True,
        )
        self.sent=self.fixture.client.sent

    def lease(self):
        return acquire_original_core_mail_recovery_readonly_lease_v10(
            lock_root=self.lock_root,
            original_workspace=self.source.workspace,
            explicit_core_host_review_only=True,
        )

    def supervise(self,lease):
        return OriginalCoreMailRecoveryOwnerReviewOnlyV10(
            lease=lease,source=self.mail_source,
            frozen_original_source=self.frozen_original_source,
            explicit_core_host_review_only=True,
        )

    def original_wal(self):
        return self.runtime.journal.read_original(
            original_job_id=self.fixture.job,
        ).state

    def prove_legacy_unchanged(self):
        self.fixture.unchanged()
        self.assertEqual(self.sent,[])

    def test_real_original_nine_service_held_and_no_owner_consent_review_only(self):
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                report=supervisor.audit_readonly()
                self.assertEqual(report.original_mail_count,1)
                self.assertEqual(report.quarantined_count,0)
                self.assertTrue(supervisor.host_may_serve_review_only_now())
                self.assertFalse(report.automatic_replay_allowed)
                self.assertFalse(report.mail_sender_or_worker_started)
                self.assertFalse(report.production_ready)
                self.assertEqual(
                    dict(report.classification_counts)["scheduled_no_consent"],1,
                )
                self.assertEqual(self.runtime.scheduler.get_job(
                    self.fixture.job,
                )["status"],"scheduled")
        self.assertEqual(self.original_wal(),"held")
        self.prove_legacy_unchanged()

    def test_original_rs256_owner_approved_held_never_becomes_auto_replay(self):
        _,signed=self.fixture.browser(self.runtime,approve=True)
        self.assertEqual(signed.status_code,200)
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                report=supervisor.audit_readonly()
                self.assertEqual(
                    dict(report.classification_counts)[
                        "scheduled_approved_unclaimed"],1,
                )
                self.assertTrue(supervisor.host_may_serve_review_only_now())
                self.assertFalse(report.automatic_replay_allowed)
                self.assertEqual(self.original_wal(),"held")
        self.prove_legacy_unchanged()

    def test_os_sigkill_after_actual_original_scheduler_claim_remains_held(self):
        _,signed=self.fixture.browser(self.runtime,approve=True)
        self.assertEqual(signed.status_code,200)
        self.fixture.due(self.runtime)
        self.fixture.killed_child(lambda:(
            self.runtime.worker._claim() and
            os.kill(os.getpid(),signal.SIGKILL)
        ))
        self.assertEqual(self.original_wal(),"held")
        self.assertEqual(self.runtime.scheduler.get_job(
            self.fixture.job,
        )["status"],"sending")
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                report=supervisor.audit_readonly()
                self.assertEqual(
                    dict(report.classification_counts)[
                        "quarantine_claimed_before_smtp_wal"],1,
                )
                self.assertEqual(report.quarantined_count,1)
                self.assertFalse(report.automatic_replay_allowed)
        self.assertFalse(self.runtime.worker.process_once())
        self.prove_legacy_unchanged()

    def test_sigkill_after_actual_original_in_doubt_wal_stays_no_retry(self):
        _,signed=self.fixture.browser(self.runtime,approve=True)
        self.assertEqual(signed.status_code,200)
        self.fixture.due(self.runtime)
        def kill_send(**kwargs):
            if self.original_wal()!="in_doubt":
                os._exit(91)
            os.kill(os.getpid(),signal.SIGKILL)
        self.fixture.client.send_email=kill_send
        self.fixture.killed_child(lambda:self.runtime.worker.process_once())
        self.assertEqual(self.original_wal(),"in_doubt")
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                report=supervisor.audit_readonly()
                self.assertEqual(
                    dict(report.classification_counts)[
                        "quarantine_smtp_outcome_unknown"],1,
                )
                self.assertEqual(report.quarantined_count,1)
                self.assertTrue(supervisor.host_may_serve_review_only_now())
        self.assertFalse(self.runtime.worker.process_once())
        self.prove_legacy_unchanged()

    def test_sigkill_after_original_smtp_accepted_never_marks_new_accepted(self):
        _,signed=self.fixture.browser(self.runtime,approve=True)
        self.assertEqual(signed.status_code,200)
        self.fixture.due(self.runtime)
        def die():
            def at_finish(*args,**kwargs):
                if self.original_wal()!="accepted":
                    os._exit(92)
                os.kill(os.getpid(),signal.SIGKILL)
            self.runtime.worker._finish=at_finish
            self.runtime.worker.process_once()
        self.fixture.killed_child(die)
        self.assertEqual(self.original_wal(),"accepted")
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                report=supervisor.audit_readonly()
                self.assertEqual(
                    dict(report.classification_counts)[
                        "quarantine_server_accepted_before_local_finish"],1,
                )
                self.assertFalse(report.automatic_replay_allowed)
        # Original fake sender side effects occurred only inside the
        # killed child; no repeated SMTP is allowed in recovery host.
        self.assertFalse(self.runtime.worker.process_once())
        self.prove_legacy_unchanged()

    def test_review_only_signed_owner_can_quarantine_after_os_crash_no_send(self):
        _,signed=self.fixture.browser(self.runtime,approve=True)
        self.assertEqual(signed.status_code,200)
        self.fixture.due(self.runtime)
        def kill_send(**kwargs):
            if self.original_wal()!="in_doubt":
                os._exit(93)
            os.kill(os.getpid(),signal.SIGKILL)
        self.fixture.client.send_email=kill_send
        self.fixture.killed_child(lambda:self.runtime.worker.process_once())
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                self.assertEqual(supervisor.audit_readonly().quarantined_count,1)
                # The ORIGINAL authenticated owner review WSGI can append
                # operator_review, but it does not call SMTP.
                page,_=self.fixture.browser(supervisor._review)
                self.assertEqual(page.status_code,200)
                self.assertIn("may already have been delivered",page.text)
                _,posted=self.fixture.browser(
                    supervisor._review,review=True,
                )
                self.assertEqual(posted.status_code,200)
                self.assertEqual(self.original_wal(),"operator_review")
                self.assertTrue(supervisor.host_may_serve_review_only_now())
                next_report=supervisor.audit_readonly()
                self.assertEqual(
                    dict(next_report.classification_counts)[
                        "quarantine_operator_review"],1,
                )
        self.assertFalse(self.runtime.worker.process_once())
        self.prove_legacy_unchanged()

    def test_competing_process_denied_during_original_signed_source_reopen(self):
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                pid=os.fork()
                if pid==0:
                    try:
                        self.lease()
                    except OriginalCoreRecoveryOSDenied:
                        os._exit(0)
                    os._exit(99)
                _,status=os.waitpid(pid,0)
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status),0)
                self.assertTrue(supervisor.host_may_serve_review_only_now())
                self.assertEqual(self.original_wal(),"held")
        self.prove_legacy_unchanged()

    def test_released_review_supervisor_cannot_revalidate_authenticated_tls(self):
        lease=self.lease()
        supervisor=self.supervise(lease)
        self.assertTrue(supervisor.host_may_serve_review_only_now())
        supervisor.close()
        self.assertFalse(supervisor.host_may_serve_review_only_now())
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            lease._active()
        with self.lease() as other:
            other._active()
        self.prove_legacy_unchanged()

    def test_original_source_hmac_tamper_blocks_recovery_despite_valid_os_lock(self):
        witness=self.source.workspace/self.source.job/"candidate-v10"/(
            "v10-migrated-mail-owner-runtime"
        )/"source.v1.json"
        original=witness.read_bytes()
        witness.write_bytes(original.replace(
            b"original_pending_held_jobs",
            b"original_pending_held_jobx",
        ))
        with self.lease() as lease:
            with self.assertRaises(OriginalCoreRecoveryOSDenied):
                lease.verify_original_mail_restart_readonly_by_host(
                    job_id=self.source.job,
                    original_backup=self.source.backup,
                    pinned_manifest_sha256=self.source.pin,
                    old_environment=self.source.old_env,
                    candidate_environment=self.source.candidate_env,
                    admission_host_key=self.source.key,
                    no_send_host_key=self.source.no_send_key,
                    adoption_host_key=self.source.adoption_key,
                    runtime_generation_sha256=self.source.generation,
                    owner_host_hmac_key=self.fixture.owner_key,
                    access_bridge=self.fixture.core.fixture.bridge,
                    original_owner_for_verified_identity=lambda x:self.fixture.owner,
                    reliability_relative="analytics.db",
                )
        self.prove_legacy_unchanged()

    def test_original_supervisor_constructs_only_unchanged_readonly_TLS_review_host(self):
        with self.lease() as lease:
            with self.supervise(lease) as supervisor:
                home=tempfile.TemporaryDirectory(prefix="v10-owner-review-host-",dir="/tmp")
                self.addCleanup(home.cleanup)
                from v10_container_real_loopback_tls_core import _make_ephemeral_tls
                ca,cert,key=_make_ephemeral_tls(Path(home.name))
                from test_v10_signed_wit_access_gateway import HOST
                host=supervisor.make_original_owner_review_only_tls_host(
                    original_public_host=HOST,
                    csrf_host_key=os.urandom(32),
                    tls_cert_file=cert,tls_key_file=key,
                    explicit_core_host_review_only=True,
                )
                self.assertIsNone(host.port)
                self.assertTrue(supervisor.host_may_serve_review_only_now())
                self.assertFalse(hasattr(supervisor._review,"worker"))
                self.assertFalse(hasattr(supervisor._review,"scheduler"))
                self.assertFalse(hasattr(supervisor._review,"provider"))
        self.prove_legacy_unchanged()


if __name__=="__main__":
    unittest.main()

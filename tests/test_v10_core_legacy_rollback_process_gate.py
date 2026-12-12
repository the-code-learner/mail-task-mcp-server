"""Real original-v9 source-pinned rollback *PROCESS* admission and crash WAL.

No real user /data, mail provider or network; the original strict SMTP
quarantine and the actual source v9 nine-service frozen scheduler are used.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import threading
import unittest
from unittest.mock import patch

from postmaster.core_v10_legacy_rollback_process_gate import (
    OriginalLegacyRollbackProcessFenceV10,
    V10LegacyRollbackProcessDenied,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from test_v10_core_smtp_rollback_mail_fence import (
    OriginalV9RollbackSMTPQuarantineTests,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "actual original v9 HMAC process-state and SQLite need nonroot")
class RealRollbackKernelProcessAdmissionTests(unittest.TestCase):
    def setUp(self):
        old=OriginalV9RollbackSMTPQuarantineTests(
            "test_original_pending_v9_and_unarmed_v10_already_refuse_auto_resume"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.root=old.old.root/"isolated-v10-process-fence"
        self.root.mkdir(mode=0o700)
        self.params={
            "private_root":self.root,
            "original_scheduler":old.backup_scheduler,
            "expected_original_scheduler_sha256":old.original_scheduler_sha,
            "original_v3_manifest_sha256":old.pin,
            "original_smtp_replay_sha256":old.replay,
            "journal":old.journal,
            "host_hmac_key":b"Host-v10-rollback-kernel-process-HMAC-key-1234567",
            "explicit_development_opt_in":True,
        }
        self.fence=OriginalLegacyRollbackProcessFenceV10(
            **self.params,initialize_only_from_verified_original=True,
        )

    def arm(self):
        return self.fence.arm_read_only_probe(
            host_explicitly_requested=True,
            kernel_socket_denial_profile_verified_by_host=True,
        )

    def test_existing_original_pending_mail_denies_real_legacy_worker_before_spawn(self):
        receipt=self.fence.audit()
        self.assertEqual(receipt.phase,"sealed")
        self.assertEqual(receipt.legacy_pending_original_jobs,1)
        self.assertFalse(receipt.v9_autonomous_scheduler_restart_authorized)
        self.assertFalse(receipt.real_mail_socket_egress_authorized)
        with patch("subprocess.Popen") as popen:
            with self.assertRaises(V10LegacyRollbackProcessDenied):
                self.fence.reject_autonomous_v9_mail_worker(
                    requested_mode="original-v9-ScheduledEmailService.start",
                )
            popen.assert_not_called()

    def test_accepted_original_send_is_quarantined_by_process_admission_too(self):
        ticket=self.old.journal.arm_before_any_transport(
            original_job_id=self.old.job,generation_sha256=self.old.generation,
            explicit_owner_send_authorized=True,
        )
        self.old.journal.confirm_server_accepted(
            ticket=ticket,generation_sha256=self.old.generation,
        )
        # Durable process state is bound to the exact original pre-send
        # event chain. On an unexpected new event, it FAILS CLOSED rather
        # than treating old v9 scheduler backup as safe to auto-resume.
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            self.fence.audit()
        with patch("subprocess.Popen") as popen:
            with self.assertRaises(V10LegacyRollbackProcessDenied):
                self.fence.reject_autonomous_v9_mail_worker()
            popen.assert_not_called()

    def test_original_smtp_in_doubt_before_initial_host_binding_is_denied(self):
        self.old.journal.arm_before_any_transport(
            original_job_id=self.old.job,generation_sha256=self.old.generation,
            explicit_owner_send_authorized=True,
        )
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            self.arm()
        # A fresh separate source-pinned process-fence can safely record the
        # already-in_doubt journal, but it NEVER authorizes old mail.
        other=self.root.parent/"pinned-in-doubt-only"
        other.mkdir(mode=0o700)
        p={**self.params,"private_root":other}
        fresh=OriginalLegacyRollbackProcessFenceV10(
            **p,initialize_only_from_verified_original=True,
        )
        self.assertEqual(fresh.audit().original_uncertain_or_accepted,1)
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            fresh.reject_autonomous_v9_mail_worker()

    def test_verified_readonly_probe_durable_armed_before_any_child_spawn(self):
        ticket=self.arm()
        self.assertEqual(ticket.revision,1)
        reopened=OriginalLegacyRollbackProcessFenceV10(**self.params)
        self.assertEqual(reopened.audit().phase,"probe_running")
        self.assertEqual(reopened.audit().revision,1)
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            reopened.arm_read_only_probe(
                host_explicitly_requested=True,
                kernel_socket_denial_profile_verified_by_host=True,
            )

    def test_normal_os_child_ack_allows_a_second_explicit_safe_probe(self):
        first=self.arm()
        done=self.fence.complete_read_only_probe(
            ticket=first,kernel_child_exited_and_reaped_by_host=True,
            child_reported_no_mail_egress=True,
        )
        self.assertEqual(done.phase,"probe_stopped")
        self.assertEqual(done.revision,1)
        reopened=OriginalLegacyRollbackProcessFenceV10(**self.params)
        second=reopened.arm_read_only_probe(
            host_explicitly_requested=True,
            kernel_socket_denial_profile_verified_by_host=True,
        )
        self.assertEqual(second.revision,2)
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            reopened.complete_read_only_probe(
                ticket=first,kernel_child_exited_and_reaped_by_host=True,
                child_reported_no_mail_egress=True,
            )
        self.assertEqual(reopened.audit().phase,"probe_running")

    def test_crashed_unreaped_readonly_probe_remains_fenced_on_fresh_host_restart(self):
        self.arm()
        reopened=OriginalLegacyRollbackProcessFenceV10(**self.params)
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            reopened.arm_read_only_probe(
                host_explicitly_requested=True,
                kernel_socket_denial_profile_verified_by_host=True,
            )
        self.assertEqual(reopened.audit().phase,"probe_running")

    def test_unverified_kernel_profile_cannot_arm_even_a_readonly_child(self):
        for trusted,kernel in ((False,True),(True,False),(1,True),(True,1)):
            with self.subTest(trusted=trusted,kernel=kernel):
                with self.assertRaises(V10LegacyRollbackProcessDenied):
                    self.fence.arm_read_only_probe(
                        host_explicitly_requested=trusted,
                        kernel_socket_denial_profile_verified_by_host=kernel,
                    )
        self.assertEqual(self.fence.audit().phase,"sealed")

    def test_wrong_host_hmac_key_after_real_reopen_denies_state(self):
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            OriginalLegacyRollbackProcessFenceV10(
                **{**self.params,"host_hmac_key":b"another-offline-kernel-owner-key-0000000000"},
            )
        self.assertEqual(self.fence.audit().phase,"sealed")

    def test_corrupted_persisted_sqlite_hmac_denies_all_processes(self):
        with sqlite3.connect(self.fence.path) as db:
            db.execute(
                "UPDATE original_mail_rollback_process SET revision=111 WHERE id=1"
            )
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            self.fence.audit()
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            self.arm()

    def test_reinitialize_cannot_reset_process_sigkill_or_revision(self):
        self.arm()
        again=OriginalLegacyRollbackProcessFenceV10(
            **self.params,initialize_only_from_verified_original=True,
        )
        self.assertEqual(again.audit().phase,"probe_running")
        self.assertEqual(again.audit().revision,1)
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            again.arm_read_only_probe(
                host_explicitly_requested=True,
                kernel_socket_denial_profile_verified_by_host=True,
            )

    def test_wrong_original_source_replay_or_v3_pin_denies_even_readonly(self):
        for key in ("expected_original_scheduler_sha256",
                    "original_v3_manifest_sha256",
                    "original_smtp_replay_sha256"):
            with self.subTest(source=key):
                with self.assertRaises(V10LegacyRollbackProcessDenied):
                    OriginalLegacyRollbackProcessFenceV10(
                        **{**self.params,key:"f"*64},
                    )
        self.assertEqual(self.fence.audit().phase,"sealed")

    def test_changed_original_scheduler_physical_bytes_denies_process(self):
        with self.old.backup_scheduler.open("ab") as f:
            f.write(b"altered-source-rollback-process")
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            self.fence.audit()
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            self.arm()

    def test_old_fence_db_missing_or_mispermissioned_cannot_auto_bootstrap(self):
        self.fence.path.chmod(0o644)
        with self.assertRaises(V10LegacyRollbackProcessDenied):
            OriginalLegacyRollbackProcessFenceV10(**self.params)
        self.fence.path.chmod(0o600)
        self.assertEqual(self.fence.audit().phase,"sealed")

    def test_wrong_or_stale_kernel_ticket_cannot_ack_crashed_process(self):
        first=self.arm()
        from dataclasses import replace
        for wrong in (
            replace(first,private_nonce="a"*64),
            replace(first,revision=first.revision+1),
            replace(first,process_fence_row_hmac="0"*64),
        ):
            with self.subTest(wrong=wrong.revision):
                with self.assertRaises(V10LegacyRollbackProcessDenied):
                    self.fence.complete_read_only_probe(
                        ticket=wrong,
                        kernel_child_exited_and_reaped_by_host=True,
                        child_reported_no_mail_egress=True,
                    )
        self.assertEqual(self.fence.audit().phase,"probe_running")

    def test_unreaped_kernel_child_and_mail_attempt_cannot_ack_success(self):
        ticket=self.arm()
        for reaped,no_mail in ((False,True),(True,False),(0,True)):
            with self.assertRaises(V10LegacyRollbackProcessDenied):
                self.fence.complete_read_only_probe(
                    ticket=ticket,
                    kernel_child_exited_and_reaped_by_host=reaped,
                    child_reported_no_mail_egress=no_mail,
                )
        self.assertEqual(self.fence.audit().phase,"probe_running")

    def test_actual_real_smtp_event_source_hmac_has_no_owner_credentials(self):
        report=self.fence.audit()
        self.assertFalse(report.production_ready)
        self.assertFalse(report.live_cutover_authorized)
        self.assertFalse(report.full_original_v9_backup_verified_by_this_audit)
        with sqlite3.connect(self.fence.path) as db:
            row=db.execute(
                "SELECT scheduler_sha,manifest_sha,replay_sha,phase,row_hmac "
                "FROM original_mail_rollback_process"
            ).fetchone()
            self.assertEqual(row[3],"sealed")
            self.assertEqual(len(row[4]),64)
            self.assertNotIn(self.old.job,str(row))
            self.assertNotIn(self.old.payload["sender_address"],str(row))


if __name__=="__main__":
    unittest.main()

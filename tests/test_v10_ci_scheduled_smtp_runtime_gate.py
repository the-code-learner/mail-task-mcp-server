"""Static refusal contract for ORIGINAL v9 ScheduledEmailService v10 send interception.

30 actual dynamic original nine-store/legacy worker tests in networkless,
nonroot OCI are separately mandatory and cannot be replaced by source
assertions.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_G=(_ROOT/"src/postmaster/core_v10_scheduled_smtp_guard.py").read_text()
_J=(_ROOT/"src/postmaster/core_v10_smtp_handoff_journal.py").read_text()
_V9=(_ROOT/"src/postmaster/scheduled_email_v98919.py").read_text()
_T=(_ROOT/"tests/test_v10_actual_original_scheduled_mail_journal_dispatch.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_REVIEW=(_ROOT/"scripts/v10_original_smtp_cross_wal_startup_review.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalScheduledTransportFenceAdmission(unittest.TestCase):
    def test_actual_original_v9_send_interception_uses_original_client_factory(self):
        for needle in (
            "class OriginalScheduledV10GuardedMailClientFactory",
            "class _OriginalScheduledV10Client",
            "def send_email(self,**kwargs:Any)",
            'key.startswith("scheduled-")',
            'original_job_id=key[len("scheduled-"):',
            'self._provider.send_email(',
        ):
            self.assertIn(needle,_G)
        self.assertIn('idempotency_key="scheduled-" + job_id',_V9)
        self.assertIn("def process_once(self)",_V9)

    def test_full_wal_commit_must_precede_injected_original_transport(self):
        for needle in (
            "self._journal.assert_prepared_original(",
            "self._journal.arm_before_any_transport(",
            "self._provider.send_email(",
            "self._journal.confirm_server_accepted(",
            "self._journal.audit_all(",
        ):
            self.assertIn(needle,_G)
        self.assertLess(_G.index("self._journal.arm_before_any_transport("),
                        _G.index("self._provider.send_email("))
        self.assertLess(_G.index("self._provider.send_email("),
                        _G.index("self._journal.confirm_server_accepted("))
        self.assertIn("db.execute(\"COMMIT\")",_J)
        self.assertIn("return SMTPHandoffTicketV10(op,nonce)",_J)

    def test_readonly_exact_original_v9_pinned_job_snapshot(self):
        for needle in (
            "?mode=ro&immutable=1",
            "PRAGMA query_only=ON",
            "PRAGMA trusted_schema=OFF",
            "PRAGMA integrity_check",
            "source physical pin changed",
            "scheduler_snapshot.is_symlink()",
            '("-wal","-shm","-journal")',
            '"scheduled_email_send","scheduled","automatic","once"',
            'payload.get("authorization")!="explicit_schedule"',
        ):
            self.assertIn(needle,_G)

    def test_source_pinned_message_and_composer_cannot_be_substituted(self):
        for needle in (
            "original_message_sha256",
            "original_composer_idempotency_key",
            "original_manifest_sha256",
            "original_replay_sha256",
            "original_approved_payload_sha256",
            "original_generation_sha256",
            "_hash_message(kwargs),grant.original_message_sha256",
            "grant.original_sender_address.casefold()",
        ):
            self.assertIn(needle,_G)

    def test_reverify_owner_and_recipient_suppression_before_each_send(self):
        for needle in (
            "self._provider.suppressed_recipients(recipients)",
            "owner_allowed=self._owner(grant)",
            "owner_allowed is not True",
            "explicit_owner_send_authorized=True",
            "original SMTP owner permission missing or revoked",
        ):
            self.assertIn(needle,_G)

    def test_no_unknown_operation_no_stale_generation_no_reentrant_retry(self):
        for needle in (
            "grant is None",
            "original SMTP operation not admitted",
            "self._generation,grant.original_generation_sha256",
            "original SMTP operation is already uncertain",
            "original SMTP sender, source generation or exact body changed",
        ):
            self.assertIn(needle,_G)

    def test_unknown_smtp_server_outcome_never_marks_confirmed(self):
        for needle in (
            "outcome.get(\"sent\") is not True",
            "outcome.get(\"ok\") is not True",
            "SMTP provider did not definitively confirm acceptance",
            "SMTP provider outcome uncertain; handoff permanently held",
            "SMTP accepted but durable final receipt not proven; do not retry",
        ):
            self.assertIn(needle,_G)

    def test_dev_only_adapter_does_not_start_v9_service(self):
        for needle in (
            'os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"',
            "explicit_development_opt_in is not True",
            "MappingProxyType(frozen)",
            "len(original_grants)>10000",
            "def __call__(self,account_id:str)",
        ):
            self.assertIn(needle,_G)
        for prohibited in (
            ".start()",
            "smtplib.SMTP(", "imaplib.IMAP4(", "docker push ", "docker build ",
        ):
            self.assertNotIn(prohibited,_G)

    def test_actual_v9_scheduler_is_not_patched_or_used_as_fake_runner(self):
        for needle in (
            "ScheduledEmailService(self.scheduler,self.factory)",
            "self.worker.process_once()",
            "grant_from_source_pinned_original_job(",
            "DurableSMTPHandoffJournalV10(",
            "FullyPinnedOriginalNineServiceMailPreflightTests",
        ):
            self.assertIn(needle,_T)
        self.assertEqual(_T.count("    def test_"),26)

    def test_actual_source_pinned_frozen_backup_bytes_unchanged(self):
        for needle in (
            "self.old_report=old.verify()",
            "expected_original_scheduler_sha256=self.frozen_sha",
            "self.frozen_sha,hashlib.sha256(self.frozen.read_bytes()).hexdigest()",
            "isolated-actual-v9-scheduler.db",
        ):
            self.assertIn(needle,_T)

    def test_actual_v9_old_autonomous_mail_regressions_tested_unchanged(self):
        for name in (
            "test_due_sends_once_without_second_approval",
            "test_crash_after_claim_does_not_replay",
            "test_smtp_exception_is_terminal_without_retries",
            "test_worker_race_claim_is_atomic",
        ):
            self.assertIn(name,_BOOT)
        self.assertIn("run.testsRun==30",_BOOT)
        self.assertIn("not run.skipped",_BOOT)

    def test_original_cross_wal_startup_review_never_automatically_replays(self):
        for needle in (
            "review_original_scheduled_mail_cross_wal_by_host(",
            "grant_from_source_pinned_original_job(",
            "journal.audit_all(",
            "journal.lookup_original(",
            'if mail_state=="in_doubt" or mail_state=="operator_review":',
            '"quarantined"',
            "original_approved_payload_sha256",
            "expected_original_generation_sha256",
            "independent_review_hmac_key",
            "automatic_replay_allowed:bool=False",
        ):
            self.assertIn(needle,_REVIEW)
        for prohibited in (
            ".send_email(", ".process_once(", ".start(", "smtplib.SMTP(",
            "imaplib.IMAP4(", "subprocess.run(", "docker ",
        ):
            self.assertNotIn(prohibited,_REVIEW)
        self.assertIn(
            "scripts/v10_original_smtp_cross_wal_startup_review.py",_CI,
        )
        self.assertIn(
            "self.assertEqual(result.ambiguous_manual_quarantine,1)",_T,
        )
        self.assertIn(
            'self.assertEqual(result.acknowledged_read_only,1)',_T,
        )

    def test_offline_nonroot_oci_proves_original_dispatch_and_zero_real_mail(self):
        for needle in (
            "test_v10_actual_original_scheduled_mail_journal_dispatch.py",
            "test_v10_ci_scheduled_smtp_runtime_gate.py",
            "src/postmaster/core_v10_scheduled_smtp_guard.py",
            "--ci-original-scheduled-smtp-worker",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "original_real_scheduler_and_smtp_adapter_test_cases",
            "original_real_scheduler_and_smtp_adapter_skips",
            "real_mail_smtp_imap_network_calls",
        ):
            self.assertIn(needle,_CI)
        self.assertIn('["--ci-original-scheduled-smtp-worker"]',_BOOT)
        self.assertIn('"production_ready":False',_BOOT)
        self.assertIn('"live_cutover_authorized":False',_BOOT)


if __name__=="__main__":
    unittest.main()

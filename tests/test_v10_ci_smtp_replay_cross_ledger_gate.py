"""Static admission for original v9 scheduled SMTP × reliability cross-ledger.

The independent real OCI test must still execute the actual 26 original
synthetic migration cases. Source static checks cannot prove the gate.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_REPLAY=(_ROOT/"scripts/v10_original_smtp_replay_fence.py").read_text()
_STRICT=(_ROOT/"scripts/v10_strict_nine_service_preflight.py").read_text()
_UNIFIED=(_ROOT/"scripts/v10_install_preflight.py").read_text()
_ACTUAL=(_ROOT/"src/postmaster/scheduled_email_v98919.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_TEST=(_ROOT/"tests/test_v10_original_smtp_replay_fence.py").read_text()
_INTEGRATION=(_ROOT/"tests/test_v10_manifest_pinned_nine_service_preflight.py").read_text()


class OriginalScheduledSMTPReplayAdmission(unittest.TestCase):
    def test_exact_v9_client_smtp_idempotency_is_used_not_composer_key_only(self):
        self.assertIn('idempotency_key="scheduled-" + job_id',_ACTUAL)
        self.assertIn('runtime_key="scheduled-"+job',_REPLAY)
        self.assertIn('or key in attempts',_REPLAY)
        self.assertIn('or job in attempts',_REPLAY)

    def test_original_sending_or_claimed_mail_can_never_be_promoted(self):
        for needle in (
            'if status=="sending":',
            'job in claims',
            "\'email_send_claimed\'",
            '_deny("original queued SMTP already claimed or attempted")',
        ):
            self.assertIn(needle,_REPLAY)

    def test_original_suppressed_to_cc_bcc_all_fail_closed(self):
        for needle in (
            'for field in ("to","cc","bcc")',
            'recipient.casefold()',
            'recipients & active',
            'original queued email now contains suppressed recipient',
        ):
            self.assertIn(needle,_REPLAY)

    def test_read_only_snapshot_no_sidecars_bounded_and_integrity_checked(self):
        for needle in (
            '_db_readonly(path)',
            'path.is_symlink()',
            '("-wal","-shm","-journal")',
            'PRAGMA integrity_check',
            'PRAGMA foreign_key_check',
            'MAX_ROWS=150_000',
            'MAX_BYTES=512*1024*1024',
            'total>max_rows',
            'len(payload_raw)>1024*1024',
        ):
            self.assertIn(needle,_REPLAY)

    def test_strict_original_v3_requires_both_scheduler_and_delivery_ledger(self):
        for needle in (
            '_resolve(',
            'key="SCHEDULER_DB_PATH"',
            'key="EMAIL_ANALYTICS_DB_PATH"',
            'audit_original_smtp_replay_fence_v10(',
            'scheduler=original_scheduler,reliability=original',
            'scheduler=staged_scheduler,reliability=staged',
            'original_replay!=staged_replay',
            'bytes.fromhex(original_replay.replay_fence_evidence_sha256)',
        ):
            self.assertIn(needle,_STRICT)

    def test_preflight_upgrader_never_claims_smtp_replay_pass_for_weaker_stage(self):
        for needle in (
            'strict_original_smtp_replay_fence_source_pinned',
            'original_pending_smtp_replay_safe_jobs',
            'requires_strict_smtp_replay_reconciliation_or_legacy_adapter',
            'not bool(strict_nine_service or strict_original_db_secret_inventory)',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_UNIFIED)

    def test_original_reliability_fixture_integration_checks_actual_source_parity(self):
        for needle in (
            'self.reliability.record_attempt(',
            'idempotency_key="scheduled-"+job',
            'self.reliability.suppress(',
            'self.repin("scheduled-already-sent-replay-source")',
            'self.repin("scheduled-in-flight-replay-source")',
            'self.repin("scheduled-recipient-unsubscribed-source")',
            'with self.assertRaises(V10StrictNineServiceDenied):',
        ):
            self.assertIn(needle,_INTEGRATION)

    def test_new_independent_synthetic_sqlite_cases_cover_positive_and_negative(self):
        self.assertEqual(_TEST.count("    def test_"),20)
        for word in (
            "test_original_smtp_sent_attempt_blocks_apparent_pending_job",
            "test_original_smtp_submitted_attempt_blocks_even_without_sent_receipt",
            "test_original_late_unsubscribe_blocks_hidden_bcc_recipient",
            "test_original_late_unsubscribe_blocks_cc_case_insensitively",
            "test_inactive_original_unsubscribe_remains_historical_and_safe",
            "test_no_scheduled_jobs_preserves_unrelated_original_campaign_history",
            "test_staged_sqlite_sidecar_wal_and_symlink_are_refused",
        ):
            self.assertIn(word,_TEST)

    def test_single_nonroot_oci_probe_runs_all_26_cases_without_skip_or_secrets(self):
        for needle in (
            '["--ci-original-smtp-replay"]',
            'os.geteuid()==65532',
            'result.wasSuccessful() and result.testsRun==26',
            'not result.skipped',
            'test_v10_original_smtp_replay_fence.OriginalV9DualSMTPReplayFenceTests',
            'FullyPinnedOriginalNineServiceMailPreflightTests',
            'original_live_smtp_imap_calls',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_BOOT)

    def test_github_actions_nonroot_offline_mcp_rust_rollback_gates_still_run(self):
        for needle in (
            "test_v10_ci_smtp_replay_cross_ledger_gate.py",
            "test_v10_original_smtp_replay_fence.py",
            "scripts/v10_original_smtp_replay_fence.py",
            "--ci-original-smtp-replay",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            'row["original_v9_replay_cross_ledger_test_cases"]==26',
            '--ci-real-tls-mcp-signed-wasmtime',
            '--ci-watchdog-real-https',
            'PERSIST actual original synthetic v9 encrypted accounts',
        ):
            self.assertIn(needle,_CI)
        # Documents and source comments MUST describe original SMTP,
        # without those references being misdiagnosed as executable sends.
        # Check actual code lines, not narrative references to old APIs.
        for dangerous in ("docker push ","smtplib.SMTP(", "imaplib.IMAP4("):
            self.assertNotIn(dangerous,_REPLAY)
        for line in _REPLAY.splitlines():
            if line.lstrip().startswith("#"):
                continue
            self.assertNotIn("client.send_email(",line)
            self.assertNotIn("ScheduledEmailService(",line)


if __name__=="__main__":
    unittest.main()

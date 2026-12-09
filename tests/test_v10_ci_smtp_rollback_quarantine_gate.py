"""Admission gates for v10→v9 original SMTP rollback quarantine.

These are extra structural tests; 10 dynamic original-v9 source-pinned
recovery cases and five actually restarted OCI subprocesses remain mandatory.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_MOD=(_ROOT/"src/postmaster/core_v10_smtp_rollback_mail_fence.py").read_text()
_J=(_ROOT/"src/postmaster/core_v10_smtp_handoff_journal.py").read_text()
_TEST=(_ROOT/"tests/test_v10_core_smtp_rollback_mail_fence.py").read_text()
_PROBE=(_ROOT/"ci/v10_container_durable_smtp_handoff_probe.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()


class OriginalRollbackNeverResendAdmission(unittest.TestCase):
    def test_real_original_v3_and_journal_source_pin_must_both_match(self):
        for needle in (
            "independently_pinned_original_v3_manifest_sha256",
            "expected_original_scheduler_sha256",
            "independently_verified_original_replay_sha256",
            "journal.audit_all(",
            "original_v10",
            "hmac.compare_digest(",
            "scheduled_replay_evidence_sha256",
        ):
            self.assertIn(needle,_MOD)

    def test_read_only_original_v9_snapshot_never_mutated_or_replayed(self):
        for needle in (
            "?mode=ro&immutable=1",
            "PRAGMA query_only=ON",
            "PRAGMA integrity_check",
            "PRAGMA foreign_key_check",
            '("-wal","-shm","-journal")',
            "path.is_symlink()",
            "hashlib.sha256(original_scheduler.read_bytes())",
        ):
            self.assertIn(needle,_MOD)
        for unsafe in ("smtplib.SMTP(", "imaplib.IMAP4(", ".send_email(", "process_once(", "os.chown("):
            self.assertNotIn(unsafe,_MOD)

    def test_each_original_v9_scheduled_job_is_cross_joined_with_v10_wal(self):
        for needle in (
            "journal.lookup_original(original_job_id=job_id)",
            'if status=="scheduled":',
            'elif status=="sending":',
            'found.state=="in_doubt"',
            'found.state=="accepted"',
            'found.state=="operator_review"',
            'orphans=original_v10["operation_count"]-joined',
            "pending_original_mail_unjournaled",
        ):
            self.assertIn(needle,_MOD)
        self.assertIn("def lookup_original(",_J)
        self.assertIn("return self._receipt(db,op) if row is not None else None",_J)

    def test_no_original_scheduler_restart_permission_even_when_source_green(self):
        for needle in (
            "v9_autonomous_scheduler_restart_authorized:bool=False",
            "v10_automatic_smtp_retry_authorized:bool=False",
            "restore_of_original_v9_code_and_files_authorized:bool=False",
            "production_ready:bool=False",
            "live_cutover_authorized:bool=False",
        ):
            self.assertIn(needle,_MOD)

    def test_real_original_nine_service_rollback_tests_include_accepted_in_doubt_and_orphans(self):
        self.assertEqual(_TEST.count("    def test_"),10)
        for needle in (
            "FullyPinnedOriginalNineServiceMailPreflightTests",
            "test_actual_committed_v10_smtp_handoff_during_v9_rollback_is_quarantined",
            "test_actual_remote_smtp_accepted_v10_must_not_replay_old_scheduled_v9",
            "test_irreversible_original_operator_review_survives_rollback_restart",
            "test_original_unjournaled_v9_pending_operation_never_auto_starts",
            "test_new_v10_mail_absent_from_original_v9_backup_is_not_lost_on_rollback",
            "test_wrong_independently_pinned_v3_original_source_is_denied",
        ):
            self.assertIn(needle,_TEST)

    def test_five_separate_oci_crash_reopen_review_final_also_run_real_v9_rollback_fence(self):
        for needle in (
            "audit_v10_legacy_mail_rollback_quarantine(",
            "original_scheduler=_SOURCE_DIR/",
            "receipt.v9_autonomous_scheduler_restart_authorized",
            "original_v9_rollback_mail_jobs_quarantined",
            "v9_autonomous_scheduler_restart_authorized",
            "**_rollback(record,journal)",
            '"journal_original_in_doubt"',
        ):
            self.assertIn(needle,_PROBE)
        for needle in (
            "test_v10_ci_smtp_rollback_quarantine_gate.py",
            "test_v10_core_smtp_rollback_mail_fence.py",
            "core_v10_smtp_rollback_mail_fence.py",
            'run.testsRun==38',
            '--ci-durable-smtp-tests',
            "original_v9_rollback_mail_jobs_quarantined",
            "network=none --read-only --cap-drop=ALL",
        ):
            self.assertIn(needle,_CI+_BOOT)


if __name__=="__main__":
    unittest.main()

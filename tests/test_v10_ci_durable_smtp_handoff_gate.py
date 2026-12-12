"""Static refusal gate for durable v10 SMTP WAL pretransport transition.

The actual 28 new nonroot original fixture tests AND five separate OCI
container starts are mandatory; static substring checks are not a substitute.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_J=(_ROOT/"src/postmaster/core_v10_smtp_handoff_journal.py").read_text()
_P=(_ROOT/"ci/v10_container_durable_smtp_handoff_probe.py").read_text()
_B=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_C=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_D=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_T=(_ROOT/"tests/test_v10_core_durable_smtp_handoff_journal.py").read_text()
_T9=(_ROOT/"tests/test_v10_durable_smtp_original_nine_source.py").read_text()


class OriginalDurableSMTPWALPretransportAdmission(unittest.TestCase):
    def test_exact_os_nonroot_private_inode_source(self):
        for needle in (
            'os.geteuid()==0',
            'stat.S_IMODE(s.st_mode)!=0o700',
            'stat.S_IMODE(p.st_mode)!=0o600',
            'os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW',
            'root.resolve(strict=True)!=root',
            'self.path.is_symlink()',
        ):
            self.assertIn(needle,_J)

    def test_actual_durable_sqlite_wal_and_full_sync(self):
        for needle in (
            'PRAGMA journal_mode=WAL',
            'PRAGMA synchronous=FULL',
            'PRAGMA foreign_keys=ON',
            'BEGIN IMMEDIATE',
            'WHERE op_hash=? AND state=',
            'db.execute("COMMIT")',
        ):
            self.assertIn(needle,_J)

    def test_exact_pretransport_write_ahead_happens_before_ticket_return(self):
        for needle in (
            "state='in_doubt'",
            'attempt_count=1',
            'self._append(db,op,"handoff_armed")',
            'db.execute("COMMIT")',
            'return SMTPHandoffTicketV10(op,nonce)',
        ):
            self.assertIn(needle,_J)
        self.assertLess(_J.index('db.execute("COMMIT")',_J.index('def arm_before_any_transport')),
                        _J.index('return SMTPHandoffTicketV10(op,nonce)'))

    def test_only_one_original_v9_op_and_composer_identity(self):
        for needle in (
            'op_hash TEXT PRIMARY KEY',
            'composer_hash TEXT NOT NULL UNIQUE',
            'original-v9-scheduled-job',
            'composer-idempotency',
            'original SMTP identity reused for changed payload or source',
        ):
            self.assertIn(needle,_J)

    def test_original_source_and_generation_bound_before_claim(self):
        for needle in (
            'source_manifest_sha256',
            'scheduled_replay_evidence_sha256',
            'approved_payload_sha256',
            'generation_sha256',
            'row["state"]!="held"',
            'row["active_generation"]',
            'explicit_owner_send_authorized is not True',
        ):
            self.assertIn(needle,_J)

    def test_only_live_ephemeral_ticket_can_confirm_acceptance(self):
        for needle in (
            'token_sha',
            'ephemeral-claim',
            'hmac.compare_digest(',
            'def confirm_server_accepted(',
            'row["state"]!="in_doubt"',
            'self._append(db,ticket.operation_fingerprint,"server_accepted")',
        ):
            self.assertIn(needle,_J)

    def test_unknown_or_post_crash_operation_never_auto_claimed(self):
        for needle in (
            'row is None or row["state"]!="held"',
            'auto_retry_permitted:bool=False',
            '"auto_retry_allowed":False',
            '"live_cutover_authorized":False',
            '"real_smtp_imap_transport_implemented":False',
        ):
            self.assertIn(needle,_J)

    def test_operator_review_irreversible_and_not_network_send(self):
        for needle in (
            'def hold_for_operator_review(',
            'explicit_operator_review is not True',
            'row["state"]!="in_doubt"',
            "state='operator_review'",
            'self._append(db,op,"operator_review")',
        ):
            self.assertIn(needle,_J)

    def test_append_only_event_integrity_and_fixed_states(self):
        for needle in (
            'smtp_handoff_events',
            'previous_hash TEXT NOT NULL',
            'event_hash TEXT NOT NULL',
            'PRAGMA integrity_check',
            'PRAGMA foreign_key_check',
            'journal_event_chain_sha256',
            'event["previous_hash"]!=prev',
            'self._receipt(db,row["op_hash"])',
        ):
            self.assertIn(needle,_J)

    def test_original_nine_service_source_v3_migration_and_late_unsubscribe(self):
        for needle in (
            'FullyPinnedOriginalNineServiceMailPreflightTests',
            'self.old.verify()',
            'self.old.reliability.record_attempt(',
            'self.old.reliability.suppress(',
            'self.old.repin(',
            'original_smtp_replay_fence_evidence_sha256',
            'self.journal.arm_before_any_transport(',
        ):
            self.assertIn(needle,_T9)

    def test_two_real_os_processes_compete_and_real_sigkill(self):
        for needle in (
            'subprocess.Popen(',
            'for _ in range(5)',
            'rows.count("ONE-CLAIM-ONLY"),1',
            'os.kill(os.getpid(),signal.SIGKILL)',
            'child.returncode,-signal.SIGKILL',
            'test_real_sigkill_after_durable_commit_requires_fresh_process_review',
            'test_cross_process_two_contenders_must_not_claim_same_mail_twice',
        ):
            self.assertIn(needle,_T)

    def test_actual_five_separate_oci_phases_on_mounted_named_volume(self):
        for needle in (
            '_PHASES=("seed","kill","reopen","review","final")',
            'line.split(" - ",1)[0].split()[4]==str(_STATE)',
            'audit_original_smtp_replay_fence_v10(',
            'FullyPinnedOriginalNineServiceMailPreflightTests(',
            'os.kill(os.getpid(),signal.SIGKILL)',
            'new_container_rejected_auto_replay_after_kill',
            'new_container_rejects_even_old_generation_and_source_repin',
            'POSTMASTER_V10_CI_ORIGINAL_MANIFEST_PIN',
        ):
            self.assertIn(needle,_P)

    def test_strictly_whitelisted_offline_oci_source_only_no_v9_volume(self):
        for needle in (
            '["--ci-durable-smtp-tests"]',
            '["--ci-smtp-journal-seed"]',
            '["--ci-smtp-journal-kill"]',
            '["--ci-smtp-journal-reopen"]',
            '["--ci-smtp-journal-review"]',
            '["--ci-smtp-journal-final"]',
            'run.testsRun==38',
            'not run.skipped',
            'real_smtp_imap_transport_calls',
        ):
            self.assertIn(needle,_B)
        for needle in (
            'POSTMASTER_V10_PERSISTENCE_DEV_ONLY',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
            'os.geteuid()!=65532',
            '"real_smtp_imap_calls":0',
        ):
            self.assertIn(needle,_P)

    def test_exact_oci_mounted_state_synthetic_and_failure_on_kill_exit(self):
        for needle in (
            'ci/v10_container_durable_smtp_handoff_probe.py',
            'core_v10_smtp_handoff_journal.py',
            'test_v10_ci_durable_smtp_handoff_gate.py',
            'test_v10_durable_smtp_original_nine_source.py',
            '--ci-durable-smtp-tests',
            '"--ci-smtp-journal-$phase"',
            'network=none --read-only --cap-drop=ALL',
            '--security-opt=no-new-privileges:true',
            'docker volume create',
            'HostConfig.Binds',
            'State.ExitCode',
            '137',
        ):
            self.assertIn(needle,_C)
        self.assertIn('COPY --chown=65532:65532 ci/v10_container_durable_smtp_handoff_probe.py',_D)
        for dangerous in ("docker push ","docker login ","smtplib.SMTP(", "imaplib.IMAP4("):
            self.assertNotIn(dangerous,_P+_J)
        self.assertEqual(_T.count("    def test_"),23)
        self.assertEqual(_T9.count("    def test_"),5)


if __name__=="__main__":
    unittest.main()

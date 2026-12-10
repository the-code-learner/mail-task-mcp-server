"""Source contract: original v9 HMAC hold -> existing Core SMTP FULL-WAL.

Separate stdlib-only fast checks ensure no invented alternative Core sender,
real original nine-service fixture, owner JWT and kernel crash proofs.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalMailRealCoreWALAdoptionSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_exact_original_no_send_source_v3_and_existing_core_wal_reused(self):
        src=self.read("scripts/v10_original_scheduled_mail_core_wal_adoption.py")
        for marker in (
            "verify_original_scheduled_mail_holds(",
            "audit_original_smtp_replay_fence_v10(",
            "grant_from_source_pinned_original_job(",
            "DurableSMTPHandoffJournalV10(",
            "journal.prepare(",
            "journal.assert_prepared_original(",
            "journal.audit_all(",
        ):
            self.assertIn(marker,src)

    def test_original_runtime_and_composer_exact_identity_payload_and_generation(self):
        src=self.read("scripts/v10_original_scheduled_mail_core_wal_adoption.py")
        original=self.read("src/postmaster/scheduled_email_v98919.py")
        self.assertIn('idempotency_key="scheduled-" + job_id',original)
        for marker in (
            "original_job_id=grant.original_job_id",
            "composer_idempotency_key=grant.original_composer_idempotency_key",
            "scheduled_replay_evidence_sha256=grant.original_replay_sha256",
            "approved_payload_sha256=grant.original_approved_payload_sha256",
            "generation_sha256=grant.original_generation_sha256",
        ):
            self.assertIn(marker,src)

    def test_hard_no_smtp_no_owner_grant_no_auto_resume_and_no_bare_user_payload(self):
        src=self.read("scripts/v10_original_scheduled_mail_core_wal_adoption.py")
        for marker in (
            '"explicit_owner_consent_granted":False',
            '"automatic_delivery_allowed":False',
            '"worker_or_smtp_transport_launched":False',
            '"live_cutover_authorized":False',
            '"production_ready":False',
        ):
            self.assertIn(marker,src)
        for forbidden in ("send_email(", "process_once(", "arm_before_any_transport(",
                          "approve_from_signed_access(", "SMTP_HOST=", "shutil.rmtree("):
            self.assertNotIn(forbidden,src)

    def test_true_original_core_first_party_sqlite_full_sync_handoff_is_held(self):
        src=self.read("scripts/v10_original_scheduled_mail_core_wal_adoption.py")
        core=self.read("src/postmaster/core_v10_smtp_handoff_journal.py")
        for marker in (
            "PRAGMA synchronous=FULL",
            "BEGIN IMMEDIATE",
            "journal_mode=WAL",
        ):
            self.assertIn(marker,core)
        self.assertIn('result.state!="held" or result.attempt_count!=0',src)
        self.assertIn('status["held"]!=len(grants)',src)
        self.assertIn('status["event_count"]!=len(grants)',src)
        self.assertIn('status["in_doubt"] or status["accepted"]',src)

    def test_one_use_fsync_hmac_private_receipt_requires_complete_source_reaudit(self):
        src=self.read("scripts/v10_original_scheduled_mail_core_wal_adoption.py")
        for marker in (
            'root.mkdir(mode=0o700)',
            'store.mkdir(mode=0o700)',
            'os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW',
            'os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC',
            'os.fsync(stream.fileno())',
            'os.fsync(fd)',
            'hmac.new(',
            'if witness.get(key)!=value:',
            'if {p.name for p in root.iterdir()}!={_JOURNAL,_COMMITTED}:',
        ):
            self.assertIn(marker,src)

    def test_one_signed_original_owner_browser_without_any_smtp_transport(self):
        test=self.read("tests/test_v10_actual_original_mail_core_wal_adoption.py")
        for marker in (
            "FullyPinnedOriginalNineServiceMailPreflightTests",
            "RealOriginalV9ScheduledMailNoSendMigrationTests",
            "CoreASGIBridgeTests",
            "AuthenticatedOriginalMailOwnerConsentV10(",
            "SourcePinnedOriginalScheduledMailInventoryV10(",
            "CoreV10SignedBrowserASGI(",
            '"/owner/v10/mail"',
            '"Cf-Access-Jwt-Assertion":"not-signed"',
            '"not-approved"',
        ):
            if marker=="FullyPinnedOriginalNineServiceMailPreflightTests":
                self.assertIn(marker,self.read(
                    "tests/test_v10_actual_original_scheduled_mail_no_send_adapter.py",
                ))
            else:
                self.assertIn(marker,test)

    def test_real_two_process_race_and_sigkill_one_use_no_rollback_overwrite(self):
        test=self.read("tests/test_v10_actual_original_mail_core_wal_adoption.py")
        for marker in (
            "a=subprocess.Popen(params",
            "b=subprocess.Popen(params",
            '["CLAIMED","DENIED"]',
            "os.kill(os.getpid(),signal.SIGKILL)",
            'self.assertEqual(process.wait(timeout=25),-signal.SIGKILL)',
            "self.assert_sources_unmodified()",
        ):
            self.assertIn(marker,test)

    def test_fifteen_genuine_original_oci_tests_require_zero_skips(self):
        test=self.read("tests/test_v10_actual_original_mail_core_wal_adoption.py")
        boot=self.read("ci/v10_container_boot_probe.py")
        self.assertEqual(test.count("    def test_"),15)
        self.assertIn('["--ci-original-mail-core-wal-adoption"]',boot)
        self.assertIn("RealOriginalV9HeldMailCoreWALAdoptionTests",boot)
        self.assertIn("run.testsRun==15",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)

    def test_mandatory_original_signed_oci_nonroot_networkless_no_mount_or_port(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('docker load --input "$ARCHIVE"',ci)
        start=ci.index("      - name: REAL original v9 mail HMAC holds adoption to native Core SMTP WAL")
        end=ci.index("      - name:",start+12)
        segment=ci[start:end]
        for marker in (
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs /tmp:rw,nosuid,nodev",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Privileged",
            "HostConfig.Binds",
            "json .Mounts",
            "HostConfig.PortBindings",
            "original_mail_core_wal_adoption_cases",
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

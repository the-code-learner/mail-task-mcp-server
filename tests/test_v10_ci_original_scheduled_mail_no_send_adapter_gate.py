"""Original source-bound v9 ScheduledEmail no-send hold ledger source contract.

All fast gates run with the host's stdlib; 20 mandatory original real
nonroot OCI tests build v9 V3 DATA+CODE backups and original dual-ledger
SQLite, then create/reopen HMAC sealed v10 SQLite. No SMTP is sent.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalScheduledMailNoSendAdapterSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_exact_frozen_original_data_code_and_smtp_cross_ledger_required(self):
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        for marker in (
            "verify_upgrade_stage(",
            "_validate_backup(backup,digest)",
            "audit_original_smtp_replay_fence_v10(",
            "audit_legacy_scheduled_mail_handoff(",
            "_readonly_original(sched,512*1024*1024)",
            '("data",sr) not in records',
            '("data",rr) not in records',
        ):
            self.assertIn(marker,src)

    def test_original_real_v9_runtime_smtp_idempotency_not_payload_key_is_fenced(self):
        old=self.read("src/postmaster/scheduled_email_v98919.py")
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        self.assertIn('idempotency_key="scheduled-" + job_id',old)
        self.assertIn('"scheduled-"+job',src)
        self.assertIn('"v9-composer-key",composer',src)
        self.assertIn('"v9-original-smtp-runtime-key"',src)
        self.assertIn('"v9-original-job",job',src)

    def test_all_v9_scheduled_mail_states_accounted_without_any_queueable_v10_state(self):
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        for marker in (
            '"scheduled": "future_or_due_owner_review_hold"',
            '"paused": "paused_owner_review_hold"',
            '"waiting_approval": "approval_missing_hold"',
            '"completed": "historical_closed"',
            '"failed": "historical_closed"',
            '"cancelled": "historical_closed"',
            'frozenset({"sending"})',
            '"automatic_delivery_allowed":False',
        ):
            self.assertIn(marker,src)
        self.assertNotIn("send_email(",src)
        self.assertNotIn("process_once(",src)

    def test_all_opaque_hmac_payload_and_job_id_no_plaintext_original_mail_export(self):
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        for marker in (
            'hmac.new(key,blob,hashlib.sha256)',
            '"opaque-original-payload",payload',
            'row_mac=_mac(key,"source-row"',
            'source_fingerprint=_mac(',
            'payload_hmac TEXT NOT NULL',
            'row_hmac TEXT NOT NULL',
        ):
            self.assertIn(marker,src)
        self.assertNotIn("payload_json TEXT NOT NULL",src)
        self.assertNotIn("recipient TEXT NOT NULL",src)
        self.assertNotIn("account_id TEXT NOT NULL",src)

    def test_one_use_atomic_original_isolated_sqlite_full_wal_and_fsync(self):
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        for marker in (
            'root.mkdir(mode=0o700)',
            'os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW',
            'PRAGMA journal_mode=WAL',
            'PRAGMA synchronous=FULL',
            'db.execute("BEGIN IMMEDIATE")',
            'db.execute("COMMIT")',
            'db.execute("PRAGMA wal_checkpoint(TRUNCATE)")',
            'frozen_review_utc TEXT NOT NULL',
            '_sync(root)',
        ):
            self.assertIn(marker,src)

    def test_readback_recomputes_source_replay_fence_and_all_signed_rows(self):
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        segment=src.split("def verify_original_scheduled_mail_holds(",1)[1]
        self.assertIn("rows,counts,source_hash=_source(",segment)
        self.assertIn("if actual!=expected:",segment)
        self.assertIn("if meta!=[(",segment)
        self.assertIn('db.execute("PRAGMA integrity_check")',segment)
        self.assertIn("if any(f.name not in {_DB} for f in root.iterdir()):",segment)

    def test_ci_only_no_v9_volume_external_secrets_or_network(self):
        src=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        for marker in (
            'stage.parent.parent!=Path("/tmp")',
            '"postmaster-v10-mail-adapter-ci-"',
            'os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"',
            'os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"',
            'socket.if_nameindex()}!={"lo"}',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
            '"SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL"',
        ):
            self.assertIn(marker,src)

    def test_twenty_three_original_real_cases_require_full_nine_service_and_crash(self):
        test=self.read("tests/test_v10_actual_original_scheduled_mail_no_send_adapter.py")
        self.assertEqual(test.count("    def test_"),23)
        for marker in (
            "OriginalV9DualSMTPReplayFenceTests",
            "FullyPinnedOriginalNineServiceMailPreflightTests",
            "audit_strict_original_db_secret_inventory_v10(",
            "test_all_real_original_nine_services_eight_sqlite_and_keys_migrate_mail_hold",
            "test_all_real_original_nine_service_late_unsubscribe_denies_migration",
            'reliability_relative="analytics.db"',
            "create_offline_backup(",
            "stage_verified_upgrade(",
            "create_original_scheduled_mail_holds(",
            "verify_original_scheduled_mail_holds(",
            'self.base.attempt(state="submitted")',
            'test_frozen_original_review_time_remains_readable_after_due_date_rollover',
            'self.base.suppress(recipient="hidden@example.test",active=1)',
            "a=subprocess.Popen(params",
            "b=subprocess.Popen(params",
            "os.kill(os.getpid(),signal.SIGKILL)",
            '"CLAIMED","DENIED"',
        ):
            self.assertIn(marker,test)

    def test_reimported_original_ci_oci_zero_skip_and_no_operator_ports_mounts(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        boot=self.read("ci/v10_container_boot_probe.py")
        self.assertIn('["--ci-original-scheduled-mail-no-send-adapter"]',boot)
        self.assertIn("RealOriginalV9ScheduledMailNoSendMigrationTests",boot)
        self.assertIn("run.testsRun==23",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn('docker load --input "$ARCHIVE"',ci)
        start=ci.index("      - name: REAL original source-v9 scheduled SMTP no-send adapter")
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
            'original_scheduled_mail_no_send_adapter_cases',
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

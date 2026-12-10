"""Source contract: one complete v9→v10 offline migration, or safe fresh.

All 15 mandatory original OCI cases must use source-built V3 nine services,
private nonroot env, original no-send mail and first-party Core SMTP WAL.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class CompleteOriginalOfflineInstallWorkflowSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_reuses_full_existing_first_party_transaction_rollback_private_config_and_mail(self):
        src=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        for marker in (
            "begin_offline_transaction(",
            "verify_offline_transaction(",
            "audit_original_offline_candidate_configuration(",
            "audit_strict_original_db_secret_inventory_v10(",
            "create_original_scheduled_mail_holds(",
            "verify_original_scheduled_mail_holds(",
            "adopt_original_v9_mail_holds_into_core_wal(",
            "verify_original_v9_mail_core_wal_adoption(",
        ):
            self.assertIn(marker,src)

    def test_strict_original_nine_service_schema_and_unknown_plugin_secret_gate_mandatory(self):
        src=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        for marker in (
            '"strict_original_db_secret_inventory_source_pinned"',
            '"strict_nine_service_source_pinned"',
            '"strict_original_smtp_replay_fence_source_pinned"',
            '"unclassified_original_sqlite_databases"',
            '"unclassified_original_secret_containers"',
            'strict["original_sqlite_databases_classified"]<8',
        ):
            self.assertIn(marker,src)

    def test_complete_order_never_creates_smtp_journal_before_config_and_suppressions(self):
        src=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        section=src.split("def complete_original_v10_offline_install(",1)[1].split(
            "def verify_original_v10_complete_offline_install(",1
        )[0]
        self.assertLess(section.index("begin_offline_transaction("),
                        section.index("audit_original_offline_candidate_configuration("))
        self.assertLess(section.index("audit_original_offline_candidate_configuration("),
                        section.index("_verify_strict_original("))
        self.assertLess(section.index("_verify_strict_original("),
                        section.index("create_original_scheduled_mail_holds("))
        self.assertLess(section.index("create_original_scheduled_mail_holds("),
                        section.index("adopt_original_v9_mail_holds_into_core_wal("))
        self.assertLess(section.index("adopt_original_v9_mail_holds_into_core_wal("),
                        section.index("_write_once(completed,payload,admission_host_key)"))

    def test_mandatory_three_separate_host_secrets_and_no_original_plaintext_receipt(self):
        src=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        for marker in (
            "no_send_key==adoption_key",
            "admission_key in (no_send_key,adoption_key)",
            "private_application_config_hmac_sha256",
            "_private_env_digest(candidate_environment,workspace)",
            "hmac.new(",
            '"automatic_delivery_allowed":False',
            '"owner_explicitly_authorized_active_mail":False',
        ):
            self.assertIn(marker,src)
        self.assertFalse(any(line.lstrip().startswith("print(") for line in src.splitlines()))
        self.assertNotIn("send_email(",src)

    def test_explicit_fresh_origin_has_no_legacy_mail_or_rollback(self):
        src=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        for marker in (
            'elif mode=="fresh":',
            'if original_backup is not None or old_environment is not None:',
            '(stage/"v10-mail-adapter").exists()',
            '(stage/"v10-mail-core-wal-adoption").exists()',
            '(workspace/job_id/"rollback-v9").exists()',
            '"fresh_has_zero_phantom_v9_mail"',
        ):
            self.assertIn(marker,src)

    def test_one_use_fsync_owner_private_hmac_final_receipt_quarantine(self):
        src=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        for marker in (
            'root.mkdir(mode=0o700)',
            'os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW',
            'os.O_RDONLY|os.O_NOFOLLOW',
            'os.fsync(stream.fileno())',
            'os.fsync(fd)',
            'if saved!=expected:',
            '{p.name for p in root.iterdir()}!={_MARKER}',
        ):
            self.assertIn(marker,src)

    def test_nested_transaction_stage_allowed_only_when_exact_private_job_and_source(self):
        source=self.read("scripts/v10_original_scheduled_mail_no_send_adapter.py")
        for marker in (
            'stage.parent.parent!=Path("/tmp")',
            '"postmaster-v10-mail-adapter-ci-"',
            'stage.parent.parent.parent==Path("/tmp")',
            '"postmaster-v10-offline-ci-"',
            'stage.name=="candidate-v10"',
            're.fullmatch(r"[a-z][a-z0-9-]{0,39}",stage.parent.name)',
            "_validate_backup(backup,digest)",
            "verify_upgrade_stage(",
        ):
            self.assertIn(marker,source)

    def test_fifteen_real_source_backed_cases_include_two_process_race_and_kernel_kill(self):
        src=self.read("tests/test_v10_actual_original_complete_offline_install.py")
        self.assertEqual(src.count("    def test_"),15)
        for marker in (
            "RealOriginalV9ScheduledMailNoSendMigrationTests",
            "create_offline_backup(",
            "complete_original_v10_offline_install(",
            "verify_original_v10_complete_offline_install(",
            "test_true_fresh_install_from_one_entrypoint_cannot_inherit_phantom_v9",
            "test_unknown_original_plugin_sqlite_refused_before_mail_adoption",
            "a=subprocess.Popen(params",
            "b=subprocess.Popen(params",
            "os.kill(os.getpid(),signal.SIGKILL)",
            'self.assertEqual(proc.wait(timeout=55),-signal.SIGKILL)',
            "self.assert_original_untouched()",
        ):
            self.assertIn(marker,src)

    def test_zero_skips_in_reimported_original_oci_with_no_host_mounts_or_ports(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-original-complete-offline-install"]',boot)
        self.assertIn("RealOriginalCompleteOfflineInstallWorkflowTests",boot)
        self.assertIn("run.testsRun==15",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn('docker load --input "$ARCHIVE"',ci)
        start=ci.index("      - name: REAL original complete one-entrypoint offline first install")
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
            "real_original_complete_offline_install_cases",
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

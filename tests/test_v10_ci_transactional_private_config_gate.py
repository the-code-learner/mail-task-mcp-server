"""Source contract: original v9 DATA/CODE transaction + private config gate."""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalTransactionalPrivateConfigSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_existing_real_transaction_and_original_preflight_combined(self):
        src=self.read("scripts/v10_offline_transactional_candidate_acceptance.py")
        for marker in (
            "verify_offline_transaction",
            "from v10_install_preflight import preflight_upgrade,preflight_fresh",
            "preflight_fresh(",
            "preflight_upgrade(",
            "rollback_rehearsal=workspace/job_id/\"rollback-v9\"",
        ):
            self.assertIn(marker,src)

    def test_original_external_password_values_never_materialize_in_receipt(self):
        src=self.read("scripts/v10_offline_transactional_candidate_acceptance.py")
        for marker in (
            "original_external_passwords_and_settings_preserved",
            '"source_backed_sqlite_and_crypto_preflight_verified":True',
            '"source_backed_scheduled_mail_handoff_audited":mode=="upgrade"',
            '"live_cutover_authorized":False',
            '"production_ready":False',
            "except Exception:",
            "_deny()",
        ):
            self.assertIn(marker,src)
        self.assertNotIn("print(",src)

    def test_original_transaction_and_external_files_rechecked_after_preflight(self):
        src=self.read("scripts/v10_offline_transactional_candidate_acceptance.py")
        self.assertEqual(src.count("verify_offline_transaction("),2)
        self.assertEqual(src.count("_private_env_digest(candidate_environment,workspace)"),2)
        self.assertIn("_private_env_digest(old_environment,workspace)!=old_hash",src)
        self.assertIn("after!=before",src.replace(" ", ""))

    def test_only_owned_mode_0600_private_original_env_files_under_tmp(self):
        src=self.read("scripts/v10_offline_transactional_candidate_acceptance.py")
        for marker in (
            'path.parent.parent!=Path("/tmp")',
            "path.parent.is_symlink()",
            "os.O_RDONLY|os.O_NOFOLLOW",
            "stat.S_IMODE(meta.st_mode)!=0o700",
            "stat.S_IMODE(st.st_mode)!=0o600",
            "st.st_nlink!=1",
            "workspace in path.parents",
            "old_environment==candidate_environment",
        ):
            self.assertIn(marker,src)

    def test_strict_original_v9_mail_legacy_preflight_still_denies_unadapted_smtp(self):
        source=self.read("scripts/v10_install_preflight.py")
        for marker in (
            "audit_legacy_scheduled_mail_handoff",
            'mail_handoff["legacy_scheduler_schema_needs_adapter"]',
            'mail_handoff["past_due_scheduled_mail_count"]>0',
            "audit_configured_application_stores(",
            "audit_upgrade_state_paths(",
        ):
            self.assertIn(marker,source)
        src=self.read("scripts/v10_offline_transactional_candidate_acceptance.py")
        self.assertIn('"requires_final_versioned_mail_adapter_or_strict_original_inventory":mode=="upgrade"',src)

    def test_eleven_original_private_env_crypto_and_transaction_integration_cases(self):
        src=self.read("tests/test_v10_actual_original_transactional_private_config.py")
        self.assertEqual(src.count("    def test_"),11)
        for marker in (
            "CompleteVolumePreflight",
            "PrivateExternalConfigurationPreservation",
            "test_real_v9_data_code_restore_credentials_and_sqlite_config_audited_together",
            "test_changed_v9_smtp_password_in_candidate_denied_with_redacted_error",
            "test_changing_transaction_stage_after_receipt_blocks_private_config_admission",
            "test_changing_rollback_original_v9_code_after_receipt_blocks_config_admission",
            "test_world_readable_or_symlink_candidate_private_env_denied",
            "test_private_candidate_hardlink_alias_rejected_before_original_secret_analysis",
            "test_wrong_oci_uid_and_pin_denied_before_private_config_acceptance",
        ):
            self.assertIn(marker,src)

    def test_exact_eleven_original_cases_mandatory_in_reimported_signed_oci(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-original-transactional-private-config"]',boot)
        self.assertIn("RealOriginalTransactionalPrivateConfigTests",boot)
        self.assertIn("run.testsRun==11",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn("--ci-original-transactional-private-config",ci)
        self.assertIn("real_original_transactional_config_cases",ci)
        self.assertIn('docker load --input "$ARCHIVE"',ci)

    def test_config_oci_has_no_v9_volume_external_secrets_or_exposed_ports(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        start=ci.index("      - name: REAL original private config and encrypted state acceptance")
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
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()

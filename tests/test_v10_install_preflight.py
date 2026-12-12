"""Unified install-or-upgrade v10 preflight must not mix origins or bypass secrets."""
from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from test_v10_cutover_audit import CompleteVolumePreflight
from test_v10_external_config_audit import PrivateExternalConfigurationPreservation
from v10_install_preflight import preflight_upgrade,preflight_fresh,main
from v10_state_transition import prepare_fresh,V10StageDenied
from v10_external_config_audit import V10ExternalConfigDenied
from v10_cutover_audit import V10DataAuditDenied


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "nonroot hosted Linux audit fixtures required")
class UnifiedFirstAndUpgradeAcceptance(unittest.TestCase):
    def setUp(self):
        self.state=CompleteVolumePreflight(
            "test_application_content_fernet_blob_and_sqlite_are_intact"
        )
        self.state.setUp()
        self.addCleanup(self.state.doCleanups)
        self.config=PrivateExternalConfigurationPreservation(
            "test_exact_v9_application_settings_and_passwords_survive"
        )
        self.config.setUp()
        self.addCleanup(self.config.doCleanups)

    def verify_upgrade(self):
        return preflight_upgrade(
            staged=self.state.stage,original_backup=self.state.backup,
            pinned_manifest_sha256=self.state.pinned,
            old_environment=self.config.old,
            candidate_environment=self.config.new,
            runtime_uid=os.getuid(),
        )

    def test_all_volume_app_crypto_and_portainer_gate_in_one_call(self):
        result=self.verify_upgrade()
        self.assertTrue(result["ok"])
        self.assertTrue(result["staged_data_and_legacy_code_verified"])
        self.assertTrue(result["sqlite_original_content_verified"])
        self.assertTrue(result["external_application_environment_values_preserved"])
        self.assertEqual(result["decrypted_account_tokens"],2)
        self.assertEqual(result["referenced_stored_files_verified"],1)
        self.assertFalse(result["live_cutover_authorized"])

    def test_fresh_install_cannot_inherit_legacy_bootstrap_or_state(self):
        fresh=self.state.root/"clean-v10"
        prepare_fresh(fresh)
        result=preflight_fresh(
            staged=fresh,candidate_environment=self.config.new,
            runtime_uid=os.getuid(),
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["installation_origin"],"fresh")
        self.assertFalse(result["live_cutover_authorized"])
        with self.assertRaises(V10StageDenied):
            preflight_fresh(
                staged=self.state.stage,candidate_environment=self.config.new,
                runtime_uid=os.getuid(),
            )

    def test_unified_upgrade_denies_changed_portainer_password(self):
        self.config.new.write_text(self.config.new_values.replace(
            self.config.secret,"wrong-password"
        ))
        with self.assertRaises(V10ExternalConfigDenied):
            self.verify_upgrade()

    def test_unified_upgrade_denies_wrong_oci_uid(self):
        with self.assertRaises(V10DataAuditDenied):
            preflight_upgrade(
                staged=self.state.stage,original_backup=self.state.backup,
                pinned_manifest_sha256=self.state.pinned,
                old_environment=self.config.old,
                candidate_environment=self.config.new,
                runtime_uid=os.getuid()+20000,
            )

    def test_wrong_mode_cli_fails_closed_with_no_secrets_in_output(self):
        output=StringIO()
        with redirect_stdout(output):
            code=main([
                "--fresh","--staged",str(self.state.stage),
                "--candidate-env",str(self.config.new),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(code,2)
        self.assertNotIn(self.config.secret,output.getvalue())
        self.assertNotIn(str(self.state.root),output.getvalue())
        self.assertIn('"live_cutover_authorized": false',output.getvalue())

    def test_combined_cli_upgrade_is_redacted_and_test_only(self):
        output=StringIO()
        with redirect_stdout(output):
            code=main([
                "--upgrade","--staged",str(self.state.stage),
                "--original-backup",str(self.state.backup),
                "--backup-manifest-sha256",self.state.pinned,
                "--old-private-env",str(self.config.old),
                "--candidate-env",str(self.config.new),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(code,0)
        self.assertIn('"live_cutover_authorized": false',output.getvalue())
        self.assertNotIn(self.config.secret,output.getvalue())
        self.assertNotIn("MAIL_PASSWORD",output.getvalue())
        self.assertNotIn(str(self.state.root),output.getvalue())


if __name__=="__main__":
    unittest.main()

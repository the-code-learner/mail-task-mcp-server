"""Original source-backed private v9+v10 config acceptance after transaction.

Real original account token decryptability, SQLite stores, scheduled mail
handoff, v9 code restore, external private password/value parity are checked
against the source-built original preflight, not synthetic equivalents.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from test_v10_cutover_audit import CompleteVolumePreflight
from test_v10_external_config_audit import PrivateExternalConfigurationPreservation
from v10_offline_transactional_candidate_controller import (
    begin_offline_transaction,
)
from v10_offline_transactional_candidate_acceptance import (
    V10OfflineCandidateConfigDenied,
    audit_original_offline_candidate_configuration,
)


class RealOriginalTransactionalPrivateConfigTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot real original transaction/private env, no skip")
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
        self.temp=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-offline-ci-",dir="/tmp",
        )
        self.addCleanup(self.temp.cleanup)
        self.work=Path(self.temp.name)

    def upgrade(self):
        return begin_offline_transaction(
            self.work,"upgrade",mode="upgrade",
            original_backup=self.state.backup,
            pinned_manifest_sha256=self.state.pinned,
        )

    def fresh(self):
        return begin_offline_transaction(self.work,"fresh",mode="fresh")

    def check_upgrade(self,*,old=None,new=None,backup=None,pin=None,uid=None):
        return audit_original_offline_candidate_configuration(
            self.work,"upgrade",mode="upgrade",
            original_backup=self.state.backup if backup is None else backup,
            pinned_manifest_sha256=self.state.pinned if pin is None else pin,
            old_environment=self.config.old if old is None else old,
            candidate_environment=self.config.new if new is None else new,
            runtime_uid=os.geteuid() if uid is None else uid,
        )

    def test_real_v9_data_code_restore_credentials_and_sqlite_config_audited_together(self):
        self.upgrade()
        result=self.check_upgrade()
        self.assertEqual(result["install_mode"],"upgrade")
        self.assertTrue(result["original_staged_data_and_code_or_pristine_fresh_verified"])
        self.assertTrue(result["original_v9_full_restore_verified"])
        self.assertTrue(result["original_external_passwords_and_settings_preserved"])
        self.assertTrue(result["source_backed_sqlite_and_crypto_preflight_verified"])
        self.assertTrue(result["source_backed_scheduled_mail_handoff_audited"])
        self.assertTrue(result["requires_final_versioned_mail_adapter_or_strict_original_inventory"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertNotIn(self.config.secret,str(result))
        self.assertNotIn(str(self.state.root),str(result))

    def test_source_backed_fresh_install_parity_never_claims_old_v9_recovery(self):
        self.fresh()
        result=audit_original_offline_candidate_configuration(
            self.work,"fresh",mode="fresh",
            candidate_environment=self.config.new,runtime_uid=os.geteuid(),
        )
        self.assertTrue(result["source_backed_sqlite_and_crypto_preflight_verified"])
        self.assertFalse(result["original_v9_full_restore_verified"])
        self.assertFalse(result["original_external_passwords_and_settings_preserved"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_changed_v9_smtp_password_in_candidate_denied_with_redacted_error(self):
        self.upgrade()
        self.config.new.write_text(self.config.new_values.replace(
            self.config.secret,"attacker-replaced-mail-password"
        ))
        with self.assertRaises(V10OfflineCandidateConfigDenied) as cm:
            self.check_upgrade()
        self.assertNotIn(self.config.secret,str(cm.exception))
        self.assertNotIn(str(self.config.new),str(cm.exception))

    def test_changed_legacy_mail_provider_and_scheduler_path_denied(self):
        self.upgrade()
        for key in ("IMAP_HOST","SCHEDULER_DB_PATH"):
            with self.subTest(key=key):
                other=self.config.new_values
                if key=="IMAP_HOST":
                    other=other.replace("IMAP_HOST=mail.example.test",
                                        "IMAP_HOST=attacker.invalid")
                else:
                    other=other.replace("SCHEDULER_DB_PATH=/data/scheduler.db",
                                        "SCHEDULER_DB_PATH=/data/redirect.db")
                self.config.new.write_text(other)
                with self.assertRaises(V10OfflineCandidateConfigDenied):
                    self.check_upgrade()
        self.config.new.write_text(self.config.new_values)
        self.assertTrue(self.check_upgrade()["original_external_passwords_and_settings_preserved"])

    def test_world_readable_or_symlink_candidate_private_env_denied(self):
        self.upgrade()
        self.config.new.chmod(0o644)
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade()
        self.config.new.chmod(0o600)
        link=self.config.root/"linked-candidate.env"
        link.symlink_to(self.config.new)
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade(new=link)

    def test_private_candidate_hardlink_alias_rejected_before_original_secret_analysis(self):
        self.upgrade()
        link=self.config.root/"hardlinked-candidate.env"
        os.link(self.config.new,link)
        try:
            with self.assertRaises(V10OfflineCandidateConfigDenied):
                self.check_upgrade(new=link)
            with self.assertRaises(V10OfflineCandidateConfigDenied):
                self.check_upgrade()
        finally:
            link.unlink()
        self.assertTrue(self.check_upgrade()["original_external_passwords_and_settings_preserved"])

    def test_changing_transaction_stage_after_receipt_blocks_private_config_admission(self):
        self.upgrade()
        staged=self.work/"upgrade"/"candidate-v10"/"data"/"mail-accounts.key"
        staged.write_bytes(b"malicious replacement")
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade()

    def test_changing_rollback_original_v9_code_after_receipt_blocks_config_admission(self):
        self.upgrade()
        code=self.work/"upgrade"/"rollback-v9"/"code"
        # A foreign file breaks the byte-level original backup inventory.
        (code/"malicious-extra").write_text("do not restore")
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade()

    def test_wrong_oci_uid_and_pin_denied_before_private_config_acceptance(self):
        self.upgrade()
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade(uid=os.geteuid()+1)
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade(pin="f"*64)

    def test_old_and_candidate_environment_must_be_separate_owned_files(self):
        self.upgrade()
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade(old=self.config.new)
        self.config.old.chmod(0o644)
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade()
        self.config.old.chmod(0o600)

    def test_mixed_origin_or_missing_v9_restoration_denied(self):
        self.fresh()
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            audit_original_offline_candidate_configuration(
                self.work,"fresh",mode="fresh",
                original_backup=self.state.backup,
                candidate_environment=self.config.new,runtime_uid=os.geteuid(),
            )
        self.upgrade()
        (self.work/"upgrade"/"rollback-v9"/"data"/"scheduler.db").unlink()
        with self.assertRaises(V10OfflineCandidateConfigDenied):
            self.check_upgrade()


if __name__=="__main__":
    unittest.main()

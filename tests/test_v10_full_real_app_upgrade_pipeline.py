"""Full offline fresh-install and v9-to-v10 staging/preflight acceptance.

Unlike the earlier unit probes, this builds REAL v9 application state through
original MailAccountStore/FileStore/EmailAnalyticsStore/SchedulerEngine,
freezes a version-3 complete snapshot, stages ALL original data+code into a
new v10 directory, rehearses v9 rollback and runs the one combined v10
preflight with real (synthetic) Portainer env values.

Only disposable temp state and private CI fake credentials; never loads
production settings, talks to SMTP/IMAP/network or authorizes live cutover.
"""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from test_v10_real_v9_services_roundtrip import ActualV9OfflineRecovery
from v10_migration_safety import verify_backup
from v10_state_transition import (
    V10StageDenied,stage_verified_upgrade,verify_upgrade_stage,prepare_fresh,
)
from v10_v9_restore_rehearsal import rehearse_v9_restore
from v10_install_preflight import preflight_upgrade,preflight_fresh,main
from v10_external_config_audit import V10ExternalConfigDenied
from v10_cutover_audit import V10DataAuditDenied


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "requires real nonroot CI filesystem ownership")
class CompleteOriginalStateToCandidateUpgrade(unittest.TestCase):
    def setUp(self):
        # Reuse the canonical fixture that populated the real v9 stores with
        # representative original IDs, one queued SMTP job and valid keys.
        self.original=ActualV9OfflineRecovery(
            "test_real_v9_services_reopen_original_data_after_recovery"
        )
        self.original.setUp()
        self.addCleanup(self.original.doCleanups)
        self.stage=self.original.root/"freshly-migrated-v10"
        self.rollback=self.original.root/"offline-rollback-v9"
        self.old_env=self.original.root/"old-portainer-private.env"
        self.new_env=self.original.root/"new-portainer-private.env"
        # This is deliberately an INTEGRATION fixture for the current actual
        # runtime defaults; every configured store path is checked, not just
        # the historical /data layout itself.
        self.config={
            "TZ":"Europe/Rome",
            "PUBLIC_EMAIL_BASE_URL":"https://postmaster-ci.example.invalid",
            "MAIL_EMAIL":"ci-user@example.invalid",
            "MAIL_PASSWORD":"example-invalid-ci-dummy-password",
            "IMAP_HOST":"imap.example.invalid",
            "SMTP_HOST":"smtp.example.invalid",
            "ENABLE_SEND":"false",
            "MAIL_ACCOUNTS_DB_PATH":"/data/mail_accounts.db",
            "MAIL_ACCOUNTS_KEY_PATH":"/data/mail_accounts.key",
            "FILE_STORE_DB_PATH":"/data/files.db",
            "FILE_STORE_ROOT":"/data/files",
            "EMAIL_ANALYTICS_DB_PATH":"/data/email_analytics.db",
            "EMAIL_ANALYTICS_KEY_PATH":"/data/email_analytics.key",
            "SCHEDULER_DB_PATH":"/data/scheduler.db",
        }
        def save(path,items):
            path.write_text(
                "".join(k+"="+v+"\n" for k,v in sorted(items.items())),
                encoding="utf-8"
            )
            path.chmod(0o600)
        save(self.old_env,{**self.config,"POSTMASTER_VERSION":"v9.8-beta"})
        save(self.new_env,self.config)

    def prepare_all(self):
        backup=self.original.backup
        pin=self.original.pin
        stage=stage_verified_upgrade(
            backup,self.stage,expected_manifest_sha256=pin,
            protected=(self.original.data,self.original.code),
        )
        rollback=rehearse_v9_restore(
            backup,self.rollback,expected_manifest_sha256=pin,
            protected=(self.original.data,self.original.code),
        )
        return stage,rollback

    def audit(self):
        return preflight_upgrade(
            staged=self.stage,original_backup=self.original.backup,
            pinned_manifest_sha256=self.original.pin,
            old_environment=self.old_env,candidate_environment=self.new_env,
            runtime_uid=os.getuid(),
            rollback_rehearsal=self.rollback,
        )

    def test_complete_real_app_snapshot_staging_config_and_rollback_gate(self):
        self.prepare_all()
        result=self.audit()
        self.assertTrue(result["ok"])
        self.assertEqual(result["installation_origin"],"prior-version-upgrade")
        self.assertEqual(result["sqlite_databases"],4)
        self.assertEqual(result["decrypted_account_tokens"],2)
        self.assertEqual(result["referenced_stored_files_verified"],1)
        self.assertEqual(result["configured_account_password_tokens_verified"],2)
        self.assertEqual(result["configured_stored_file_references_verified"],1)
        self.assertTrue(result["configured_analytics_key_verified"])
        self.assertEqual(result["preserved_pending_scheduled_mail_count"],1)
        self.assertEqual(result["past_due_mail_jobs_require_operator_review"],0)
        self.assertFalse(result["legacy_scheduler_schema_needs_adapter"])
        self.assertTrue(result["offline_v9_rollback_rehearsal_verified"])
        self.assertTrue(result["external_application_environment_values_preserved"])
        self.assertTrue(result["runtime_owner_access"])
        self.assertTrue(result["staged_data_and_legacy_code_verified"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertTrue(result["candidate_test_only"])

        # Even with ALL checks passing, v9 source and backup stay intact.
        self.assertTrue(verify_backup(self.original.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (self.original.data/"mail_accounts.key").read_bytes()
        ).hexdigest(),self.original.account_key_hash)
        self.assertTrue((self.original.code/".postmaster-runtime-control.json").exists())
        self.assertFalse((self.stage/"data"/"mail_accounts.key").is_symlink())

    def test_one_unified_cli_returns_redacted_test_only_evidence(self):
        self.prepare_all()
        out=StringIO()
        with redirect_stdout(out):
            status=main([
                "--upgrade","--staged",str(self.stage),
                "--original-backup",str(self.original.backup),
                "--backup-manifest-sha256",self.original.pin,
                "--old-private-env",str(self.old_env),
                "--candidate-env",str(self.new_env),
                "--offline-rollback-rehearsal",str(self.rollback),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(status,0)
        result=json.loads(out.getvalue())
        self.assertTrue(result["offline_v9_rollback_rehearsal_verified"])
        self.assertFalse(result["live_cutover_authorized"])
        for sensitive in (
            "ci-user@example.invalid","example-invalid-ci-dummy-password",
            "private-fixture-imap-SECRET","migration-mail-account",
            "original-tracking-campaign",str(self.original.root),
        ):
            self.assertNotIn(sensitive,out.getvalue())

    def test_tampered_staged_original_file_blocks_all_or_nothing_preflight(self):
        self.prepare_all()
        target=self.stage/"data"/"files"/"blobs"/self.original.digest[:2]/self.original.digest[2:]
        target.write_bytes(b"tamper-original-file")
        with self.assertRaises(V10StageDenied):
            self.audit()
        self.assertTrue(verify_backup(self.original.backup)["ok"])

    def test_altered_external_mail_password_blocks_upgrade(self):
        self.prepare_all()
        changed=dict(self.config)
        changed["MAIL_PASSWORD"]="unsafe-mismatch"
        self.new_env.write_text(
            "".join(k+"="+v+"\n" for k,v in sorted(changed.items()))
        )
        with self.assertRaises(V10ExternalConfigDenied):
            self.audit()

    def test_tampered_isolated_rollback_proof_blocks_upgrade(self):
        self.prepare_all()
        (self.rollback/"code"/".postmaster-runtime-control.json").unlink()
        with self.assertRaises(V10StageDenied):
            self.audit()

    def test_wrong_expected_oci_owner_denied_before_activating(self):
        self.prepare_all()
        with self.assertRaises(V10StageDenied):
            preflight_upgrade(
                staged=self.stage,
                original_backup=self.original.backup,
                pinned_manifest_sha256=self.original.pin,
                old_environment=self.old_env,
                candidate_environment=self.new_env,
                runtime_uid=os.getuid()+25000,
                rollback_rehearsal=self.rollback,
            )

    def test_old_scheduler_schema_requiring_adapter_blocks_unified_acceptance(self):
        self.prepare_all()
        # Real schema-compatibility audit covers the old DB form; this
        # checks that its adapter-required result cannot be downgraded
        # into a green combined readiness report.
        with patch(
            "v10_install_preflight.audit_legacy_scheduled_mail_handoff",
            return_value={
                "legacy_scheduler_schema_needs_adapter":True,
                "pending_scheduled_mail_count":0,
                "past_due_scheduled_mail_count":0,
            },
        ):
            with self.assertRaises(V10DataAuditDenied):
                self.audit()

    def test_past_due_autonomous_email_blocks_unattended_handoff(self):
        self.prepare_all()
        with patch(
            "v10_install_preflight.audit_legacy_scheduled_mail_handoff",
            return_value={
                "legacy_scheduler_schema_needs_adapter":False,
                "pending_scheduled_mail_count":1,
                "past_due_scheduled_mail_count":1,
            },
        ):
            with self.assertRaises(V10DataAuditDenied):
                self.audit()

    def test_missing_declared_previous_state_file_blocks_false_ready(self):
        self.prepare_all()
        declared=dict(self.config)
        declared["CONTEXT_MODEL_PATH"]="/data/missing-custom-model.bin"
        old={**declared,"POSTMASTER_VERSION":"v9.8-beta"}
        self.old_env.write_text(
            "".join(k+"="+v+"\n" for k,v in sorted(old.items()))
        )
        self.new_env.write_text(
            "".join(k+"="+v+"\n" for k,v in sorted(declared.items()))
        )
        with self.assertRaises(V10DataAuditDenied):
            self.audit()

    def test_full_verified_snapshot_refuses_reuse_of_existing_stage(self):
        self.prepare_all()
        with self.assertRaises(V10StageDenied):
            stage_verified_upgrade(
                self.original.backup,self.stage,
                expected_manifest_sha256=self.original.pin,
            )
        self.assertTrue(verify_upgrade_stage(
            self.original.backup,self.stage,
            expected_manifest_sha256=self.original.pin
        )["ok"])

    def test_genuine_new_user_has_no_legacy_volume_or_mail_credentials(self):
        fresh=self.original.root/"brand-new-v10"
        prepare_fresh(fresh,protected=(self.original.data,self.original.code))
        new_config={
            "TZ":"Europe/Rome",
            "ENABLE_SEND":"false",
            "FILE_STORE_ROOT":"/data/files",
            "MAIL_ACCOUNTS_DB_PATH":"/data/mail_accounts.db",
            "EMAIL_ANALYTICS_DB_PATH":"/data/email_analytics.db",
            "SCHEDULER_DB_PATH":"/data/scheduler.db",
        }
        self.new_env.write_text(
            "".join(k+"="+v+"\n" for k,v in sorted(new_config.items()))
        )
        result=preflight_fresh(
            staged=fresh,candidate_environment=self.new_env,
            runtime_uid=os.getuid(),
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["installation_origin"],"fresh")
        self.assertFalse(result["live_cutover_authorized"])
        self.assertFalse((fresh/"data"/"mail_accounts.key").exists())
        self.prepare_all()
        with self.assertRaises(V10StageDenied):
            preflight_fresh(
                staged=self.stage,candidate_environment=self.new_env,
                runtime_uid=os.getuid(),
            )


if __name__=="__main__":
    unittest.main()

"""Real original v9 stores → COMPLETE v3 backup → v10 stage → pinned 4-store gate.

This is an isolated source-copy integration test. No production mounts,
Portainer, real user credentials, SMTP, IMAP or cloud network are accessed.
"""
from __future__ import annotations

from contextlib import redirect_stdout,closing
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import shutil
import sqlite3
import tempfile
import unittest

import test_v10_core_candidate_mail_identity_parity as identity_fixtures
from postmaster.core_candidate_mail_identity_parity_v10 import (
    FrozenMailIdentityParityDenied,
)
from v10_migration_safety import create_offline_backup,verify_backup
from v10_state_transition import stage_verified_upgrade,verify_upgrade_stage,V10StageDenied
from v10_install_preflight import preflight_upgrade,preflight_fresh,main
from v10_strict_four_store_preflight import (
    V10StrictFourStoreDenied,audit_strict_four_store_v10_backup,
)
from v10_cutover_audit import V10DataAuditDenied


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "real original POSIX volume-owner checks require nonroot CI")
class ExternallyPinnedManifestParityTests(unittest.TestCase):
    def setUp(self):
        self.fixture=identity_fixtures.FourStoreOriginalAccountAndKeys(
            "test_exact_four_store_copy_preserves_historic_disabled_and_default"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.root
        self.data=self.root/"original-live-fixture"
        self.code=self.root/"original-v9-code"
        self.code.mkdir(mode=0o700)
        (self.code/".postmaster-runtime-control.json").write_text(json.dumps({
            "release_channel":"stable_beta",
            "selector":"v9.8.11-beta.2",
        }))
        self.backup=self.root/"full-v3-offline-backup"
        self.stage=self.root/"freshly-copied-v10-stage"
        self.old_env=self.root/"private-original-portainer.env"
        self.new_env=self.root/"private-candidate-portainer.env"
        self.old={
            "TZ":"Europe/Rome",
            "MAIL_PASSWORD":"dummy-private-never-log",
            "MAIL_ACCOUNTS_DB_PATH":"/data/mail_accounts.db",
            "MAIL_ACCOUNTS_KEY_PATH":"/data/mail_accounts.key",
            "EMAIL_ANALYTICS_DB_PATH":"/data/analytics.db",
            "EMAIL_ANALYTICS_KEY_PATH":"/data/analytics.key",
            "FILE_STORE_DB_PATH":"/data/files.db",
            "FILE_STORE_ROOT":"/data/files",
            "SCHEDULER_DB_PATH":"/data/scheduler.db",
            "POSTMASTER_VERSION":"v9.8.11-beta.2",
        }
        self.candidate={k:v for k,v in self.old.items()
                        if k!="POSTMASTER_VERSION"}
        self._write_env(self.old_env,self.old)
        self._write_env(self.new_env,self.candidate)
        # Preserve *all* old data and old code, not just four selected DBs;
        # manifest v3 covers physical files, semantic SQLite rows, modes,
        # empty directories, symlink identity and user metadata.
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.manifest=self.backup/"postmaster-v9-backup-manifest.json"
        self.pin=hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pin,
            protected=(self.data,self.code),
        )

    @staticmethod
    def _write_env(path:Path,items:dict[str,str]):
        path.write_text(
            "".join(key+"="+value+"\n" for key,value in sorted(items.items())),
            encoding="utf-8"
        )
        path.chmod(0o600)

    def verify(self,**kwargs):
        from v10_external_config_audit import read_private_env_values
        return audit_strict_four_store_v10_backup(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin,
            old_environment=read_private_env_values(self.old_env),
            candidate_environment=read_private_env_values(self.new_env),
            **kwargs,
        )

    def main_gate(self,strict=True):
        return preflight_upgrade(
            staged=self.stage,original_backup=self.backup,
            pinned_manifest_sha256=self.pin,
            old_environment=self.old_env,
            candidate_environment=self.new_env,
            runtime_uid=os.getuid(),
            strict_four_store=strict,
        )

    def test_pinned_v3_four_store_recovers_every_original_mail_identity(self):
        original_manifest_sha=self.pin
        result=self.verify()
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertEqual(result["original_mail_accounts"],2)
        self.assertEqual(result["verified_original_encrypted_mail_tokens"],4)
        self.assertEqual(result["pending_mail_sender_bindings"],1)
        self.assertEqual(result["original_unique_file_blobs_verified"],2)
        self.assertTrue(result["original_tracking_binary_hmac_key_preserved"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertTrue(verify_backup(self.backup)["ok"])
        self.assertEqual(
            hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            original_manifest_sha,
        )
        self.assertTrue(verify_upgrade_stage(
            self.backup,self.stage,
            expected_manifest_sha256=self.pin,
        )["ok"])

    def test_unified_preflight_opt_in_requires_four_store_and_cannot_deploy(self):
        result=self.main_gate(strict=True)
        self.assertTrue(result["ok"])
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertEqual(result["strict_four_store_account_rows_verified"],2)
        self.assertGreater(result["strict_four_store_original_rows_compared"],15)
        self.assertFalse(result["requires_strict_four_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_previous_unified_preflight_still_marks_strict_stage_unproven(self):
        result=self.main_gate(strict=False)
        self.assertTrue(result["ok"])
        self.assertFalse(result["strict_four_store_source_pinned"])
        self.assertTrue(result["requires_strict_four_store_or_versioned_legacy_adapter"])
        self.assertEqual(result["strict_four_store_account_rows_verified"],0)
        self.assertFalse(result["live_cutover_authorized"])

    def test_strict_cli_outputs_only_redacted_counts_never_secrets(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--upgrade","--strict-four-store",
                "--staged",str(self.stage),
                "--original-backup",str(self.backup),
                "--backup-manifest-sha256",self.pin,
                "--old-private-env",str(self.old_env),
                "--candidate-env",str(self.new_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,0)
        report=json.loads(out.getvalue())
        self.assertTrue(report["strict_four_store_source_pinned"])
        self.assertFalse(report["live_cutover_authorized"])
        for secret in (
            "dummy-private-never-log",
            "private-fixture-imap-STRONG-never-expose",
            "private-fixture-smtp-STRONG-never-expose",
            "person@example.test",
            "sender@example.test",str(self.root),
        ):
            self.assertNotIn(secret,out.getvalue())

    def test_external_manifest_pin_mismatch_denies_before_any_file_proof(self):
        wrong="0"*64
        self.assertNotEqual(wrong,self.pin)
        self.pin=wrong
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()
        # The unified preflight first invokes the existing full v3 stage
        # validator, which correctly fails even before the stricter adapter.
        with self.assertRaises(V10StageDenied):
            self.main_gate(strict=True)

    def test_tampered_backup_manifest_cannot_self_revalidate_from_target(self):
        # Even if the attacker retains all original DBs, the manifest's
        # external pin stops rewriting account/key hash records.
        obj=json.loads(self.manifest.read_text())
        obj["source_counts"]["files"]=999
        self.manifest.write_text(json.dumps(obj))
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_missing_original_mail_account_key_blocks_strict_upgrade(self):
        key=self.stage/"data"/"mail_accounts.key"
        key.unlink()
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_different_valid_fernet_key_does_not_count_as_preserved(self):
        from cryptography.fernet import Fernet
        (self.stage/"data"/"mail_accounts.key").write_bytes(
            Fernet.generate_key()+b"\n"
        )
        (self.stage/"data"/"mail_accounts.key").chmod(0o600)
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_original_tracking_key_rotation_blocks_strict_gate(self):
        path=self.stage/"data"/"analytics.key"
        path.write_bytes(b"R"*32)
        path.chmod(0o600)
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_original_pending_mail_account_can_not_silently_change_sender(self):
        from test_v10_core_candidate_copy_parity import _edit_frozen
        target=self.stage/"data"/"mail_accounts.db"
        with _edit_frozen(target) as db:
            db.execute("UPDATE mail_accounts SET email_address='forged@example.test' "
                       "WHERE id='fixture'")
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_no_original_tracking_click_rows_may_disappear(self):
        # Retain integrity of SQLite while removing one original click.
        from test_v10_core_candidate_copy_parity import _edit_frozen
        target=self.stage/"data"/"analytics.db"
        with _edit_frozen(target) as db:
            db.execute("DELETE FROM tracking_clicks")
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_unknown_legacy_code_volume_db_path_requires_adapter(self):
        original=dict(self.old)
        candidate=dict(self.candidate)
        original["SCHEDULER_DB_PATH"]="/opt/postmaster/private/scheduler.db"
        candidate["SCHEDULER_DB_PATH"]=(
            "/data/.postmaster-v10-migration/legacy-code/private/scheduler.db"
        )
        self._write_env(self.old_env,original)
        self._write_env(self.new_env,candidate)
        with self.assertRaisesRegex(V10StrictFourStoreDenied,"adapter"):
            self.verify()

    def test_old_nonexistent_storage_alias_cannot_hide_default(self):
        old=dict(self.old)
        new=dict(self.candidate)
        old["MAIL_ACCOUNTS_DB_PATH"]="/data/nonexistent/empty-mail.db"
        new["MAIL_ACCOUNTS_DB_PATH"]="/data/nonexistent/empty-mail.db"
        self._write_env(self.old_env,old)
        self._write_env(self.new_env,new)
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_uncheckpointed_stage_database_wal_blocks_migration(self):
        sidecar=self.stage/"data"/"analytics.db-wal"
        sidecar.write_bytes(b"partial-original-migration")
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_abbreviated_legacy_tracking_schema_requires_explicit_adapter(self):
        from test_v10_core_candidate_copy_parity import _edit_frozen
        with _edit_frozen(self.stage/"data"/"analytics.db") as db:
            db.execute("DROP TABLE generic_tracking_clicks")
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_partial_original_manifest_has_no_four_store_proof(self):
        obj=json.loads(self.manifest.read_text())
        obj["backup_manifest"]=[
            rec for rec in obj["backup_manifest"]
            if rec["path"]!="analytics.key"
        ]
        self.manifest.write_text(json.dumps(obj))
        # Deliberately do NOT update the external anchor.
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify()

    def test_fresh_stage_cannot_request_legacy_strict_four_store(self):
        # No command may claim a fresh install has previous v9 four-store
        # credentials or a migration idempotency floor.
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--fresh","--strict-four-store",
                "--staged",str(self.stage),
                "--candidate-env",str(self.new_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,2)
        report=json.loads(out.getvalue())
        self.assertFalse(report["ok"])
        self.assertFalse(report["live_cutover_authorized"])

    def test_strict_budget_rejects_partial_copy_even_if_healthy(self):
        with self.assertRaises(V10StrictFourStoreDenied):
            self.verify(max_rows=5)


if __name__=="__main__":
    unittest.main()

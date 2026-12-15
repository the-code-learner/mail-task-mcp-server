"""TRUE original v9 DATA+CODE → v10 offline install through OCI role CLI.

Run only inside the source-built, pinned 66-wheel and original Rust OCI with
real nonroot UID65532, synthetic ORIGINAL v9 9-service+secrets/SMTP held
fixture, no Docker socket, no provider and no real customer v9 directories.

Unlike role dispatch source tests, this really calls the original complete
one-use installation workflow through the NEW OCI ENTRYPOINT routing.
No mocks of Core migration, backup, restore, signed SQLite or mail WAL.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import unittest

from test_v10_actual_original_complete_offline_install import (
    RealOriginalCompleteOfflineInstallWorkflowTests,
)
import v10_candidate_runtime_entrypoint as entry
from v10_state_transition import CODE_ARCHIVE, verify_upgrade_stage


class RealOriginalSourceCompleteInstallViaRuntimeCLI(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not Path("/opt/postmaster/bin/postmaster-plugin-runner").is_file()
            or {n for _,n in __import__("socket").if_nameindex()}!={"lo"}
        ):
            self.fail("source-built original v9 nonroot OCI is mandatory")
        source=RealOriginalCompleteOfflineInstallWorkflowTests(
            "test_one_call_full_original_nine_service_upgrade_wal_restore_and_private_config"
        )
        self.addCleanup(source.doCleanups)
        source.setUp()
        self.source=source
        # Use the EXACT original audited one-use workspace, not a
        # second unrecognized name. This source code deliberately requires
        # /tmp/postmaster-v10-offline-ci-* with 0700 owner permissions.
        # Source backup and both external dotenv files MUST remain
        # physically disjoint from this writable staging workspace.
        self.workspace=source.workspace
        self.root=Path("/tmp")
        self.credentials=self.workspace/"operator-keys"
        self.credentials.mkdir(mode=0o700)
        self.candidate_env=source.candidate_env
        self.old_env=source.old_env
        self.key=self._key("admission",source.key)
        self.no_send=self._key("no-send",source.no_send_key)
        self.adoption=self._key("adoption",source.adoption_key)
        self.backup=source.backup
        self.assertEqual(self.workspace.parent,Path("/tmp"))
        self.assertTrue(self.workspace.name.startswith(
            "postmaster-v10-offline-ci-"
        ))
        self.assertFalse(source.backup.is_relative_to(self.workspace))
        self.assertFalse(source.old.data.is_relative_to(self.workspace))
        self.assertFalse(self.candidate_env.is_relative_to(self.workspace))
        self.assertFalse(self.old_env.is_relative_to(self.workspace))
        self.assertEqual(self.key.stat().st_mode & 0o777,0o600)

    def _key(self,name,raw):
        self.assertEqual(type(raw),bytes)
        self.assertEqual(len(raw),32)
        f=self.credentials/name
        f.write_bytes(raw)
        f.chmod(0o600)
        return f

    def args(self,*,mode,action,job):
        value=[
            "--operator-offline-role",action,
            "--mode",mode,
            "--workspace",str(self.workspace),
            "--job-id",job,
            "--candidate-env",str(self.candidate_env),
            "--admission-key-file",str(self.key),
            "--explicit-development-only",
        ]
        if mode=="upgrade":
            value.extend([
                "--original-backup",str(self.backup),
                "--old-environment",str(self.old_env),
                "--pinned-manifest-sha256",self.source.pin,
                "--no-send-key-file",str(self.no_send),
                "--adoption-key-file",str(self.adoption),
                "--runtime-generation-sha256",self.source.generation,
            ])
        return value

    def call(self,mode,action,job):
        return entry.run_offline_role(
            self.args(mode=mode,action=action,job=job)
        )

    def test_true_original_nine_service_upgrade_v9_DATA_CODE_and_SMTP_HOLD_via_cli(self):
        original_backup_before=hashlib.sha256(
            (self.source.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        stage=self.call("upgrade","stage","original-upgrade-cli")
        self.assertEqual(stage["install_mode"],"upgrade")
        self.assertEqual(stage["role"],"offline-stage")
        self.assertTrue(stage["real_original_one_use_offline_transaction_verified"])
        self.assertTrue(stage["v9_rollback_verified"])
        self.assertFalse(stage["runtime_Core_Rust_started"])
        self.assertFalse(stage["original_smtp_effects_replayed"])
        self.assertFalse(stage["live_cutover_authorized"])
        job=self.workspace/"original-upgrade-cli"
        self.assertTrue((job/"candidate-v10"/"data").is_dir())
        # The ORIGINAL v9 code is retained under the verified migration
        # namespace inside staged /data, NOT as an invented top-level
        # `candidate-v10/code` folder. This is the actual source-backed
        # DATA+CODE schema and is audited by the original verifier.
        archived=job/"candidate-v10"/"data"/CODE_ARCHIVE
        self.assertTrue(archived.is_dir())
        self.assertFalse((job/"candidate-v10"/"code").exists())
        self.assertTrue(verify_upgrade_stage(
            self.backup,job/"candidate-v10",
            expected_manifest_sha256=self.source.pin,
        )["entire_original_code_archived"])
        self.assertTrue((job/"rollback-v9"/"data").is_dir())
        self.assertTrue((job/"rollback-v9"/"code").is_dir())
        self.assertTrue(
            (job/"candidate-v10"/"v10-mail-core-wal-adoption"/
             "original-core-smtp"/"v10-smtp-handoff-journal.sqlite3").is_file()
        )
        reopened=self.call("upgrade","verify","original-upgrade-cli")
        self.assertEqual(reopened["role"],"offline-verify")
        self.assertTrue(reopened["v9_rollback_verified"])
        self.assertFalse(reopened["production_ready"])
        self.assertEqual(
            original_backup_before,hashlib.sha256(
                (self.source.backup/"postmaster-v9-backup-manifest.json").read_bytes()
            ).hexdigest()
        )
        # The ORIGINAL v9 Data+Code + secrets are never rewritten.
        self.source.assert_original_untouched()
        # The same packaged entrypoint must stage and reverify the actual
        # native ninth DB, never silently issue an eight-store receipt.
        from postmaster.structured_data_v980 import StructuredDataService
        from v10_migration_safety import create_offline_backup
        from v10_original_complete_offline_install_workflow import verify_original_v10_complete_offline_install
        native_path=self.source.old.data/"structured-data-v980.db"
        native=StructuredDataService(native_path)
        native.create_table("user-a","project-a","inventory",[{"name":"amount","type":"integer"}])
        native.insert("user-a","project-a","inventory",{"amount":7})
        native_path.chmod(0o600)
        backup=self.source.old.root/"cli-native-ninth-backup"
        create_offline_backup({"data":self.source.old.data,"code":self.source.old.code},backup,
                              stopped_confirmed=True)
        pin=hashlib.sha256((backup/"postmaster-v9-backup-manifest.json").read_bytes()).hexdigest()
        before=hashlib.sha256(native_path.read_bytes()).hexdigest()
        self.backup=backup
        self.source.pin=pin
        job="original-nine-upgrade-cli"
        args=self.args(mode="upgrade",action="stage",job=job)+["--native-ninth-staging-only"]
        stage=entry.run_offline_role(args)
        self.assertTrue(stage["original_native_ninth_stage_verified"])
        self.assertFalse(stage["native_ninth_runtime_admission_verified"])
        self.assertFalse(stage["runtime_Core_Rust_started"])
        self.assertFalse(stage["live_cutover_authorized"])
        verify_args=self.args(mode="upgrade",action="verify",job=job)
        with self.assertRaises(entry.V10CandidateRuntimeEntrypointDenied):
            entry.run_offline_role(verify_args)
        reopened=entry.run_offline_role(verify_args+["--native-ninth-staging-only"])
        self.assertTrue(reopened["original_native_ninth_stage_verified"])
        self.assertFalse(reopened["native_ninth_runtime_admission_verified"])
        # The CLI output is intentionally redacted; the independently
        # verified installer receipt must still include the native row.
        receipt=verify_original_v10_complete_offline_install(
            workspace=self.workspace,job_id=job,mode="upgrade",
            candidate_environment=self.candidate_env,runtime_uid=os.geteuid(),
            admission_host_key=self.source.key,original_backup=backup,
            pinned_manifest_sha256=pin,old_environment=self.old_env,
            no_send_host_key=self.source.no_send_key,adoption_host_key=self.source.adoption_key,
            runtime_generation_sha256=self.source.generation,native_ninth_staging_only=True)
        self.assertEqual(receipt["structured_data_backup_receipt"]["native_rows"],1)
        self.assertEqual(hashlib.sha256(native_path.read_bytes()).hexdigest(),before)
        self.source.assert_original_untouched()

    def test_true_source_free_fresh_then_reverify_no_phantom_mail_via_cli(self):
        with self.assertRaises(entry.V10CandidateRuntimeEntrypointDenied):
            entry.run_offline_role(self.args(mode="fresh",action="stage",job="bad-native-fresh")
                                   +["--native-ninth-staging-only"])
        self.assertFalse((self.workspace/"bad-native-fresh").exists())
        stage=self.call("fresh","stage","first-install-cli")
        self.assertEqual(stage["install_mode"],"fresh")
        self.assertEqual(stage["role"],"offline-stage")
        self.assertFalse(stage["v9_rollback_verified"])
        self.assertFalse(stage["original_smtp_effects_replayed"])
        self.assertFalse(stage["production_ready"])
        job=self.workspace/"first-install-cli"
        self.assertTrue((job/"candidate-v10").is_dir())
        self.assertFalse((job/"rollback-v9").exists())
        self.assertFalse(
            (job/"candidate-v10"/"v10-mail-adapter").exists()
        )
        reopened=self.call("fresh","verify","first-install-cli")
        self.assertEqual(reopened["role"],"offline-verify")
        self.assertFalse(reopened["v9_rollback_verified"])
        self.source.assert_original_untouched()

    def test_one_use_real_original_upgrade_cli_denies_duplicate_stage_but_verify_works(self):
        self.call("upgrade","stage","one-use-upgrade-cli")
        with self.assertRaises(entry.V10CandidateRuntimeEntrypointDenied):
            self.call("upgrade","stage","one-use-upgrade-cli")
        verify=self.call("upgrade","verify","one-use-upgrade-cli")
        self.assertTrue(verify["real_original_one_use_offline_transaction_verified"])
        self.source.assert_original_untouched()

    def test_crashed_or_missing_state_refuses_verify_without_creating_phantom_v9(self):
        with self.assertRaises(entry.V10CandidateRuntimeEntrypointDenied):
            self.call("upgrade","verify","missing-original-job")
        self.assertFalse((self.workspace/"missing-original-job").exists())
        self.source.assert_original_untouched()


if __name__=="__main__":
    unittest.main()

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
import shutil
import stat
import tempfile
import unittest
from unittest.mock import patch

from test_v10_actual_original_complete_offline_install import (
    RealOriginalCompleteOfflineInstallWorkflowTests,
)
import v10_candidate_runtime_entrypoint as entry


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
        d=tempfile.TemporaryDirectory(
            prefix="v10-real-original-entry-cli-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.workspace=self.root/"private-original-operator-job"
        self.workspace.mkdir(mode=0o700)
        self.credentials=self.workspace/"operator-keys"
        self.credentials.mkdir(mode=0o700)
        # Exact source-backed v9 old config is COPIED only into another
        # disposable private operator fixture, never read from installed v9.
        self.candidate_env=self.workspace/"candidate-private.env"
        shutil.copy2(source.candidate_env,self.candidate_env)
        self.candidate_env.chmod(0o600)
        self.old_env=self.workspace/"original-private.env"
        shutil.copy2(source.old_env,self.old_env)
        self.old_env.chmod(0o600)
        self.key=self._key("admission",source.key)
        self.no_send=self._key("no-send",source.no_send_key)
        self.adoption=self._key("adoption",source.adoption_key)
        self.backup=self.workspace/"isolated-original-v9-backup"
        shutil.copytree(
            source.backup,self.backup,
            symlinks=False,copy_function=shutil.copy2,
        )
        self.addCleanup(lambda:None)
        self.fence=patch.object(entry,"_ROOT",self.root)
        self.fence.start()
        self.addCleanup(self.fence.stop)
        # Test fixture provenance: all actual original v9 DATA+CODE
        # snapshots are physically disjoint from new workspace.
        self.assertFalse(source.backup.is_relative_to(self.workspace))
        self.assertFalse(self.backup.is_relative_to(source.old.data))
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
        self.assertTrue((job/"candidate-v10"/"code").is_dir())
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

    def test_true_source_free_fresh_then_reverify_no_phantom_mail_via_cli(self):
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

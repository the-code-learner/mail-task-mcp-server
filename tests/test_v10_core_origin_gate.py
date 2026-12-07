"""v10 Core origin gate + real v9 state, exact fresh/upgrade boundary.

No fake success reports: the Core-only module launches the ACTUAL v10
preflight as a separate clean-environment process. All fixtures are original
v9 application stores, cryptographic keys, tracking tokens, Files and jobs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.plugin_core_origin_gate_v10 import (
    CoreV10OriginGate,CoreV10OriginDenied,CoreV10CandidateEvidence,
)
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_candidate_stager import prepare_candidate_by_host,CandidateStagingDenied
from v10_state_transition import prepare_fresh,stage_verified_upgrade
from v10_original_v9_source_freshness import (
    assert_v9_source_matches_snapshot,V10OriginalSourceDriftDenied,
)


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "nonroot Linux ownership and persisted v9 migration test")
class V10CoreRealOriginGate(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.gate=CoreV10OriginGate()

    def test_exact_fresh_install_no_v9_credentials_or_plugins(self):
        root=self.fixture.original.root/"fresh-core-install"
        prepare_fresh(root,protected=(
            self.fixture.original.data,self.fixture.original.code
        ))
        self.fixture.new_env.write_text(
            "TZ=Europe/Rome\nENABLE_SEND=false\n"
            "FILE_STORE_ROOT=/data/files\n"
            "MAIL_ACCOUNTS_DB_PATH=/data/mail_accounts.db\n"
            "SCHEDULER_DB_PATH=/data/scheduler.db\n"
        )
        candidate=self.gate.assess_fresh_by_host(
            staged=root,candidate_environment=self.fixture.new_env,
            runtime_uid=os.getuid(),
        )
        self.assertIsInstance(candidate,CoreV10CandidateEvidence)
        self.assertEqual(candidate.installation_origin,"fresh")
        self.assertEqual(candidate.preserved_email_jobs,0)
        self.assertFalse(candidate.arbitrary_plugin_execution_authorized)
        self.assertFalse(candidate.summary()["external_deployment_authorized"])
        self.assertFalse((root/"data"/"mail_accounts.key").exists())
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assert_arbitrary_plugin_execution_allowed(candidate)
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assess_upgrade_by_host(
                staged=root,original_backup=self.fixture.original.backup,
                pinned_manifest_sha256=self.fixture.original.pin,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                rollback_rehearsal=self.fixture.rollback,
                runtime_uid=os.getuid(),
            )

    def test_real_v9_snapshot_upgrade_has_reversible_core_candidate_evidence(self):
        self.fixture.prepare_all()
        candidate=self.gate.assess_upgrade_by_host(
            staged=self.fixture.stage,
            original_backup=self.fixture.original.backup,
            pinned_manifest_sha256=self.fixture.original.pin,
            original_environment=self.fixture.old_env,
            candidate_environment=self.fixture.new_env,
            rollback_rehearsal=self.fixture.rollback,
            runtime_uid=os.getuid(),
        )
        self.assertEqual(candidate.installation_origin,"prior-version-upgrade")
        self.assertTrue(candidate.original_v9_restore_verified)
        self.assertEqual(candidate.preserved_email_jobs,1)
        self.assertEqual(candidate.original_manifest_sha256,
                         self.fixture.original.pin)
        self.assertFalse(candidate.summary()["external_deployment_authorized"])
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assert_arbitrary_plugin_execution_allowed(candidate)

    def test_tampered_staged_original_file_denies_core_assessment(self):
        self.fixture.prepare_all()
        digest=self.fixture.original.digest
        path=(self.fixture.stage/"data"/"files"/"blobs"/digest[:2]/digest[2:])
        path.write_bytes(b"evil-but-well-formed")
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assess_upgrade_by_host(
                staged=self.fixture.stage,
                original_backup=self.fixture.original.backup,
                pinned_manifest_sha256=self.fixture.original.pin,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                rollback_rehearsal=self.fixture.rollback,
                runtime_uid=os.getuid(),
            )

    def test_missing_rollback_blocks_even_with_valid_backup_and_new_stage(self):
        self.fixture.prepare_all()
        (self.fixture.rollback/"code"/".postmaster-runtime-control.json").unlink()
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assess_upgrade_by_host(
                staged=self.fixture.stage,
                original_backup=self.fixture.original.backup,
                pinned_manifest_sha256=self.fixture.original.pin,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                rollback_rehearsal=self.fixture.rollback,
                runtime_uid=os.getuid(),
            )

    def test_changed_private_portainer_secret_blocks_core_upgrade(self):
        self.fixture.prepare_all()
        changed=dict(self.fixture.config)
        changed["MAIL_PASSWORD"]="unsafe-postmaster-new-value"
        self.fixture.new_env.write_text(
            "".join(k+"="+v+"\n" for k,v in sorted(changed.items()))
        )
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assess_upgrade_by_host(
                staged=self.fixture.stage,
                original_backup=self.fixture.original.backup,
                pinned_manifest_sha256=self.fixture.original.pin,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                rollback_rehearsal=self.fixture.rollback,
                runtime_uid=os.getuid(),
            )

    def test_fresh_unified_stager_creates_an_independent_stage(self):
        root=self.fixture.original.root/"fresh-from-one-entrypoint"
        config=self.fixture.original.root/"new-fresh-only.env"
        config.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n")
        config.chmod(0o600)
        report=prepare_candidate_by_host(
            mode="fresh",staged=root,candidate_environment=config,
            runtime_uid=os.getuid(),
        )
        self.assertTrue(report["offline_stage_complete"])
        self.assertFalse(report["live_cutover_authorized"])
        self.assertTrue((root/"data"/".postmaster-v10-state.json").exists())
        with self.assertRaises(CandidateStagingDenied):
            prepare_candidate_by_host(
                mode="fresh",staged=root,candidate_environment=config,
                runtime_uid=os.getuid(),
                original_backup=self.fixture.original.backup,
            )

    def test_upgrade_single_entrypoint_preserves_old_volumes_and_rehearses_rollback(self):
        root=self.fixture.original.root
        stage=root/"unified-v10-stage"
        rollback=root/"unified-v9-rehearsal"
        result=prepare_candidate_by_host(
            mode="upgrade",staged=stage,
            original_backup=self.fixture.original.backup,
            pinned_manifest_sha256=self.fixture.original.pin,
            original_environment=self.fixture.old_env,
            candidate_environment=self.fixture.new_env,
            original_data_root=self.fixture.original.data,
            original_code_root=self.fixture.original.code,
            rollback_rehearsal=rollback,
            runtime_uid=os.getuid(),
            all_v9_writers_stopped=True,
        )
        self.assertTrue(result["original_v9_rollback_verified"])
        self.assertTrue(result["original_v9_source_never_written"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertTrue((rollback/"data"/"mail_accounts.key").exists())
        self.assertTrue((stage/"data"/"mail_accounts.key").exists())
        with self.assertRaises(Exception):
            prepare_candidate_by_host(
                mode="upgrade",staged=stage,
                original_backup=self.fixture.original.backup,
                pinned_manifest_sha256=self.fixture.original.pin,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                original_data_root=self.fixture.original.data,
                original_code_root=self.fixture.original.code,
                rollback_rehearsal=rollback,
                runtime_uid=os.getuid(),
                all_v9_writers_stopped=True,
            )

    def test_stager_refuses_upgrade_without_separately_stopped_v9(self):
        with self.assertRaises(CandidateStagingDenied):
            prepare_candidate_by_host(
                mode="upgrade",staged=self.fixture.stage,
                original_backup=self.fixture.original.backup,
                pinned_manifest_sha256=self.fixture.original.pin,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                original_data_root=self.fixture.original.data,
                original_code_root=self.fixture.original.code,
                rollback_rehearsal=self.fixture.rollback,
                runtime_uid=os.getuid(),
            )
        self.assertFalse(self.fixture.stage.exists())
        self.assertFalse(self.fixture.rollback.exists())

    def _stager_args(self):
        return dict(
            mode="upgrade",
            staged=self.fixture.original.root/"freshness-stage",
            original_backup=self.fixture.original.backup,
            pinned_manifest_sha256=self.fixture.original.pin,
            original_environment=self.fixture.old_env,
            candidate_environment=self.fixture.new_env,
            original_data_root=self.fixture.original.data,
            original_code_root=self.fixture.original.code,
            rollback_rehearsal=self.fixture.original.root/"freshness-rollback",
            runtime_uid=os.getuid(),
            all_v9_writers_stopped=True,
        )

    def test_changed_original_uploaded_file_after_backup_denies_before_any_new_stage(self):
        opts=self._stager_args()
        blob=self.fixture.original.data/"files"/"blobs"/self.fixture.original.digest[:2]/self.fixture.original.digest[2:]
        blob.write_bytes(b"added or replaced after verified v9 snapshot")
        with self.assertRaises(V10OriginalSourceDriftDenied):
            prepare_candidate_by_host(**opts)
        self.assertFalse(opts["staged"].exists())
        self.assertFalse(opts["rollback_rehearsal"].exists())

    def test_new_original_scheduled_mail_status_after_backup_denies_before_staging(self):
        opts=self._stager_args()
        db=self.fixture.original.data/"scheduler.db"
        with sqlite3.connect(db) as connection:
            connection.execute(
                "UPDATE jobs SET status='completed' WHERE id=?",
                ("job_original_mail_send",),
            )
        with self.assertRaises(V10OriginalSourceDriftDenied):
            prepare_candidate_by_host(**opts)
        self.assertFalse(opts["staged"].exists())

    def test_original_code_release_selector_changed_after_backup_denies(self):
        opts=self._stager_args()
        (self.fixture.original.code/".postmaster-runtime-control.json").write_text(
            '{"release_channel":"stable","selector":"different-old-v9"}',
        )
        with self.assertRaises(V10OriginalSourceDriftDenied):
            prepare_candidate_by_host(**opts)
        self.assertFalse(opts["staged"].exists())

    def test_original_snapshot_matches_after_real_completed_staging(self):
        opts=self._stager_args()
        result=prepare_candidate_by_host(**opts)
        self.assertTrue(result["original_v9_source_never_written"])
        status=assert_v9_source_matches_snapshot(
            original_data_root=self.fixture.original.data,
            original_code_root=self.fixture.original.code,
            original_backup=self.fixture.original.backup,
            pinned_manifest_sha256=self.fixture.original.pin,
        )
        self.assertTrue(status["original_v9_snapshot_still_current"])

    def test_racing_original_v9_write_after_staging_never_returns_green(self):
        opts=self._stager_args()
        original_copy=stage_verified_upgrade
        def stage_then_old_writer(*args,**kwargs):
            result=original_copy(*args,**kwargs)
            with sqlite3.connect(self.fixture.original.data/"scheduler.db") as db:
                db.execute(
                    "UPDATE jobs SET title='CHANGED SINCE SNAPSHOT' WHERE id=?",
                    ("job_original_mail_send",),
                )
            return result
        with patch("v10_candidate_stager.stage_verified_upgrade",
                   side_effect=stage_then_old_writer):
            with self.assertRaises(V10OriginalSourceDriftDenied):
                prepare_candidate_by_host(**opts)
        self.assertTrue(opts["staged"].exists())
        self.assertTrue(opts["rollback_rehearsal"].exists())
        # A partial clone may exist but must NEVER be called accepted.
        self.assertTrue(self.fixture.original.backup.exists())

    def test_neither_v9_source_root_nor_original_backup_can_be_staging_target(self):
        for target in (
            self.fixture.original.data,
            self.fixture.original.code,
            self.fixture.original.backup,
        ):
            with self.subTest(target=target):
                with self.assertRaises(Exception):
                    prepare_candidate_by_host(
                        mode="upgrade",staged=target,
                        original_backup=self.fixture.original.backup,
                        pinned_manifest_sha256=self.fixture.original.pin,
                        original_environment=self.fixture.old_env,
                        candidate_environment=self.fixture.new_env,
                        original_data_root=self.fixture.original.data,
                        original_code_root=self.fixture.original.code,
                        rollback_rehearsal=self.fixture.rollback,
                        runtime_uid=os.getuid(),
                        all_v9_writers_stopped=True,
                    )


if __name__=="__main__":
    unittest.main()

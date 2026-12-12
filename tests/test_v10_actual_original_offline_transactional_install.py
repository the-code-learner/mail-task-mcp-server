"""Genuine original v9 DATA+CODE one-use offline installation transactions.

All jobs and users are synthetic, locally source-backed original fixtures.
No Docker/Portainer API, no live v9 mount, no mail provider credentials.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_v10_state_transition import InstallPathsPreserveAllState
from v10_offline_transactional_candidate_controller import (
    V10OfflineInstallControllerDenied,
    begin_offline_transaction,verify_offline_transaction,
)


class RealOriginalOfflineTransactionalInstallTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name != "posix" or os.geteuid() == 0
            or os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
        ):
            self.fail("mandatory source-backed nonroot OCI transaction, no skip")
        self.fixture = InstallPathsPreserveAllState(
            "test_upgrade_transfers_all_v9_data_keys_jobs_files_and_entire_code"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.temp = tempfile.TemporaryDirectory(
            prefix="postmaster-v10-offline-ci-",dir="/tmp"
        )
        self.addCleanup(self.temp.cleanup)
        self.work=Path(self.temp.name)
        self.before=(
            hashlib.sha256((self.fixture.data/"mail-accounts.key").read_bytes()).hexdigest(),
            hashlib.sha256((self.fixture.data/"scheduler.db").read_bytes()).hexdigest(),
            hashlib.sha256((self.fixture.data/"files"/"blob").read_bytes()).hexdigest(),
            hashlib.sha256((self.fixture.backup/"postmaster-v9-backup-manifest.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(self.before[-1],self.fixture.pinned)

    def verify_original_untouched(self):
        current=(
            hashlib.sha256((self.fixture.data/"mail-accounts.key").read_bytes()).hexdigest(),
            hashlib.sha256((self.fixture.data/"scheduler.db").read_bytes()).hexdigest(),
            hashlib.sha256((self.fixture.data/"files"/"blob").read_bytes()).hexdigest(),
            hashlib.sha256((self.fixture.backup/"postmaster-v9-backup-manifest.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(self.before,current)

    def upgraded(self,name="one"):
        return begin_offline_transaction(
            self.work,name,mode="upgrade",
            original_backup=self.fixture.backup,
            pinned_manifest_sha256=self.fixture.pinned,
        )

    def verify_upgrade(self,name="one"):
        return verify_offline_transaction(
            self.work,name,mode="upgrade",
            original_backup=self.fixture.backup,
            pinned_manifest_sha256=self.fixture.pinned,
        )

    def test_actual_original_v9_snapshot_upgrade_stages_all_keys_jobs_files_and_code_and_restores_v9(self):
        receipt=self.upgraded()
        self.assertEqual(receipt["install_mode"],"upgrade")
        self.assertTrue(receipt["verified_stage"])
        self.assertTrue(receipt["original_v9_data_and_code_restore_verified"])
        self.assertFalse(receipt["live_cutover_authorized"])
        self.assertFalse(receipt["production_ready"])
        root=self.work/"one"
        self.assertEqual(
            (root/"candidate-v10"/"data"/"mail-accounts.key").read_bytes(),
            (self.fixture.data/"mail-accounts.key").read_bytes(),
        )
        self.assertEqual(
            (root/"rollback-v9"/"code"/"current"/"VERSION").read_text(),
            "v9.8.12-beta.3",
        )
        with sqlite3.connect(root/"rollback-v9"/"data"/"scheduler.db") as db:
            row=db.execute("SELECT id,payload FROM jobs").fetchone()
        self.assertEqual(row,("deliver_later",b"\x00pending"))
        self.assertEqual(self.verify_upgrade(),receipt)
        self.verify_original_untouched()

    def test_actual_fresh_bootstrap_is_distinct_without_phantom_v9_recovery(self):
        result=begin_offline_transaction(self.work,"fresh",mode="fresh")
        self.assertEqual(result["install_mode"],"fresh")
        self.assertFalse(result["original_v9_data_and_code_restore_verified"])
        self.assertFalse((self.work/"fresh"/"rollback-v9").exists())
        self.assertEqual(
            verify_offline_transaction(self.work,"fresh",mode="fresh"),result,
        )
        self.verify_original_untouched()

    def test_original_backup_digest_pin_is_mandatory_before_claiming_any_job(self):
        with self.assertRaises(V10OfflineInstallControllerDenied):
            begin_offline_transaction(
                self.work,"bad",mode="upgrade",
                original_backup=self.fixture.backup,
                pinned_manifest_sha256="f"*64,
            )
        self.assertFalse((self.work/"bad").exists())
        self.verify_original_untouched()

    def test_new_original_stage_is_one_use_never_resumes_or_overwrites(self):
        expected=self.upgraded()
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.upgraded()
        self.assertEqual(self.verify_upgrade(),expected)
        self.verify_original_untouched()

    def test_rollback_copy_tamper_fails_even_with_intact_commit_record(self):
        self.upgraded()
        stage=self.work/"one"/"rollback-v9"/"data"/"mail-accounts.key"
        stage.write_bytes(b"ATTACKER REPLACED ENCRYPTION KEY")
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        self.verify_original_untouched()

    def test_stage_data_tamper_fails_even_with_all_phase_checkpoints(self):
        self.upgraded()
        target=self.work/"one"/"candidate-v10"/"data"/"files"/"blob"
        target.write_bytes(b"ATTACKER CHANGED FILE")
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        self.verify_original_untouched()

    def test_private_journal_duplicate_keys_cannot_be_accepted_as_valid(self):
        self.upgraded()
        marker=self.work/"one"/"intent.v1.json"
        marker.write_text('{"schema":1,"schema":1,"mode":"upgrade"}')
        marker.chmod(0o600)
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        self.verify_original_untouched()

    def test_missing_stage_checkpoint_quarantines_even_complete_file_copy(self):
        self.upgraded()
        (self.work/"one"/"stage.v1.json").unlink()
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.upgraded()
        self.verify_original_untouched()

    def test_world_readable_intent_or_symlink_stops_reopen(self):
        self.upgraded()
        marker=self.work/"one"/"intent.v1.json"
        marker.chmod(0o644)
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        marker.chmod(0o600)
        marker.unlink()
        marker.symlink_to(self.work/"one"/"verified.v1.json")
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        self.verify_original_untouched()

    def test_foreign_file_in_job_refused_without_auto_removal(self):
        self.upgraded()
        foreign=self.work/"one"/"rogue.txt"
        foreign.write_bytes(b"foreign fixture")
        with self.assertRaises(V10OfflineInstallControllerDenied):
            self.verify_upgrade()
        self.assertTrue(foreign.exists())
        self.verify_original_untouched()

    def test_install_origin_cannot_switch_on_existing_immutable_journal(self):
        self.upgraded()
        with self.assertRaises(V10OfflineInstallControllerDenied):
            verify_offline_transaction(self.work,"one",mode="fresh")
        with self.assertRaises(V10OfflineInstallControllerDenied):
            begin_offline_transaction(self.work,"fresh-mix",mode="fresh",
                                      original_backup=self.fixture.backup)
        self.verify_original_untouched()

    def test_workspace_must_be_owned_private_top_level_tmp_not_an_operator_volume(self):
        out=self.work/"nested"
        out.mkdir(mode=0o700)
        with self.assertRaises(V10OfflineInstallControllerDenied):
            begin_offline_transaction(out,"unsafe",mode="fresh")
        self.assertFalse((out/"unsafe").exists())
        self.work.chmod(0o755)
        try:
            with self.assertRaises(V10OfflineInstallControllerDenied):
                begin_offline_transaction(self.work,"unsafe",mode="fresh")
        finally:
            self.work.chmod(0o700)
        self.verify_original_untouched()

    def test_live_smtp_environment_forbidden_even_for_fresh_source(self):
        with patch.dict(os.environ,{"SMTP_HOST":"smtp.operator.example"},clear=False):
            with self.assertRaises(V10OfflineInstallControllerDenied):
                begin_offline_transaction(self.work,"unsafe",mode="fresh")
        self.assertFalse((self.work/"unsafe").exists())
        self.verify_original_untouched()

    def test_cross_process_two_writers_one_wins_and_original_backup_unchanged(self):
        script=r"""
import json,sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
from v10_offline_transactional_candidate_controller import (
    begin_offline_transaction,V10OfflineInstallControllerDenied,
)
try:
    result=begin_offline_transaction(
        Path(sys.argv[1]),"race",mode="fresh",
    )
    print("CLAIMED",flush=True)
except V10OfflineInstallControllerDenied:
    print("DENIED",flush=True)
"""
        params=[sys.executable,"-c",script,str(self.work)]
        a=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        b=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: a.poll() is None and a.kill())
        self.addCleanup(lambda: b.poll() is None and b.kill())
        result=[p.communicate(timeout=18)[0].decode().strip() for p in (a,b)]
        self.assertEqual(sorted(result),["CLAIMED","DENIED"])
        self.assertEqual(a.returncode,0)
        self.assertEqual(b.returncode,0)
        self.assertTrue(
            verify_offline_transaction(self.work,"race",mode="fresh")["verified_stage"],
        )
        self.verify_original_untouched()

    def test_real_sigkill_mid_stage_quarantines_and_never_implicitly_resumes(self):
        script=r"""
import os,signal,sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
import v10_offline_transactional_candidate_controller as tx
real=tx.prepare_fresh
def kill_after(*args,**kwargs):
    real(*args,**kwargs)
    os.kill(os.getpid(),signal.SIGKILL)
tx.prepare_fresh=kill_after
tx.begin_offline_transaction(Path(sys.argv[1]),"crash",mode="fresh")
"""
        proc=subprocess.Popen(
            [sys.executable,"-c",script,str(self.work)],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        )
        self.assertEqual(proc.wait(timeout=15),-signal.SIGKILL)
        crash=self.work/"crash"
        self.assertTrue((crash/"claim.v1.json").is_file())
        self.assertTrue((crash/"candidate-v10").is_dir())
        self.assertFalse((crash/"verified.v1.json").exists())
        with self.assertRaises(V10OfflineInstallControllerDenied):
            verify_offline_transaction(self.work,"crash",mode="fresh")
        with self.assertRaises(V10OfflineInstallControllerDenied):
            begin_offline_transaction(self.work,"crash",mode="fresh")
        self.verify_original_untouched()


if __name__=="__main__":
    unittest.main()

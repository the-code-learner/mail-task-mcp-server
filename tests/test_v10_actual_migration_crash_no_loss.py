"""Original source-backed migration process crash and race isolation.

Five REAL Linux forked process cases on temporary synthetic v9 source/backup:
two SIGKILLs during upgrade, one SIGKILL during fresh origin,
one SIGKILL during rollback, and two racing upgrade processes.
No Docker, real v9 volume, SMTP/IMAP/network or production cutover.
"""
from __future__ import annotations

import os
from pathlib import Path
import signal
import time
import unittest
from unittest.mock import patch

from test_v10_state_transition import InstallPathsPreserveAllState
from v10_migration_safety import inventory,verify_backup
import v10_state_transition as transition
import v10_v9_restore_rehearsal as restore


class RealOriginalMigrationSIGKILLRecoveryTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os,"fork") or os.name!="posix":
            self.fail("real Linux fork is mandatory, never skip")
        self.fixture=InstallPathsPreserveAllState(
            "test_upgrade_transfers_all_v9_data_keys_jobs_files_and_entire_code"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.root
        self.backup=self.fixture.backup
        self.pin=self.fixture.pinned
        self.originals=(self.fixture.data,self.fixture.code)
        self.expected_records=inventory({
            "data":self.originals[0],"code":self.originals[1]
        })[0]

    def _wait(self,pid:int)->int:
        deadline=time.monotonic()+35
        while True:
            finished,status=os.waitpid(pid,os.WNOHANG)
            if finished==pid:
                return status
            if time.monotonic()>=deadline:
                os.kill(pid,signal.SIGKILL)
                os.waitpid(pid,0)
                self.fail("migration child did not exit within bounded test")
            time.sleep(.02)

    def _child_killed(self,operation)->None:
        pid=os.fork()
        if pid==0:
            try:
                operation()
            except BaseException:
                os._exit(201)
            os._exit(202)
        state=self._wait(pid)
        self.assertTrue(os.WIFSIGNALED(state),
                        "original migration must die from real OS signal")
        self.assertEqual(os.WTERMSIG(state),signal.SIGKILL)

    def _original_backup_preserved(self):
        self.assertEqual(inventory({
            "data":self.originals[0],"code":self.originals[1]
        })[0],self.expected_records)
        self.assertTrue(verify_backup(self.backup)["ok"])
        self.assertFalse((self.backup/"data"/transition.MARKER).exists())

    def _stage(self,destination):
        return transition.stage_verified_upgrade(
            self.backup,destination,expected_manifest_sha256=self.pin,
            protected=self.originals,
        )

    def test_real_sigkill_after_partial_original_data_copy_denies_stage(self):
        dest=self.root/"crashed-data-stage"
        def child():
            def partial_copy(source,target,*args,**kwargs):
                target=Path(target)
                target.mkdir(mode=0o700)
                (target/"incomplete-original-v9").write_bytes(b"partial")
                os.kill(os.getpid(),signal.SIGKILL)
            transition.shutil.copytree=partial_copy
            self._stage(dest)
        self._child_killed(child)
        self.assertTrue((dest/"data"/"incomplete-original-v9").exists())
        with self.assertRaises(transition.V10StageDenied):
            transition.verify_upgrade_stage(
                self.backup,dest,expected_manifest_sha256=self.pin,
            )
        with self.assertRaises(transition.V10StageDenied):
            self._stage(dest)
        self._original_backup_preserved()
        clean=self._stage(self.root/"replacement-clean-stage")
        self.assertTrue(clean["ok"])
        self.assertFalse(clean["activation_allowed"])

    def test_real_sigkill_after_original_data_and_code_before_commit_denied(self):
        dest=self.root/"crashed-code-stage"
        def child():
            original_copytree=transition.shutil.copytree
            def kill_before_marker(*args,**kwargs):
                output=original_copytree(*args,**kwargs)
                # shutil.copytree recurses through data subdirectories;
                # a call counter could kill BEFORE original code was copied.
                # Kill deterministically only after the actual TOP-LEVEL
                # legacy-code archive copy has fully returned.
                if Path(args[1])==dest/"data"/transition.CODE_ARCHIVE:
                    os.kill(os.getpid(),signal.SIGKILL)
                return output
            transition.shutil.copytree=kill_before_marker
            self._stage(dest)
        self._child_killed(child)
        self.assertTrue((dest/"data"/transition.CODE_ARCHIVE).exists())
        self.assertFalse((dest/"data"/transition.MARKER).exists())
        with self.assertRaises(transition.V10StageDenied):
            transition.verify_upgrade_stage(
                self.backup,dest,expected_manifest_sha256=self.pin,
            )
        self._original_backup_preserved()
        self.assertFalse(self._stage(self.root/"new-recovery-stage")["activation_allowed"])

    def test_real_sigkill_fresh_marker_does_not_create_approved_install(self):
        dest=self.root/"interrupted-fresh"
        def child():
            def interrupted_marker(path,value):
                Path(path).write_bytes(b'{"truncated":')
                os.kill(os.getpid(),signal.SIGKILL)
            transition._write_private_json=interrupted_marker
            transition.prepare_fresh(dest,protected=self.originals)
        self._child_killed(child)
        with self.assertRaises(transition.V10StageDenied):
            transition.verify_fresh(dest)
        with self.assertRaises(transition.V10StageDenied):
            transition.prepare_fresh(dest,protected=self.originals)
        self._original_backup_preserved()
        fresh=transition.prepare_fresh(
            self.root/"new-safe-fresh",protected=self.originals,
        )
        self.assertFalse(fresh["activation_allowed"])

    def test_real_sigkill_during_restore_never_destroys_verified_backup(self):
        dest=self.root/"interrupted-v9-rollback"
        def child():
            original_copytree=restore.shutil.copytree
            def kill_after_first_tree(*args,**kwargs):
                result=original_copytree(*args,**kwargs)
                # Reentrant shutil.copytree visits nested directories;
                # kill only once the entire original v9 DATA tree was
                # copied, before the original CODE tree begins.
                if Path(args[1])==dest/"data":
                    os.kill(os.getpid(),signal.SIGKILL)
                return result
            restore.shutil.copytree=kill_after_first_tree
            restore.rehearse_v9_restore(
                self.backup,dest,expected_manifest_sha256=self.pin,
                protected=self.originals,
            )
        self._child_killed(child)
        self.assertTrue((dest/"data").exists())
        self.assertEqual(
            (dest/"data"/"mail-accounts.key").read_bytes(),
            (self.backup/"data"/"mail-accounts.key").read_bytes(),
        )
        self.assertFalse((dest/"code").exists())
        with self.assertRaises(restore.V10RollbackRehearsalDenied):
            restore.verify_v9_restore_rehearsal(
                self.backup,dest,expected_manifest_sha256=self.pin,
            )
        self._original_backup_preserved()
        new=restore.rehearse_v9_restore(
            self.backup,self.root/"recover-new-v9",
            expected_manifest_sha256=self.pin,protected=self.originals,
        )
        self.assertTrue(new["original_v9_data_and_code_roots_restored"])
        self.assertFalse(new["live_cutover_authorized"])

    def _claim_destination_between_check_and_mkdir(self,original):
        def collision(destination,protected):
            target=original(destination,protected)
            target.mkdir(mode=0o700)
            (target/"already-owned.txt").write_bytes(b"existing private claim")
            return target
        return collision

    def _assert_collision_did_not_overwrite(self,destination):
        self.assertEqual(
            (destination/"already-owned.txt").read_bytes(),
            b"existing private claim",
        )
        self.assertEqual(
            sorted(p.name for p in destination.iterdir()),
            ["already-owned.txt"],
        )
        self._original_backup_preserved()

    def test_fresh_mkdir_claim_race_denies_without_reusing_existing_path(self):
        target=self.root/"fresh-race-claim"
        orig=transition._safe_destination
        with patch.object(
            transition,"_safe_destination",
            side_effect=self._claim_destination_between_check_and_mkdir(orig)
        ):
            with self.assertRaises(transition.V10StageDenied):
                transition.prepare_fresh(target,protected=self.originals)
        self._assert_collision_did_not_overwrite(target)

    def test_upgrade_mkdir_claim_race_denies_without_reusing_existing_path(self):
        target=self.root/"upgrade-race-claim"
        orig=transition._safe_destination
        with patch.object(
            transition,"_safe_destination",
            side_effect=self._claim_destination_between_check_and_mkdir(orig)
        ):
            with self.assertRaises(transition.V10StageDenied):
                self._stage(target)
        self._assert_collision_did_not_overwrite(target)

    def test_rollback_mkdir_claim_race_denies_without_reusing_existing_path(self):
        target=self.root/"rollback-race-claim"
        orig=restore._safe_destination
        with patch.object(
            restore,"_safe_destination",
            side_effect=self._claim_destination_between_check_and_mkdir(orig)
        ):
            with self.assertRaises(restore.V10RollbackRehearsalDenied):
                restore.rehearse_v9_restore(
                    self.backup,target,expected_manifest_sha256=self.pin,
                    protected=self.originals,
                )
        self._assert_collision_did_not_overwrite(target)

    def test_two_real_os_processes_compete_for_same_stage_exactly_one_wins(self):
        dest=self.root/"simultaneous-stage"
        start_read,start_write=os.pipe()
        result_read,result_write=os.pipe()
        pids=[]
        try:
            for _ in range(2):
                pid=os.fork()
                if pid==0:
                    os.close(start_write)
                    os.close(result_read)
                    try:
                        token=os.read(start_read,1)
                        if token!=b"S":
                            os._exit(211)
                        try:
                            result=self._stage(dest)
                            outcome=b"W" if result.get("ok") is True else b"E"
                        except transition.V10StageDenied:
                            outcome=b"D"
                        except BaseException:
                            outcome=b"E"
                        os.write(result_write,outcome)
                    finally:
                        os._exit(0)
                pids.append(pid)
            os.close(start_read)
            os.close(result_write)
            os.write(start_write,b"SS")
            os.close(start_write)
            for pid in list(pids):
                status=self._wait(pid)
                pids.remove(pid)
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status),0)
            outcomes=os.read(result_read,8)
            self.assertEqual(sorted(outcomes),[ord("D"),ord("W")])
            proven=transition.verify_upgrade_stage(
                self.backup,dest,expected_manifest_sha256=self.pin,
            )
            self.assertTrue(proven["ok"])
            self.assertFalse(proven["activation_allowed"])
            self._original_backup_preserved()
        finally:
            for fd in (start_read,start_write,result_read,result_write):
                try:
                    os.close(fd)
                except OSError:
                    pass
            for pid in pids:
                try:
                    os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass


if __name__=="__main__":
    unittest.main()

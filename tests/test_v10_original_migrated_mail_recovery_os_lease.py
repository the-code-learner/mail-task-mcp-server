"""17 mandatory Linux OS nonroot locking and SIGKILL recovery tests.

This suite tests actual independent OS processes, PID, flock inode,
hard/symlink attacks, non-atomic release, no pre-existing stage writes
and no ability to turn an audit receipt into SMTP authority. It uses
NO real v9 user data, network, guest, provider, SMTP or scheduler.
Original full v9 DATA+CODE validation is separately exercised by
source-backed nine-service OCI tests.
"""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
import signal
import stat
import tempfile
import unittest

from v10_original_migrated_mail_recovery_os_lease import (
    OriginalCoreRecoveryOSDenied,
    OriginalCoreMailRecoveryReadOnlyV10,
    acquire_original_core_mail_recovery_readonly_lease_v10,
)

_LOCK="original-core-recovery-v1.lock"


class OriginalCoreRecoveryOSLeaseTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or not hasattr(os,"fork") or not hasattr(fcntl,"flock")
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot Linux kernel flock and deliberate v10 dev gate mandatory")
        tmp=tempfile.TemporaryDirectory(prefix="v10-real-original-mail-recovery-")
        self.addCleanup(tmp.cleanup)
        home=Path(tmp.name).resolve()
        os.chmod(home,0o700)
        self.home=home
        self.original=home/"original-v9"
        self.original.mkdir(mode=0o700)
        self.lock=home/"separate-core-lock"
        self.lock.mkdir(mode=0o700)

    def acquire(self,**changes):
        settings={
            "lock_root":self.lock,
            "original_workspace":self.original,
            "explicit_core_host_review_only":True,
        }
        settings.update(changes)
        return acquire_original_core_mail_recovery_readonly_lease_v10(
            **settings,
        )

    @staticmethod
    def child_exit(call):
        pid=os.fork()
        if pid==0:
            try:
                call()
            except BaseException:
                os._exit(88)
            os._exit(0)
        got,status=os.waitpid(pid,0)
        assert got==pid
        if os.WIFEXITED(status):
            return os.WEXITSTATUS(status)
        if os.WIFSIGNALED(status):
            return -os.WTERMSIG(status)
        return -999

    def test_one_host_obtains_real_kernel_exclusive_flock(self):
        with self.acquire() as hold:
            hold._active()
            fd=os.open(self.lock/_LOCK,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:
                os.close(fd)
        self.assertTrue((self.lock/_LOCK).exists())

    def test_independent_child_cannot_acquire_existing_held_owner_lock(self):
        with self.acquire():
            def child():
                try:
                    self.acquire()
                except OriginalCoreRecoveryOSDenied:
                    os._exit(0)
                os._exit(91)
            self.assertEqual(self.child_exit(child),0)

    def test_sigkill_of_actual_owner_frees_kernel_lock_without_deleting_inode(self):
        reader,writer=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(reader)
            try:
                lease=self.acquire()
                lease._active()
                os.write(writer,b"LOCKED")
                os.kill(os.getpid(),signal.SIGKILL)
            except BaseException:
                os._exit(92)
            os._exit(93)
        os.close(writer)
        try:
            self.assertEqual(os.read(reader,6),b"LOCKED")
        finally:
            os.close(reader)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
        old=(self.lock/_LOCK).stat()
        with self.acquire() as recovered:
            recovered._active()
            new=(self.lock/_LOCK).stat()
            self.assertEqual((old.st_dev,old.st_ino),(new.st_dev,new.st_ino))
        self.assertEqual(list(self.original.iterdir()),[])

    def test_child_cannot_unlock_parent_inherited_flower_file_description(self):
        with self.acquire() as lease:
            self.assertEqual(self.child_exit(lease.release),0)
            lease._active()
            with self.assertRaises(OriginalCoreRecoveryOSDenied):
                self.acquire()
            self.assertEqual(list(self.original.iterdir()),[])

    def test_no_second_host_lease_until_first_releases(self):
        first=self.acquire()
        try:
            with self.assertRaises(OriginalCoreRecoveryOSDenied):
                self.acquire()
            first._active()
        finally:
            first.release()
        with self.acquire() as second:
            second._active()

    def test_release_is_idempotent_and_inode_never_unlinked(self):
        first=self.acquire()
        inode=(self.lock/_LOCK).stat().st_ino
        first.release()
        first.release()
        self.assertTrue((self.lock/_LOCK).is_file())
        self.assertEqual((self.lock/_LOCK).stat().st_ino,inode)
        with self.acquire() as again:
            again._active()

    def test_no_original_backup_workspace_or_stage_file_is_created(self):
        before=list(self.original.iterdir())
        with self.acquire():
            pass
        self.assertEqual(before,list(self.original.iterdir()))
        self.assertEqual([x.name for x in self.lock.iterdir()],[_LOCK])

    def test_preexisting_symlink_at_original_lock_path_is_denied(self):
        (self.lock/_LOCK).symlink_to(self.original)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire()
        self.assertEqual(list(self.original.iterdir()),[])

    def test_preexisting_world_readable_or_nonempty_lock_inode_denied(self):
        target=self.lock/_LOCK
        target.write_text("forged")
        target.chmod(0o600)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire()
        target.write_text("")
        target.chmod(0o644)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire()

    def test_hardlinked_original_kernel_lock_inode_denied(self):
        other=self.home/"another"
        other.write_bytes(b"")
        other.chmod(0o600)
        os.link(other,self.lock/_LOCK)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire()

    def test_untrusted_lock_directory_world_open_or_symlink_denied(self):
        self.lock.chmod(0o755)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire()
        self.lock.chmod(0o700)
        renamed=self.home/"real-directory"
        self.lock.rename(renamed)
        self.lock.symlink_to(renamed,target_is_directory=True)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire()

    def test_original_workspace_cannot_contain_lock_directory(self):
        child=self.original/"lock"
        child.mkdir(mode=0o700)
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire(lock_root=child)
        self.assertEqual(list(child.iterdir()),[])

    def test_lock_root_cannot_be_ancestor_of_original_workspace(self):
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire(lock_root=self.home)

    def test_file_replacement_mid_lease_is_detected_before_original_audit(self):
        with self.acquire() as hold:
            original=self.lock/_LOCK
            moved=self.home/"old-lock-file"
            original.rename(moved)
            original.touch(mode=0o600)
            with self.assertRaises(OriginalCoreRecoveryOSDenied):
                hold._active()

    def test_no_owner_permission_or_development_opt_in_is_denied(self):
        with self.assertRaises(OriginalCoreRecoveryOSDenied):
            self.acquire(explicit_core_host_review_only=False)
        old=os.environ.pop("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")
        try:
            with self.assertRaises(OriginalCoreRecoveryOSDenied):
                self.acquire()
        finally:
            os.environ["POSTMASTER_V10_PERSISTENCE_DEV_ONLY"]=old

    def test_readonly_audit_requires_real_signed_original_source_not_empty_stub(self):
        with self.acquire() as lease:
            with self.assertRaises(OriginalCoreRecoveryOSDenied):
                lease.verify_original_mail_restart_readonly_by_host(
                    job_id="job_original_1",
                    original_backup=self.original,
                    pinned_manifest_sha256="a"*64,
                    old_environment=self.original,
                    candidate_environment=self.original,
                    admission_host_key=b"A"*32,
                    no_send_host_key=b"B"*32,
                    adoption_host_key=b"C"*32,
                    runtime_generation_sha256="d"*64,
                    owner_host_hmac_key=b"D"*32,
                    access_bridge=None,
                    original_owner_for_verified_identity=lambda _:None,
                )
            lease._active()
            self.assertEqual(list(self.original.iterdir()),[])

    def test_receipt_type_explicitly_cannot_authorize_smtp_or_replay(self):
        from dataclasses import fields
        names={field.name for field in fields(OriginalCoreMailRecoveryReadOnlyV10)}
        for forbidden in (
            "send_email","smtp_transport","process_once",
            "host_secret","raw_recipient","subject","job_id",
            "original_smtp_operation","core_owner_session",
        ):
            self.assertNotIn(forbidden,names)
        receipt=OriginalCoreMailRecoveryReadOnlyV10(
            original_mail_count=1,historical_mail_count=0,
            quarantined_count=1,
            classification_counts=(("quarantine_smtp_outcome_unknown",1),),
        )
        self.assertFalse(receipt.automatic_replay_allowed)
        self.assertFalse(receipt.mail_sender_or_worker_started)
        self.assertFalse(receipt.live_cutover_authorized)
        self.assertFalse(receipt.production_ready)


if __name__=="__main__":
    unittest.main()

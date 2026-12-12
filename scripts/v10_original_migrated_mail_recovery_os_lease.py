"""OS-exclusive, source-attested, NO-SEND original migrated mail recovery gate.

The original v9 DATA+CODE, rollback, working scheduler and owner SMTP WAL
are all independently verified by the EXISTING full original restart audit.
This gate adds an actual Linux flock reservation across competing Core
processes around that audit and keeps no authority to send. A SIGKILL
drops the kernel file lock; the NEXT process can only re-audit and
quarantine, not rewind a scheduler row, re-arm SMTP, or start a worker.

The lock inode persists and is NEVER unlinked. It lives in a separate,
pre-created host-owned private directory OUTSIDE the original v9 or
candidate-v10 tree. Avoiding unlink prevents split-brain locking.
Provider-neutral original Core only. This is NOT a production supervisor.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import fcntl
import hmac
import os
from pathlib import Path
import stat
from types import MappingProxyType
from typing import Any,Callable,Mapping

_LOCK_NAME="original-core-recovery-v1.lock"
_RECOVERY_KIND="postmaster.v10.preproduction.original-migrated-smtp-recovery-os-exclusive.v1"
_AUDIT_KIND="postmaster.v10.preproduction.original-migrated-smtp-restart-audit.v1"
_STATES=(
    "scheduled_no_consent",
    "scheduled_approved_unclaimed",
    "scheduled_owner_revoked",
    "quarantine_claimed_before_smtp_wal",
    "quarantine_pretransport_failure",
    "quarantine_smtp_outcome_unknown",
    "quarantine_server_accepted_before_local_finish",
    "quarantine_operator_review",
    "server_accepted_complete",
)
_QUARANTINE=frozenset(x for x in _STATES if x.startswith("quarantine_"))


class OriginalCoreRecoveryOSDenied(PermissionError):
    """Fixed refusal; no owner, job, key, email or file path is leaked."""


def _deny()->None:
    raise OriginalCoreRecoveryOSDenied(
        "original Core v10 mail restart recovery not admitted; never replay"
    )


def _private_directory(path:Path)->os.stat_result:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or path!=path.resolve(strict=True)
    ):
        _deny()
    try:
        info=path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o700
        ):
            _deny()
        return info
    except (OSError,ValueError,RuntimeError):
        _deny()


def _private_lock_inode(fd:int,path:Path)->os.stat_result:
    try:
        mine=os.fstat(fd)
        other=path.lstat()
        if any((
            not stat.S_ISREG(mine.st_mode),
            mine.st_uid!=os.geteuid(),
            stat.S_IMODE(mine.st_mode)!=0o600,
            mine.st_nlink!=1,
            mine.st_dev!=other.st_dev,
            mine.st_ino!=other.st_ino,
            not stat.S_ISREG(other.st_mode),
            other.st_uid!=os.geteuid(),
            stat.S_IMODE(other.st_mode)!=0o600,
            other.st_nlink!=1,
            mine.st_size!=0,
        )):
            _deny()
        return mine
    except (OSError,ValueError):
        _deny()


@dataclass(frozen=True)
class OriginalCoreMailRecoveryReadOnlyV10:
    """Diagnostic, NEVER a worker/SMTP capability or consent."""
    original_mail_count:int
    historical_mail_count:int
    quarantined_count:int
    classification_counts:tuple[tuple[str,int],...]
    kind:str=_RECOVERY_KIND
    original_backup_restored_and_verified:bool=True
    signed_owner_journal_verified:bool=True
    os_exclusive_recovery_held_on_readback:bool=True
    scheduler_write_performed:bool=False
    mail_sender_or_worker_started:bool=False
    automatic_replay_allowed:bool=False
    owner_signed_new_operation_required:bool=True
    live_cutover_authorized:bool=False
    production_ready:bool=False


class OriginalCoreMailOSRecoveryLeaseV10:
    """PID-bound kernel lock; never share with a guest or across fork.

    Kernel flock acquisition is nonblocking. Losing the OS process
    releases it without any later lease-steal timeout/retry. All
    original state is independently source-verified on each inspection.
    """
    def __init__(
        self,*,fd:int,lock_root:Path,lock_path:Path,
        expected_root_inode:tuple[int,int],
        original_workspace:Path,
    )->None:
        self._fd=fd
        self._root=lock_root
        self._path=lock_path
        self._root_inode=expected_root_inode
        self._workspace=original_workspace
        self._pid=os.getpid()
        self._closed=False

    def _active(self)->None:
        if (
            self._closed or self._fd<0 or os.getpid()!=self._pid
            or self._path.name!=_LOCK_NAME
        ):
            _deny()
        directory=_private_directory(self._root)
        if (
            (directory.st_dev,directory.st_ino)!=self._root_inode
            or self._path.parent!=self._root
        ):
            _deny()
        _private_lock_inode(self._fd,self._path)

    def verify_original_mail_restart_readonly_by_host(
        self,*,job_id:str,original_backup:Path,
        pinned_manifest_sha256:str,
        old_environment:Path,candidate_environment:Path,
        admission_host_key:bytes,no_send_host_key:bytes,
        adoption_host_key:bytes,runtime_generation_sha256:str,
        owner_host_hmac_key:bytes,access_bridge:object,
        original_owner_for_verified_identity:Callable,
        scheduler_relative:str="scheduler.db",
        reliability_relative:str="analytics.db",
    )->OriginalCoreMailRecoveryReadOnlyV10:
        """Full ORIGINAL signed v9 admission under one actual kernel flock.

        No mail/guest/worker objects are constructed by this method.
        This may be called repeatedly, always from real live source;
        a prior report cannot be exchanged for permission to send.
        """
        self._active()
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(job_id,str) or not job_id
            or not isinstance(original_backup,Path)
            or not isinstance(old_environment,Path)
            or not isinstance(candidate_environment,Path)
            or not callable(original_owner_for_verified_identity)
        ):
            _deny()
        try:
            # There is no implicit default or overrideable guest-supplied
            # verifier; only the real canonical original v9 source/restore
            # checker and its signed Core RS256 owner WAL run.
            from v10_original_migrated_mail_restart_audit import (
                audit_original_migrated_mail_restart,
            )
            state=audit_original_migrated_mail_restart(
                workspace=self._workspace,job_id=job_id,
                original_backup=original_backup,
                pinned_manifest_sha256=pinned_manifest_sha256,
                old_environment=old_environment,
                candidate_environment=candidate_environment,
                runtime_uid=os.geteuid(),
                admission_host_key=admission_host_key,
                no_send_host_key=no_send_host_key,
                adoption_host_key=adoption_host_key,
                runtime_generation_sha256=runtime_generation_sha256,
                owner_host_hmac_key=owner_host_hmac_key,
                access_bridge=access_bridge,
                original_owner_for_verified_identity=
                    original_owner_for_verified_identity,
                scheduler_relative=scheduler_relative,
                reliability_relative=reliability_relative,
            )
            self._active()
            if (
                type(state) is not dict
                or state.get("kind")!=_AUDIT_KIND
                or state.get(
                    "source_pinned_full_v9_data_code_restore_verified"
                ) is not True
                or state.get(
                    "original_nine_service_and_private_crypto_verified"
                ) is not True
                or state.get(
                    "private_source_witness_host_hmac_verified"
                ) is not True
                or state.get(
                    "signed_original_owner_wal_integrity_verified"
                ) is not True
                or state.get("working_scheduler_write_performed") is not False
                or state.get(
                    "original_v9_backup_or_rollback_changed"
                ) is not False
                or state.get(
                    "worker_or_smtp_transport_started"
                ) is not False
                or state.get(
                    "automatic_restart_or_smtp_replay_allowed"
                ) is not False
                or state.get("live_cutover_authorized") is not False
                or state.get("production_ready") is not False
                or state.get(
                    "fresh_owner_signed_new_operation_required_for_manual_resolution"
                ) is not True
            ):
                _deny()
            counts=tuple((name,state.get(name)) for name in _STATES)
            if any(type(n) is not int or n<0 for _,n in counts):
                _deny()
            originals=state.get("original_scheduled_mail_count")
            history=state.get("historical_mail_count")
            quarantine=state.get("quarantined_original_mail_count")
            if (
                type(originals) is not int or originals<0
                or type(history) is not int or history<0
                or type(quarantine) is not int or quarantine<0
                or sum(value for _,value in counts)!=originals
                or sum(value for name,value in counts if name in _QUARANTINE)
                    !=quarantine
            ):
                _deny()
            return OriginalCoreMailRecoveryReadOnlyV10(
                original_mail_count=originals,
                historical_mail_count=history,
                quarantined_count=quarantine,
                classification_counts=counts,
            )
        except Exception:
            _deny()

    def release(self)->None:
        """Never unlink! PID check prevents child unlocking parent flock."""
        if self._closed:
            return
        if os.getpid()!=self._pid:
            # An inherited fd refers to the same flock file description.
            # Closing the child's copy is safe; LOCK_UN would unlock
            # the parent's still-live reservation.
            fd=self._fd
            self._fd=-1
            self._closed=True
            if fd>=0:
                os.close(fd)
            return
        fd=self._fd
        self._fd=-1
        self._closed=True
        if fd>=0:
            try:
                fcntl.flock(fd,fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def __enter__(self)->"OriginalCoreMailOSRecoveryLeaseV10":
        self._active()
        return self

    def __exit__(self,typ,value,traceback)->None:
        self.release()


def acquire_original_core_mail_recovery_readonly_lease_v10(
    *,lock_root:Path,original_workspace:Path,
    explicit_core_host_review_only:bool=False,
)->OriginalCoreMailOSRecoveryLeaseV10:
    """Acquire one ORIGINAL PID-bound host lock with zero execution rights.

    Host creates lock_root (0700) in an independent writable scratch
    tree, physically distinct from ORIGINAL v9 DATA+CODE, original
    rollback and candidate-v10. This factory never creates a directory
    or touches the original workspace. The empty lock file persists.
    """
    if (
        os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or explicit_core_host_review_only is not True
        or not isinstance(lock_root,Path)
        or not isinstance(original_workspace,Path)
        or not original_workspace.is_absolute()
    ):
        _deny()
    root_stat=_private_directory(lock_root)
    if (
        original_workspace.is_symlink()
        or original_workspace!=original_workspace.resolve(strict=True)
        or lock_root==original_workspace
        or lock_root in original_workspace.parents
        or original_workspace in lock_root.parents
    ):
        _deny()
    # Do NOT create or modify any source, stage, backup or rollback file.
    path=lock_root/_LOCK_NAME
    fd=-1
    try:
        fd=os.open(
            path,
            os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,
            0o600,
        )
        _private_lock_inode(fd,path)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except (BlockingIOError,OSError):
            _deny()
        _private_lock_inode(fd,path)
        root_again=_private_directory(lock_root)
        if (
            (root_stat.st_dev,root_stat.st_ino)
            !=(root_again.st_dev,root_again.st_ino)
        ):
            _deny()
        os.fsync(fd)
        parent_fd=os.open(
            lock_root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,
        )
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        lease=OriginalCoreMailOSRecoveryLeaseV10(
            fd=fd,lock_root=lock_root,
            lock_path=path,
            expected_root_inode=(root_stat.st_dev,root_stat.st_ino),
            original_workspace=original_workspace,
        )
        lease._active()
        fd=-1
        return lease
    except (OSError,RuntimeError,ValueError,OriginalCoreRecoveryOSDenied):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


__all__=(
    "OriginalCoreRecoveryOSDenied",
    "OriginalCoreMailRecoveryReadOnlyV10",
    "OriginalCoreMailOSRecoveryLeaseV10",
    "acquire_original_core_mail_recovery_readonly_lease_v10",
)

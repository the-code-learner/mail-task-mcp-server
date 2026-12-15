"""ONE real host handoff: original v9 RW owners -> frozen DATA+CODE -> RO OCI.

GitHub Actions disposable Linux synthetic source ONLY. Unlike separate
component proofs, THIS ONE root-host controller owns FIVE simultaneously
live original-data read/write surfaces: two native SQLite processes, two
independent Docker SQLite writers, and an unknown Docker bind alias
with restart=always. It disarms ONLY its own CI-created CID, terminates
and pidfd-reaps each actor, removes restartable Docker source mounts,
and in the SAME EXCLUSIVE host window launches a truly independent
original nine-service DATA+CODE source-verification/migration OCI.

Never touch installed v9/Portainer, never grant production authority.
Not a real host-global writer/restart lock: a hostile privileged actor
or external orchestrator can start later. That missing control is a
real deployment blocker and is never represented as proven.
"""
from __future__ import annotations

from contextlib import nullcontext
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from v10_original_v9_host_writer_pidfd_handoff import (
    _source_host_root,_pidfd_exited,_run,
)
from v10_original_v9_multiwriter_host_handoff import (
    _start_holder,_stop_holder,_intruder,
)
from v10_original_v9_native_host_handoff import (
    _start as _start_native,
    _stop as _stop_native,
)
from v10_original_v9_docker_policy_disarm_handoff import _state
from v10_original_v9_docker_writer_inventory import (
    inspect_running_writer_mounts,OriginalWriterInventoryDenied,
)
from v10_original_v9_native_host_procfs_admission import (
    require_no_native_original_writers,OriginalNativeWriterDenied,
)
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_inotify_source_guard import OriginalSourceInotifyWatch
from v10_original_v9_continuous_source_watch_handoff import (
    _verify_across_independent_oci,
)
from v10_original_v9_docker_event_lifecycle_guard import (
    require_expected_single_ro_oci,
)

_DENIED="v10 original synthetic one-host full writer to RO OCI handoff denied"


def _deny()->None:
    raise RuntimeError(_DENIED)


def _assert_original_not_quiet(roots:tuple[Path,Path])->None:
    """A snapshot while any owned writer or restart surface exists MUST fail."""
    docker_denied=False
    native_denied=False
    try:
        inspect_running_writer_mounts(roots)
    except OriginalWriterInventoryDenied:
        docker_denied=True
    try:
        require_no_native_original_writers(roots)
    except OriginalNativeWriterDenied:
        native_denied=True
    if not (docker_denied or native_denied):
        _deny()


def _require_quiet_host(roots:tuple[Path,Path])->None:
    if inspect_running_writer_mounts(roots)!=0:
        _deny()
    require_no_native_original_writers(roots)


def _owned_marker_cleanup(root:Path)->None:
    # Each marker is created by a freshly launched CI-owned guest or
    # native fixture outside original DATA/CODE. No wildcard deletion.
    for name in (
        "synthetic-writer.ready",
        "synthetic-scheduler-writer.ready",
        "synthetic-native-analytics.ready",
        "synthetic-native-scheduler.ready",
    ):
        marker=root/name
        if marker.is_symlink():
            _deny()
        if not marker.exists():
            continue
        s=marker.lstat()
        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_nlink!=1
            or s.st_uid not in (0,65532)
            or stat.S_IMODE(s.st_mode)!=0o600
        ):
            _deny()
        # Do not read mail/SQL contents; these are synthetic fixed marker
        # names and cannot exist on an actual v9 source root.
        marker.unlink()


def _host(*,synthetic_superblock_fence=None)->dict:
    # _source_host_root authenticates EXACT GitHub Actions runner, UID0,
    # its private synthetic original nine-service fixture under RUNNER_TEMP,
    # source folder/owner, GITHUB_RUN_ID and reviewed repository root.
    root,workspace,image=_source_host_root()
    if (
        os.environ.get("GITHUB_ACTIONS")!="true"
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or os.geteuid()!=0 or os.getegid()!=0
        or not hasattr(os,"pidfd_open")
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()
    protected=(root/"data",root/"code")
    if (
        not (root/"env").is_dir()
        or not (protected[0]/"analytics.db").is_file()
        or not (protected[0]/"scheduler.db").is_file()
    ):
        _deny()
    # Lock belongs to the CI host outside DATA+CODE. This flock is
    # cooperative, NOT a global host authority or a privileged file lock.
    # Dedicated superblock mode keeps the cooperative lock OUTSIDE the
    # frozen filesystem, so it remains RO even after the test controller
    # releases its lease. The ordinary fixture retains its original path.
    lock_path=(root/"synthetic-one-host-quiesce.lock" if synthetic_superblock_fence is None
               else root.parent/(root.name+".synthetic-one-host-quiesce.lock"))
    if lock_path.exists() or lock_path.is_symlink():
        _deny()
    lock=os.open(
        lock_path,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW,0o600,
    )
    native:list[tuple[subprocess.Popen,int]]=[]
    docker:list[tuple[str,int]]=[]
    unknown=""
    unknown_pidfd=-1
    ro_verified=False
    phases:set[str]=set()
    try:
        st=os.fstat(lock)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid!=0 or st.st_nlink!=1
            or stat.S_IMODE(st.st_mode)!=0o600
        ):
            _deny()
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        _require_quiet_host(protected)
        phases.add("preflight_all_host_writers_quiet")
        # No source hashes are pinned yet: a legally open legacy SQLite
        # handle might checkpoint its WAL before its final close.
        native.append(_start_native("analytics",root,workspace))
        native.append(_start_native("scheduler",root,workspace))
        docker.append(_start_holder(root,workspace,image,"analytics"))
        docker.append(_start_holder(root,workspace,image,"scheduler"))
        unknown=_intruder(root,workspace,image,restart="always")
        initial=_state(
            unknown,run_id=os.environ["GITHUB_RUN_ID"],
            data=protected[0],workspace=workspace,
        )
        if (
            initial["restart"]!="always" or not initial["running"]
            or initial["pid"]<=1 or initial["restarting"]
        ):
            _deny()
        unknown_pidfd=os.pidfd_open(initial["pid"],0)
        if _pidfd_exited(unknown_pidfd):
            _deny()
        phases.add("five_real_simultaneous_source_writers_observed")
        _assert_original_not_quiet(protected)
        # Disarm the single untrusted/unknown original RW alias
        # BEFORE kill; stopping a restart=always worker alone cannot
        # demonstrate that its source mount remains stopped.
        if _run("docker","update","--restart=no",unknown)!=unknown:
            _deny()
        policy=_state(
            unknown,run_id=os.environ["GITHUB_RUN_ID"],
            data=protected[0],workspace=workspace,
        )
        if (
            policy["restart"]!="no"
            or not policy["running"]
            or policy["pid"]!=initial["pid"]
        ):
            _deny()
        _assert_original_not_quiet(protected)
        phases.add("restart_disarmed_but_running_still_refused")
        if _run("docker","kill","--signal=KILL",unknown)!=unknown:
            _deny()
        if _run("docker","wait",unknown)!="137":
            _deny()
        deadline=time.monotonic()+10
        while not _pidfd_exited(unknown_pidfd) and time.monotonic()<deadline:
            time.sleep(.04)
        if not _pidfd_exited(unknown_pidfd):
            _deny()
        stopped=_state(
            unknown,run_id=os.environ["GITHUB_RUN_ID"],
            data=protected[0],workspace=workspace,
        )
        if (
            stopped["running"] or stopped["restarting"]
            or stopped["restart"]!="no" or stopped["pid"]!=0
        ):
            _deny()
        # Still exists as a restartable Docker source bind. Docker
        # inventory MUST deny even a stopped/no-restart source owner.
        _assert_original_not_quiet(protected)
        if _run("docker","rm",unknown)!=unknown:
            _deny()
        unknown=""
        os.close(unknown_pidfd)
        unknown_pidfd=-1
        phases.add("unknown_restartable_RW_alias_removed")
        # Both *known* Docker SQLite open-file holders are truly live and
        # independent; kill each via pre-opened Linux pidfd, await exit
        # and remove source-bound Docker mount metadata.
        for cid,pidfd in reversed(docker):
            _stop_holder(cid,pidfd)
            os.close(pidfd)
            docker.remove((cid,pidfd))
        _assert_original_not_quiet(protected)
        phases.add("both_docker_source_sqlite_writers_exited")
        # The two native writers are still holding real /proc SQLite
        # writable file descriptors. Never declare v9 frozen here.
        for child,pidfd in reversed(native):
            _stop_native(child,pidfd)
            os.close(pidfd)
            native.remove((child,pidfd))
        phases.add("both_native_source_sqlite_pidfds_exited")
        _owned_marker_cleanup(root)
        _require_quiet_host(protected)
        # Only NOW may the dedicated synthetic filesystem become globally
        # readonly. The ordinary original proof retains its existing behavior.
        with (nullcontext(None) if synthetic_superblock_fence is None else
              synthetic_superblock_fence(root,workspace,image)) as fence, \
             OriginalSourceInotifyWatch(protected) as watcher:
            watcher.assert_quiet()
            before=(
                _entry_digest(protected[0]),
                _entry_digest(protected[1]),
            )
            watcher.assert_quiet()
            _require_quiet_host(protected)
            if fence is not None:
                fence.assert_readonly()
            started=time.time_ns()
            verified=_verify_across_independent_oci(
                root,workspace,image,protected,
            )
            finished=time.time_ns()
            # This also detects transitory unrelated Docker create+start
            # while the original v9 read-only verifier was operating.
            require_expected_single_ro_oci(
                started,finished,image=image,
                run_id=os.environ["GITHUB_RUN_ID"],
            )
            watcher.assert_quiet()
            _require_quiet_host(protected)
            after=(
                _entry_digest(protected[0]),
                _entry_digest(protected[1]),
            )
            watcher.assert_quiet()
            if before!=after:
                _deny()
            if fence is not None:
                fence.assert_readonly()
            ro_verified=True
        if not ro_verified:
            _deny()
        phases.add("same_window_real_independent_original_nine_service_RO_OCI")
        if phases!={
            "preflight_all_host_writers_quiet",
            "five_real_simultaneous_source_writers_observed",
            "restart_disarmed_but_running_still_refused",
            "unknown_restartable_RW_alias_removed",
            "both_docker_source_sqlite_writers_exited",
            "both_native_source_sqlite_pidfds_exited",
            "same_window_real_independent_original_nine_service_RO_OCI",
        }:
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-v9-single-root-host-disarm-and-real-oci-handoff.v1",
            "real_concurrent_original_native_SQLite_writers":2,
            "real_concurrent_original_Docker_SQLite_writers":2,
            "real_unknown_Docker_restart_always_RW_alias":1,
            "unknown_restart_policy_disarmed_before_pidfd_stop":True,
            "stopped_original_source_Docker_mounts_removed_before_freeze":True,
            "all_four_real_SQLite_writer_processes_kernel_reaped":True,
            "original_global_Docker_and_procfs_negative_inventory_after_stop":True,
            "original_DATA_CODE_inotify_armed_during_whole_readonly_OCI":True,
            "original_DATA_CODE_inode_metadata_raw_bytes_stable":True,
            "real_nine_service_original_upgrade_in_independent_ro_OCI":True,
            "original_nine_service_encrypted_accounts_mail_and_secrets_preserved":verified[
                "strict_original_nine_service_crypto_suppression_smtp_no_replay_verified"
            ],
            "dedicated_source_superblock_readonly_during_original_OCI":synthetic_superblock_fence is not None,
            "externally_privileged_host_actor_restart_fence_proven":False,
            "original_live_v9_Portainer_stop_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
            "smtp_started":False,
        }
    except BaseException:
        _deny()
    finally:
        # Cleanup only the exact synthetic actors and their known CI
        # markers. Never kill arbitrary user-v9 CIDs, paths or services.
        for cid,pidfd in reversed(docker):
            try:
                subprocess.run(
                    ("docker","rm","--force",cid),
                    check=False,stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    close_fds=True,timeout=12,
                )
            finally:
                os.close(pidfd)
        for child,pidfd in reversed(native):
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=10)
            finally:
                os.close(pidfd)
        if unknown:
            subprocess.run(
                ("docker","rm","--force",unknown),
                check=False,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                close_fds=True,timeout=12,
            )
        if unknown_pidfd>=0:
            os.close(unknown_pidfd)
        _owned_marker_cleanup(root)
        fcntl.flock(lock,fcntl.LOCK_UN)
        os.close(lock)
        if lock_path.is_symlink():
            _deny()
        if lock_path.exists():
            info=lock_path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0:
                _deny()
            lock_path.unlink()


if __name__=="__main__":
    try:
        if sys.argv[1:]!=["host"]:
            _deny()
        print(json.dumps(_host(),sort_keys=True),flush=True)
    except BaseException:
        raise SystemExit(_DENIED) from None

"""Host-only synthetic source kernel watcher continuously wrapping RO OCI V3.

Preproduction on new GitHub runner fixtures ONLY. The host owns the
migration window, cooperative flock, full Docker/native writer scans,
Linux inotify watches, source digest before/after, and the subprocess
that creates and waits for OCI B. Any source change event fails closed.
No live-v9 process and no production/signed installer is touched.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

from v10_original_v9_docker_event_lifecycle_guard import (
    ro_name,require_expected_single_ro_oci,
    prove_transient_rw_docker_alias_denied,
)

from v10_original_v9_docker_writer_inventory import inspect_running_writer_mounts
from v10_original_v9_host_writer_pidfd_handoff import _source_host_root
from v10_original_v9_native_host_procfs_admission import require_no_native_original_writers
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_inotify_source_guard import (
    OriginalSourceInotifyWatch,OriginalSourceWatchDenied,
)

_DENIED="v10 original synthetic continuously watched source admission denied"


def _deny() -> None:
    raise RuntimeError(_DENIED)


def _require_quiet_host(roots:tuple[Path,...]) -> None:
    if inspect_running_writer_mounts(roots)!=0:
        _deny()
    require_no_native_original_writers(roots)


def _race_closed_native_writer(root:Path) -> bool:
    """Writer starts AFTER inventory and stops BEFORE next inventory.

    The test directory lives outside original v9 DATA/CODE and is
    removed after the denial exercise. No user source is written.
    """
    with tempfile.TemporaryDirectory(
        prefix="synthetic-native-after-scan-",dir=root,
    ) as directory:
        probe=Path(directory)
        file=probe/"temporary-test.db"
        file.write_bytes(b"synthetic-original-after-scan")
        test_roots=(probe,)
        _require_quiet_host(test_roots)
        with OriginalSourceInotifyWatch(test_roots) as watcher:
            watcher.assert_quiet()
            _require_quiet_host(test_roots)
            child=subprocess.run(
                [sys.executable,"-c",
                 "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                 "f=p.open('r+b'); f.seek(0); f.write(b'synthetic'); "
                 "f.flush(); f.close()",
                 str(file)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,close_fds=True,timeout=8,
            )
            if child.returncode!=0:
                _deny()
            # Both point-in-time audits now see an idle system, yet the
            # original source was touched BETWEEN the audits.
            _require_quiet_host(test_roots)
            try:
                watcher.assert_quiet()
            except OriginalSourceWatchDenied:
                return True
            _deny()


def _race_external_hardlink_after_inventory(root:Path)->bool:
    """Hardlink appears AND disappears outside source between two scans.

    Linux IN_ATTRIB on watched source inode persists even though a
    pathname-only inventory, no-link recheck and unchanged file body
    would all observe a clean source afterward. Fixture is separate
    from actual nine-service DATA/CODE and uses no Docker, mail or SMTP.
    """
    with tempfile.TemporaryDirectory(
        prefix="synthetic-outside-hardlink-race-",dir=root,
    ) as directory:
        fixture=Path(directory)
        watched=fixture/"source"
        watched.mkdir(mode=0o700)
        original=watched/"synthetic.db"
        raw=b"original disposable source hardlink race"
        original.write_bytes(raw)
        outside=fixture/"unrelated-volume-file"
        original_inode=original.stat().st_ino
        _require_quiet_host((watched,))
        with OriginalSourceInotifyWatch((watched,)) as watcher:
            watcher.assert_quiet()
            _require_quiet_host((watched,))
            os.link(original,outside,follow_symlinks=False)
            if (
                outside.stat().st_ino!=original_inode
                or original.stat().st_nlink!=2
            ):
                _deny()
            outside.unlink()
            if (
                original.stat().st_nlink!=1
                or original.stat().st_ino!=original_inode
                or original.read_bytes()!=raw
            ):
                _deny()
            # Both point-in-time inventories report no source-bound
            # writer and nlink=1 once again, but kernel event persists.
            _require_quiet_host((watched,))
            try:
                watcher.assert_quiet()
            except OriginalSourceWatchDenied:
                return True
            _deny()


def _verify_across_independent_oci(
    root:Path,workspace:str,image:str,
    roots:tuple[Path,...],
)->dict:
    # Each Docker mount must refer to the exact disposable owned root;
    # neither Docker socket nor network nor operator data enters OCI B.
    args=[
        "docker","run","--rm","--pull=never","--network=none",
        "--name",ro_name(os.environ["GITHUB_RUN_ID"]),
        "--read-only","--user","65532:65532","--cap-drop=ALL",
        "--security-opt","no-new-privileges","--pids-limit=128",
        "--memory=2g","--cpus=2",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=1073741824,mode=1777,uid=65532,gid=65532",
        "--mount",f"type=bind,source={workspace},target=/repo,readonly",
        "--mount",f"type=bind,source={root/'data'},target=/original-v9-data,readonly",
        "--mount",f"type=bind,source={root/'code'},target=/original-v9-code,readonly",
        "--mount",f"type=bind,source={root/'env'},target=/original-v9-env,readonly",
        image,"/repo/ci/v10_original_v9_nine_service_ro_mount_handoff.py","verify",
    ]
    completed=subprocess.run(
        args,check=True,close_fds=True,stdin=subprocess.DEVNULL,
        capture_output=True,text=True,timeout=120,
    )
    lines=[line.strip() for line in completed.stdout.splitlines()
           if line.strip()]
    if len(lines)!=1 or len(lines[0])>16384:
        _deny()
    try:
        evidence=json.loads(lines[0])
    except (ValueError,TypeError):
        _deny()
    if not isinstance(evidence,dict) or any(
        evidence.get(key) is not True for key in (
            "verified_original_v3_data_code_backup_and_stage",
            "source_raw_bytes_code_files_modes_and_inodes_unchanged",
            "strict_original_nine_service_crypto_suppression_smtp_no_replay_verified",
            "original_v9_data_and_code_from_separate_oci",
            "real_linux_vfs_ro_mount_on_both_original_roots",
            "v9_original_source_and_v10_target_are_disjoint",
        )
    ):
        _deny()
    if (
        evidence.get("original_nine_service_eight_sqlite_database_count")!=8
        or evidence.get("production_ready") is not False
        or evidence.get("live_cutover_authorized") is not False
        or evidence.get("original_smtp_worker_started") is not False
    ):
        _deny()
    return evidence


def _host() -> None:
    root,workspace,image=_source_host_root()
    if not _race_closed_native_writer(root):
        _deny()
    if not _race_external_hardlink_after_inventory(root):
        _deny()
    if not prove_transient_rw_docker_alias_denied(
        root,workspace,image,run_id=os.environ["GITHUB_RUN_ID"],
    ):
        _deny()
    data=root/"data"
    code=root/"code"
    roots=(data,code)
    if not (root/"env").is_dir():
        _deny()
    # This file is OUTSIDE original DATA/CODE. It cannot change their
    # state, and names/ownership are bounded to the one disposable root.
    lock_path=root/"synthetic-host-source-window.lock"
    if lock_path.exists() or lock_path.is_symlink():
        _deny()
    lock=os.open(
        lock_path,
        os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC|os.O_NOFOLLOW,
        0o600,
    )
    try:
        info=os.fstat(lock)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
            or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600
        ):
            _deny()
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        _require_quiet_host(roots)
        # Install kernel watchers BEFORE the full source pin. An
        # opportunistic process opening originals after the point-
        # in-time inventory creates an event while the watch is armed.
        with OriginalSourceInotifyWatch(roots) as watcher:
            before=(_entry_digest(data),_entry_digest(code))
            watcher.assert_quiet()
            _require_quiet_host(roots)
            watcher.assert_quiet()
            docker_window_started=time.time_ns()
            evidence=_verify_across_independent_oci(
                root,workspace,image,roots,
            )
            docker_window_finished=time.time_ns()
            # Docker daemon lifecycle covers even a newly created,
            # source-bound RW container removed before the next scan.
            require_expected_single_ro_oci(
                docker_window_started,docker_window_finished,
                image=image,run_id=os.environ["GITHUB_RUN_ID"],
            )
            watcher.assert_quiet()
            _require_quiet_host(roots)
            after=(_entry_digest(data),_entry_digest(code))
            watcher.assert_quiet()
            if after!=before:
                _deny()
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.original-v9-continuous-source-watch.v1",
            "native_after_first_scan_writer_exited_before_second_scan_denied":True,
            "outside_hardlink_created_and_unlinked_after_inventory_denied":True,
            "ephemeral_docker_rw_alias_create_start_removed_denied":True,
            "only_original_ro_oci_docker_create_start_admitted":True,
            "original_source_kernel_inotify_monitored_during_entire_ro_oci":True,
            "linux_source_file_directory_metadata_and_rename_events_denied":True,
            "docker_and_native_host_writer_inventories_clear_before_and_after":True,
            "independent_original_v3_nine_service_oci_verification":True,
            "eight_original_sqlite_databases_verified":True,
            "original_data_code_inode_metadata_and_raw_bytes_unchanged":True,
            "host_flock_is_only_cooperative":True,
            "production_ready":False,
            "live_migration_authorized":False,
            "smtp_started":False,
        },sort_keys=True))
    finally:
        try:
            fcntl.flock(lock,fcntl.LOCK_UN)
        finally:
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
        _host()
    except Exception:
        raise SystemExit(_DENIED) from None

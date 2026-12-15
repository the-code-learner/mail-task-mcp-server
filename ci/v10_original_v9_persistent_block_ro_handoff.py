"""Real persistent synthetic ext4 source, block-level RO cold reopen.

Only a private newly created sparse image and the exact loop allocation
owned by this GitHub Actions process may be formatted or mounted.
Never format a block device or use a caller-supplied existing image.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

from v10_original_v9_superblock_ro_fence_handoff import (
    _Fence,_mountinfo,_identity,_readonly,_write_denied,_run,_deny,
)
from v10_original_v9_host_writer_pidfd_handoff import _source_host_root
from v10_original_v9_one_host_quiesce_then_real_oci_handoff import _host
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_docker_writer_inventory import inspect_running_writer_mounts
from v10_original_v9_native_host_procfs_admission import require_no_native_original_writers
from v10_original_v9_inotify_source_guard import OriginalSourceInotifyWatch
from v10_original_v9_continuous_source_watch_handoff import _verify_across_independent_oci
from v10_original_v9_docker_event_lifecycle_guard import require_expected_single_ro_oci

_SIZE=1024*1024*1024
_REFUSAL="v10 disposable persistent original source fence denied"


def _file_identity(path):
    s=path.lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0
        or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size!=_SIZE):
        _deny()
    return s.st_dev,s.st_ino


def _loop_identity(loop,backing,expected,*,readonly):
    if (re.fullmatch(r"/dev/loop[0-9]+",str(loop)) is None
        or loop.is_symlink() or not stat.S_ISBLK(loop.lstat().st_mode)
        or _file_identity(backing)!=expected):
        _deny()
    # Read the kernel's actual loop association, not a command's exit
    # status or an arbitrary /dev path supplied by the caller.
    fields=_run("losetup","--list","--noheadings","--raw","--output",
                "BACK-FILE",str(loop)).stdout.strip()
    if fields!=str(backing):
        _deny()
    if _run("blockdev","--getro",str(loop)).stdout.strip()!=("1" if readonly else "0"):
        _deny()
    return loop.lstat().st_rdev


def _raw_image_sha(backing,expected):
    before=backing.lstat()
    if _file_identity(backing)!=expected:
        _deny()
    sha=hashlib.sha256()
    fd=os.open(backing,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if (s.st_dev,s.st_ino)!=expected or s.st_size!=_SIZE:
            _deny()
        os.fsync(fd)
        n=0
        while chunk:=os.read(fd,4*1024*1024):
            n+=len(chunk)
            if n>_SIZE:
                _deny()
            sha.update(chunk)
        end=os.fstat(fd)
        last=backing.lstat()
        def pin(st):
            return (st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_uid,
                    st.st_nlink,st.st_ctime_ns,st.st_mtime_ns)
        if n!=_SIZE or pin(s)!=pin(end) or pin(s)!=pin(last) or pin(s)!=pin(before):
            _deny()
    finally:
        os.close(fd)
    return sha.hexdigest()


def _roots(root):
    return root/"data",root/"code",root/"env"


def _quiet(root):
    if inspect_running_writer_mounts(_roots(root))!=0:
        _deny()
    require_no_native_original_writers(_roots(root))


def _build(root,workspace,image):
    _run("docker","run","--rm","--pull=never","--network=none","--read-only",
         "--user","65532:65532","--cap-drop=ALL","--security-opt","no-new-privileges",
         "--pids-limit=128","--memory=2g","--cpus=2","--tmpfs",
         "/tmp:rw,nosuid,nodev,size=1073741824,mode=1777,uid=65532,gid=65532",
         "--mount",f"type=bind,source={workspace},target=/repo,readonly",
         "--mount",f"type=bind,source={root},target=/export",image,
         "/repo/ci/v10_original_v9_nine_service_ro_mount_handoff.py","build",timeout=120)


def _main():
    if (
        os.name!="posix" or os.geteuid()!=0 or os.getegid()!=0
        or os.getenv("GITHUB_ACTIONS")!="true"
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not re.fullmatch(r"[0-9]{1,18}",os.getenv("GITHUB_RUN_ID",""))
        or any(os.getenv(k) for k in ("SMTP_HOST","IMAP_HOST","MAIL_EMAIL","MAIL_PASSWORD",
                                      "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET"))
    ):
        _deny()
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    workspace=Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    if not (workspace/"ci"/Path(__file__).name).is_file():
        _deny()
    image="postmaster-v10-original-nine-cross-oci:"+os.environ["GITHUB_RUN_ID"]
    previous=os.environ.get("ORIGINAL_ROOT")
    private=Path(tempfile.mkdtemp(prefix="postmaster-v10-persistent-block-",dir=temp))
    root=Path(tempfile.mkdtemp(prefix="postmaster-v10-original-nine-ro-",dir=temp))
    alias=Path(tempfile.mkdtemp(prefix="postmaster-v10-persistent-alias-",dir=temp))
    backing=private/"synthetic-original.ext4"
    fd=os.open(backing,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        os.ftruncate(fd,_SIZE)
        os.fsync(fd)
    finally:
        os.close(fd)
    expected=_file_identity(backing)
    loop=None
    device=None
    mounted=bound=block_ro=False
    root_mount=alias_mount=None
    try:
        # Format only the brand-new regular file, NEVER /dev/loop or
        # any pre-existing disk. Finish lazy metadata init before use.
        _run("mkfs.ext4","-q","-F","-E","lazy_itable_init=0,lazy_journal_init=0",
             str(backing),timeout=120)
        if _file_identity(backing)!=expected:
            _deny()
        loop=Path(_run("losetup","--find","--show","--nooverlap",str(backing)).stdout.strip())
        device=_loop_identity(loop,backing,expected,readonly=False)
        _run("mount","-t","ext4","-o","rw,nosuid,nodev,noexec,noatime",str(loop),str(root))
        mounted=True
        root_mount=_mountinfo(root)
        if (root_mount[4:6]!=("ext4",str(loop)) or root_mount[2]!="/"
            or root.stat().st_dev!=device or device==temp.stat().st_dev):
            _deny()
        # This is the only pre-existing directory on a freshly created
        # ext4 filesystem. Refuse rather than recursively delete it.
        (root/"lost+found").rmdir()
        os.chown(root,65532,65532)
        root.chmod(0o700)
        if tuple(root.iterdir()):
            _deny()
        _build(root,workspace,image)
        os.environ["ORIGINAL_ROOT"]=str(root)
        actual,_,_= _source_host_root()
        if actual!=root:
            _deny()
        _run("mount","--bind",str(root/"data"),str(alias))
        bound=True
        alias_mount=_mountinfo(alias)
        fence=_Fence(root,alias,persistent_loop_device=loop)
        evidence=_host(synthetic_superblock_fence=fence.freeze)
        fence.assert_readonly()
        if (evidence.get("dedicated_source_superblock_readonly_during_original_OCI") is not True
            or evidence.get("original_DATA_CODE_inode_metadata_raw_bytes_stable") is not True
            or evidence.get("production_ready") is not False):
            _deny()
        physical=tuple(_entry_digest(p) for p in _roots(root))
        original_identity=_identity(root)
        _quiet(root)
        # Cold unmount of ALL owned aliases; no lazy unmount. The
        # persistent block data stays attached but no filesystem mounted.
        if _mountinfo(alias)[:3]!=alias_mount[:3]:
            _deny()
        _run("umount",str(alias))
        bound=False
        if _mountinfo(root)[:3]!=root_mount[:3]:
            _deny()
        _run("umount",str(root))
        mounted=False
        if _loop_identity(loop,backing,expected,readonly=False)!=device:
            _deny()
        # Add a second kernel fence on the persistent backing block
        # device. No writable filesystem can be mounted unless a
        # privileged operator explicitly revokes this block policy.
        _run("blockdev","--setro",str(loop))
        block_ro=True
        if _loop_identity(loop,backing,expected,readonly=True)!=device:
            _deny()
        raw_before=_raw_image_sha(backing,expected)
        # Cold mount read-only with journal replay prohibited. A full
        # second original migration proof now sees the persistent source
        # from a new mount and a new process, never cached Python state.
        _run("mount","-t","ext4","-o","ro,noload,nosuid,nodev,noexec,noatime",str(loop),str(root))
        mounted=True
        root_mount=_mountinfo(root)
        if (root_mount[4:6]!=("ext4",str(loop)) or root_mount[2]!="/"
            or _identity(root)!=original_identity or not _readonly(root)
            or "ro" not in root_mount[6] or "rw" in root_mount[6]):
            _deny()
        # Refuse attempts to merely toggle the filesystem back to RW;
        # the persistent loop block policy is still read-only.
        refused=_run("mount","-o","remount,rw",str(root),check=False)
        if refused.returncode==0 or not _readonly(root):
            _deny()
        _write_denied(root/"data")
        _quiet(root)
        with OriginalSourceInotifyWatch(_roots(root)) as watch:
            if tuple(_entry_digest(p) for p in _roots(root))!=physical:
                _deny()
            watch.assert_quiet()
            started=time.time_ns()
            second=_verify_across_independent_oci(root,str(workspace),image,_roots(root))
            finished=time.time_ns()
            require_expected_single_ro_oci(started,finished,image=image,
                                           run_id=os.environ["GITHUB_RUN_ID"])
            watch.assert_quiet()
            _quiet(root)
            if (tuple(_entry_digest(p) for p in _roots(root))!=physical
                or _loop_identity(loop,backing,expected,readonly=True)!=device
                or not _readonly(root)
                or second.get("strict_original_nine_service_crypto_suppression_smtp_no_replay_verified") is not True):
                _deny()
            watch.assert_quiet()
        _run("umount",str(root))
        mounted=False
        raw_after=_raw_image_sha(backing,expected)
        if raw_after!=raw_before:
            _deny()
        return {**evidence,
                "dedicated_persistent_ext4_loop_backed_source":True,
                "cold_reopened_original_source_without_journal_replay":True,
                "kernel_block_device_readonly_after_superblock_fence":True,
                "attempted_filesystem_rw_remount_denied_by_readonly_block":True,
                "second_independent_original_nine_service_migration_verified":True,
                "raw_full_persistent_block_image_unchanged_across_cold_readonly_mount":True,
                "operator_source_storage_provisioned_or_migrated":False}
    finally:
        if previous is None:
            os.environ.pop("ORIGINAL_ROOT",None)
        else:
            os.environ["ORIGINAL_ROOT"]=previous
        # If any ownership identity is uncertain, refuse destructive
        # cleanup and leave the disposable fixture for runner disposal.
        if bound:
            if alias_mount is None or _mountinfo(alias)[:3]!=alias_mount[:3]:
                _deny()
            _run("umount",str(alias))
        if mounted:
            if root_mount is None or _mountinfo(root)[:3]!=root_mount[:3]:
                _deny()
            _run("umount",str(root))
        if loop is not None:
            if device is None or _loop_identity(loop,backing,expected,readonly=block_ro)!=device:
                _deny()
            # No setrw; detach only our exact allocated loop association.
            _run("losetup","--detach",str(loop))
        if _file_identity(backing)!=expected:
            _deny()
        backing.unlink()
        alias.rmdir()
        root.rmdir()
        private.rmdir()


if __name__=="__main__":
    try:
        if sys.argv[1:]!=["host"]:
            _deny()
        print(json.dumps(_main(),sort_keys=True),flush=True)
    except BaseException:
        raise SystemExit(_REFUSAL) from None

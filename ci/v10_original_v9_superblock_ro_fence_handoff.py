"""Real Linux superblock read-only barrier, disposable GitHub runner ONLY.

The dedicated tmpfs is created and populated here, never a customer's mount.
A whole-filesystem remount (not a per-bind remount) blocks new write opens
through existing and new bind aliases, even for host UID0 without remounting.
No guarantee against an actor with CAP_SYS_ADMIN who can undo the remount.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from v10_original_v9_host_writer_pidfd_handoff import _source_host_root
from v10_original_v9_one_host_quiesce_then_real_oci_handoff import _host
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_docker_writer_inventory import inspect_running_writer_mounts
from v10_original_v9_native_host_procfs_admission import require_no_native_original_writers

_DENIED="v10 disposable original source superblock fence denied"


def _deny():
    raise RuntimeError(_DENIED)


def _run(*argv,timeout=60,check=True):
    return subprocess.run(argv,check=check,stdin=subprocess.DEVNULL,
                          capture_output=True,text=True,timeout=timeout,close_fds=True)


def _mountinfo(path):
    # Synthetic roots have simple ASCII paths; refuse ambiguous escaped names.
    if not path.is_absolute() or path.is_symlink() or any(
        c.isspace() or c=="\\" for c in str(path)
    ):
        _deny()
    raw=Path("/proc/self/mountinfo").read_bytes()
    if len(raw)>2*1024*1024:
        _deny()
    rows=[]
    for line in raw.decode("ascii").splitlines():
        left,sep,right=line.partition(" - ")
        if not sep:
            _deny()
        p=left.split()
        q=right.split()
        if len(p)<6 or len(q)!=3:
            _deny()
        if p[4]==str(path):
            rows.append((p[0],p[2],p[3],frozenset(p[5].split(",")),
                         q[0],q[1],frozenset(q[2].split(","))))
        elif p[4].startswith(str(path)+"/"):
            # Never recursively freeze unrelated nested filesystems.
            _deny()
    if len(rows)!=1:
        _deny()
    return rows[0]


def _identity(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or path.is_symlink():
        _deny()
    return s.st_dev,s.st_ino


def _readonly(path):
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def _write_denied(root):
    # No actual writes on a successful open; if the barrier is broken
    # refuse immediately without modifying the original database.
    try:
        fd=os.open(root/"analytics.db",os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno!=errno.EROFS:
            _deny()
    else:
        os.close(fd)
        _deny()
    if not _readonly(root):
        _deny()


class _Fence:
    def __init__(self,root,alias,*,persistent_loop_device=None):
        self.root=root
        self.alias=alias
        self.device=root.stat().st_dev
        self.root_identity=_identity(root)
        self.alias_identity=_identity(alias)
        self.original_mount=_mountinfo(root)
        self.original_alias=_mountinfo(alias)
        filesystem="tmpfs"
        if persistent_loop_device is not None:
            if (not isinstance(persistent_loop_device,Path)
                or re.fullmatch(r"/dev/loop[0-9]+",str(persistent_loop_device)) is None
                or not stat.S_ISBLK(persistent_loop_device.lstat().st_mode)
                or persistent_loop_device.lstat().st_rdev!=self.device
                or self.original_mount[5]!=str(persistent_loop_device)
                or self.original_alias[5]!=str(persistent_loop_device)):
                _deny()
            filesystem="ext4"
        if (
            self.device==root.parent.stat().st_dev
            or self.original_mount[4]!=filesystem
            or self.original_mount[2]!="/"
            or self.original_alias[4]!=filesystem
            or self.original_alias[2]!="/data"
            or self.original_mount[1]!=self.original_alias[1]
            or self.original_mount[1]!=f"{os.major(self.device)}:{os.minor(self.device)}"
            or self.original_mount[0]==self.original_alias[0]
            or self.alias_identity!=_identity(root/"data")
            or "rw" not in self.original_mount[6]
            or "rw" not in self.original_alias[3]
            or _readonly(root) or _readonly(alias)
        ):
            _deny()

    def assert_readonly(self):
        for path,initial,identity in (
            (self.root,self.original_mount,self.root_identity),
            (self.alias,self.original_alias,self.alias_identity),
        ):
            now=_mountinfo(path)
            if (
                now[:3]!=initial[:3] or now[4:6]!=initial[4:6]
                or "ro" not in now[6] or "rw" in now[6]
                or _identity(path)!=identity or not _readonly(path)
            ):
                _deny()
        for name in ("data","code","env"):
            p=self.root/name
            if p.stat().st_dev!=self.device or not _readonly(p):
                _deny()

    def _prove_new_native_writer(self):
        code="""import errno,os,pathlib,sys
assert os.geteuid()==0
for value in sys.argv[1:]:
    p=pathlib.Path(value)
    assert os.statvfs(p).f_flag & os.ST_RDONLY
    try:
        fd=os.open(p/"analytics.db",os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
    except OSError as exc:
        assert exc.errno==errno.EROFS
    else:
        os.close(fd)
        raise AssertionError("write open admitted")
print("KERNEL_EROFS_NEW_NATIVE_ROOT_WRITER")
"""
        result=_run(sys.executable,"-c",code,str(self.root/"data"),str(self.alias))
        if result.stdout.strip()!="KERNEL_EROFS_NEW_NATIVE_ROOT_WRITER":
            _deny()

    def _prove_new_docker_rw_alias(self,workspace,image):
        # A NEW process is deliberately admitted with a nominal RW bind.
        # Its mount is not marked readonly by the Docker command. The
        # shared superblock itself must enforce EROFS.
        code=(
            "import errno,os,pathlib; p=pathlib.Path('/original-v9-data'); "
            "assert os.geteuid()==65532 and os.getegid()==65532; "
            "assert os.statvfs(p).f_flag & os.ST_RDONLY; "
            "assert not pathlib.Path('/var/run/docker.sock').exists(); "
            "exec(\"try:\\n fd=os.open(p/'analytics.db',os.O_WRONLY|os.O_NOFOLLOW)\\nexcept OSError as e:\\n assert e.errno==errno.EROFS\\nelse:\\n os.close(fd); raise AssertionError('write open admitted')\"); "
            "print('KERNEL_EROFS_NEW_DOCKER_RW_ALIAS')"
        )
        result=_run("docker","run","--rm","--pull=never","--network=none",
                    "--read-only","--user","65532:65532","--cap-drop=ALL",
                    "--security-opt","no-new-privileges","--pids-limit=32",
                    "--memory=256m","--cpus=1","--mount",
                    f"type=bind,source={self.alias},target=/original-v9-data",
                    image,"-c",code)
        if result.stdout.strip()!="KERNEL_EROFS_NEW_DOCKER_RW_ALIAS":
            _deny()

    @contextmanager
    def freeze(self,root,workspace,image):
        if root!=self.root:
            _deny()
        roots=(root/"data",root/"code",root/"env")
        if inspect_running_writer_mounts(roots)!=0:
            _deny()
        require_no_native_original_writers(roots)
        # Demonstrate the kernel refuses a whole-superblock RO transition
        # while even one original writable descriptor remains open.
        before=tuple(_entry_digest(p) for p in roots)
        fd=os.open(root/"data"/"analytics.db",os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            failed=_run("mount","-o","remount,ro",str(root),check=False)
            if failed.returncode==0 or _readonly(root) or _readonly(self.alias):
                _deny()
        finally:
            os.close(fd)
        require_no_native_original_writers(roots)
        # No "bind" flag: this is a superblock remount. The existing
        # alias keeps its separate VFS mount identity, not a second copy.
        _run("mount","-o","remount,ro",str(root))
        try:
            self.assert_readonly()
            _write_denied(root/"data")
            _write_denied(self.alias)
            self._prove_new_native_writer()
            self._prove_new_docker_rw_alias(workspace,image)
            self.assert_readonly()
            if inspect_running_writer_mounts(roots)!=0:
                _deny()
            require_no_native_original_writers(roots)
            if tuple(_entry_digest(p) for p in roots)!=before:
                _deny()
            yield self
            self.assert_readonly()
            if tuple(_entry_digest(p) for p in roots)!=before:
                _deny()
        finally:
            # Keep source RO even on failure. The lock is outside this
            # filesystem. The outer fixture owner can only unmount it,
            # never reopen it RW or repair a questionable original state.
            self.assert_readonly()


def _main():
    # Build a brand-new nine-service original directly on the dedicated
    # superblock; do not copy/freeze the previous workflow's source.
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
    root=Path(tempfile.mkdtemp(prefix="postmaster-v10-original-nine-ro-",dir=temp))
    alias=Path(tempfile.mkdtemp(prefix="postmaster-v10-superblock-alias-",dir=temp))
    mounted=bound=False
    root_mount=alias_mount=None
    try:
        _run("mount","-t","tmpfs","-o","size=1073741824,nosuid,nodev,noexec,uid=65532,gid=65532,mode=0700",
             "postmaster-v10-synthetic-source",str(root))
        mounted=True
        root_mount=_mountinfo(root)
        if root_mount[4]!="tmpfs" or root_mount[2]!="/" or root.stat().st_dev==temp.stat().st_dev:
            _deny()
        _run("docker","run","--rm","--pull=never","--network=none","--read-only",
             "--user","65532:65532","--cap-drop=ALL","--security-opt","no-new-privileges",
             "--pids-limit=128","--memory=2g","--cpus=2","--tmpfs",
             "/tmp:rw,nosuid,nodev,size=1073741824,mode=1777,uid=65532,gid=65532",
             "--mount",f"type=bind,source={workspace},target=/repo,readonly",
             "--mount",f"type=bind,source={root},target=/export",image,
             "/repo/ci/v10_original_v9_nine_service_ro_mount_handoff.py","build",timeout=120)
        os.environ["ORIGINAL_ROOT"]=str(root)
        actual,_,_= _source_host_root()
        if actual!=root:
            _deny()
        _run("mount","--bind",str(root/"data"),str(alias))
        bound=True
        alias_mount=_mountinfo(alias)
        fence=_Fence(root,alias)
        evidence=_host(synthetic_superblock_fence=fence.freeze)
        fence.assert_readonly()
        if (
            evidence.get("dedicated_source_superblock_readonly_during_original_OCI") is not True
            or evidence.get("original_DATA_CODE_inode_metadata_raw_bytes_stable") is not True
            or evidence.get("production_ready") is not False
        ):
            _deny()
        return {**evidence,
                "whole_superblock_remount_refused_with_live_write_fd":True,
                "existing_rw_bind_alias_write_open_denied_EROFS":True,
                "new_independent_native_root_writer_denied_EROFS":True,
                "source_remained_superblock_readonly_after_controller_release":True,
                "new_nonroot_docker_rw_bind_alias_write_open_denied_EROFS":True,
                "original_source_env_also_pinned_on_readonly_superblock":True,
                "synthetic_superblock_only_not_production_mount":True}
    finally:
        if previous is None:
            os.environ.pop("ORIGINAL_ROOT",None)
        else:
            os.environ["ORIGINAL_ROOT"]=previous
        # Never recursively delete contents or force/lazy unmount.
        if bound:
            if alias_mount is None or _mountinfo(alias)[:3]!=alias_mount[:3]:
                _deny()
            _run("umount",str(alias))
        if mounted:
            if root_mount is None or _mountinfo(root)[:3]!=root_mount[:3]:
                _deny()
            _run("umount",str(root))
        alias.rmdir()
        root.rmdir()


if __name__=="__main__":
    try:
        if sys.argv[1:]!=["host"]:
            _deny()
        print(json.dumps(_main(),sort_keys=True),flush=True)
    except BaseException:
        raise SystemExit(_DENIED) from None

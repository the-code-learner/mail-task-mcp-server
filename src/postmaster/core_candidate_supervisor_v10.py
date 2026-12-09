"""Development-only v10 Core candidate supervisor with REAL subprocess acceptance.

This is a stage/probe/stop boundary, NOT a deployment or ingress cutover
controller. It never mutates v9, Portainer, a Docker volume, an existing Core
process, a live endpoint or SMTP state. The trusted v10 host (never an MCP
caller or plugin) must supply an independently authorized, digest-pinned
executable and a private, disposable working directory.

Every admitted child is STOPPED before this context manager returns, even
after passing health. A production supervisor must separately prove signed
OCI provenance, actual Core health, service fencing, candidate promotion and
atomic rollback before any release or live migration can occur.
"""
from __future__ import annotations

from contextlib import contextmanager, closing
import ctypes
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import select
import secrets
import signal
import stat
import subprocess
import tempfile
import time
from typing import Iterator, Mapping

from .system_settings_restart_v10 import (
    RestartAdmissionDenied, RestartTicketV10, SystemSettingsRestartGateV10,
)
from .core_candidate_health_v10 import CoreCandidateHostHealthV10
from .plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied

_READY_FD="POSTMASTER_V10_CANDIDATE_READY_FD"
_READY_NONCE="POSTMASTER_V10_CANDIDATE_READY_NONCE"
_CANDIDATE_MARKER="POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY"
_CGROUP_PREPARED_FD="POSTMASTER_V10_CGROUP_PREPARED_FD"
_CGROUP_RELEASE_FD="POSTMASTER_V10_CGROUP_RELEASE_FD"
_WRITABLE_ROOT_FD="POSTMASTER_V10_WRITABLE_ROOT_FD"
_READ_ROOT_FDS="POSTMASTER_V10_READ_ROOT_FDS"
_RESERVED=frozenset({_READY_FD,_READY_NONCE,_CANDIDATE_MARKER,_CGROUP_PREPARED_FD,_CGROUP_RELEASE_FD,_WRITABLE_ROOT_FD,_READ_ROOT_FDS})
# This dev-only child is intentionally *not* passed live Postmaster secrets,
# model/API credentials, identity assertions, SMTP access, or private paths.
# Full original Core environment handoff requires the independently attested
# signed OCI production supervisor, not an arbitrary synthetic Python child.
_SYNTHETIC_BASE_KEYS=frozenset({
    "PATH","LANG","LC_ALL","TZ",
    "PYTHONUNBUFFERED","PYTHONDONTWRITEBYTECODE",
})
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_MAX_EXE_BYTES=512*1024*1024
_MAX_READY_BYTES=256


class CandidateLaunchDenied(RuntimeError):
    """The candidate was not admitted, attested, or proved ready."""


@dataclass(frozen=True)
class CoreCandidateCommandV10:
    """Trusted-host input; cannot be populated from model/HTTP/guest values."""
    executable: Path
    sha256: str
    argv: tuple[str, ...]

    def __post_init__(self):
        if (
            not isinstance(self.executable, Path)
            or not self.executable.is_absolute()
            or type(self.sha256) is not str
            or not _DIGEST.fullmatch(self.sha256)
            or type(self.argv) is not tuple
            or len(self.argv) > 24
            or any(
                type(arg) is not str or len(arg.encode("utf-8")) > 8192
                or "\x00" in arg or "\r" in arg or "\n" in arg
                for arg in self.argv
            )
            or sum(len(s.encode("utf-8")) for s in self.argv) > 32768
        ):
            raise CandidateLaunchDenied("invalid pinned candidate command")


@dataclass(frozen=True)
class StagedCoreCandidateV10:
    """In-process evidence only: no promise of deployment or service routing."""
    pid: int
    executable_sha256: str
    settings_revision: int
    ready: bool
    synthetic_only: bool = True
    host_health_verified: bool = False
    host_health_root_sha256: str | None = None
    host_services_verified: int = 0
    kernel_no_network_launcher_verified: bool = False
    kernel_seccomp_mode: int = 0
    kernel_no_new_privileges: bool = False
    kernel_cgroup_v2_membership_verified: bool = False
    kernel_cgroup_v2_controller_limits_verified: bool = False
    kernel_cgroup_descendant_termination_verified: bool = False
    kernel_landlock_private_write_verified: bool = False
    kernel_landlock_abi: int = 0
    kernel_landlock_private_reads_verified: bool = False
    kernel_landlock_runtime_read_roots: int = 0


def _host_private_write_landlock_abi() -> int:
    """Probe actual Linux Landlock ABI >= 3, not a feature flag or file name."""
    if os.name!="posix" or not hasattr(os,"uname") or (
        os.uname().sysname!="Linux" or os.uname().machine!="x86_64"
    ) or os.getuid()==0 or os.geteuid()==0:
        raise CandidateLaunchDenied("nonroot Linux x86_64 Landlock required")
    try:
        # x86_64 Linux landlock_create_ruleset ABI query; no new
        # privileges, filesystem change or special capability required.
        native=ctypes.CDLL(None,use_errno=True)
        native.syscall.restype=ctypes.c_long
        result=int(native.syscall(ctypes.c_long(444),None,
                                  ctypes.c_size_t(0),ctypes.c_uint(1)))
        if result<3:
            raise CandidateLaunchDenied(
                "kernel Landlock v3+ WRITE/TRUNCATE/REFER isolation unavailable"
            )
        return result
    except (OSError,ValueError,TypeError) as exc:
        raise CandidateLaunchDenied("kernel Landlock ABI could not be verified") from exc


def _open_private_landlock_workdir_fd(root:str) -> int:
    """Pin the exact original Core-owned disposable 0700 subtree by inode."""
    try:
        fd=os.open(root,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW
                   |getattr(os,"O_CLOEXEC",0))
        try:
            meta=os.fstat(fd)
            if (
                not stat.S_ISDIR(meta.st_mode)
                or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o700
                or Path(root).resolve(strict=True).as_posix()!=root
            ):
                raise CandidateLaunchDenied("trusted private Landlock root changed")
            return fd
        except BaseException:
            os.close(fd)
            raise
    except (OSError,ValueError) as exc:
        raise CandidateLaunchDenied("private writable Landlock root not pinnable") from exc


def _open_pinned_readonly_runtime_root(root:Path) -> int:
    """Host grants only vetted synthetic OS/Python runtime roots.

    No candidate/plugin/HTTP input may name roots. Reject generic /
    and all data, home, secrets, temporary and container mount roots.
    An OCI release will need its OWN independently pinned image-root
    allowlist, not reuse this development-only default.
    """
    if not isinstance(root,Path) or not root.is_absolute():
        raise CandidateLaunchDenied("trusted absolute runtime library root required")
    path=str(root)
    if not (
        path=="/usr"
        or path.startswith("/usr/lib/")
        or path.startswith("/usr/local/lib/")
        or re.fullmatch(
            r"/opt/hostedtoolcache/Python/[0-9]+\\.[0-9]+\\.[0-9]+/x64",
            path,
        )
    ):
        raise CandidateLaunchDenied(
            "unreviewed runtime root could expose private v9/customer files"
        )
    try:
        if root.resolve(strict=True)!=root or root.is_symlink():
            raise CandidateLaunchDenied("linked or replaced runtime read root denied")
        fd=os.open(path,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW
                   |getattr(os,"O_CLOEXEC",0))
        try:
            meta=os.fstat(fd)
            if (
                not stat.S_ISDIR(meta.st_mode)
                or meta.st_uid not in (0,os.geteuid())
                or meta.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            ):
                raise CandidateLaunchDenied("writable or foreign runtime root denied")
            return fd
        except BaseException:
            os.close(fd)
            raise
    except (OSError,ValueError) as exc:
        raise CandidateLaunchDenied("host runtime library root could not be pinned") from exc


def _open_verified_executable(candidate: CoreCandidateCommandV10) -> int:
    path=candidate.executable
    try:
        # A symlinked path or a symlinked ancestor is not a trusted file.
        if path.is_symlink() or path.resolve(strict=True) != path:
            raise CandidateLaunchDenied("candidate executable path is not pinned")
        flags=os.O_RDONLY | getattr(os,"O_CLOEXEC",0) | getattr(os,"O_NOFOLLOW",0)
        fd=os.open(str(path), flags)
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_size <= 0 or before.st_size > _MAX_EXE_BYTES
                or not before.st_mode & stat.S_IXUSR
                or before.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            ):
                raise CandidateLaunchDenied("candidate executable is not immutable")
            dig=hashlib.sha256()
            while chunk:=os.read(fd,1024*1024):
                dig.update(chunk)
            after=os.fstat(fd)
            if (
                (before.st_dev,before.st_ino,before.st_size,
                 before.st_mtime_ns,before.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,
                    after.st_mtime_ns,after.st_ctime_ns)
                or not secrets.compare_digest(dig.hexdigest(),candidate.sha256)
            ):
                raise CandidateLaunchDenied("candidate executable digest mismatch")
            os.lseek(fd,0,os.SEEK_SET)
            return fd
        except BaseException:
            os.close(fd)
            raise
    except (OSError,ValueError) as exc:
        raise CandidateLaunchDenied("candidate executable could not be verified") from exc


def _private_workdir(root: Path) -> str:
    if not isinstance(root,Path) or not root.is_absolute():
        raise CandidateLaunchDenied("private candidate directory required")
    try:
        if root.resolve(strict=True)!=root or root.is_symlink():
            raise CandidateLaunchDenied("candidate workdir must be nonlinked")
        info=root.stat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & (stat.S_IRWXG|stat.S_IRWXO)
        ):
            raise CandidateLaunchDenied("candidate workdir must be owner-only")
        # Strong no-accidental-live-deployment guard; actual container health
        # and volume checks belong to the separate production acceptance.
        normalized=root.as_posix()
        temp_root=Path(tempfile.gettempdir()).resolve(strict=True)
        if root == temp_root or not root.is_relative_to(temp_root):
            raise CandidateLaunchDenied("synthetic workdir must be disposable temporary data")
        return normalized
    except OSError as exc:
        raise CandidateLaunchDenied("candidate directory unavailable") from exc


def _stop_process_group(process: subprocess.Popen) -> None:
    """Stop the complete original temporary process group, EVEN if its leader died.

    A real parent PID can exit after READY while a grandchild remains in
    the inherited session. Popen.poll() may then report 'exited', but that
    is NOT proof that the original child process group is empty. The
    old implementation skipped killpg entirely once the leader exited.

    Never use a stored guest-supplied PGID. The host started this exact
    child with start_new_session=True, making its verified original PID
    the group ID. Both TERM and KILL are sent BEFORE reaping/waiting,
    minimizing the reuse window for that group identity. This is still
    development-only; a malicious grandchild can call setsid() and escape
    a process group, so production demands an independently attested
    cgroup v2 with kill/cgroup.events proof.
    """
    if not isinstance(process,subprocess.Popen) or type(process.pid) is not int:
        raise CandidateLaunchDenied("original candidate process group not proven")
    pid=process.pid
    if pid<=1 or pid==os.getpid():
        raise CandidateLaunchDenied("invalid isolated candidate group identity")
    # DO NOT make either signal contingent on process.poll(): the session
    # can still contain descendants when the process group leader exited.
    try:
        os.killpg(pid,signal.SIGTERM)
    except ProcessLookupError:
        pass
    except (OSError,ValueError) as exc:
        raise CandidateLaunchDenied("candidate process group TERM failed") from exc
    # Give cooperative children a short bounded grace period. No waiting
    # on the already-dead leader first: waitpid could free its PID/PGID.
    time.sleep(0.07)
    try:
        os.killpg(pid,signal.SIGKILL)
    except ProcessLookupError:
        pass
    except (OSError,ValueError) as exc:
        raise CandidateLaunchDenied("candidate process group KILL failed") from exc
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired as exc:
        raise CandidateLaunchDenied("candidate process group leader not reaped") from exc

def _await_private_ready(
    process: subprocess.Popen, ready_read_fd: int, nonce: str, *, timeout: float,
) -> None:
    # Private inherited pipe capability. The original signed Core must report
    # READY in its own child process; stdout, HTTP and model arguments do not
    # qualify. No remote health endpoint can be redirected or spoofed.
    expected=("POSTMASTER_V10_READY:"+nonce+"\n").encode("ascii")
    deadline=time.monotonic()+timeout
    buffer=bytearray()
    while True:
        if process.poll() is not None:
            raise CandidateLaunchDenied("candidate exited before ready")
        remaining=deadline-time.monotonic()
        if remaining <= 0:
            raise CandidateLaunchDenied("candidate did not prove ready")
        try:
            readable,_,_=select.select([ready_read_fd],[],[],min(remaining,0.2))
            if not readable:
                continue
            piece=os.read(ready_read_fd,_MAX_READY_BYTES+1-len(buffer))
        except (OSError,ValueError) as exc:
            raise CandidateLaunchDenied("candidate readiness pipe unavailable") from exc
        if not piece:
            raise CandidateLaunchDenied("candidate closed readiness pipe")
        buffer.extend(piece)
        if len(buffer)>_MAX_READY_BYTES:
            raise CandidateLaunchDenied("candidate readiness message oversized")
        if b"\n" in buffer:
            if bytes(buffer)!=expected:
                raise CandidateLaunchDenied("candidate readiness proof invalid")
            if process.poll() is not None:
                raise CandidateLaunchDenied("candidate exited after readiness")
            return


def _host_proc_seccomp_filter_count() -> int:
    """Actual kernel filter baseline, not a mere in-process policy flag."""
    try:
        if os.name!="posix" or not Path("/proc/self/status").is_file():
            raise CandidateLaunchDenied("Linux kernel process audit unavailable")
        raw=Path("/proc/self/status").read_text(encoding="ascii")
        entries=[line.partition(":")[2].strip() for line in raw.splitlines()
                 if line.startswith("Seccomp_filters:")]
        if len(entries)!=1 or not entries[0].isdecimal():
            raise CandidateLaunchDenied("Linux seccomp filter kernel counter unavailable")
        return int(entries[0])
    except (OSError,ValueError,UnicodeError) as exc:
        raise CandidateLaunchDenied("cannot inspect host kernel security baseline") from exc


def _attest_dev_no_network_kernel(
    pid: int, *,host_pid:int,baseline_filters:int,
) -> None:
    """Independent post-READY kernel process identity, NNP and seccomp check.

    The exact network-denial BPF *contents* are pinned through an
    independently verified executable SHA, and tested by actual socket()
    denial in CI. /proc exposes filter count, NOT BPF policy bytes.
    """
    if (
        type(pid) is not int or pid<=1
        or type(host_pid) is not int or host_pid<=1
        or type(baseline_filters) is not int or baseline_filters<0
    ):
        raise CandidateLaunchDenied("Linux Core candidate identity unavailable")
    try:
        raw=(Path("/proc")/str(pid)/"status").read_text(encoding="ascii")
        seen={}
        for line in raw.splitlines():
            field,sep,payload=line.partition(":")
            if sep and field in {
                "PPid","Uid","Gid","NoNewPrivs","Seccomp","Seccomp_filters"
            }:
                if field in seen:
                    raise CandidateLaunchDenied("ambiguous candidate kernel status")
                seen[field]=payload.strip().split()
        if seen.keys() != {
            "PPid","Uid","Gid","NoNewPrivs","Seccomp","Seccomp_filters"
        }:
            raise CandidateLaunchDenied("candidate missing required kernel status")
        if (
            seen["PPid"]!=[str(host_pid)]
            or seen["NoNewPrivs"]!=["1"]
            or seen["Seccomp"]!=["2"]
            or len(seen["Seccomp_filters"])!=1
            or not seen["Seccomp_filters"][0].isdecimal()
            or int(seen["Seccomp_filters"][0])<=baseline_filters
            or seen["Uid"]!=[str(os.getuid())]*4
            or seen["Gid"]!=[str(os.getgid())]*4
        ):
            raise CandidateLaunchDenied(
                "candidate did not inherit independently pinned kernel socket fence"
            )
    except (OSError,ValueError,UnicodeError) as exc:
        raise CandidateLaunchDenied("cannot attest candidate kernel socket fence") from exc


def _await_private_preexec_barrier(
    process: subprocess.Popen, ready_read_fd: int, *, timeout: float,
) -> None:
    """Trusted C launcher blocks all target code until real cgroup placement."""
    deadline=time.monotonic()+timeout
    while True:
        if process.poll() is not None:
            raise CandidateLaunchDenied("kernel Core launcher exited before cgroup admission")
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise CandidateLaunchDenied("Core launcher did not reach pre-exec cgroup barrier")
        try:
            readable,_,_=select.select([ready_read_fd],[],[],min(remaining,0.2))
            if not readable:
                continue
            payload=os.read(ready_read_fd,2)
        except (OSError,ValueError) as exc:
            raise CandidateLaunchDenied("private cgroup pre-exec pipe unavailable") from exc
        if payload!=b"P":
            raise CandidateLaunchDenied("kernel Core cgroup prepared proof invalid")
        return


def _attest_exact_cgroup_member(
    admission:CoreLinuxCgroupV2Admission, directory:Path, pid:int,
) -> None:
    """Attest original host-created PID in real delegated cgroup v2 mount."""
    if (
        not isinstance(admission,CoreLinuxCgroupV2Admission)
        or not isinstance(directory,Path)
        or directory.parent!=admission.root
        or not re.fullmatch(r"signed-[a-f0-9]{24}",directory.name)
        or type(pid) is not int or pid<=1
    ):
        raise CandidateLaunchDenied("invalid host-provisioned Core cgroup identity")
    try:
        # This shared Runner verifier rejects fake temp directories:
        # actual cgroup2 mount + nonroot delegation of cpu/memory/pids.
        admission._verify_root()
        members=(directory/"cgroup.procs").read_text().split()
        if str(pid) not in members:
            raise CandidateLaunchDenied("kernel Core cgroup did not contain exact PID")
        events={}
        for entry in (directory/"cgroup.events").read_text().splitlines():
            fields=entry.split()
            if len(fields)==2:
                events[fields[0]]=fields[1]
        if events.get("populated")!="1":
            raise CandidateLaunchDenied("candidate cgroup is not kernel populated")
        paths=(Path("/proc")/str(pid)/"cgroup").read_text().splitlines()
        if not any(
            row.startswith("0::")
            and row[3:].rstrip("/").endswith("/"+directory.name)
            for row in paths
        ):
            raise CandidateLaunchDenied("candidate /proc cgroup identity mismatch")
        if not (
            (directory/"memory.max").read_text().strip()
                ==str(admission.budget.memory_max_bytes)
            and (directory/"pids.max").read_text().strip()
                ==str(admission.budget.pids_max)
            and (directory/"cpu.max").read_text().strip()
                ==f"{admission.budget.cpu_quota_us} {admission.budget.cpu_period_us}"
        ):
            raise CandidateLaunchDenied("Core cgroup resource bounds were changed")
    except (OSError,ValueError,TypeError,SignedWasmPackageDenied) as exc:
        raise CandidateLaunchDenied("Core cgroup kernel identity unverifiable") from exc


class LocalCoreCandidateSupervisorV10:
    """Real side-by-side synthetic candidate spawn with rollback-by-stop only.

    Hard-gated to an explicit development-only Core host. There is NO method
    here to promote or connect the candidate to production traffic.
    """

    def __init__(
        self, *, restart_gate: SystemSettingsRestartGateV10,
        private_synthetic_workdir: Path,
        explicit_development_opt_in: bool = False,
        no_network_launcher: CoreCandidateCommandV10 | None = None,
        delegated_cgroup: CoreLinuxCgroupV2Admission | None = None,
        host_readonly_runtime_roots: tuple[Path,...] = (),
    ) -> None:
        if (
            not isinstance(restart_gate,SystemSettingsRestartGateV10)
            or explicit_development_opt_in is not True
            or type(host_readonly_runtime_roots) is not tuple
            or len(host_readonly_runtime_roots)>6
            or any(not isinstance(root,Path) for root in host_readonly_runtime_roots)
            or len(set(host_readonly_runtime_roots))!=len(host_readonly_runtime_roots)
            or (delegated_cgroup is not None
                and not isinstance(delegated_cgroup,CoreLinuxCgroupV2Admission))
            or (
                no_network_launcher is not None
                and (
                    not isinstance(no_network_launcher,CoreCandidateCommandV10)
                    or no_network_launcher.argv!=()
                    or no_network_launcher.executable.as_posix()=="/"
                )
            )
        ):
            raise CandidateLaunchDenied("isolated v10 candidate opt-in required")
        self._gate=restart_gate
        self._workdir=_private_workdir(private_synthetic_workdir)
        self._no_network_launcher=no_network_launcher
        self._delegated_cgroup=delegated_cgroup
        self._readonly_runtime_roots=host_readonly_runtime_roots

    @contextmanager
    def stage_and_probe(
        self, *, ticket: RestartTicketV10,
        trusted_base_environment: Mapping[str,str],
        candidate: CoreCandidateCommandV10,
        authorized_by_host: bool=False,
        ready_timeout_seconds: float=4.0,
        host_health: CoreCandidateHostHealthV10 | None = None,
        require_kernel_no_network: bool = False,
        require_kernel_cgroup: bool = False,
        require_kernel_private_writes: bool = False,
        require_kernel_private_reads: bool = False,
    ) -> Iterator[StagedCoreCandidateV10]:
        if (
            authorized_by_host is not True
            or not isinstance(candidate,CoreCandidateCommandV10)
            or type(ready_timeout_seconds) not in {float,int}
            or not 0.1 <= ready_timeout_seconds <= 30.0
            or (host_health is not None
                and not isinstance(host_health,CoreCandidateHostHealthV10))
            or type(require_kernel_no_network) is not bool
            or type(require_kernel_cgroup) is not bool
            or type(require_kernel_private_writes) is not bool
            or type(require_kernel_private_reads) is not bool
            or (
                require_kernel_private_reads
                and (
                    not require_kernel_private_writes
                    or not self._readonly_runtime_roots
                )
            )
            or (
                require_kernel_private_writes
                and (not require_kernel_no_network or self._no_network_launcher is None)
            )
            or (require_kernel_cgroup and (
                not require_kernel_no_network
                or self._delegated_cgroup is None
            ))
            or (
                require_kernel_no_network
                and self._no_network_launcher is None
            )
        ):
            raise CandidateLaunchDenied("trusted Core staging authorization required")
        executable_fd=None
        launcher_fd=None
        landlock_root_fd=None
        landlock_read_fds=[]
        landlock_abi=0
        ready_read_fd=None
        ready_write_fd=None
        prepared_read_fd=None
        prepared_write_fd=None
        release_read_fd=None
        release_write_fd=None
        cgroup_token=None
        cgroup_directory=None
        process=None
        baseline_filters=None
        try:
            # Executable verification occurs before admission. Re-check the
            # actual fd immediately before spawn rather than a path lookup.
            executable_fd=_open_verified_executable(candidate)
            if require_kernel_no_network:
                # The separate pinned Linux x86_64 launcher installs the
                # actual seccomp socket syscall fence BEFORE candidate
                # exec(). Never replace it with a Python-only sandbox.
                if os.name!="posix" or os.uname().machine!="x86_64":
                    raise CandidateLaunchDenied(
                        "kernel socketless Core probe requires Linux x86_64"
                    )
                baseline_filters=_host_proc_seccomp_filter_count()
                launcher_fd=_open_verified_executable(self._no_network_launcher)
            if require_kernel_private_writes:
                landlock_abi=_host_private_write_landlock_abi()
                landlock_root_fd=_open_private_landlock_workdir_fd(self._workdir)
                if require_kernel_private_reads:
                    landlock_read_fds=[
                        _open_pinned_readonly_runtime_root(root)
                        for root in self._readonly_runtime_roots
                    ]
            ready_read_fd,ready_write_fd=os.pipe()
            if require_kernel_cgroup:
                # Separate one-byte C pre-exec barrier; the target program
                # cannot run before independently delegated kernel placement.
                prepared_read_fd,prepared_write_fd=os.pipe()
                release_read_fd,release_write_fd=os.pipe()
                cgroup_token=secrets.token_hex(12)
            nonce=secrets.token_hex(24)
            with self._gate.admit(
                ticket,trusted_base_environment,authorized_by_host=True,
            ) as child:
                if any(key in child for key in _RESERVED):
                    raise CandidateLaunchDenied("candidate private readiness keys preoccupied")
                # A development Python fixture is NOT a signed complete v10
                # Core image. It must not inherit credentials, bootstrap hosts,
                # private storage or unreviewed/plugin configuration.
                from .system_settings_v10 import CORE_SETTINGS
                for name in child:
                    spec=CORE_SETTINGS.get(name)
                    if (
                        name not in _SYNTHETIC_BASE_KEYS
                        and (spec is None or spec.mode!="restart" or spec.secret)
                    ):
                        raise CandidateLaunchDenied("non-synthetic host environment refused")
                env=dict(child)
                env[_READY_FD]=str(ready_write_fd)
                env[_READY_NONCE]=nonce
                env[_CANDIDATE_MARKER]="1"
                if require_kernel_private_writes:
                    env[_WRITABLE_ROOT_FD]=str(landlock_root_fd)
                if require_kernel_private_reads:
                    env[_READ_ROOT_FDS]=",".join(str(fd) for fd in landlock_read_fds)
                if require_kernel_cgroup:
                    env[_CGROUP_PREPARED_FD]=str(prepared_write_fd)
                    env[_CGROUP_RELEASE_FD]=str(release_read_fd)
                try:
                    actual_candidate_fd=f"/proc/self/fd/{executable_fd}"
                    exec_path=actual_candidate_fd
                    command=[str(candidate.executable),*candidate.argv]
                    preserved_fds=(executable_fd,ready_write_fd)
                    if require_kernel_no_network:
                        # Two independently pinned binary FDs. The launcher
                        # seccomp-filtered execs the *original* target FD.
                        # No Python preexec_fn or shell; a malicious
                        # swapped path cannot select an unpinned process.
                        exec_path=f"/proc/self/fd/{launcher_fd}"
                        command=[
                            str(self._no_network_launcher.executable),
                            actual_candidate_fd,*candidate.argv,
                        ]
                        preserved_fds=(*preserved_fds,launcher_fd)
                        if require_kernel_private_writes:
                            preserved_fds=(*preserved_fds,landlock_root_fd)
                        if require_kernel_private_reads:
                            preserved_fds=(*preserved_fds,*landlock_read_fds)
                        if require_kernel_cgroup:
                            preserved_fds=(*preserved_fds,prepared_write_fd,release_read_fd)
                    process=subprocess.Popen(
                        command,
                        executable=exec_path,
                        cwd=self._workdir,env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        pass_fds=preserved_fds,
                        close_fds=True,start_new_session=True,
                    )
                except (OSError,ValueError,subprocess.SubprocessError) as exc:
                    raise CandidateLaunchDenied("candidate spawn failed") from exc
                # Only a successfully spawned candidate consumes the settings
                # nonce; original settings writes stay locked only until here.
            os.close(ready_write_fd)
            ready_write_fd=None
            if require_kernel_cgroup:
                os.close(prepared_write_fd)
                prepared_write_fd=None
                os.close(release_read_fd)
                release_read_fd=None
                _await_private_preexec_barrier(
                    process,prepared_read_fd,timeout=float(ready_timeout_seconds),
                )
                # Only this trusted, SHA-pinned C bootstrap has run.
                # All user/candidate Python code is still blocked.
                try:
                    cgroup_directory=self._delegated_cgroup.admit_before_wasm(
                        child_pid=process.pid,token=cgroup_token,
                    )
                    _attest_exact_cgroup_member(
                        self._delegated_cgroup,cgroup_directory,process.pid,
                    )
                except SignedWasmPackageDenied as exc:
                    raise CandidateLaunchDenied(
                        "original Core not admitted into real delegated cgroup"
                    ) from exc
                os.write(release_write_fd,b"G")
                os.close(release_write_fd)
                release_write_fd=None
            _await_private_ready(
                process,ready_read_fd,nonce,timeout=float(ready_timeout_seconds),
            )
            if process.poll() is not None:
                raise CandidateLaunchDenied("candidate did not remain alive")
            if require_kernel_cgroup:
                _attest_exact_cgroup_member(
                    self._delegated_cgroup,cgroup_directory,process.pid,
                )
            if require_kernel_no_network:
                _attest_dev_no_network_kernel(
                    process.pid,host_pid=os.getpid(),
                    baseline_filters=baseline_filters,
                )
                if process.poll() is not None:
                    raise CandidateLaunchDenied(
                        "socketless Core candidate exited after kernel attestation"
                    )
            # A private nonce READY packet means only that the subprocess is
            # running. Host service health is a separate, independently
            # measured and policy-pinned step; absent probes stay unverified.
            receipt = None
            if host_health is not None:
                receipt = host_health.verify(
                    pid=process.pid, settings_revision=ticket.revision,
                    executable_sha256=candidate.sha256,
                    is_alive=lambda: process.poll() is None,
                )
            yield StagedCoreCandidateV10(
                process.pid,candidate.sha256,ticket.revision,True,
                host_health_verified=receipt is not None,
                host_health_root_sha256=(
                    receipt.evidence_root_sha256 if receipt else None
                ),
                host_services_verified=(receipt.service_count if receipt else 0),
                kernel_no_network_launcher_verified=require_kernel_no_network,
                kernel_seccomp_mode=2 if require_kernel_no_network else 0,
                kernel_no_new_privileges=require_kernel_no_network,
                kernel_cgroup_v2_membership_verified=require_kernel_cgroup,
                kernel_cgroup_v2_controller_limits_verified=require_kernel_cgroup,
                # No teardown claim in a receipt emitted BEFORE scope exit.
                kernel_cgroup_descendant_termination_verified=False,
                # Actual pinned C installs Landlock before exec and
                # fails if kernel refuses; positive syscall-denial CI
                # still required, /proc does not expose ruleset bytes.
                kernel_landlock_private_write_verified=require_kernel_private_writes,
                kernel_landlock_abi=landlock_abi,
                kernel_landlock_private_reads_verified=require_kernel_private_reads,
                kernel_landlock_runtime_read_roots=(
                    len(landlock_read_fds) if require_kernel_private_reads else 0
                ),
            )
        finally:
            # Kernel cgroup.kill stops even a setsid() descendant escaping
            # the original process group; never signal a foreign cgroup.
            # Pending admission records stay tracked by the original gate
            # for failed/partial placement as well as successful launch.
            cleanup_error=None
            try:
                if cgroup_directory is not None:
                    try:
                        self._delegated_cgroup.kill_by_host(cgroup_directory)
                    except (SignedWasmPackageDenied,OSError) as exc:
                        cleanup_error=CandidateLaunchDenied(
                            "kernel cgroup descendant termination not proven"
                        )
                if process is not None:
                    try:
                        _stop_process_group(process)
                    except (CandidateLaunchDenied,OSError) as exc:
                        cleanup_error=CandidateLaunchDenied(
                            "original candidate process group cleanup failed"
                        )
                if cgroup_token is not None:
                    try:
                        if not self._delegated_cgroup.abort_admission_by_host(
                            token=cgroup_token,
                        ):
                            cleanup_error=CandidateLaunchDenied(
                                "kernel cgroup still holds candidate descendants"
                            )
                    except (SignedWasmPackageDenied,OSError) as exc:
                        cleanup_error=CandidateLaunchDenied(
                            "kernel cgroup cleanup unavailable"
                        )
            finally:
                for fd in (
                    ready_read_fd,ready_write_fd,prepared_read_fd,
                    prepared_write_fd,release_read_fd,release_write_fd,
                    executable_fd,launcher_fd,landlock_root_fd,
                    *landlock_read_fds,
                ):
                    if fd is not None:
                        # Linux O_PATH directory FDs cannot be wrapped in
                        # fdopen('rb'): read(2) is unavailable. close(2)
                        # works on all original opaque/pinned descriptors.
                        os.close(fd)
            if cleanup_error is not None:
                raise cleanup_error


__all__=[
    "CandidateLaunchDenied","CoreCandidateCommandV10",
    "StagedCoreCandidateV10","LocalCoreCandidateSupervisorV10",
]

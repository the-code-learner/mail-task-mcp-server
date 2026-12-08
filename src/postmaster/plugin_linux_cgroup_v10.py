"""Linux cgroup v2 admission gate for a Core-owned signed Runner.

Developer opt-in only. A worker is created with stdin PIPE and receives no
external WASM bytes until a private cgroup has accepted its exact child PID.
No shell, sudo, host mount mutation, cgroup delegation or auto startup.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import threading

from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


@dataclass(frozen=True)
class CoreCgroupBudget:
    memory_max_bytes: int = 256 * 1024 * 1024
    pids_max: int = 32
    cpu_quota_us: int = 50_000
    cpu_period_us: int = 100_000

    def __post_init__(self) -> None:
        if (type(self.memory_max_bytes) is not int
            or not 64 * 1024 * 1024 <= self.memory_max_bytes <= 4 * 1024 ** 3
            or type(self.pids_max) is not int or not 1 <= self.pids_max <= 256
            or type(self.cpu_period_us) is not int
            or not 1_000 <= self.cpu_period_us <= 1_000_000
            or type(self.cpu_quota_us) is not int
            or not 1_000 <= self.cpu_quota_us <= 4 * self.cpu_period_us):
            raise ValueError("invalid bounded signed Runner cgroup budget")


def _unescape_mount_path(value: str) -> str:
    return re.sub(r"\\([0-7]{3})",lambda m: chr(int(m.group(1),8)),value)


def _is_cgroup2_mount(target: Path, mountinfo: str) -> bool:
    """Require the path to be under the actual v2 mount (not tmpfs)."""
    target = target.resolve(strict=True)
    matches = []
    for line in mountinfo.splitlines():
        try:
            before, after = line.split(" - ", 1)
            fields, fs = before.split(), after.split()
            if fs[0] != "cgroup2":
                continue
            mount = Path(_unescape_mount_path(fields[4])).resolve(strict=True)
            if target == mount or mount in target.parents:
                matches.append(mount)
        except (ValueError, IndexError, OSError):
            continue
    return bool(matches)


class CoreLinuxCgroupV2Admission:
    """Core-only budgeted placement, before any untrusted guest byte is sent.

    Root must be an already explicitly delegated cgroup v2 directory owned
    by the invoking nonroot Core user. This does not allocate delegation,
    network namespaces, seccomp, private UIDs or mount isolation.
    """

    def __init__(self, *, delegated_root: Path,
                 budget: CoreCgroupBudget = CoreCgroupBudget()) -> None:
        root = Path(delegated_root)
        if not root.is_absolute() or not isinstance(budget,CoreCgroupBudget):
            raise SignedWasmPackageDenied("absolute delegated cgroup path and budget required")
        self.root = root
        self.budget = budget
        self._lock = threading.RLock()
        self._active: set[Path] = set()
        # Includes partially configured groups; never lose a kernel cgroup
        # between mkdir, cgroup.procs placement, and Core acceptance.
        self._pending: set[Path] = set()

    def _verify_root(self) -> None:
        if os.name != "posix" or not Path("/proc/self/mountinfo").is_file():
            raise SignedWasmPackageDenied("Linux cgroup v2 required")
        if os.getuid() == 0:
            raise SignedWasmPackageDenied("signed Runner cgroup Core must be nonroot")
        try:
            raw = self.root.lstat()
            # No path component may be a symlink.
            if (not stat.S_ISDIR(raw.st_mode) or raw.st_uid != os.getuid()
                or self.root.resolve(strict=True) != self.root
                or not (raw.st_mode & stat.S_IWUSR)
                or not (raw.st_mode & stat.S_IXUSR)
                or not os.access(self.root,os.W_OK | os.X_OK)):
                raise SignedWasmPackageDenied(
                    "owned writable nonsymlink cgroup delegation required"
                )
            if not _is_cgroup2_mount(
                self.root, Path("/proc/self/mountinfo").read_text(),
            ):
                raise SignedWasmPackageDenied("configured directory is not cgroup v2")
            controllers = set((self.root / "cgroup.controllers").read_text().split())
            subtree = set((self.root / "cgroup.subtree_control").read_text().split())
            if not {"memory", "cpu", "pids"}.issubset(controllers) or not {"memory", "cpu", "pids"}.issubset(subtree):
                raise SignedWasmPackageDenied("memory/cpu/pids controller delegation absent")
        except OSError as exc:
            raise SignedWasmPackageDenied("cgroup v2 delegation unavailable") from exc

    def admit_before_wasm(self, *, child_pid: int, token: str) -> Path:
        if (type(child_pid) is not int or child_pid <= 1 or
            type(token) is not str or not re.fullmatch(r"[a-f0-9]{24}",token)):
            raise SignedWasmPackageDenied("invalid exact child PID or unpredictable cgroup token")
        with self._lock:
            self._verify_root()
            directory = self.root / ("signed-" + token)
            # Unique, exclusive creation: never join a stale/foreign cgroup.
            try:
                directory.mkdir(mode=0o700)
                self._pending.add(directory)
                try:
                    (directory / "memory.max").write_text(str(self.budget.memory_max_bytes))
                    (directory / "pids.max").write_text(str(self.budget.pids_max))
                    (directory / "cpu.max").write_text(
                        f"{self.budget.cpu_quota_us} {self.budget.cpu_period_us}"
                    )
                    # Place the child only after limits are set. Rust is still
                    # blocked on stdin waiting for the host-verified WASM.
                    (directory / "cgroup.procs").write_text(str(child_pid))
                    # Read back limits; cgroup files can reject or clamp values.
                    if ((directory / "memory.max").read_text().strip()
                            != str(self.budget.memory_max_bytes)
                        or (directory / "pids.max").read_text().strip()
                            != str(self.budget.pids_max)
                        or (directory / "cpu.max").read_text().strip()
                            != f"{self.budget.cpu_quota_us} {self.budget.cpu_period_us}"):
                        raise SignedWasmPackageDenied("cgroup controller budget mismatch")
                    # Kernel-authoritative membership check, not just write success.
                    members = set((directory / "cgroup.procs").read_text().split())
                    if str(child_pid) not in members:
                        raise SignedWasmPackageDenied("kernel did not admit exact Runner PID")
                    self._active.add(directory)
                    self._pending.remove(directory)
                    return directory
                except Exception:
                    # Even if the kernel moved the PID before reporting a
                    # read-back error, keep this exact cgroup registered for
                    # post-reap abort. Never lose it by premature rmdir.
                    raise
            except OSError as exc:
                raise SignedWasmPackageDenied("cannot safely admit signed Runner to cgroup") from exc

    def abort_admission_by_host(self, *, token: str) -> bool:
        """Retire an incomplete OR active exact cgroup after caller reaps child.

        Return True for clean or absent stages. False means cleanup is still
        incomplete and must be treated as a security/resource failure.
        Only groups created by THIS admission object are ever touched.
        """
        if type(token) is not str or not re.fullmatch(r"[a-f0-9]{24}",token):
            raise SignedWasmPackageDenied("invalid cgroup admission abort token")
        directory = self.root / ("signed-" + token)
        with self._lock:
            if directory not in self._pending and directory not in self._active:
                return True
            self._verify_root()
            try:
                # Terminate any child that escaped its process group, even
                # when the admission failed immediately after cgroup.procs.
                (directory / "cgroup.kill").write_text("1")
                if (directory / "cgroup.procs").read_text().strip():
                    return False
                directory.rmdir()
            except OSError:
                return False
            self._pending.discard(directory)
            self._active.discard(directory)
            return True

    def kill_by_host(self, directory: Path) -> bool:
        """Kill ALL processes in one Core-created cgroup, including setsid children.

        Fail closed if the cgroup.kill controller is unavailable; never
        fallback to a recursive process listing or a guessed process PID.
        """
        if (not isinstance(directory,Path) or directory.parent != self.root
            or not re.fullmatch(r"signed-[a-f0-9]{24}",directory.name)):
            raise SignedWasmPackageDenied("invalid exact cgroup kill target")
        with self._lock:
            if directory not in self._active:
                raise SignedWasmPackageDenied("foreign or retired cgroup cannot be killed")
            self._verify_root()
            try:
                (directory / "cgroup.kill").write_text("1")
                return True
            except OSError as exc:
                raise SignedWasmPackageDenied("kernel cgroup.kill unavailable") from exc

    def retire_by_host(self, directory: Path) -> bool:
        """Best effort cleanup only; caller MUST kill and reap child first."""
        if (not isinstance(directory,Path) or directory.parent != self.root
            or not re.fullmatch(r"signed-[a-f0-9]{24}",directory.name)):
            raise SignedWasmPackageDenied("invalid owned Runner cgroup cleanup target")
        with self._lock:
            if directory not in self._active:
                raise SignedWasmPackageDenied("foreign or retired cgroup cannot be removed")
            self._verify_root()
            try:
                if (directory / "cgroup.procs").read_text().strip():
                    return False
                directory.rmdir()
                self._active.remove(directory)
                return True
            except OSError:
                return False


__all__ = ["CoreCgroupBudget","CoreLinuxCgroupV2Admission"]

"""Opt-in Core-only periodic supervision of signed Rust workers (v10 OSS draft).

This is a lifecycle helper, NOT a production daemon or plugin API. It never
starts a worker, restores a grant, installs a package, or restarts failed code.
The host explicitly enrols each signed installation after verification.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Optional

from .plugin_signed_runner_supervisor_v10 import CoreSignedRunnerSupervisor
from .plugin_signed_wasm_installer_v10 import CoreSignedInstallation
from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


@dataclass(frozen=True)
class SignedWorkerWatchStatus:
    tenant_id: str
    installation_id: str
    generation: int
    state: str
    checks: int
    error: Optional[str] = None


class CoreSignedRunnerWatchdog:
    """Periodic fail-closed poller, explicitly controlled by trusted Core.

    Lock order: watchdog lock is never held while calling supervisor methods.
    This avoids blocking installation changes behind a slow IPC or SQLite call.
    Every observation is bound to the exact in-memory installed incarnation;
    stale poll results cannot remove a newer watch or disable a newer generation.
    """

    def __init__(
        self, *, supervisor: CoreSignedRunnerSupervisor, interval_seconds: float = 1.0,
    ) -> None:
        if not isinstance(supervisor, CoreSignedRunnerSupervisor):
            raise TypeError("paired Core signed Runner supervisor required")
        if (type(interval_seconds) not in (int, float)
                or not 0.1 <= interval_seconds <= 3600):
            raise ValueError("watchdog interval must be between 0.1 and 3600 seconds")
        self._supervisor = supervisor
        self._interval = float(interval_seconds)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._entries: dict[tuple[str, str], CoreSignedInstallation] = {}
        self._statuses: dict[tuple[str, str], SignedWorkerWatchStatus] = {}

    @staticmethod
    def _key(install: CoreSignedInstallation) -> tuple[str, str]:
        if not isinstance(install, CoreSignedInstallation):
            raise SignedWasmPackageDenied("signed Core installation required")
        return (install.tenant_id, install.artifact.installation_id)

    def enroll_by_host(self, install: CoreSignedInstallation, *,
                       authorized_actor: str, user_confirmed: bool) -> None:
        """Attach a verified current worker; explicit approval for each generation."""
        if (user_confirmed is not True or type(authorized_actor) is not str
                or not authorized_actor or authorized_actor.startswith("plugin:")):
            raise SignedWasmPackageDenied("trusted host approval required to watch worker")
        key = self._key(install)
        # Supervisor verifies the current Core authority, catalog and journal.
        self._supervisor.attach_by_host(install)
        with self._lock:
            previous = self._entries.get(key)
            if previous is not None and previous is not install:
                if install.generation <= previous.generation:
                    raise SignedWasmPackageDenied("stale signed worker cannot replace watch")
            self._entries[key] = install
            self._statuses[key] = SignedWorkerWatchStatus(
                key[0], key[1], install.generation, "watching", 0,
            )

    def unenroll_by_host(self, install: CoreSignedInstallation) -> bool:
        """Stop watching this exact incarnation without terminating the worker."""
        key = self._key(install)
        with self._lock:
            if self._entries.get(key) is not install:
                return False
            del self._entries[key]
            self._statuses.pop(key, None)
            return True

    def poll_once_by_host(self) -> tuple[SignedWorkerWatchStatus, ...]:
        """One synchronous health pass; no background thread required for testing."""
        with self._lock:
            snapshot = tuple(self._entries.items())
        for key, install in snapshot:
            with self._lock:
                if self._entries.get(key) is not install:
                    continue
            error: Optional[str] = None
            try:
                alive = self._supervisor.poll_by_host(install)
            except Exception as exc:
                # An unexpected host/DB/transport failure must not be reported
                # as healthy; quarantine is generation-fenced by supervisor.
                alive = False
                error = type(exc).__name__
                try:
                    self._supervisor._quarantine_by_host(install)
                except Exception:
                    pass
            with self._lock:
                if self._entries.get(key) is not install:
                    continue
                prior = self._statuses[key]
                state = "watching" if alive else "quarantined"
                self._statuses[key] = SignedWorkerWatchStatus(
                    key[0], key[1], install.generation, state, prior.checks + 1,
                    error,
                )
                if not alive:
                    self._entries.pop(key, None)
        return self.status_by_host()

    def status_by_host(self) -> tuple[SignedWorkerWatchStatus, ...]:
        with self._lock:
            return tuple(self._statuses[k] for k in sorted(self._statuses))

    def start_by_host(self, *, authorized_actor: str,
                      user_confirmed: bool) -> None:
        if (user_confirmed is not True or type(authorized_actor) is not str
                or not authorized_actor or authorized_actor.startswith("plugin:")):
            raise SignedWasmPackageDenied("trusted host approval required to start watchdog")
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("signed watchdog already running")
            self._stop.clear()
            worker = threading.Thread(target=self._run, daemon=True,
                                      name="postmaster-v10-signed-watchdog")
            self._thread = worker
            worker.start()

    def _run(self) -> None:
        # The Event wait permits immediate explicit shutdown without relying
        # on signals or process-global daemon startup.
        while not self._stop.wait(self._interval):
            self.poll_once_by_host()

    def stop_by_host(self, *, timeout: float = 5.0) -> None:
        """Stop monitoring only. No process or permission lifecycle changes."""
        if type(timeout) not in (int, float) or not 0 <= timeout <= 60:
            raise ValueError("invalid bounded watchdog join timeout")
        self._stop.set()
        with self._lock:
            worker = self._thread
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout)
            if worker.is_alive():
                raise TimeoutError("signed watchdog did not stop within bound")
        with self._lock:
            if self._thread is worker and (worker is None or not worker.is_alive()):
                self._thread = None


__all__ = ["CoreSignedRunnerWatchdog", "SignedWorkerWatchStatus"]

"""Prevent Python os.fork/forkpty while original v9 SQLite+HTTPS Core is live.

Issue #405: a raw fork of a multithreaded TLS/asyncio parent with SQLite
connections open can inherit unsafe SQLite/WAL state and invalidate strict
byte-by-byte original v9 source guarantees. This is a scoped first-party
Python audit-hook admission fence. It complements (does not replace) Linux
kernel process isolation, physical frozen-source watches, POSIX exec-based
recovery and per-file immutable SQLite checks.

No deployment, mail egress, child creation or operator v9 source access.
"""
from __future__ import annotations

import os
import sys
import threading
import weakref


class OriginalV10LiveSQLiteForkDenied(RuntimeError):
    """Fixed refusal; no private file path, PID, key or mail recipient."""


_LOCK=threading.Lock()
_ACTIVE:weakref.WeakSet[OriginalV10CoreNoLiveForkGuard]=weakref.WeakSet()
_AUDIT_INSTALLED=False


def _deny()->None:
    raise OriginalV10LiveSQLiteForkDenied(
        "original signed staged Core: unsafe live fork refused"
    )


def _audit_fork(event:str,args:tuple)->None:
    if event not in ("os.fork","os.forkpty"):
        return
    with _LOCK:
        current=os.getpid()
        if any(guard._active and guard._pid==current for guard in _ACTIVE):
            _deny()


class OriginalV10CoreNoLiveForkGuard:
    """One-use read-only Core-host policy, NOT a plugin sandbox."""

    def __init__(self,*,explicit_development_opt_in:bool=False)->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not hasattr(sys,"addaudithook")
        ):
            _deny()
        self._pid=os.getpid()
        self._active=False
        self._ever_armed=False

    def arm_by_host(self)->None:
        global _AUDIT_INSTALLED
        with _LOCK:
            if (
                os.getpid()!=self._pid or self._active or self._ever_armed
                or any(guard._active for guard in _ACTIVE)
            ):
                _deny()
            # Once installed, the audit hook is process-global. An attempt
            # to disable it mid-lifecycle does not remove the hook, and
            # all direct Python os.fork requests from ANY thread are denied.
            if not _AUDIT_INSTALLED:
                sys.addaudithook(_audit_fork)
                _AUDIT_INSTALLED=True
            _ACTIVE.add(self)
            self._active=True
            self._ever_armed=True

    def disarm_by_host(self)->None:
        with _LOCK:
            if os.getpid()!=self._pid:
                _deny()
            self._active=False
            _ACTIVE.discard(self)

    @property
    def active(self)->bool:
        return os.getpid()==self._pid and self._active

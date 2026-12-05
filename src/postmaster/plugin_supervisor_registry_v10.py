"""Host-owned worker identity and lifecycle registry for Postmaster Plugin API v1.

This is a trusted supervisor *policy registry*, not an OS process launcher.
Workers never receive this Python object, its registry, the SQLite ledger or
an API to register/enable themselves. Registration comes only from a trusted
controller after artifact verification and user approval.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Optional

from .plugin_permissions_v10 import PluginIdentity


@dataclass(frozen=True)
class WorkerRecord:
    uid: int
    identity: PluginIdentity
    generation: int
    active: bool


class WorkerSupervisorRegistry:
    """Bind one dedicated OS UID to one enabled plugin artifact identity.

    Existing registrations are immutable in-place. Disable first, terminate
    the old process and wait until it has exited, then register a new
    generation. Prevent identity swapping while old worker is still alive.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._by_uid: dict[int, WorkerRecord] = {}
        self._uid_by_plugin: dict[str, int] = {}
        self._generation = 0

    def register_by_host(self, *, uid: int, identity: PluginIdentity) -> WorkerRecord:
        """Trusted supervisor ONLY. Reject UID reuse and plugin duplication."""
        if type(uid) is not int or uid <= 0 or uid == 65534:
            raise ValueError("worker requires dedicated positive nonroot UID")
        if not isinstance(identity, PluginIdentity):
            raise TypeError("identity must come from verified supervisor")
        with self._lock:
            if uid in self._by_uid or identity.plugin_id in self._uid_by_plugin:
                raise ValueError("worker UID or plugin ID already registered")
            self._generation += 1
            record = WorkerRecord(uid, identity, self._generation, True)
            self._by_uid[uid] = record
            self._uid_by_plugin[identity.plugin_id] = uid
            return record

    def resolve_peer(self, uid: int) -> Optional[PluginIdentity]:
        """Used by the privileged IPC gateway on each independent request."""
        with self._lock:
            record = self._by_uid.get(uid)
            return record.identity if record is not None and record.active else None

    def disable_by_host(self, plugin_id: str) -> bool:
        """Fail closed immediately for new IPC requests; no effect on process."""
        with self._lock:
            uid = self._uid_by_plugin.get(plugin_id)
            if uid is None:
                return False
            record = self._by_uid[uid]
            if not record.active:
                return False
            self._by_uid[uid] = WorkerRecord(
                uid, record.identity, record.generation, False
            )
            return True

    def retire_after_exit_by_host(self, plugin_id: str, *, exit_confirmed: bool) -> None:
        """Release identity/UID ONLY when trusted controller confirms process exit.

        An untrusted plugin is never allowed to supply exit_confirmed.
        """
        if not exit_confirmed:
            raise ValueError("worker exit must be verified by trusted controller")
        with self._lock:
            uid = self._uid_by_plugin.get(plugin_id)
            if uid is None:
                raise ValueError("unknown plugin worker")
            record = self._by_uid[uid]
            if record.active:
                raise ValueError("disable worker before retirement")
            del self._uid_by_plugin[plugin_id]
            del self._by_uid[uid]

    def snapshot_by_host(self) -> tuple[WorkerRecord, ...]:
        """Host diagnostic only. Never return worker identities via plugin RPC."""
        with self._lock:
            return tuple(sorted(self._by_uid.values(), key=lambda item: item.uid))

"""Host-side Postmaster Plugin API v1 Unix-socket authorization gateway.

Development foundation. Runs ONLY in trusted core/supervisor; plugin workers
must be isolated containers. The gateway authenticates Linux SO_PEERCRED,
binds each peer UID to an exact plugin artifact identity, checks the real
PermissionBroker ledger and invokes only registered, typed host adapters.

This class is NOT a privileged plugin-install endpoint and does not expose
grant/revoke, arbitrary Python imports, SQL, file paths or environment access.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import struct
import threading
from typing import Any, Callable, Mapping

from .plugin_supervisor_registry_v10 import WorkerSupervisorRegistry

from .plugin_permissions_v10 import (
    InvalidPluginPermission,
    PermissionBroker,
    PermissionDecision,
    PermissionRequest,
    PluginIdentity,
    PluginPermissionDenied,
)

MAX_REQUEST_BYTES = 16_384
MAX_RESPONSE_BYTES = 65_536
MAX_CONNECTIONS = 16


@dataclass(frozen=True)
class WorkerRegistration:
    """Trusted supervisor registration; never supplied by a worker RPC."""
    uid: int
    identity: PluginIdentity

    def __post_init__(self) -> None:
        if not isinstance(self.uid, int) or self.uid <= 0:
            raise ValueError("worker must have dedicated nonroot UID")


class HostPluginGateway:
    """Small synchronous gateway with a hard host-owned adapter allowlist."""

    def __init__(
        self,
        broker: PermissionBroker,
        registrations: tuple[WorkerRegistration, ...],
        handlers: Mapping[tuple[str, str], Callable[[PermissionDecision], Any]],
        *,
        supervisor: WorkerSupervisorRegistry | None = None,
    ) -> None:
        if not hasattr(socket, "SO_PEERCRED"):
            raise RuntimeError("Linux SO_PEERCRED required")
        uids = [worker.uid for worker in registrations]
        if len(set(uids)) != len(uids):
            raise ValueError("duplicate plugin worker UID")
        if not registrations:
            raise ValueError("must configure a supervisor-approved worker")
        self._workers = {worker.uid: worker.identity for worker in registrations}
        self._supervisor = supervisor
        if supervisor is not None:
            for worker in registrations:
                record_identity = supervisor.resolve_peer(worker.uid)
                if record_identity != worker.identity:
                    raise ValueError("registration differs from supervisor worker identity")
        self._broker = broker
        self._handlers = dict(handlers)

    def serve_connection(self, channel: socket.socket) -> None:
        """Authenticate before parsing plugin data; one request per connection."""
        channel.settimeout(4.0)
        try:
            packed = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, peer_uid, _gid = struct.unpack("3i", packed)
            identity = (self._supervisor.resolve_peer(peer_uid)
                        if self._supervisor is not None
                        else self._workers.get(peer_uid))
            if identity is None:
                self._reply(channel, {"ok": False, "error": "unauthorized_peer"})
                return
            with channel.makefile("rb") as reader:
                raw = reader.readline(MAX_REQUEST_BYTES + 1)
            if len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
                self._reply(channel, {"ok": False, "error": "invalid_request"})
                return
            try:
                payload = json.loads(raw)
                if not isinstance(payload, dict) or set(payload) != {
                    "service", "operation", "resource_id"
                }:
                    raise ValueError("unexpected envelope")
                request = PermissionRequest(
                    payload["service"], payload["operation"], payload["resource_id"]
                )
            except (TypeError, KeyError, ValueError, InvalidPluginPermission):
                self._reply(channel, {"ok": False, "error": "invalid_request"})
                return
            # The identity is deliberately NOT accepted from the wire payload.
            handler = self._handlers.get((request.service, request.operation))
            if handler is None:
                self._reply(channel, {"ok": False, "error": "service_unavailable"})
                return
            try:
                result = self._broker.invoke(identity, request, handler)
            except PluginPermissionDenied:
                self._reply(channel, {"ok": False, "error": "permission_denied"})
                return
            except Exception:
                # The adapter's internal error and its resources are private.
                self._reply(channel, {"ok": False, "error": "service_error"})
                return
            self._reply(channel, {"ok": True, "result": result})
        except (OSError, socket.timeout):
            return

    @staticmethod
    def _reply(channel: socket.socket, payload: dict[str, Any]) -> None:
        try:
            raw = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
            if len(raw) > MAX_RESPONSE_BYTES:
                raw = b'{"ok":false,"error":"response_too_large"}\n'
            channel.sendall(raw)
        except (OSError, TypeError, ValueError):
            return

    def serve_n(self, path: Path, connections: int) -> None:
        """Deterministic test server. Production requires lifecycle supervisor."""
        if not 1 <= connections <= MAX_CONNECTIONS:
            raise ValueError("invalid test connection count")
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            raise FileExistsError("socket already exists")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(path))
                # Test-only: allow a malicious UID to connect so SO_PEERCRED
                # rejection can be demonstrated. Production sockets must be
                # restricted to a dedicated owner/group and worker namespace.
                os.chmod(path, 0o666)
                server.listen(4)
                server.settimeout(20)
                for _ in range(connections):
                    connection, _ = server.accept()
                    with connection:
                        self.serve_connection(connection)
        finally:
            path.unlink(missing_ok=True)

"""Authenticated Linux Unix-socket client for the v10 Runner development probe.

This adapter ONLY probes import-free Wasmtime Component instantiation.
It cannot install plugins, invoke plugin exports, or authorize Core resource
mutations. The expected Runner UID must come from trusted deployment config,
not a tool parameter or guest payload. No v9 runtime imports this module.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import struct
from typing import Final

from .plugin_tool_catalog_v10 import VerifiedArtifact

MAX_REQUEST_BYTES: Final = 16_384
MAX_RESPONSE_BYTES: Final = 65_536
PROTOCOL_VERSION: Final = 1


class RunnerIPCError(RuntimeError):
    """Transport failed or returned an invalid response."""


class RunnerIPCRejected(PermissionError):
    """Runner rejected the probe or found a stale incarnation."""


class RunnerProbeClient:
    """Trusted Core-only transport; never expose this object to plugin code."""

    def __init__(self, path: Path, *, expected_runner_uid: int) -> None:
        self.path = Path(path)
        if not self.path.is_absolute() or not isinstance(expected_runner_uid, int) or isinstance(expected_runner_uid, bool):
            raise ValueError("absolute socket path and trusted Runner UID required")
        if expected_runner_uid <= 0:
            raise ValueError("Runner must not use root identity for smoke IPC")
        self.expected_runner_uid = expected_runner_uid

    def probe(self, identity: VerifiedArtifact, *, runner_generation: int) -> int:
        """Check exact installed component digest and generation with real Wasmtime.

        Caller must already be authorized at Core catalog/broker boundaries.
        A successful probe is NOT authorization for a plugin side effect.
        """
        if not isinstance(identity, VerifiedArtifact):
            raise ValueError("verified host artifact identity required")
        if type(runner_generation) is not int or runner_generation <= 0:
            raise ValueError("positive runner generation required")
        message = {
            "v": PROTOCOL_VERSION,
            "op": "probe",
            "plugin_id": identity.plugin_id,
            "installation_id": identity.installation_id,
            "artifact_sha256": identity.artifact_sha256,
            "generation": runner_generation,
        }
        request = json.dumps(message, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
        if len(request) > MAX_REQUEST_BYTES:
            raise RunnerIPCError("request exceeds protocol limit")
        if not hasattr(socket, "SO_PEERCRED"):
            raise RunnerIPCError("Linux SO_PEERCRED required")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.settimeout(4.0)
            try:
                channel.connect(str(self.path))
                creds = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _, uid, _ = struct.unpack("3i", creds)
                if uid != self.expected_runner_uid:
                    raise RunnerIPCRejected("unauthenticated Runner peer")
                channel.sendall(request)
                response = bytearray()
                while not response.endswith(b"\n") and len(response) <= MAX_RESPONSE_BYTES:
                    part = channel.recv(min(4096, MAX_RESPONSE_BYTES + 1 - len(response)))
                    if not part:
                        break
                    response.extend(part)
            except RunnerIPCRejected:
                raise
            except (OSError, socket.timeout) as exc:
                raise RunnerIPCError("Runner IPC unavailable") from exc
        if not response.endswith(b"\n") or len(response) > MAX_RESPONSE_BYTES:
            raise RunnerIPCError("malformed Runner response")
        try:
            result = json.loads(response)
        except (ValueError, UnicodeDecodeError) as exc:
            raise RunnerIPCError("malformed Runner JSON") from exc
        if not isinstance(result, dict) or type(result.get("ok")) is not bool:
            raise RunnerIPCError("unexpected Runner response envelope")
        if result["ok"] is False:
            if set(result) != {"ok", "error"} or result.get("error") not in {
                "unauthorized_peer", "invalid_request", "stale_or_unavailable", "component_failed",
            }:
                raise RunnerIPCError("unexpected Runner refusal")
            raise RunnerIPCRejected("Runner probe denied or stale")
        if (
            set(result) != {"ok", "generation", "engine_revision", "capabilities"}
            or result["ok"] is not True
            or type(result["generation"]) is not int
            or result["generation"] != runner_generation
            or type(result["engine_revision"]) is not int
            or result["engine_revision"] < runner_generation
            or result["capabilities"] != "none"
        ):
            raise RunnerIPCError("Runner returned invalid success envelope")
        return result["generation"]


__all__ = ["RunnerProbeClient", "RunnerIPCError", "RunnerIPCRejected"]

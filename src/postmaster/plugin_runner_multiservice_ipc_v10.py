"""Core-only typed multi-service WIT import over authenticated Unix IPC.

A fixed WASM fixture chooses an untrusted bounded scalar service slot (0/1).
The Core maps that slot to a host-registered service and separately validates
its original installation-scoped permission and actor ACL. Neither guest nor
Runner can provide contacts, users, capability strings or grant identifiers.

An opaque Core-issued invocation ID correlates the initial request, *each*
import callback, callback result and guest's final response. It is not a
bearer authorization; a live Core session and both distinct grants are needed.
"""
from __future__ import annotations

from pathlib import Path
import socket
import struct
from typing import Callable

from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_runner_brokered_import_ipc_v10 import _encode, _read_frame
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_tool_catalog_v10 import VerifiedArtifact


def _hex_id(value: object) -> bool:
    return (
        isinstance(value, str) and len(value) == 32
        and all(c in "0123456789abcdef" for c in value)
    )


class RunnerMultiServiceClient:
    """Trusted Core one-shot transport for two *distinct* guest WIT services."""

    def __init__(self, path: Path, *, expected_runner_uid: int) -> None:
        self.path = Path(path)
        if (
            not self.path.is_absolute()
            or type(expected_runner_uid) is not int
            or expected_runner_uid <= 0
        ):
            raise ValueError("absolute socket path and trusted nonroot peer required")
        self.expected_runner_uid = expected_runner_uid

    def invoke(
        self, identity: VerifiedArtifact, *,
        runner_generation: int,
        invocation_id: str,
        read_slot: Callable[[int], int],
    ) -> int:
        if (
            not isinstance(identity, VerifiedArtifact)
            or identity.plugin_id != "com.postmaster.multi-service"
            or type(runner_generation) is not int or runner_generation < 1
            or not _hex_id(invocation_id)
            or not callable(read_slot)
        ):
            raise ValueError("Core-issued verified multi-service invocation required")
        if not hasattr(socket, "SO_PEERCRED"):
            raise RunnerIPCError("Linux authenticated Unix IPC required")
        message = _encode({
            "v": 1, "op": "multi_service",
            "plugin_id": identity.plugin_id,
            "installation_id": identity.installation_id,
            "artifact_sha256": identity.artifact_sha256,
            "generation": runner_generation,
            "invocation_id": invocation_id,
        })
        seen: set[int] = set()
        rejected: Exception | None = None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.settimeout(4.0)
            try:
                channel.connect(str(self.path))
                creds = channel.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"),
                )
                _, uid, _ = struct.unpack("3i", creds)
                if uid != self.expected_runner_uid:
                    raise RunnerIPCRejected("untrusted Rust Runner peer")
                channel.sendall(message)
                first = _read_frame(channel)
                response = first
                for _ in range(2):
                    if (
                        set(response) != {
                            "v", "type", "invocation_id", "slot",
                        }
                        or response.get("v") != 1
                        or response.get("type") != "host_import"
                        or response.get("invocation_id") != invocation_id
                        or type(response.get("slot")) is not int
                        or response["slot"] not in (0, 1)
                        or response["slot"] in seen
                    ):
                        break
                    slot = response["slot"]
                    seen.add(slot)
                    try:
                        scalar = read_slot(slot)
                        maximum = 5 if slot == 0 else 3
                        if type(scalar) is not int or not 0 <= scalar <= maximum:
                            raise SurfaceDenied("Core service returned out-of-contract scalar")
                    except Exception as exc:
                        rejected = exc
                        channel.sendall(_encode({
                            "v":1, "type":"host_result",
                            "invocation_id":invocation_id,
                            "slot":slot, "ok":False,
                        }))
                    else:
                        channel.sendall(_encode({
                            "v":1, "type":"host_result",
                            "invocation_id":invocation_id, "slot":slot,
                            "ok":True, "value":scalar,
                        }))
                    response = _read_frame(channel)
                    if rejected is not None:
                        break
                if rejected is not None:
                    if (
                        set(response) != {"ok", "error"}
                        or response.get("ok") is not False
                        or response.get("error") != "component_failed"
                    ):
                        raise RunnerIPCError("Runner accepted denied Core service callback")
                    raise SurfaceDenied("requested Core service was not authorized") from rejected
                if set(response) == {"ok", "error"} and response.get("ok") is False:
                    if response.get("error") not in {
                        "invalid_request", "stale_or_unavailable",
                        "component_failed", "unauthorized_peer",
                    }:
                        raise RunnerIPCError("unexpected multi-service Runner refusal")
                    raise RunnerIPCRejected("multi-service plugin invocation rejected")
                if seen != {0, 1} or (
                    set(response) != {
                        "ok", "generation", "invocation_id",
                        "proposed_scalar", "capabilities",
                    }
                    or response.get("ok") is not True
                    or type(response.get("generation")) is not int
                    or response["generation"] != runner_generation
                    or response.get("invocation_id") != invocation_id
                    or response.get("capabilities") != "core-selected-services-only"
                    or type(response.get("proposed_scalar")) is not int
                    or not 100 <= response["proposed_scalar"] <= 143
                ):
                    raise RunnerIPCError("invalid or incomplete typed WIT service exchange")
                return response["proposed_scalar"]
            except (RunnerIPCError, RunnerIPCRejected, SurfaceDenied):
                raise
            except (OSError, socket.timeout) as exc:
                raise RunnerIPCError("typed multi-service IPC transport unavailable") from exc


__all__ = ["RunnerMultiServiceClient"]

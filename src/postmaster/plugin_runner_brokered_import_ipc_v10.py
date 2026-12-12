"""Host-side *two-phase*, SO_PEERCRED-authenticated WIT Core import exchange.

Development-only Core↔Rust Runner over one local Unix socket. The running
guest may invoke exactly one fixed read-engagement import, but it NEVER sees
the caller/session/grant/resource or chooses what Core entity is read.

Core calls the host-owned read callback only after validating the exact
Runner "host_import" frame. The callback must perform a fenced domain read,
and any denial is sent back as an opaque refusal, never as Core metadata.
"""
from __future__ import annotations

import json
from pathlib import Path
import socket
import struct
from typing import Callable, Final

from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_runner_ipc_v10 import (
    RunnerIPCError, RunnerIPCRejected, authenticate_runner_peer,
    validate_expected_runner_pid,
)
from .plugin_tool_catalog_v10 import VerifiedArtifact

MAX_FRAME: Final = 16_384
PROTOCOL: Final = 1
EXPECTED_IMPORT: Final = {
    "v": 1,
    "type": "host_import",
    "service": "contacts",
    "operation": "read_engagement",
}


def _encode(message: dict) -> bytes:
    data = json.dumps(
        message, separators=(",", ":"), sort_keys=True, allow_nan=False,
    ).encode("utf-8") + b"\n"
    if len(data) > MAX_FRAME:
        raise RunnerIPCError("Core↔Runner import frame exceeds limit")
    return data


def _read_frame(channel: socket.socket) -> dict:
    frame = bytearray()
    while len(frame) <= MAX_FRAME:
        try:
            part = channel.recv(min(4096, MAX_FRAME + 1 - len(frame)))
        except (OSError, socket.timeout) as exc:
            raise RunnerIPCError("Core↔Runner host import timeout") from exc
        if not part:
            break
        frame.extend(part)
        if b"\n" in part:
            break
    if not frame.endswith(b"\n") or len(frame) > MAX_FRAME:
        raise RunnerIPCError("invalid bounded WIT import frame")
    try:
        result = json.loads(frame)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RunnerIPCError("invalid WIT import JSON") from exc
    if not isinstance(result, dict):
        raise RunnerIPCError("invalid WIT import envelope")
    return result


class RunnerBrokeredContactClient:
    """Trusted Core bridge to ONE guest-initiated, one-use host WIT import."""

    def __init__(
        self, path: Path, *, expected_runner_uid: int,
        expected_runner_pid: int | None = None,
    ) -> None:
        self.path = Path(path)
        if (
            not self.path.is_absolute()
            or type(expected_runner_uid) is not int
            or expected_runner_uid <= 0
        ):
            raise ValueError("absolute Runner socket path and nonroot peer required")
        validate_expected_runner_pid(expected_runner_pid)
        self.expected_runner_uid = expected_runner_uid
        self.expected_runner_pid = expected_runner_pid

    def invoke(
        self, identity: VerifiedArtifact, *,
        runner_generation: int,
        read_engagement: Callable[[], int],
    ) -> int:
        """Legacy draft #158 smoke path, retained for existing regression tests."""
        return self._invoke(
            identity, runner_generation=runner_generation,
            read_engagement=read_engagement, invocation_id=None,
        )

    def invoke_bound(
        self, identity: VerifiedArtifact, *,
        runner_generation: int, invocation_id: str,
        read_engagement: Callable[[], int],
    ) -> int:
        """Correlate the Core-owned context on request, callback AND result.

        The invocation ID is *not* guest authorization. Linux peer identity
        and a Core-only live context are independently required.
        """
        if (
            not isinstance(invocation_id, str)
            or len(invocation_id) != 32
            or any(c not in "0123456789abcdef" for c in invocation_id)
        ):
            raise ValueError("Core-issued 128-bit invocation ID required")
        return self._invoke(
            identity, runner_generation=runner_generation,
            read_engagement=read_engagement, invocation_id=invocation_id,
        )

    def _invoke(
        self, identity: VerifiedArtifact, *,
        runner_generation: int,
        read_engagement: Callable[[], int],
        invocation_id: str | None,
    ) -> int:
        """Run one actual WIT import under the trusted Core's callback."""
        if (
            not isinstance(identity, VerifiedArtifact)
            or identity.plugin_id != "com.postmaster.brokered-contact"
            or type(runner_generation) is not int
            or runner_generation < 1
            or not callable(read_engagement)
        ):
            raise ValueError("trusted brokered contact import context required")
        if not hasattr(socket, "SO_PEERCRED"):
            raise RunnerIPCError("Linux SO_PEERCRED required")
        request = {
            "v": PROTOCOL,
            "op": "brokered_contact_bound" if invocation_id is not None else "brokered_contact",
            "plugin_id": identity.plugin_id,
            "installation_id": identity.installation_id,
            "artifact_sha256": identity.artifact_sha256,
            "generation": runner_generation,
        }
        expected_import = EXPECTED_IMPORT.copy()
        expected_success_keys = {
            "ok", "generation", "proposed_scalar", "capabilities",
        }
        if invocation_id is not None:
            request["invocation_id"] = invocation_id
            expected_import["invocation_id"] = invocation_id
            expected_success_keys.add("invocation_id")
        message = _encode(request)
        failed_read: Exception | None = None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.settimeout(4.0)
            try:
                channel.connect(str(self.path))
                authenticate_runner_peer(
                    channel, expected_runner_uid=self.expected_runner_uid,
                    expected_runner_pid=self.expected_runner_pid,
                )
                channel.sendall(message)
                first = _read_frame(channel)
                if first == expected_import:
                    try:
                        scalar = read_engagement()
                        if type(scalar) is not int or not 0 <= scalar <= 5:
                            raise SurfaceDenied("Core contact read scalar out of bounds")
                    except Exception as exc:
                        failed_read = exc
                        # Do not leak Core resource/ACL/grant/tenant details.
                        channel.sendall(_encode({
                            "v": PROTOCOL, "type": "host_result", "ok": False,
                        }))
                    else:
                        channel.sendall(_encode({
                            "v": PROTOCOL, "type": "host_result",
                            "ok": True, "value": scalar,
                        }))
                    final = _read_frame(channel)
                else:
                    # Only a valid terminal *refusal* may occur before import
                    # (wrong fixture/digest/generation). No other runner
                    # response or arbitrary host callback is permitted.
                    final = first
                if failed_read is not None:
                    if (
                        set(final) != {"ok", "error"}
                        or final["ok"] is not False
                        or final["error"] != "component_failed"
                    ):
                        raise RunnerIPCError("Runner accepted denied Core host import")
                    raise SurfaceDenied("Core host import permission or resource denied") from failed_read
                if set(final) == {"ok", "error"} and final.get("ok") is False:
                    if final["error"] not in {
                        "invalid_request", "stale_or_unavailable", "component_failed",
                        "unauthorized_peer",
                    }:
                        raise RunnerIPCError("unrecognized Runner refusal")
                    raise RunnerIPCRejected("brokered WIT import denied by Runner")
                if first != expected_import:
                    raise RunnerIPCError("Runner did not request approved WIT Core import")
                if (
                    set(final) != expected_success_keys
                    or (invocation_id is not None and
                        final.get("invocation_id") != invocation_id)
                    or final.get("ok") is not True
                    or type(final["generation"]) is not int
                    or final["generation"] != runner_generation
                    or final.get("capabilities") != "contacts.read_engagement-only"
                    or type(final["proposed_scalar"]) is not int
                    or not 48 <= final["proposed_scalar"] <= 53
                ):
                    raise RunnerIPCError("invalid WIT Core brokered proposal envelope")
                return final["proposed_scalar"]
            except (RunnerIPCError, RunnerIPCRejected, SurfaceDenied):
                raise
            except (OSError, socket.timeout) as exc:
                raise RunnerIPCError("Core↔Rust service import transport unavailable") from exc


__all__ = ["RunnerBrokeredContactClient"]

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
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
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

    def __init__(self, path: Path, *, expected_runner_uid: int) -> None:
        self.path = Path(path)
        if (
            not self.path.is_absolute()
            or type(expected_runner_uid) is not int
            or expected_runner_uid <= 0
        ):
            raise ValueError("absolute Runner socket path and nonroot peer required")
        self.expected_runner_uid = expected_runner_uid

    def invoke(
        self, identity: VerifiedArtifact, *,
        runner_generation: int,
        read_engagement: Callable[[], int],
    ) -> int:
        """Run guest WIT; reply to its fixed import with a *Core-fenced* scalar.

        The reader is *trusted host-owned*, not derived from plugin arguments.
        Core must separately revalidate its original grant and entity revision
        after receiving the untrusted guest proposal.
        """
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
        message = _encode({
            "v": PROTOCOL, "op": "brokered_contact",
            "plugin_id": identity.plugin_id,
            "installation_id": identity.installation_id,
            "artifact_sha256": identity.artifact_sha256,
            "generation": runner_generation,
        })
        failed_read: Exception | None = None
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
                if first == EXPECTED_IMPORT:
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
                if first != EXPECTED_IMPORT:
                    raise RunnerIPCError("Runner did not request approved WIT Core import")
                if (
                    set(final) != {
                        "ok", "generation", "proposed_scalar", "capabilities",
                    }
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

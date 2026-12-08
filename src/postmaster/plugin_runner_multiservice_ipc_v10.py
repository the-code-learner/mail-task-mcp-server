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
from .plugin_runner_ipc_v10 import (
    RunnerIPCError, RunnerIPCRejected, authenticate_runner_peer,
    validate_expected_runner_pid,
)
from .plugin_tool_catalog_v10 import VerifiedArtifact


def _hex_id(value: object) -> bool:
    return (
        isinstance(value, str) and len(value) == 32
        and all(c in "0123456789abcdef" for c in value)
    )


class RunnerMultiServiceClient:
    """Trusted Core one-shot transport for two *distinct* guest WIT services."""

    def __init__(
        self, path: Path, *, expected_runner_uid: int,
        expected_runner_pid: int | None = None,
        trusted_core_preflight: Callable[[], None] | None = None,
    ) -> None:
        self.path = Path(path)
        if (
            not self.path.is_absolute()
            or type(expected_runner_uid) is not int
            or expected_runner_uid <= 0
        ):
            raise ValueError("absolute socket path and trusted nonroot peer required")
        if trusted_core_preflight is not None and not callable(trusted_core_preflight):
            raise TypeError("trusted Core Runner kernel preflight must be callable")
        validate_expected_runner_pid(expected_runner_pid)
        self.expected_runner_uid = expected_runner_uid
        self.expected_runner_pid = expected_runner_pid
        self._trusted_core_preflight = trusted_core_preflight

    def _assert_live_core_boundary(self) -> None:
        if self._trusted_core_preflight is not None:
            self._trusted_core_preflight()

    def invoke(
        self, identity: VerifiedArtifact, *,
        runner_generation: int,
        invocation_id: str,
        read_slot: Callable[[int], int],
    ) -> int:
        """Legacy draft #160 operation; retained unchanged on the wire."""
        return self._invoke(
            identity, runner_generation=runner_generation,
            invocation_id=invocation_id, read_slot=read_slot,
            abi=None, manifest_sha256=None,
        )

    def invoke_versioned(
        self, identity: VerifiedArtifact, *,
        runner_generation: int, invocation_id: str,
        abi: str, manifest_sha256: str,
        read_slot: Callable[[int], int],
    ) -> int:
        """Versioned Core-pinned WIT ABI; metadata is not an authorization."""
        from .plugin_core_wit_import_catalog_v10 import WIT_ABI
        if (
            abi != WIT_ABI or not isinstance(manifest_sha256, str)
            or len(manifest_sha256) != 64
            or any(c not in "0123456789abcdef" for c in manifest_sha256)
        ):
            raise ValueError("trusted pinned WIT ABI and manifest digest required")
        return self._invoke(
            identity, runner_generation=runner_generation,
            invocation_id=invocation_id, read_slot=read_slot,
            abi=abi, manifest_sha256=manifest_sha256,
        )

    def _invoke(
        self, identity: VerifiedArtifact, *,
        runner_generation: int, invocation_id: str,
        read_slot: Callable[[int], int],
        abi: str | None, manifest_sha256: str | None,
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
        versioned = abi is not None
        request = {
            "v": 1,
            "op": "multi_service_versioned" if versioned else "multi_service",
            "plugin_id": identity.plugin_id,
            "installation_id": identity.installation_id,
            "artifact_sha256": identity.artifact_sha256,
            "generation": runner_generation,
            "invocation_id": invocation_id,
        }
        request_keys = {"v", "type", "invocation_id", "slot"}
        response_keys = {
            "ok", "generation", "invocation_id", "proposed_scalar", "capabilities",
        }
        if versioned:
            request.update({"abi": abi, "manifest_sha256": manifest_sha256})
            request_keys.update({"abi", "manifest_sha256"})
            response_keys.update({"abi", "manifest_sha256"})
        message = _encode(request)
        # Revalidate the exact original Core-managed kernel session BEFORE
        # opening a transport to the Runner; this must not be a guest flag.
        self._assert_live_core_boundary()
        seen: set[int] = set()
        rejected: Exception | None = None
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
                response = first
                for _ in range(2):
                    if (
                        set(response) != request_keys
                        or response.get("v") != 1
                        or response.get("type") != "host_import"
                        or response.get("invocation_id") != invocation_id
                        or (versioned and (
                            response.get("abi") != abi
                            or response.get("manifest_sha256") != manifest_sha256
                        ))
                        or type(response.get("slot")) is not int
                        or response["slot"] not in (0, 1)
                        or response["slot"] in seen
                    ):
                        break
                    slot = response["slot"]
                    seen.add(slot)
                    # Re-attest before each independently authorized Core
                    # service read: a stale socket can remain connected after
                    # worker isolation changes. Never release Core data then.
                    self._assert_live_core_boundary()
                    try:
                        scalar = read_slot(slot)
                        maximum = 5 if slot == 0 else 3
                        if type(scalar) is not int or not 0 <= scalar <= maximum:
                            raise SurfaceDenied("Core service returned out-of-contract scalar")
                        # A real host stop/revocation may race the SQLite
                        # service read. Before releasing even this scalar
                        # to a signed Wasmtime guest, revalidate the exact
                        # original Core lease after the callback returns.
                        self._assert_live_core_boundary()
                    except Exception as exc:
                        rejected = exc
                        answer = {
                            "v":1, "type":"host_result",
                            "invocation_id":invocation_id,
                            "slot":slot, "ok":False,
                        }
                        if versioned:
                            answer.update({"abi":abi, "manifest_sha256":manifest_sha256})
                        channel.sendall(_encode(answer))
                    else:
                        answer = {
                            "v":1, "type":"host_result",
                            "invocation_id":invocation_id, "slot":slot,
                            "ok":True, "value":scalar,
                        }
                        if versioned:
                            answer.update({"abi":abi, "manifest_sha256":manifest_sha256})
                        channel.sendall(_encode(answer))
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
                    set(response) != response_keys
                    or (versioned and (
                        response.get("abi") != abi
                        or response.get("manifest_sha256") != manifest_sha256
                    ))
                    or response.get("ok") is not True
                    or type(response.get("generation")) is not int
                    or response["generation"] != runner_generation
                    or response.get("invocation_id") != invocation_id
                    or response.get("capabilities") != "core-selected-services-only"
                    or type(response.get("proposed_scalar")) is not int
                    or not 100 <= response["proposed_scalar"] <= 143
                ):
                    raise RunnerIPCError("invalid or incomplete typed WIT service exchange")
                self._assert_live_core_boundary()
                return response["proposed_scalar"]
            except (RunnerIPCError, RunnerIPCRejected, SurfaceDenied):
                raise
            except (OSError, socket.timeout) as exc:
                raise RunnerIPCError("typed multi-service IPC transport unavailable") from exc


__all__ = ["RunnerMultiServiceClient"]

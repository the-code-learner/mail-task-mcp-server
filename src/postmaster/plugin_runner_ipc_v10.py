"""Core-only authenticated local IPC for bounded v10 WASM/WIT smoke.

The Runner exposes only the preloaded import-free test component. The
`propose_priority` method returns UNTRUSTED data, not permission to write.
Core must validate the candidate and recheck authorization at its commit.
No v9 production code imports or starts this module.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
import socket
import struct
from typing import Final

from .plugin_tool_catalog_v10 import VerifiedArtifact

MAX_REQUEST_BYTES: Final = 16_384
MAX_RESPONSE_BYTES: Final = 65_536
PROTOCOL_VERSION: Final = 1
_NATIVE_EVENT_SCHEMA: Final = b"postmaster:native-events/opaque-event@1.0.0|kind:u32(1=knowledge.create,2=knowledge.update,3=knowledge.delete,4=scheduler.reminder.created)|event-id:u128|resource-handle:u128|source-context-sha256:u256|result:u64"
NATIVE_EVENT_SCHEMA_SHA256: Final = hashlib.sha256(_NATIVE_EVENT_SCHEMA).hexdigest()
_EVENT_KINDS: Final = {"knowledge.create":1,"knowledge.update":2,"knowledge.delete":3,
                       "scheduler.reminder.created":4}


@dataclass(frozen=True)
class NativeEventPayloadV10:
    """Bounded opaque source metadata; no source content, actor or secret."""
    event_name: str
    event_id: str
    resource_handle: str
    source_context_sha256: str

    def words(self)->tuple[int,...]:
        if (type(self.event_name) is not str or self.event_name not in _EVENT_KINDS
            or type(self.event_id) is not str or re.fullmatch(r"evt_[0-9a-f]{32}",self.event_id) is None
            or type(self.resource_handle) is not str or re.fullmatch(r"res_[0-9a-f]{32}",self.resource_handle) is None
            or type(self.source_context_sha256) is not str or re.fullmatch(r"[0-9a-f]{64}",self.source_context_sha256) is None):
            raise ValueError("unrecognized native event payload")
        raw=self.event_id[4:]+self.resource_handle[4:]+self.source_context_sha256
        return (_EVENT_KINDS[self.event_name],*(int(raw[j:j+16],16) for j in range(0,len(raw),16)))

    def sha256(self)->str:
        words=self.words()
        return hashlib.sha256(bytes.fromhex(NATIVE_EVENT_SCHEMA_SHA256)
            +words[0].to_bytes(4,"big")+b"".join(v.to_bytes(8,"big") for v in words[1:])).hexdigest()

    def expected_fixture_result(self)->int:
        words=self.words()
        result=words[0]
        for word in words[1:]:
            result=((result^word)*1099511628211)&0xffffffffffffffff
        return result


class RunnerIPCError(RuntimeError):
    """Transport failed or returned an invalid response."""


class RunnerIPCRejected(PermissionError):
    """Runner rejected the request or found a stale incarnation."""


def validate_expected_runner_pid(pid: int | None) -> None:
    if pid is not None and (type(pid) is not int or pid <= 1):
        raise ValueError("trusted positive Runner process PID required")


def authenticate_runner_peer(
    channel: socket.socket, *, expected_runner_uid: int,
    expected_runner_pid: int | None = None,
) -> tuple[int, int, int]:
    """Kernel peer credentials, checked BEFORE sending any Core data.

    UID alone is insufficient against another same-user process which
    replaces the pathname of the signed Runner's private Unix socket.
    """
    validate_expected_runner_pid(expected_runner_pid)
    if not hasattr(socket, "SO_PEERCRED"):
        raise RunnerIPCError("Linux SO_PEERCRED required")
    raw = channel.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"),
    )
    if len(raw) != struct.calcsize("3i"):
        raise RunnerIPCRejected("invalid signed Runner kernel peer credential length")
    pid, uid, gid = struct.unpack("3i", raw)
    if (
        pid <= 1 or uid != expected_runner_uid
        or (expected_runner_pid is not None and pid != expected_runner_pid)
    ):
        raise RunnerIPCRejected("signed Runner kernel PID/UID mismatch")
    return (pid, uid, gid)


class RunnerProbeClient:
    """Trusted Core-only transport. Name retained for draft compatibility."""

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
            raise ValueError("absolute socket path and trusted nonroot Runner UID required")
        validate_expected_runner_pid(expected_runner_pid)
        self.expected_runner_uid = expected_runner_uid
        self.expected_runner_pid = expected_runner_pid

    def _exchange(
        self, identity: VerifiedArtifact, *,
        runner_generation: int, operation: str,
        engagement_level: int | None = None,
        surface_kind: str | None = None,
        input_value: int | None = None,
        native_event: NativeEventPayloadV10 | None = None,
    ) -> dict:
        if not isinstance(identity, VerifiedArtifact):
            raise ValueError("verified host artifact identity required")
        if type(runner_generation) is not int or runner_generation <= 0:
            raise ValueError("positive runner generation required")
        if operation not in {"probe", "propose", "extension", "native_event_v1"}:
            raise ValueError("unsupported development IPC operation")
        if operation!="native_event_v1" and native_event is not None:
            raise ValueError("native event cannot enter legacy IPC")
        if operation=="native_event_v1":
            if (type(native_event) is not NativeEventPayloadV10
                or identity.plugin_id!="com.postmaster.extensions"
                or engagement_level is not None or surface_kind is not None or input_value is not None
                or self.expected_runner_pid is None):
                raise ValueError("native event requires exact parent-pinned typed fixture")
            native_event.words()
        elif operation == "propose":
            if type(engagement_level) is not int or not 0 <= engagement_level <= 5:
                raise ValueError("engagement level must be an integer in [0,5]")
            if surface_kind is not None or input_value is not None:
                raise ValueError("CRM proposal cannot request extension capabilities")
        elif operation == "extension":
            if (
                surface_kind not in {"event", "filter", "guard", "service", "provider", "ui_slot"}
                or type(input_value) is not int or not 0 <= input_value <= 7
                or engagement_level is not None
            ):
                raise ValueError("bounded typed extension kind and input required")
        elif engagement_level is not None or surface_kind is not None or input_value is not None:
            raise ValueError("probe does not take evaluation inputs")

        message = {
            "v": PROTOCOL_VERSION,
            "op": operation,
            "plugin_id": identity.plugin_id,
            "installation_id": identity.installation_id,
            "artifact_sha256": identity.artifact_sha256,
            "generation": runner_generation,
        }
        if operation=="native_event_v1":
            message["schema_sha256"]=NATIVE_EVENT_SCHEMA_SHA256
            message["event_words"]=native_event.words()
        elif operation == "propose":
            message["engagement_level"] = engagement_level
        elif operation == "extension":
            message["surface_kind"] = surface_kind
            message["input_value"] = input_value
        request = json.dumps(
            message, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8") + b"\n"
        if len(request) > MAX_REQUEST_BYTES:
            raise RunnerIPCError("request exceeds protocol limit")
        if not hasattr(socket, "SO_PEERCRED"):
            raise RunnerIPCError("Linux SO_PEERCRED required")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.settimeout(4.0)
            try:
                channel.connect(str(self.path))
                authenticate_runner_peer(
                    channel, expected_runner_uid=self.expected_runner_uid,
                    expected_runner_pid=self.expected_runner_pid,
                )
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
            raise RunnerIPCRejected("Runner operation denied or stale")
        if (
            type(result.get("generation")) is not int
            or result["generation"] != runner_generation
            or result.get("capabilities") != "none"
        ):
            raise RunnerIPCError("invalid Runner success envelope")
        return result

    def probe(self, identity: VerifiedArtifact, *, runner_generation: int) -> int:
        """Check exact installed component digest and generation with Wasmtime."""
        result = self._exchange(identity, runner_generation=runner_generation, operation="probe")
        if (
            set(result) != {"ok", "generation", "engine_revision", "capabilities"}
            or result["ok"] is not True
            or type(result["engine_revision"]) is not int
            or result["engine_revision"] < runner_generation
        ):
            raise RunnerIPCError("invalid Runner probe response")
        return result["generation"]

    def propose_priority(
        self, identity: VerifiedArtifact, *,
        runner_generation: int, engagement_level: int,
    ) -> int:
        """Execute real typed WIT export. Returned number is UNTRUSTED."""
        result = self._exchange(
            identity, runner_generation=runner_generation, operation="propose",
            engagement_level=engagement_level,
        )
        if (
            set(result) != {"ok", "generation", "proposed_priority", "capabilities"}
            or result["ok"] is not True
            or type(result["proposed_priority"]) is not int
            or not 0 <= result["proposed_priority"] <= 0xFFFFFFFF
        ):
            raise RunnerIPCError("invalid WIT proposal response")
        # Do not silently clamp or accept domain-invalid values: the Core
        # service owns priority validation and permission-gated mutations.
        return result["proposed_priority"]

    def evaluate_extension(
        self, identity: VerifiedArtifact, *,
        runner_generation: int, surface_kind: str, input_value: int,
    ) -> int:
        """Execute six fixed import-free WIT extension kinds.

        Core performs all actor ACL, scoped grant and domain validation.
        This returns a raw UNTRUSTED proposal scalar, NEVER an action/grant.
        """
        result = self._exchange(
            identity, runner_generation=runner_generation, operation="extension",
            surface_kind=surface_kind, input_value=input_value,
        )
        if (
            set(result) != {
                "ok", "generation", "extension_value", "capabilities",
            }
            or result["ok"] is not True
            or type(result["extension_value"]) is not int
            or not 0 <= result["extension_value"] <= 0xFFFFFFFF
        ):
            raise RunnerIPCError("invalid WIT extension response")
        return result["extension_value"]


    def evaluate_native_event_v1(self,identity:VerifiedArtifact,*,runner_generation:int,
                                 payload:NativeEventPayloadV10)->int:
        result=self._exchange(identity,runner_generation=runner_generation,
                              operation="native_event_v1",native_event=payload)
        if (set(result)!={"ok","generation","native_event_result","schema_sha256","capabilities"}
            or result["ok"] is not True or result["schema_sha256"]!=NATIVE_EVENT_SCHEMA_SHA256
            or type(result["native_event_result"]) is not int
            or not 0<=result["native_event_result"]<=0xffffffffffffffff):
            raise RunnerIPCError("invalid native event WIT result")
        return result["native_event_result"]


__all__ = ["RunnerProbeClient", "RunnerIPCError", "RunnerIPCRejected",
           "NativeEventPayloadV10","NATIVE_EVENT_SCHEMA_SHA256"]

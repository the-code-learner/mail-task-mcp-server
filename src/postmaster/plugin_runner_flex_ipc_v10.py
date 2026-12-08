"""Core-only strict signed 3..8-slot WIT callback IPC client (v10 draft).

The Core-approved signed manifest fixes slots, scalar bounds, component
SHA256, installation generation, imported service names and allowed
resources. The guest supplies ONLY slot numbers through authenticated UDS.
This client neither issues grants nor exposes arbitrary HTTP to Wasmtime.
"""
from __future__ import annotations

from pathlib import Path
import socket
import struct
from typing import Callable

from .plugin_core_wit_import_catalog_v10 import (
    PinnedWitImportContract, WIT_ABI,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_runner_brokered_import_ipc_v10 import _encode, _read_frame
from .plugin_runner_ipc_v10 import (
    RunnerIPCError, RunnerIPCRejected, authenticate_runner_peer,
    validate_expected_runner_pid,
)
from .plugin_tool_catalog_v10 import VerifiedArtifact


def _hex_id(value: object) -> bool:
    return type(value) is str and len(value)==32 and all(
        c in "0123456789abcdef" for c in value
    )


class RunnerFlexibleServiceClient:
    """Trusted Core proxy for the distinct v2 signed WIT scalar protocol."""

    def __init__(
        self,path:Path,*,expected_runner_uid:int,
        expected_runner_pid:int|None=None,
        trusted_core_preflight:Callable[[],None]|None=None,
    )->None:
        self.path=Path(path)
        if (
            not self.path.is_absolute()
            or type(expected_runner_uid) is not int
            or expected_runner_uid<=0
        ):
            raise ValueError("trusted nonroot signed Runner peer required")
        if trusted_core_preflight is not None and not callable(trusted_core_preflight):
            raise TypeError("trusted signed Runner kernel preflight must be callable")
        validate_expected_runner_pid(expected_runner_pid)
        self.expected_runner_uid=expected_runner_uid
        self.expected_runner_pid=expected_runner_pid
        self._trusted_core_preflight=trusted_core_preflight

    def _assert_live_core_boundary(self)->None:
        if self._trusted_core_preflight is not None:
            self._trusted_core_preflight()

    def invoke_signed(
        self,identity:VerifiedArtifact,*,runner_generation:int,
        invocation_id:str,contract:PinnedWitImportContract,
        read_slot:Callable[[int],int],
    )->int:
        if (
            not isinstance(identity,VerifiedArtifact)
            or identity.plugin_id!="com.postmaster.multi-service"
            or type(runner_generation) is not int
            or not 1<=runner_generation<=1_000_000
            or not _hex_id(invocation_id)
            or not isinstance(contract,PinnedWitImportContract)
            or contract.artifact!=identity
            or contract.generation!=runner_generation
            or contract.manifest.contract_version!=2
            or contract.manifest.abi!=WIT_ABI
            or not callable(read_slot)
        ):
            raise SurfaceDenied("trusted signed bounded WIT context required")
        entries=contract.manifest.imports
        if (
            not 3<=len(entries)<=8
            or tuple(entry.slot for entry in entries)!=tuple(range(len(entries)))
            or any(entry.max_calls!=1 for entry in entries)
        ):
            raise SurfaceDenied("unreviewed bounded WIT Core import vector")
        if not hasattr(socket,"SO_PEERCRED"):
            raise RunnerIPCError("Linux authenticated Core/Runner UDS required")
        request={
            "v":1,"op":"multi_service_flex",
            "plugin_id":identity.plugin_id,
            "installation_id":identity.installation_id,
            "artifact_sha256":identity.artifact_sha256,
            "generation":runner_generation,
            "invocation_id":invocation_id,
            "abi":WIT_ABI,"manifest_sha256":contract.digest,
        }
        import_keys={
            "v","type","invocation_id","slot","abi","manifest_sha256",
        }
        reply_keys={
            "ok","generation","invocation_id","proposed_scalar",
            "capabilities","abi","manifest_sha256",
        }
        # A session once approved at install is insufficient; enforce the
        # current kernel boundary before every new signed WIT invocation.
        self._assert_live_core_boundary()
        seen:set[int]=set()
        rejected:Exception|None=None
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as channel:
            channel.settimeout(4.0)
            try:
                channel.connect(str(self.path))
                authenticate_runner_peer(
                    channel,expected_runner_uid=self.expected_runner_uid,
                    expected_runner_pid=self.expected_runner_pid,
                )
                channel.sendall(_encode(request))
                response=_read_frame(channel)
                for _ in entries:
                    if (
                        set(response)!=import_keys
                        or response.get("v")!=1
                        or response.get("type")!="host_import"
                        or response.get("invocation_id")!=invocation_id
                        or response.get("abi")!=WIT_ABI
                        or response.get("manifest_sha256")!=contract.digest
                        or type(response.get("slot")) is not int
                    ):
                        break
                    slot=response["slot"]
                    if slot<0 or slot>=len(entries) or slot in seen:
                        break
                    seen.add(slot)
                    decl=entries[slot]
                    # Protect every Core data disclosure, not only connect().
                    self._assert_live_core_boundary()
                    try:
                        value=read_slot(slot)
                        if (
                            type(value) is not int
                            or not decl.min_value<=value<=decl.max_value
                        ):
                            raise SurfaceDenied(
                                "Core signed WIT scalar outside exact manifest bounds",
                            )
                        # Revocation/stop may happen WHILE an asynchronous
                        # native service resolves; no successful scalar may
                        # escape after the original host lease disappears.
                        self._assert_live_core_boundary()
                    except Exception as exc:
                        rejected=exc
                        answer={
                            "v":1,"type":"host_result",
                            "invocation_id":invocation_id,
                            "slot":slot,"ok":False,
                            "abi":WIT_ABI,"manifest_sha256":contract.digest,
                        }
                    else:
                        answer={
                            "v":1,"type":"host_result",
                            "invocation_id":invocation_id,
                            "slot":slot,"ok":True,"value":value,
                            "abi":WIT_ABI,"manifest_sha256":contract.digest,
                        }
                    channel.sendall(_encode(answer))
                    response=_read_frame(channel)
                    if rejected is not None:
                        break
                if rejected is not None:
                    if (
                        set(response)!={"ok","error"}
                        or response.get("ok") is not False
                        or response.get("error")!="component_failed"
                    ):
                        raise RunnerIPCError(
                            "signed Runner accepted unauthorized Core callback"
                        )
                    raise SurfaceDenied(
                        "signed WIT Core import failed original grant check"
                    ) from rejected
                if set(response)=={"ok","error"} and response.get("ok") is False:
                    if response.get("error") not in {
                        "invalid_request","stale_or_unavailable",
                        "component_failed","unauthorized_peer",
                    }:
                        raise RunnerIPCError("unknown signed WIT Runner rejection")
                    raise RunnerIPCRejected("signed WIT component invocation refused")
                if (
                    seen!=set(range(len(entries)))
                    or set(response)!=reply_keys
                    or response.get("ok") is not True
                    or type(response.get("generation")) is not int
                    or response["generation"]!=runner_generation
                    or response.get("invocation_id")!=invocation_id
                    or response.get("capabilities")!="signed-bounded-core-services-only"
                    or response.get("abi")!=WIT_ABI
                    or response.get("manifest_sha256")!=contract.digest
                    or type(response.get("proposed_scalar")) is not int
                    or not 0<=response["proposed_scalar"]<=65535
                ):
                    raise RunnerIPCError("malformed signed WIT result or missing callbacks")
                self._assert_live_core_boundary()
                return response["proposed_scalar"]
            except (RunnerIPCError,RunnerIPCRejected,SurfaceDenied):
                raise
            except (OSError,socket.timeout) as exc:
                raise RunnerIPCError(
                    "signed bounded WIT IPC channel unavailable"
                ) from exc


__all__=["RunnerFlexibleServiceClient"]

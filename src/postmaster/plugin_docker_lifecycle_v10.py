"""Trusted EXTERNAL Docker process controller for a v10 lifecycle CI proof.

NOT part of the unprivileged Postmaster container: Docker daemon access is
host-admin authority. Do not mount Docker socket in core or plugin workers.
Requires a trusted CI/staging runner, a pre-built reviewed image by immutable
sha256 ID, and a verified host-only PluginIdentity registration.

No shell=True, no arbitrary environment or volume mounts, no Internet.
No install/update/ZIP execution API. Production runtime remains blocked.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import subprocess
from typing import Callable, Optional

from postmaster.plugin_permissions_v10 import PluginIdentity
from postmaster.plugin_supervisor_registry_v10 import WorkerSupervisorRegistry

_IMAGE_ID = re.compile(r"^sha256:[a-f0-9]{64}$")
_NAME = re.compile(r"^pm-v10-ci-[a-z][a-z0-9-]{0,40}$")

class LifecycleError(RuntimeError):
    """Controller refused an operation; worker stays disabled until verified."""

@dataclass(frozen=True)
class WorkerLaunch:
    name: str
    uid: int
    identity: PluginIdentity
    image_id: str

    def __post_init__(self):
        if not _NAME.fullmatch(self.name):
            raise ValueError("invalid test container name")
        if not _IMAGE_ID.fullmatch(self.image_id):
            raise ValueError("image MUST be an immutable local sha256 ID")
        if type(self.uid) is not int or self.uid < 10000 or self.uid == 65534:
            raise ValueError("worker requires dedicated non-root service UID")
        if not isinstance(self.identity, PluginIdentity):
            raise TypeError("identity must come from trusted artifact verification")

class DockerWorkerController:
    """Host-only lifecycle executor with a verifiable stop/retire transition.

    Commands run as local argument arrays. The caller must be trusted and
    have Docker permissions; the plugin cannot invoke these methods.
    """
    def __init__(
        self,
        registry: WorkerSupervisorRegistry,
        *,
        execute: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    ):
        self.registry = registry
        self._execute = execute or subprocess.run
        self._launched: dict[str, WorkerLaunch] = {}

    def _docker(self, *args: str) -> str:
        try:
            result = self._execute(
                ["docker", *args], capture_output=True, text=True,
                timeout=20, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LifecycleError("docker daemon unavailable or timed out") from exc
        if result.returncode != 0:
            # Never include daemon output; it may contain private details.
            raise LifecycleError("Docker operation failed")
        return result.stdout.strip()

    def start(self, spec: WorkerLaunch) -> None:
        if spec.name in self._launched:
            raise LifecycleError("worker already managed")
        if self.registry.resolve_peer(spec.uid) is not None:
            raise LifecycleError("worker UID already authorized")
        # Only a previously built immutable image ID may run.
        image_id = self._docker("image", "inspect", spec.image_id, "--format", "{{.Id}}")
        if image_id != spec.image_id:
            raise LifecycleError("image digest does not match verified artifact")
        self.registry.register_by_host(uid=spec.uid, identity=spec.identity)
        self._launched[spec.name] = spec
        try:
            cid = self._docker(
                "run", "--detach",
                "--name", spec.name,
                "--user", f"{spec.uid}:{spec.uid}",
                "--network", "none",
                "--read-only",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", "64",
                "--memory", "128m",
                "--cpus", "0.5",
                "--tmpfs", f"/tmp:rw,mode=0700,uid={spec.uid},gid={spec.uid},size=8m",
                "--", spec.image_id,
            )
            if not re.fullmatch(r"[a-f0-9]{64}", cid):
                raise LifecycleError("unexpected container identifier")
            self._assert_running(spec.name)
        except Exception:
            # Never grant further IPC after a failed launch. Retain the
            # identity until a trusted operator has cleaned up/verified exit.
            self.registry.disable_by_host(spec.identity.plugin_id)
            raise

    def _inspect(self, name: str) -> dict:
        raw = self._docker(
            "inspect", name, "--format", "{{json .State}}"
        )
        try:
            state = json.loads(raw)
        except ValueError as exc:
            raise LifecycleError("invalid Docker state") from exc
        if not isinstance(state, dict):
            raise LifecycleError("missing Docker state")
        return state

    def _assert_running(self, name: str) -> None:
        state = self._inspect(name)
        if state.get("Running") is not True:
            raise LifecycleError("worker did not enter running state")
        pid = state.get("Pid")
        if type(pid) is not int or pid <= 0:
            raise LifecycleError("worker PID not verified")

    def stop_and_retire(self, name: str) -> None:
        spec = self._launched.get(name)
        if spec is None:
            raise LifecycleError("unknown managed worker")
        # Revoke worker RPC capability BEFORE initiating process shutdown.
        self.registry.disable_by_host(spec.identity.plugin_id)
        state = self._inspect(name)
        if state.get("Running") is True:
            try:
                self._docker("stop", "--time", "3", name)
            except LifecycleError:
                # A failed stop never permits UID/artifact reuse.
                raise
        state = self._inspect(name)
        if state.get("Running") is not False or state.get("Pid") != 0:
            raise LifecycleError("worker exit not confirmed; identity retained")
        # Remove only this exact managed container, not volumes or other
        # processes. Never invoke compose down, prune or rm -v.
        self._docker("rm", name)
        self.registry.retire_after_exit_by_host(
            spec.identity.plugin_id, exit_confirmed=True
        )
        del self._launched[name]

    def managed_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._launched))

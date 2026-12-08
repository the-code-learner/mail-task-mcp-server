"""Core-only signed external Wasmtime bundle development installer.

The Core cryptographically verifies the publisher signature and the exact
component/WIT/capability manifest BEFORE passing bounded WASM bytes via a
private stdin pipe to a newly supervised Rust Runner process. Rust rechecks
SHA256, compiles the actual external Wasmtime Component Model and validates
its declared two-service WIT ABI *before* opening its authenticated Unix IPC
socket. The Core checks Linux SO_PEERCRED PID+UID of the exact newly started
process and its immutable loaded-artifact identity BEFORE marking installation
active or pinning a Core WIT contract.

No user-grants are issued. This is a fixed development WIT fixture ABI, not a
production plugin installer, hot-upgrade daemon or remote package marketplace.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
from .plugin_signed_runner_isolation_v10 import attest_strict_worker_kernel_by_host
from .plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog, PinnedWitImportContract,
    contact_fixture_manifest, signed_mixed_provider_read_manifest,
    bounded_three_slot_manifest,
)
from .plugin_core_reviewed_wit_policy_v10 import CoreReviewedSignedWitPolicy
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, SignedWasmPackageDenied,
    VerifiedSignedWasm,
)
from .plugin_tool_catalog_v10 import VerifiedArtifact, TENANT_RE

_MAX_CONNECTIONS = 15
_BOOT_SECONDS = 12.0


@dataclass(repr=False)
class SignedExternalRunnerSession:
    """Live owner of one dev-only external Wasmtime Runner subprocess."""

    artifact: VerifiedArtifact
    generation: int
    path: Path
    uid: int
    process: subprocess.Popen = field(repr=False)
    cgroup_admission: CoreLinuxCgroupV2Admission | None = field(default=None,repr=False)
    cgroup_directory: Path | None = field(default=None,repr=False)
    strict_isolation: bool = False
    original_core_pid: int | None = None
    _stop_lock: threading.RLock = field(default_factory=threading.RLock,repr=False)
    # This event is raised AT THE START of host stop(), not after process
    # termination/cgroup cleanup. A retained IPC client must never turn a
    # revoked installation into a fresh Core data disclosure.
    _revoked: threading.Event = field(
        default_factory=threading.Event,repr=False,
    )
    _authorization_catalog: CoreWitImportCatalog | None = field(
        default=None,repr=False,
    )
    _authorization_contract: PinnedWitImportContract | None = field(
        default=None,repr=False,
    )
    _closed: bool = field(default=False,repr=False)

    def bind_original_core_authority_by_host(
        self, *, catalog: CoreWitImportCatalog,
        contract: PinnedWitImportContract,
        verifier: CoreSignedWasmPackageVerifier,
        verified: VerifiedSignedWasm,
    ) -> None:
        """One-time original Core authority binding AFTER exact activation.

        A signature verifies code origin, not user grants or the right to
        keep receiving data. Every future IPC client and every WIT callback
        is therefore fenced by THIS identical live original Core catalog,
        which independently checks installation, publisher trust revision,
        signed WIT contract, reviewed host policy and Core services.

        This is a trusted host-only Python method, never guest/agent RPC.
        """
        if (
            not isinstance(catalog,CoreWitImportCatalog)
            or not isinstance(contract,PinnedWitImportContract)
            or not isinstance(verifier,CoreSignedWasmPackageVerifier)
            or not isinstance(verified,VerifiedSignedWasm)
            or contract.artifact != self.artifact
            or contract.artifact != verified.artifact
            or contract.generation != self.generation
            or contract.manifest != verified.wit_contract
        ):
            raise SignedWasmPackageDenied(
                "exact signed Runner/Core installation authority required"
            )
        with self._stop_lock:
            if (
                self._revoked.is_set() or self._closed
                or self.original_core_pid != os.getpid()
                or self.process.poll() is not None
                or self._authorization_catalog is not None
            ):
                raise SignedWasmPackageDenied(
                    "Runner original Core authorization already bound or invalid"
                )
            catalog.assert_current(contract)
            # Merely pinning a WIT interface is not provenance. Only an
            # original already-bound Ed25519 archive with its exact
            # verified source object may create this live session lease.
            key=(contract.tenant_id,contract.artifact.installation_id)
            with catalog._lock:
                if (
                    catalog._pinned.get(key) is not contract
                    or key not in catalog._signed_origins
                    or catalog._signed_origins[key][0] is not verifier
                    or catalog._signed_origins[key][1] is not verified
                ):
                    raise SignedWasmPackageDenied(
                        "original Core signed publisher provenance not bound"
                    )
            self._authorization_catalog=catalog
            self._authorization_contract=contract

    def assert_live_original_core_session_by_host(self) -> None:
        """Deny even a previously created client after stop/revoke/upgrade.

        This intentionally applies to development signed sessions WITHOUT
        strict kernel isolation too; the latter adds OS attestation but
        cannot replace the original Core's revocable tenant authority.
        """
        if (
            self._revoked.is_set() or self._closed
            or self.original_core_pid != os.getpid()
            or self.process.poll() is not None
            or self._authorization_catalog is None
            or self._authorization_contract is None
        ):
            raise SurfaceDenied(
                "original Core revoked signed Runner session or authorization"
            )
        self._authorization_catalog.assert_current(
            self._authorization_contract,
        )
        self.assert_strict_kernel_isolation_by_host()
        # A concurrent host stop may have set this event while consulting
        # Core SQLite grants, disk trust roots or kernel. Never allow its
        # previously issued callback to continue on a stale session.
        if self._revoked.is_set() or self._closed:
            raise SurfaceDenied("signed Runner revoked during original Core preflight")

    def assert_strict_kernel_isolation_by_host(self) -> None:
        """Recheck strict OS confinement before each host-issued WIT call.

        A previously verified cgroup/namespace can be lost after installation.
        Such an installation is no longer authorized to receive Core data.
        This guard is Core-owned, not a guest-granted capability.
        """
        if not self.strict_isolation:
            return
        if (
            self._revoked.is_set() or self._closed
            or self.process.poll() is not None
            or self.original_core_pid != os.getpid()
            or self.cgroup_admission is None
            or self.cgroup_directory is None
        ):
            raise SignedWasmPackageDenied(
                "strict signed Runner original Core isolation session invalid"
            )
        attest_strict_worker_kernel_by_host(
            child_pid=self.process.pid,
            core_pid=self.original_core_pid,
            core_uid=os.getuid(), core_gid=os.getgid(),
            cgroup_directory=self.cgroup_directory,
            cgroup_budget=self.cgroup_admission.budget,
        )
        if self.process.poll() is not None:
            raise SignedWasmPackageDenied(
                "strict signed Runner exited during live kernel recheck"
            )

    def client(self) -> RunnerMultiServiceClient:
        self.assert_live_original_core_session_by_host()
        return RunnerMultiServiceClient(
            self.path, expected_runner_uid=self.uid,
            expected_runner_pid=self.process.pid,
            trusted_core_preflight=self.assert_live_original_core_session_by_host,
        )

    def flex_client(self):
        """Core-only exact signed bounded-v2 WIT IPC; no guest authority."""
        from .plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
        self.assert_live_original_core_session_by_host()
        return RunnerFlexibleServiceClient(
            self.path,expected_runner_uid=self.uid,
            expected_runner_pid=self.process.pid,
            trusted_core_preflight=self.assert_live_original_core_session_by_host,
        )

    def stop(self) -> None:
        # Revoke the original Core data lease BEFORE any host cleanup
        # (which can wait on child process, cgroup.kill or OS scheduler).
        # Event.set() is thread-safe and invalidates clients held by an
        # in-flight invocation even when stop() later encounters an error.
        self._revoked.set()
        # Host lifecycle callbacks may race or retry cleanup. Never repeat a
        # completed cgroup.kill after its cgroup has been retired/reallocated.
        with self._stop_lock:
            if self._closed:
                return
            if self.process.poll() is None:
                # The signed Runner owns a newly created OS session; terminate
                # its entire private process group, not only the initial PID.
                # This dev supervisor does not yet allocate a cgroup namespace.
                try:
                    os.killpg(self.process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(self.process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.process.wait(timeout=3)
            self.path.unlink(missing_ok=True)
            try:
                if self.cgroup_admission is not None and self.cgroup_directory is not None:
                    # Process-group death is NOT enough if a child escaped setsid.
                    # cgroup.kill is kernel-wide for the exact owned cgroup.
                    self.cgroup_admission.kill_by_host(self.cgroup_directory)
                    for attempt in range(20):
                        if self.cgroup_admission.retire_by_host(self.cgroup_directory):
                            break
                        time.sleep(.05)
                    else:
                        raise SignedWasmPackageDenied(
                            "signed Runner cgroup remained occupied after kernel kill"
                        )
            finally:
                if self.process.stderr is not None:
                    self.process.stderr.close()

            self._closed = True

class CoreSignedExternalRunnerLauncher:
    """Owned path and verified-bytes subprocess launch; not a guest API."""

    def __init__(
        self, *, runner_binary: Path, private_socket_dir: Path,
        cgroup_admission: CoreLinuxCgroupV2Admission | None = None,
        require_network_namespace: bool = False,
        require_landlock: bool = False,
        require_strict_isolation: bool = False,
        reviewed_policy: CoreReviewedSignedWitPolicy | None = None,
    ) -> None:
        if reviewed_policy is not None and not isinstance(
            reviewed_policy,CoreReviewedSignedWitPolicy,
        ):
            raise TypeError("trusted Core reviewed WIT policy required")
        self._reviewed_policy=reviewed_policy
        self._binary = Path(runner_binary)
        self._directory = Path(private_socket_dir)
        if cgroup_admission is not None and not isinstance(cgroup_admission,CoreLinuxCgroupV2Admission):
            raise TypeError("explicit Core Linux cgroup admission required")
        self._cgroup_admission = cgroup_admission
        if type(require_network_namespace) is not bool:
            raise TypeError("explicit boolean host network namespace requirement expected")
        self._require_network_namespace = require_network_namespace
        if type(require_landlock) is not bool:
            raise TypeError("explicit boolean host Landlock filesystem policy required")
        self._require_landlock = require_landlock
        if type(require_strict_isolation) is not bool:
            raise TypeError("explicit boolean strict Runner isolation policy required")
        self._strict_isolation = require_strict_isolation
        if self._strict_isolation and (
            self._cgroup_admission is None or
            not self._require_landlock or
            not self._require_network_namespace
        ):
            raise SignedWasmPackageDenied(
                "strict signed Runner requires cgroup v2, Landlock and private network namespaces"
            )
        if (
            not self._binary.is_absolute()
            or not self._directory.is_absolute()
        ):
            raise ValueError("absolute verified Runner path and private socket directory required")

    def launch_verified(
        self, verified: VerifiedSignedWasm, *,
        verifier: CoreSignedWasmPackageVerifier,
        connections: int = 1,
        generation: int = 1,
        tenant_id: str | None = None,
    ) -> SignedExternalRunnerSession:
        if (
            not isinstance(verified, VerifiedSignedWasm)
            or not isinstance(verifier, CoreSignedWasmPackageVerifier)
            or type(connections) is not int
            or not 1 <= connections <= _MAX_CONNECTIONS
            or type(generation) is not int or not 1 <= generation <= 1_000_000
            or not hasattr(socket, "SO_PEERCRED")
            or os.getuid() == 0
            or not self._binary.is_file()
        ):
            raise SignedWasmPackageDenied(
                "nonroot verified local Rust Runner and bounded development connection count required",
            )
        # A reviewed signed v2 manifest may be enabled for one tenant by
        # trusted host policy. Existing three fixture contracts work unchanged.
        fixture_contracts=(
            contact_fixture_manifest(),signed_mixed_provider_read_manifest(),
            bounded_three_slot_manifest(),
        )
        reviewed=None
        if verified.artifact.plugin_id!="com.postmaster.multi-service":
            raise SignedWasmPackageDenied("external signed WIT plugin ABI unsupported")
        if verified.wit_contract not in fixture_contracts:
            if (
                self._reviewed_policy is None
                or type(tenant_id) is not str
                or not TENANT_RE.fullmatch(tenant_id)
                or verified.wit_contract.contract_version != 2
            ):
                raise SignedWasmPackageDenied("signed WIT contract not approved by Core")
            reviewed=self._reviewed_policy.match_signed_package_by_host(
                tenant_id=tenant_id,verified=verified,
            )
        verifier.assert_verified_current(verified)
        meta = self._directory.lstat()
        if (
            not stat.S_ISDIR(meta.st_mode)
            or meta.st_uid != os.getuid()
            or stat.S_IMODE(meta.st_mode) != 0o700
        ):
            raise SignedWasmPackageDenied("owned nonsymlink private 0700 Runner directory required")
        socket_path = self._directory / ("signed-" + secrets.token_hex(12) + ".sock")
        # Never pass the Core host environment (SMTP/API keys, tokens, etc.)
        # into the Rust plugin worker. No guest WASI environment is exposed.
        env = {"POSTMASTER_V10_DEV_ONLY":"1", "LANG":"C.UTF-8"}
        # The actual trusted Core PID is pinned before the child reads
        # component bytes. Rust independently checks getppid(), arms
        # PR_SET_PDEATHSIG(SIGKILL), and rechecks after namespace setup.
        # Neither the signed archive nor any guest WIT argument can set it.
        env["POSTMASTER_V10_CORE_PARENT_PID"] = str(os.getpid())
        if self._require_network_namespace:
            # This exact marker is set only by trusted Core host policy.
            # Rust enters private user/network/IPC/UTS namespaces BEFORE
            # reading the verified WASM component bytes from the stdin pipe.
            env["POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE"] = "1"
        if self._require_landlock:
            # Trusted Core chooses the fixed process confinement policy.
            # No plugin manifest, guest WIT or MCP argument may set it.
            env["POSTMASTER_V10_REQUIRE_LANDLOCK"] = "1"
        bounded_contract=(
            verified.wit_contract == bounded_three_slot_manifest()
            or reviewed is not None
        )
        command = [
            str(self._binary),
            ("--external-flex-component-ipc-smoke"
             if bounded_contract else "--external-component-ipc-smoke"),
            str(socket_path), str(os.getuid()), str(connections + 1),
            verified.artifact.plugin_id,
            verified.artifact.installation_id,
            verified.artifact.artifact_sha256,
        ]
        if reviewed is not None:
            self._reviewed_policy.assert_current_by_host(
                reviewed,tenant_id=tenant_id,verified=verified,
            )
        if bounded_contract:
            # The signed WIT contract, NOT plugin arguments, determines
            # exactly which scalar slots and upper bounds Rust may invoke.
            command.extend((
                str(generation),verified.wit_contract.digest,
                "".join(str(entry.max_value)
                        for entry in verified.wit_contract.imports),
            ))
        elif generation > 1:
            command.append(str(generation))
        if self._strict_isolation:
            # No downgrade to the legacy development mode when the host
            # requests strict isolation. Check delegation BEFORE spawning.
            if (self._cgroup_admission is None
                or not self._require_landlock
                or not self._require_network_namespace):
                raise SignedWasmPackageDenied("strict signed Runner host policy changed")
            self._cgroup_admission._verify_root()
        proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, env=env, close_fds=True,
            start_new_session=True,
        )
        cgroup_directory = None
        cgroup_token = secrets.token_hex(12) if self._cgroup_admission is not None else None
        try:
            assert proc.stdin is not None
            if self._cgroup_admission is not None:
                # No guest WASM bytes are sent until the exact child PID has
                # accepted the delegated kernel memory, PID and CPU limits.
                cgroup_directory = self._cgroup_admission.admit_before_wasm(
                    child_pid=proc.pid, token=cgroup_token,
                )
            proc.stdin.write(verified.component_bytes)
            proc.stdin.close()
            deadline = time.monotonic() + _BOOT_SECONDS
            while not socket_path.exists():
                if proc.poll() is not None:
                    raise SignedWasmPackageDenied(
                        "external component was rejected by Wasmtime load or WIT ABI validation"
                    )
                if time.monotonic() >= deadline:
                    raise SignedWasmPackageDenied("external Runner installation handshake unavailable")
                time.sleep(.025)
            # Strict process PID+UID, NOT only same-user UID. Prevent attaching
            # to another local Runner or mismatching installation incarnation.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
                channel.settimeout(4.0)
                channel.connect(str(socket_path))
                raw = channel.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED,
                    struct.calcsize("3i"),
                )
                pid, uid, _ = struct.unpack("3i", raw)
                if pid != proc.pid or uid != os.getuid():
                    raise SignedWasmPackageDenied("authenticated external Runner PID/UID mismatch")
                message = {
                    "v":1, "op":"signed_wasm_loaded",
                    "plugin_id":verified.artifact.plugin_id,
                    "installation_id":verified.artifact.installation_id,
                    "artifact_sha256":verified.artifact.artifact_sha256,
                    "generation":generation,
                }
                channel.sendall(
                    json.dumps(
                        message, sort_keys=True, separators=(",", ":"),
                    ).encode("ascii") + b"\n"
                )
                response = bytearray()
                while not response.endswith(b"\n") and len(response) <= 1024:
                    part = channel.recv(1025-len(response))
                    if not part:
                        break
                    response.extend(part)
                if not response.endswith(b"\n") or len(response) > 1024:
                    raise SignedWasmPackageDenied("invalid external Runner install receipt")
                result = json.loads(response)
                if (
                    not isinstance(result, dict)
                    or set(result) != {
                        "ok", "generation", "engine_revision", "capabilities",
                    }
                    or result.get("ok") is not True
                    or type(result.get("generation")) is not int
                    or result["generation"] != generation
                    or type(result.get("engine_revision")) is not int
                    or result["engine_revision"] != generation
                    or result.get("capabilities") != "none"
                ):
                    raise SignedWasmPackageDenied(
                        "external Runner did not confirm exact compiled WASM incarnation"
                    )
            if self._require_network_namespace:
                # Independently verify the child is in a DIFFERENT kernel
                # network namespace before the Core activates the plugin.
                try:
                    worker_net = os.stat(f"/proc/{proc.pid}/ns/net").st_ino
                    host_net = os.stat("/proc/self/ns/net").st_ino
                except OSError as exc:
                    raise SignedWasmPackageDenied(
                        "cannot verify required isolated Runner network namespace"
                    ) from exc
                if worker_net == host_net or proc.poll() is not None:
                    raise SignedWasmPackageDenied(
                        "signed Runner did not enter isolated network namespace"
                    )
            if self._strict_isolation:
                # The signed Runner's IPC receipt does not prove OS isolation.
                # Independently inspect kernel state before Core activation.
                attest_strict_worker_kernel_by_host(
                    child_pid=proc.pid, core_pid=os.getpid(),
                    core_uid=os.getuid(), core_gid=os.getgid(),
                    cgroup_directory=cgroup_directory,
                    cgroup_budget=self._cgroup_admission.budget,
                )
                if proc.poll() is not None:
                    raise SignedWasmPackageDenied(
                        "strict signed Runner exited during kernel attestation"
                    )
            verifier.assert_verified_current(verified)
            return SignedExternalRunnerSession(
                verified.artifact, generation, socket_path, uid, proc,
                self._cgroup_admission, cgroup_directory,
                strict_isolation=self._strict_isolation,
                original_core_pid=os.getpid(),
            )
        except Exception as exc:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=3)
            socket_path.unlink(missing_ok=True)
            cleanup_ok = True
            if self._cgroup_admission is not None and cgroup_token is not None:
                # A partially configured group may have already accepted PID
                # before its read-back failed; never lose that cgroup path.
                cleanup_ok = self._cgroup_admission.abort_admission_by_host(
                    token=cgroup_token,
                )
            if proc.stderr is not None:
                proc.stderr.close()
            if not cleanup_ok:
                raise SignedWasmPackageDenied(
                    "failed signed Runner left a cgroup requiring host cleanup"
                ) from exc
            if isinstance(exc, SignedWasmPackageDenied):
                raise
            raise SignedWasmPackageDenied("verified external Runner startup failed") from exc


@dataclass(frozen=True, repr=False)
class CoreSignedInstallation:
    artifact: VerifiedArtifact
    tenant_id: str
    generation: int
    publisher_id: str
    contract: PinnedWitImportContract
    runner: SignedExternalRunnerSession = field(repr=False)


class CoreSignedWasmInstaller:
    """Verified host install + Core activation + WIT pinning, no grants."""

    def __init__(
        self, *, verifier: CoreSignedWasmPackageVerifier,
        launcher: CoreSignedExternalRunnerLauncher,
        authority: CoreAuthorityLedger,
        catalog: CoreWitImportCatalog,
        reviewed_policy: CoreReviewedSignedWitPolicy | None = None,
    ) -> None:
        if (
            not isinstance(verifier, CoreSignedWasmPackageVerifier)
            or not isinstance(launcher, CoreSignedExternalRunnerLauncher)
            or not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(catalog, CoreWitImportCatalog)
            or catalog._authority is not authority
            or (reviewed_policy is not None and (
                not isinstance(reviewed_policy,CoreReviewedSignedWitPolicy)
                or reviewed_policy._verifier is not verifier
                or reviewed_policy._catalog is not catalog
                or launcher._reviewed_policy is not reviewed_policy
            ))
        ):
            raise TypeError("paired Core signed verifier, authority, WIT catalog and Runner required")
        self._reviewed_policy=reviewed_policy
        self._verifier = verifier
        self._launcher = launcher
        self._authority = authority
        self._catalog = catalog
        self._lock = threading.RLock()

    def install_by_host(
        self, *, package: bytes, tenant_id: str,
        installation_id: str, actor: str, user_confirmed: bool,
        connections: int = 1,
    ) -> CoreSignedInstallation:
        """Fresh signed plugin install; upgrades require a separate protocol.

        The trusted Core must obtain 'actor' from an authenticated host
        principal; arbitrary guest/MCP/user-controlled strings are not
        authentication assertions. This isolated development adapter does not
        publish live Core routes.
        """
        if (
            user_confirmed is not True
            or type(actor) is not str or not actor or actor.startswith("plugin:")
            or type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
        ):
            raise SignedWasmPackageDenied("authenticated Core install approval required")
        with self._lock:
            verified = self._verifier.verify(
                package, installation_id=installation_id,
            )
            # Signed package alone NEVER grants additional WIT imports.
            # A different v2 manifest must have an explicit per-tenant
            # Core-host review and be checked again after Runner boot.
            allowed_fixture=verified.wit_contract in (
                contact_fixture_manifest(), signed_mixed_provider_read_manifest(),
                bounded_three_slot_manifest(),
            )
            review=None
            if not allowed_fixture:
                if self._reviewed_policy is None:
                    raise SignedWasmPackageDenied("unreviewed signed WIT contract")
                review=self._reviewed_policy.match_signed_package_by_host(
                    tenant_id=tenant_id,verified=verified,
                )
            self._catalog._check_services(verified.wit_contract)
            # Reject attempts to replace/upgrade an existing installation
            # through this fresh-process generation-1 smoke pathway.
            with self._authority._broker._lock, self._authority._broker._connect() as db:
                row = db.execute(
                    "SELECT 1 FROM v10_plugin_installations WHERE installation_id=?",
                    (installation_id,),
                ).fetchone()
                if row is not None:
                    raise SignedWasmPackageDenied(
                        "installed plugin requires separate signed upgrade lifecycle"
                    )
            runner = self._launcher.launch_verified(
                verified, verifier=self._verifier, connections=connections,
                tenant_id=tenant_id,
            )
            activated = False
            try:
                # The in-memory publisher keyring lock serializes publisher
                # revoke with Core activation and WIT contract pinning.
                with self._verifier.trust._lock:
                    self._verifier.assert_verified_current(verified)
                    if review is not None:
                        self._reviewed_policy.assert_current_by_host(
                            review,tenant_id=tenant_id,verified=verified,
                        )
                    self._authority.activate_installation_by_host(
                        verified.artifact, tenant_id=tenant_id,
                        generation=runner.generation,
                        authorized_actor=actor, user_confirmed=True,
                    )
                    activated = True
                    snapshot = self._catalog.pin_by_host(
                        tenant_id=tenant_id, artifact=verified.artifact,
                        generation=runner.generation,
                        manifest=verified.wit_contract,
                        verified_installer=True,
                    )
                    self._catalog.bind_signed_package_by_host(
                        snapshot=snapshot, verifier=self._verifier,
                        verified=verified,
                    )
                    if review is not None:
                        self._catalog.bind_reviewed_policy_by_host(
                            snapshot=snapshot,policy=self._reviewed_policy,
                            review=review,verified=verified,
                        )
                    runner.bind_original_core_authority_by_host(
                        catalog=self._catalog,contract=snapshot,
                        verifier=self._verifier,verified=verified,
                    )
                return CoreSignedInstallation(
                    verified.artifact, tenant_id, runner.generation,
                    verified.manifest.publisher_id, snapshot, runner,
                )
            except Exception:
                if activated:
                    # Fail closed: never leave a partly pinned plugin enabled.
                    self._catalog.retire_by_host(
                        tenant_id=tenant_id, artifact=verified.artifact,
                        generation=runner.generation,
                    )
                    self._authority.disable_installation_by_host(
                        verified.artifact, tenant_id=tenant_id,
                        authorized_actor=actor, user_confirmed=True,
                    )
                runner.stop()
                raise


__all__ = [
    "CoreSignedExternalRunnerLauncher", "SignedExternalRunnerSession",
    "CoreSignedWasmInstaller", "CoreSignedInstallation",
]

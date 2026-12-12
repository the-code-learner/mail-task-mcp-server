"""Host-triggered signed Wasmtime Runner supervision (v10 OSS development).

Kernel limits are applied by the Rust process before it reads external WASM:
RLIMIT_AS, RLIMIT_CPU, RLIMIT_NOFILE, RLIMIT_FSIZE, RLIMIT_CORE and Linux
PR_SET_NO_NEW_PRIVS. Core launches into a distinct OS process group and kills
the full group on shutdown. This host supervisor independently detects a dead
child when polled or a transport failure occurs, then DISABLES only the exact
matching installation generation in persistent Core authority; old workers
cannot disable newer signed upgrades.

No unattended/background daemon, service restart timer, cgroup, seccomp or
network API is represented by this isolated prototype.
"""
from __future__ import annotations

import threading

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_wit_import_catalog_v10 import CoreWitImportCatalog
from .plugin_signed_package_journal_v10 import CoreSignedPackageJournal
from .plugin_signed_wasm_installer_v10 import (
    CoreSignedInstallation, SignedExternalRunnerSession,
)
from .plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from .plugin_runner_ipc_v10 import RunnerIPCError, RunnerIPCRejected
from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


class CoreSignedRunnerSupervisor:
    """Fail-closed host-only one-shot monitor; no implicit grant renewal."""

    def __init__(
        self, *, authority: CoreAuthorityLedger,
        catalog: CoreWitImportCatalog,
        journal: CoreSignedPackageJournal,
    ) -> None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(catalog,CoreWitImportCatalog)
            or not isinstance(journal,CoreSignedPackageJournal)
            or catalog._authority is not authority
            or journal._authority is not authority
        ):
            raise TypeError("paired Core signed authority, catalog and inventory required")
        self.authority=authority
        self.catalog=catalog
        self.journal=journal
        self._lock=threading.RLock()
        self._watched: dict[tuple[str,str],CoreSignedInstallation]={}

    def attach_by_host(self, install: CoreSignedInstallation) -> None:
        if not isinstance(install,CoreSignedInstallation):
            raise SignedWasmPackageDenied("signed Core Runner installation required")
        key=(install.tenant_id,install.artifact.installation_id)
        if (
            not self.authority.is_active_installation(
                install.artifact,tenant_id=install.tenant_id,
                generation=install.generation,
            )
            or self.catalog.current_for_host(
                tenant_id=install.tenant_id,artifact=install.artifact,
                generation=install.generation,abi=install.contract.manifest.abi,
            ) is not install.contract
            or self.journal.current_by_host(
                tenant_id=install.tenant_id,
                installation_id=install.artifact.installation_id,
            ).status!="active"
        ):
            raise SignedWasmPackageDenied("cannot supervise stale or disabled signed installation")
        with self._lock:
            self._watched[key]=install

    def poll_by_host(
        self, install: CoreSignedInstallation,
    ) -> bool:
        """Return True only for exact current live child. Otherwise fail closed."""
        if not isinstance(install,CoreSignedInstallation):
            raise SignedWasmPackageDenied("signed monitored installation required")
        key=(install.tenant_id,install.artifact.installation_id)
        with self._lock:
            if self._watched.get(key) is not install:
                return False
            if (
                install.runner.process.poll() is None
                and self.authority.is_active_installation(
                    install.artifact,tenant_id=install.tenant_id,
                    generation=install.generation,
                )
            ):
                try:
                    # An isolated worker can become unsafe while still alive.
                    # Never report it as healthy based only on process.poll().
                    install.runner.assert_strict_kernel_isolation_by_host()
                except SignedWasmPackageDenied:
                    pass
                else:
                    return True
            self._watched.pop(key,None)
            # If a newer generation took over, never disable or retire it.
            if self.authority.is_active_installation(
                install.artifact,tenant_id=install.tenant_id,
                generation=install.generation,
            ):
                self.catalog.retire_by_host(
                    tenant_id=install.tenant_id,artifact=install.artifact,
                    generation=install.generation,
                )
                self.authority.disable_installation_by_host(
                    install.artifact,tenant_id=install.tenant_id,
                    authorized_actor="host-runner-supervisor",
                    user_confirmed=True,
                    expected_generation=install.generation,
                )
                self.journal.disable_exact_by_host(
                    tenant_id=install.tenant_id,
                    installation_id=install.artifact.installation_id,
                    artifact_sha256=install.artifact.artifact_sha256,
                    generation=install.generation,
                    actor="host-runner-supervisor",
                )
            install.runner.stop()
            return False

    def _quarantine_by_host(self, install: CoreSignedInstallation) -> None:
        """Kill one explicitly attached process and revoke its exact authority."""
        if not isinstance(install,CoreSignedInstallation):
            raise SignedWasmPackageDenied("trusted Core Runner required")
        with self._lock:
            key=(install.tenant_id,install.artifact.installation_id)
            if self._watched.get(key) is not install:
                return
            if install.runner.process.poll() is None:
                install.runner.stop()
        self.poll_by_host(install)

    def retired_by_host(self, install: CoreSignedInstallation) -> None:
        """Explicit cleanup of old generation after signed upgrade cutover."""
        if not isinstance(install,CoreSignedInstallation):
            raise SignedWasmPackageDenied("signed installed Runner required")
        with self._lock:
            key=(install.tenant_id,install.artifact.installation_id)
            if self._watched.get(key) is install:
                self._watched.pop(key,None)
            install.runner.stop()

    def client_for_host(
        self, install: CoreSignedInstallation,
    ) -> "SupervisedRunnerMultiServiceClient":
        if not self.poll_by_host(install):
            raise SignedWasmPackageDenied("signed plugin worker unavailable")
        return SupervisedRunnerMultiServiceClient(install=install,supervisor=self)


class SupervisedRunnerMultiServiceClient(RunnerMultiServiceClient):
    """Stop/disable a failed exact Runner before another Core WIT invocation."""

    def __init__(
        self, *, install: CoreSignedInstallation,
        supervisor: CoreSignedRunnerSupervisor,
    ) -> None:
        if (
            not isinstance(install,CoreSignedInstallation)
            or not isinstance(supervisor,CoreSignedRunnerSupervisor)
        ):
            raise TypeError("paired signed Runner supervisor required")
        super().__init__(
            install.runner.path,
            expected_runner_uid=install.runner.uid,
            expected_runner_pid=install.runner.process.pid,
            trusted_core_preflight=(
                install.runner.assert_strict_kernel_isolation_by_host
                if install.runner.strict_isolation else None
            ),
        )
        self._install=install
        self._supervisor=supervisor

    def invoke_versioned(self,*args,**kwargs) -> int:
        if not self._supervisor.poll_by_host(self._install):
            raise RunnerIPCRejected("signed WASM worker unavailable")
        try:
            return super().invoke_versioned(*args,**kwargs)
        except (RunnerIPCError,RunnerIPCRejected,SignedWasmPackageDenied):
            # A denied WIT grant normally raises SurfaceDenied, which is not
            # treated as a process failure. Invalid IPC/transports fail closed.
            self._supervisor._quarantine_by_host(self._install)
            raise


__all__ = [
    "CoreSignedRunnerSupervisor","SupervisedRunnerMultiServiceClient",
]

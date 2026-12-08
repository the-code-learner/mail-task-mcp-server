"""Opt-in crash-recoverable signed WASM installer over durable host-only journal.

Install transaction is deliberately staged BEFORE starting Wasmtime. Partial
failure terminates the child, revokes Core authority, retires WIT imports and
marks the pending package FAILED. A staged/failed package after crash is NEVER
autostarted. Recovery of a committed ACTIVE entry is explicit and rechecks
original Ed25519 publisher trust revision + entire signed archive + current
authority before starting a fresh nonroot Wasmtime process.

This is single-generation development-only recovery; signed hot upgrades,
multi-process transactional cutover, hard cgroups and production routes are
separate future work. No existing grants are ever created/recovered here.
"""
from __future__ import annotations

import threading

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_wit_import_catalog_v10 import CoreWitImportCatalog
from .plugin_signed_package_journal_v10 import (
    CoreSignedPackageJournal, SignedPackageInventoryEntry,
)
from .plugin_signed_wasm_installer_v10 import (
    CoreSignedWasmInstaller, CoreSignedInstallation,
    CoreSignedExternalRunnerLauncher,
)
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, SignedWasmPackageDenied,
)
from .plugin_tool_catalog_v10 import TENANT_RE


class CoreDurableSignedWasmInstaller:
    """Trusted Core-only wrapper combining signed installer and durable journal."""

    def __init__(
        self, *, installer: CoreSignedWasmInstaller,
        journal: CoreSignedPackageJournal,
    ) -> None:
        if (
            not isinstance(installer,CoreSignedWasmInstaller)
            or not isinstance(journal,CoreSignedPackageJournal)
            or journal._authority is not installer._authority
            or journal._verifier is not installer._verifier
            or journal._verifier.trust is not installer._verifier.trust
        ):
            raise TypeError("paired Core signed installer, durable trust and journal required")
        self.installer=installer
        self.journal=journal
        self._lock=threading.RLock()

    def install_by_host(
        self, *, package: bytes, tenant_id: str,
        installation_id: str, actor: str, user_confirmed: bool,
        connections: int=1,
    ) -> CoreSignedInstallation:
        with self._lock:
            staged=self.journal.stage_by_host(
                package=package,tenant_id=tenant_id,
                installation_id=installation_id,generation=1,
                actor=actor,user_confirmed=user_confirmed,
            )
            installed=None
            try:
                installed=self.installer.install_by_host(
                    package=package,tenant_id=tenant_id,
                    installation_id=installation_id,actor=actor,
                    user_confirmed=user_confirmed,connections=connections,
                )
                promoted=self.journal.promote_by_host(
                    staged=staged,actor=actor,user_confirmed=True,
                )
                if promoted.status!="active":
                    raise SignedWasmPackageDenied("durable signed Core activation not committed")
                return installed
            except BaseException:
                # Any post-activation failure MUST leave no enabled plugin.
                if installed is not None:
                    try:
                        self.installer._catalog.retire_by_host(
                            tenant_id=installed.tenant_id,artifact=installed.artifact,
                            generation=installed.generation,
                        )
                        if self.installer._authority.is_active_installation(
                            installed.artifact,tenant_id=installed.tenant_id,
                            generation=installed.generation,
                        ):
                            self.installer._authority.disable_installation_by_host(
                                installed.artifact,tenant_id=installed.tenant_id,
                                authorized_actor=actor,user_confirmed=True,
                            )
                    finally:
                        installed.runner.stop()
                self.journal.fail_stage_by_host(
                    staged=staged,actor=actor,user_confirmed=True,
                )
                raise

    def recover_active_by_host(
        self, *, tenant_id: str,installation_id: str,
        actor: str,user_confirmed: bool,connections: int=1,
    ) -> CoreSignedInstallation:
        """Explicit re-verified restart, never automatic process restoration."""
        if (
            user_confirmed is not True
            or type(actor) is not str or not actor or actor.startswith("plugin:")
            or type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
        ):
            raise SignedWasmPackageDenied("authenticated Core restart approval required")
        with self._lock:
            record,verified=self.journal.load_active_verified_by_host(
                tenant_id=tenant_id,installation_id=installation_id,
            )
            if not 1<=record.generation<=1_000_000:
                raise SignedWasmPackageDenied("unsupported persisted signed Runner generation")
            self.installer._catalog._check_services(verified.wit_contract)
            runner=self.installer._launcher.launch_verified(
                verified,verifier=self.installer._verifier,
                connections=connections,generation=record.generation,
            )
            try:
                self.installer._verifier.assert_verified_current(verified)
                # Same authority ledger, no activate_installation_by_host:
                # restart MUST NOT mutate generation or silently renew grants.
                if not self.installer._authority.is_active_installation(
                    verified.artifact,tenant_id=tenant_id,generation=record.generation,
                ):
                    raise SignedWasmPackageDenied("Core installation changed during signed restart")
                snap=self.installer._catalog.pin_by_host(
                    tenant_id=tenant_id,artifact=verified.artifact,
                    generation=record.generation,manifest=verified.wit_contract,
                    verified_installer=True,
                )
                try:
                    self.installer._catalog.bind_signed_package_by_host(
                        snapshot=snap,verifier=self.installer._verifier,
                        verified=verified,
                    )
                    self.journal.load_active_verified_by_host(
                        tenant_id=tenant_id,installation_id=installation_id,
                    )
                    # Explicit reboot does NOT restore old process leases.
                    # Only this newly created original-Core Rust child may
                    # receive WIT data after exact fresh Ed25519+SQL+catalog
                    # revalidation; never inherit a dead session's client.
                    runner.bind_original_core_authority_by_host(
                        catalog=self.installer._catalog,contract=snap,
                        verifier=self.installer._verifier,verified=verified,
                    )
                except BaseException:
                    self.installer._catalog.retire_by_host(
                        tenant_id=tenant_id,artifact=verified.artifact,
                        generation=record.generation,
                    )
                    raise
                return CoreSignedInstallation(
                    verified.artifact,tenant_id,record.generation,
                    verified.manifest.publisher_id,snap,runner,
                )
            except BaseException:
                runner.stop()
                raise


__all__ = ["CoreDurableSignedWasmInstaller"]

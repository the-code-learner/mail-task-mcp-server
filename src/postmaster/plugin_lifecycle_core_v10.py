"""Core-owned, fail-closed v10 plugin metadata lifecycle coordinator.

A lifecycle transition first persists the authoritative installation state in
CoreAuthorityLedger, then projects catalog, UI/event surfaces and Runner
retirement. A lost process or failing projection cannot resurrect a disabled
incarnation: all discovery/invocation/commit consumers must use the persisted
installation guard.

This is an isolated DEVELOPMENT coordinator. Host-provided trusted
`runner_prepared` verifies that the exact artifact and generation are staged;
this module does not implement a dynamic WASM installer or trusted publisher.
"""
from __future__ import annotations

import sqlite3
import threading
from typing import Callable, Sequence

from .plugin_authority_ledger_v10 import AuthorityDenied, CoreAuthorityLedger
from .plugin_extension_surfaces_v10 import Contribution, SurfaceRegistry
from .plugin_tool_catalog_v10 import (
    ToolCatalog, ToolDeclaration, ToolEntry, TrustedCaller, VerifiedArtifact,
)


class LifecycleDenied(PermissionError):
    """Host-managed installation transition was unauthorized or stale."""


class LifecycleProjectionError(RuntimeError):
    """Security state is already safe; non-authoritative projection failed."""


class CorePluginLifecycle:
    """One trusted tenant's serialized metadata and Runner lifecycle boundary."""

    def __init__(
        self, *,
        authority: CoreAuthorityLedger,
        catalog: ToolCatalog,
        surfaces: SurfaceRegistry | None,
        tenant_id: str,
        runner_prepared: Callable[[VerifiedArtifact, int], bool],
        runner_retire: Callable[[VerifiedArtifact], None],
    ) -> None:
        if (
            not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(catalog, ToolCatalog)
            or (surfaces is not None and not isinstance(surfaces, SurfaceRegistry))
            or not isinstance(tenant_id, str)
            or not tenant_id or not callable(runner_prepared)
            or not callable(runner_retire)
        ):
            raise TypeError("trusted Core-owned lifecycle dependencies required")
        self.authority = authority
        self.catalog = catalog
        self.surfaces = surfaces
        self.tenant_id = tenant_id
        self._runner_ready = runner_prepared
        self._runner_retire = runner_retire
        self._lock = threading.RLock()

    def is_active(self, artifact: VerifiedArtifact, *, generation: int | None = None) -> bool:
        return self.authority.is_active_installation(
            artifact, tenant_id=self.tenant_id, generation=generation,
        )

    def catalog_gate(self, caller: TrustedCaller, entry: ToolEntry) -> bool:
        """Pass to BrokeredToolHost(installation_active=...).

        Every search, describe, invoke and pre-effect rechecks persisted state,
        not just in-memory ToolCatalog.current().
        """
        return (
            isinstance(caller, TrustedCaller)
            and caller.tenant_id == self.tenant_id
            and self.is_active(entry.identity)
        )

    def surface_gate(self, entry: object) -> bool:
        """Pass to SurfaceRegistry(installation_active=...)."""
        from .plugin_extension_surfaces_v10 import ActiveContribution
        return (
            isinstance(entry, ActiveContribution)
            and (entry.tenant_id is None or entry.tenant_id == self.tenant_id)
            and self.is_active(entry.identity)
        )

    def publish(
        self, artifact: VerifiedArtifact, *,
        generation: int,
        tools: Sequence[ToolDeclaration],
        contributions: Sequence[Contribution] = (),
        authorized_actor: str,
        user_confirmed: bool,
        previous: VerifiedArtifact | None = None,
    ) -> int:
        """Register new generation after trusted Runner prepare/attestation.

        The durable installation is activated BEFORE discoverable metadata.
        Old code is first made non-authoritative. Updates never transfer
        digest-scoped grants to the new artifact; old pending writes fail.
        On publication failure, disable the new authority and retire any
        projected metadata; do NOT automatically re-enable old code.
        """
        if (
            not isinstance(artifact, VerifiedArtifact)
            or type(generation) is not int or generation < 1
            or not isinstance(tools, (list, tuple)) or not tools
            or not isinstance(contributions, (list, tuple))
            or (previous is not None and (
                not isinstance(previous, VerifiedArtifact)
                or previous.plugin_id != artifact.plugin_id
                or previous.installation_id != artifact.installation_id
                or previous.artifact_sha256 == artifact.artifact_sha256
            ))
        ):
            raise LifecycleDenied("invalid exact installation transition")
        with self._lock:
            if previous is not None and not self.is_active(previous):
                raise LifecycleDenied("previous plugin incarnation no longer active")
            if self._runner_ready(artifact, generation) is not True:
                raise LifecycleDenied("Runner has not attested prepared artifact")
            try:
                self.authority.activate_installation_by_host(
                    artifact, tenant_id=self.tenant_id, generation=generation,
                    authorized_actor=authorized_actor, user_confirmed=user_confirmed,
                )
            except (AuthorityDenied, sqlite3.IntegrityError) as exc:
                raise LifecycleDenied("installation activation denied") from exc
            try:
                self.catalog.register(
                    artifact, tools,
                    tenant_id=self.tenant_id if self.catalog.multi_tenant else None,
                )
                if self.surfaces is not None and contributions:
                    self.surfaces.install(
                        artifact, contributions,
                        tenant_id=self.tenant_id if self.surfaces.multi_tenant else None,
                    )
            except Exception as exc:
                # The installation may be partially published. Durable disable
                # is the first safety-critical compensation.
                try:
                    self.authority.disable_installation_by_host(
                        artifact, tenant_id=self.tenant_id,
                        authorized_actor=authorized_actor, user_confirmed=user_confirmed,
                    )
                except Exception as disable_error:
                    raise LifecycleProjectionError(
                        "publication failed and durable disable could not be confirmed"
                    ) from disable_error
                self.catalog.retire(
                    artifact, tenant_id=self.tenant_id if self.catalog.multi_tenant else None,
                )
                if self.surfaces is not None:
                    self.surfaces.retire(
                        artifact, tenant_id=self.tenant_id if self.surfaces.multi_tenant else None,
                    )
                raise LifecycleProjectionError(
                    "installation disabled because metadata publication failed"
                ) from exc
            if previous is not None:
                # Retiring old metadata is best effort; the persisted guard
                # already hides/disallows the stale artifact and its grants.
                try:
                    self._runner_retire(previous)
                except Exception as exc:
                    raise LifecycleProjectionError(
                        "new incarnation active; old Runner retirement incomplete"
                    ) from exc
            return generation

    def disable(
        self, artifact: VerifiedArtifact, *, authorized_actor: str,
        user_confirmed: bool, remove: bool = False,
    ) -> None:
        """Persist revoke/tombstone BEFORE removing metadata or Runner code."""
        if not isinstance(artifact, VerifiedArtifact) or type(remove) is not bool:
            raise LifecycleDenied("exact installed artifact required")
        with self._lock:
            try:
                self.authority.disable_installation_by_host(
                    artifact, tenant_id=self.tenant_id,
                    authorized_actor=authorized_actor, user_confirmed=user_confirmed,
                    event="remove" if remove else "disable",
                )
            except AuthorityDenied as exc:
                raise LifecycleDenied("installation disable denied or stale") from exc
            # At this point no guarded tool/surface/committer can use it even
            # if process crashes before removal of metadata/guest code.
            self.catalog.retire(
                    artifact, tenant_id=self.tenant_id if self.catalog.multi_tenant else None,
                )
            if self.surfaces is not None:
                self.surfaces.retire(
                        artifact, tenant_id=self.tenant_id if self.surfaces.multi_tenant else None,
                    )
            try:
                self._runner_retire(artifact)
            except Exception as exc:
                raise LifecycleProjectionError(
                    "installation already disabled; Runner retirement incomplete"
                ) from exc


__all__ = ["CorePluginLifecycle", "LifecycleDenied", "LifecycleProjectionError"]

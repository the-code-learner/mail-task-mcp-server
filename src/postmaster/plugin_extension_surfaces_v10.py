"""Host-owned v10 extension surfaces: metadata only, disabled in v9.

Registers Core-owned typed extension points, and plugin contributions to them.
A declaration is *not* an authorization grant. No guest code, UI markup,
untrusted executable callback or event delivery is run by this registry.
All dispatchers must separately authenticate their callers, authorize resource
access, validate proposals, and re-check generation immediately before effect.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact, TrustedCaller, TENANT_RE

_NAME = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,7}\Z")
_EXPORT = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_KINDS = frozenset({"event", "filter", "guard", "service", "provider", "ui_slot"})
_PHASES = frozenset({"after_commit", "before_validate", "before_commit", "on_failure", "request"})
_MAX_BYTES = 16_384


class SurfaceError(ValueError):
    """Malformed or incompatible extension declaration."""


class SurfaceDenied(PermissionError):
    """A surface or contribution must not be disclosed to this caller."""


@dataclass(frozen=True)
class Surface:
    name: str
    kind: str
    version: int
    phase: str
    schema_digest: str
    required_capability: str
    failure_policy: str = "fail_closed"


@dataclass(frozen=True)
class Contribution:
    export_name: str
    surface_name: str
    surface_version: int
    priority: int = 0


@dataclass(frozen=True)
class ActiveContribution:
    identity: VerifiedArtifact
    declaration: Contribution
    generation: int
    tenant_id: str | None = None  # Core-registered owner, never a guest field


def _check_surface(surface: Surface) -> None:
    if not isinstance(surface, Surface) or not _NAME.fullmatch(surface.name):
        raise SurfaceError("invalid surface name")
    if surface.kind not in _KINDS or type(surface.version) is not int or not 1 <= surface.version <= 100:
        raise SurfaceError("invalid surface type or version")
    if surface.phase not in _PHASES:
        raise SurfaceError("invalid phase")
    if surface.kind == "event" and surface.phase not in {"after_commit", "on_failure"}:
        raise SurfaceError("events cannot block a Core transaction")
    if surface.kind == "ui_slot" and surface.phase != "request":
        raise SurfaceError("UI slot phase must be request")
    if surface.kind in {"filter", "guard"} and surface.phase not in {"before_validate", "before_commit"}:
        raise SurfaceError("synchronous hooks require pre-commit phase")
    if not re.fullmatch(r"[a-f0-9]{64}", surface.schema_digest):
        raise SurfaceError("invalid schema digest")
    if not _NAME.fullmatch(surface.required_capability):
        raise SurfaceError("invalid required capability")
    if surface.failure_policy not in {"fail_closed", "skip_optional", "fallback_core"}:
        raise SurfaceError("invalid failure policy")
    if surface.kind == "guard" and surface.failure_policy != "fail_closed":
        raise SurfaceError("guards must fail closed")


class SurfaceRegistry:
    """Atomic contribution registry for a trusted Core-defined surface vocabulary.

    Core policies are host-supplied; this registry cannot mint capabilities.
    Identities must be attested by the installer, not constructed from a guest.
    """

    def __init__(
        self,
        surfaces: Sequence[Surface],
        *,
        can_publish: Callable[[VerifiedArtifact, Surface], bool],
        can_view: Callable[[object, Surface], bool],
        installation_active: Callable[[ActiveContribution], bool] | None = None,
        multi_tenant: bool = False,
        can_publish_tenant: Callable[[str, VerifiedArtifact, Surface], bool] | None = None,
    ) -> None:
        if type(multi_tenant) is not bool:
            raise SurfaceError("multi_tenant must be explicit boolean")
        if multi_tenant and (installation_active is None or not callable(can_publish_tenant)):
            raise SurfaceError(
                "multi-tenant extension surfaces require a persisted install gate "
                "and trusted tenant-aware publication policy"
            )
        if not surfaces or len(surfaces) > 1024:
            raise SurfaceError("invalid surface count")
        points: dict[str, Surface] = {}
        for surface in surfaces:
            _check_surface(surface)
            if surface.name in points:
                raise SurfaceError("duplicate surface")
            points[surface.name] = surface
        if not callable(can_publish) or not callable(can_view):
            raise SurfaceError("host policy required")
        self._points = points
        self._publish = can_publish
        self._publish_tenant = can_publish_tenant
        self._view = can_view
        self._multi_tenant = multi_tenant
        if installation_active is not None and not callable(installation_active):
            raise SurfaceError("host installation authority policy required")
        self._install_active = installation_active
        self._active: dict[tuple[str | None, str], tuple[ActiveContribution, ...]] = {}
        self._revision = 0
        self._tenant_revision: dict[str, int] = {}
        self._lock = threading.RLock()

    @property
    def revision(self) -> int:
        """Global host diagnostic; strict callers use tenant_revision()."""
        with self._lock:
            return self._revision

    @property
    def multi_tenant(self) -> bool:
        return self._multi_tenant

    def _owner(self, tenant_id: str | None) -> str | None:
        if self._multi_tenant:
            if not isinstance(tenant_id, str) or not TENANT_RE.fullmatch(tenant_id):
                raise SurfaceError("trusted installation tenant required")
            return tenant_id
        if tenant_id is not None:
            raise SurfaceError("legacy surface registry cannot publish tenant-scoped entries")
        return None

    def _caller(self, caller: object) -> str | None:
        if not self._multi_tenant:
            return None
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(caller.tenant_id, str)
            or not TENANT_RE.fullmatch(caller.tenant_id)
            or not isinstance(caller.principal_id, str)
            or not caller.principal_id
        ):
            raise SurfaceDenied("authenticated Core caller required")
        return caller.tenant_id

    def tenant_revision(self, caller: TrustedCaller) -> int:
        """Changes in another tenant do not invalidate local metadata snapshots."""
        tenant_id = self._caller(caller)
        with self._lock:
            return (
                self._tenant_revision.get(tenant_id, 0)
                if self._multi_tenant else self._revision
            )

    def install(
        self, identity: VerifiedArtifact, declarations: Sequence[Contribution],
        *, tenant_id: str | None = None,
    ) -> int:
        if not isinstance(identity, VerifiedArtifact):
            raise SurfaceError("verified artifact required")
        tenant_id = self._owner(tenant_id)
        if not isinstance(declarations, (list, tuple)) or not 1 <= len(declarations) <= 256:
            raise SurfaceError("invalid contribution count")
        names: set[str] = set()
        prepared: list[tuple[Surface, Contribution]] = []
        for declaration in declarations:
            if not isinstance(declaration, Contribution) or not _EXPORT.fullmatch(declaration.export_name):
                raise SurfaceError("invalid export")
            if declaration.export_name in names:
                raise SurfaceError("duplicate export")
            names.add(declaration.export_name)
            point = self._points.get(declaration.surface_name)
            if point is None or point.version != declaration.surface_version:
                raise SurfaceError("unknown or incompatible surface")
            if type(declaration.priority) is not int or not -100 <= declaration.priority <= 100:
                raise SurfaceError("invalid priority")
            prepared.append((point, declaration))
        # Host policy checks happen before the atomic replacement. No publication
        # on partial rejection; the installer must not provide a guest policy.
        for point, _ in prepared:
            if (
                (self._multi_tenant
                 and self._publish_tenant(tenant_id, identity, point) is not True)
                or self._publish(identity, point) is not True
            ):
                raise SurfaceDenied("publication not authorized")
        with self._lock:
            key = (tenant_id, identity.installation_id)
            existing = self._active.get(key, ())
            if existing and any(item.identity.plugin_id != identity.plugin_id for item in existing):
                raise SurfaceError("installation belongs to another plugin")
            if any(
                item.identity.plugin_id == identity.plugin_id
                for (other_tenant, other_install), entries in self._active.items()
                if other_tenant == tenant_id and other_install != identity.installation_id
                for item in entries
            ):
                raise SurfaceError("plugin already installed in this tenant")
            generation = (
                self._tenant_revision.get(tenant_id, 0) + 1
                if self._multi_tenant else self._revision + 1
            )
            updated = dict(self._active)
            updated[key] = tuple(
                ActiveContribution(identity, declaration, generation, tenant_id)
                for _, declaration in prepared
            )
            self._active = updated
            self._revision += 1
            if self._multi_tenant:
                self._tenant_revision[tenant_id] = generation
            return generation

    def retire(
        self, identity: VerifiedArtifact, *, tenant_id: str | None = None,
    ) -> bool:
        """Retire only the exact tenant, installation and artifact incarnation."""
        if not isinstance(identity, VerifiedArtifact):
            raise SurfaceError("verified artifact required")
        tenant_id = self._owner(tenant_id)
        with self._lock:
            key = (tenant_id, identity.installation_id)
            entries = self._active.get(key)
            if entries is None or any(item.identity != identity for item in entries):
                return False
            del self._active[key]
            self._revision += 1
            if self._multi_tenant:
                self._tenant_revision[tenant_id] = (
                    self._tenant_revision.get(tenant_id, 0) + 1
                )
            return True

    def current(self, entry: ActiveContribution) -> bool:
        """Host-side exact incarnation + persisted installation verification."""
        if not isinstance(entry, ActiveContribution):
            return False
        with self._lock:
            key = (entry.tenant_id, entry.identity.installation_id)
            return (
                entry in self._active.get(key, ())
                and (self._install_active is None or self._install_active(entry) is True)
            )

    def discover(
        self, caller: object, surface_name: str,
    ) -> tuple[ActiveContribution, ...]:
        """Only authenticated caller's tenant contributions are discoverable."""
        tenant_id = self._caller(caller)
        point = self._points.get(surface_name)
        if point is None or self._view(caller, point) is not True:
            raise SurfaceDenied("surface unavailable")
        with self._lock:
            entries = tuple(
                item for (owner, _), group in self._active.items()
                if not self._multi_tenant or owner == tenant_id
                for item in group
                if item.declaration.surface_name == surface_name
                and (self._install_active is None or self._install_active(item) is True)
            )
        return tuple(sorted(entries, key=lambda x: (
            -x.declaration.priority, x.identity.installation_id, x.declaration.export_name
        )))

    def surface(self, caller: object, surface_name: str) -> Surface:
        self._caller(caller)
        point = self._points.get(surface_name)
        if point is None or self._view(caller, point) is not True:
            raise SurfaceDenied("surface unavailable")
        return point

    def authorize_dispatch(
        self, caller: object, entry: ActiveContribution, *,
        expected_kind: str,
        may_consume: Callable[[TrustedCaller, ActiveContribution, Surface], bool],
    ) -> Surface:
        """Core metadata gate before a host-brokered event/filter/service/UI dispatch.

        Does NOT execute guest code, access data, or grant capabilities. A real
        dispatcher must independently check resource ACL and scoped grant
        under its transactional effect fence (or I/O cancellation boundary).
        """
        tenant_id = self._caller(caller)
        if not isinstance(entry, ActiveContribution) or not callable(may_consume):
            raise SurfaceDenied("invalid Core extension dispatch context")
        point = self._points.get(entry.declaration.surface_name)
        if (
            point is None or point.kind != expected_kind
            or (self._multi_tenant and entry.tenant_id != tenant_id)
            or self._view(caller, point) is not True
            or not self.current(entry)
            or may_consume(caller, entry, point) is not True
            or not self.current(entry)
        ):
            raise SurfaceDenied("extension contribution unavailable or not authorized")
        return point


def canonical_schema_digest(schema: Mapping[str, object]) -> str:
    """Stable digest of a host-validated schema; this does NOT validate it."""
    try:
        raw = json.dumps(schema, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise SurfaceError("schema must be JSON") from exc
    if len(raw.encode("utf-8")) > _MAX_BYTES:
        raise SurfaceError("schema too large")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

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

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact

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
    ) -> None:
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
        self._view = can_view
        if installation_active is not None and not callable(installation_active):
            raise SurfaceError("host installation authority policy required")
        self._install_active = installation_active
        self._active: dict[str, tuple[ActiveContribution, ...]] = {}
        self._revision = 0
        self._lock = threading.RLock()

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def install(self, identity: VerifiedArtifact, declarations: Sequence[Contribution]) -> int:
        if not isinstance(identity, VerifiedArtifact):
            raise SurfaceError("verified artifact required")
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
            if not self._publish(identity, point):
                raise SurfaceDenied("publication not authorized")
        with self._lock:
            generation = self._revision + 1
            updated = dict(self._active)
            updated[identity.installation_id] = tuple(
                ActiveContribution(identity, declaration, generation)
                for _, declaration in prepared
            )
            # Prevent replacement of a different plugin at the same install ID,
            # and simultaneous incarnations of the same plugin under two IDs.
            existing = self._active.get(identity.installation_id, ())
            if existing and any(item.identity.plugin_id != identity.plugin_id for item in existing):
                raise SurfaceError("installation belongs to another plugin")
            if any(
                item.identity.plugin_id == identity.plugin_id
                for installation, entries in self._active.items()
                if installation != identity.installation_id for item in entries
            ):
                raise SurfaceError("plugin already installed")
            self._active = updated
            self._revision = generation
            return generation

    def retire(self, identity: VerifiedArtifact) -> bool:
        with self._lock:
            entries = self._active.get(identity.installation_id)
            if entries is None or any(item.identity != identity for item in entries):
                return False
            del self._active[identity.installation_id]
            self._revision += 1
            return True

    def current(self, entry: ActiveContribution) -> bool:
        with self._lock:
            return (
                entry in self._active.get(entry.identity.installation_id, ())
                and (self._install_active is None or self._install_active(entry) is True)
            )

    def discover(self, caller: object, surface_name: str) -> tuple[ActiveContribution, ...]:
        point = self._points.get(surface_name)
        if point is None or not self._view(caller, point):
            raise SurfaceDenied("surface unavailable")
        with self._lock:
            entries = tuple(
                item for group in self._active.values() for item in group
                if item.declaration.surface_name == surface_name
                and (self._install_active is None or self._install_active(item) is True)
            )
        return tuple(sorted(entries, key=lambda x: (
            -x.declaration.priority, x.identity.installation_id, x.declaration.export_name
        )))

    def surface(self, caller: object, surface_name: str) -> Surface:
        point = self._points.get(surface_name)
        if point is None or not self._view(caller, point):
            raise SurfaceDenied("surface unavailable")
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

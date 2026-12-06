"""Postmaster v10 host-only tenant/installation/generation scoped grants.

No legacy grants are migrated or grandfathered: two installations of the
same SHA256 in different tenants have independent approvals, audit, resource
lists and revocations. This module cannot be accessed by WASM guest code.
Host must derive ScopedInstallation and approver from a verified installer, authenticated caller + trusted tenant
and current Runner generation, not user/plugin-supplied JSON.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import sqlite3
import time

from .plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginPermissionDenied,
    InvalidPluginPermission, _validate_grant,
)
from .plugin_tool_catalog_v10 import (
    VerifiedArtifact, TrustedCaller, INSTALL_RE, PLUGIN_RE, DIGEST_RE,
)

_TENANT = re.compile(r"[A-Za-z][A-Za-z0-9_.:@-]{0,127}\Z")
_MAX_GENERATION = 2_000_000_000


@dataclass(frozen=True)
class ScopedInstallation:
    """An immutable host-verified installed incarnation, not a guest handle."""
    tenant_id: str
    installation_id: str
    plugin_id: str
    artifact_sha256: str
    generation: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.tenant_id, str)
            or not _TENANT.fullmatch(self.tenant_id)
            or not isinstance(self.installation_id, str)
            or not INSTALL_RE.fullmatch(self.installation_id)
            or not isinstance(self.plugin_id, str)
            or not PLUGIN_RE.fullmatch(self.plugin_id)
            or not isinstance(self.artifact_sha256, str)
            or not DIGEST_RE.fullmatch(self.artifact_sha256)
            or type(self.generation) is not int
            or not 1 <= self.generation <= _MAX_GENERATION
        ):
            raise InvalidPluginPermission("verified scoped installation identity required")

    @classmethod
    def from_host(
        cls, tenant_id: str, artifact: VerifiedArtifact, generation: int,
    ) -> ScopedInstallation:
        if not isinstance(artifact, VerifiedArtifact):
            raise InvalidPluginPermission("trusted installed artifact required")
        return cls(
            tenant_id, artifact.installation_id, artifact.plugin_id,
            artifact.artifact_sha256, generation,
        )


@dataclass(frozen=True)
class ScopedPermissionDecision:
    """Core-issued grant decision; never constructed by guest inputs."""
    installation: ScopedInstallation
    service: str
    operation: str
    scope: str
    visibility: str
    resource_id: str | None
    grant_id: int


def _owner_consent_still_valid(db: sqlite3.Connection, grant_id: int) -> bool:
    """Check originally authorized resource owner's exact ACL revision.

    Existing non-owner scoped grants use the unchanged original grant
    semantics. New consent-backed grants are unusable when the selected
    resource owner was revoked, transferred or reapproved at another ACL
    revision, even if a stale WASM guest retains a grant ID.
    """
    try:
        row=db.execute(
            "SELECT tenant_id,owner_principal_id,resource_id,capability,"
            "owner_acl_revision FROM v10_scoped_owner_consent WHERE grant_id=?",
            (grant_id,),
        ).fetchone()
        if row is None:
            return True
        acl=db.execute(
            "SELECT allowed,revision FROM v10_actor_resource_acl "
            "WHERE tenant_id=? AND principal_id=? AND resource_id=? "
            "AND capability=?",
            (
                row["tenant_id"],row["owner_principal_id"],
                row["resource_id"],row["capability"],
            ),
        ).fetchone()
        return (
            acl is not None
            and acl["allowed"]==1
            and acl["revision"]==row["owner_acl_revision"]
        )
    except sqlite3.Error:
        return False


def _active(db: sqlite3.Connection, identity: ScopedInstallation) -> bool:
    row = db.execute(
        """SELECT enabled, generation FROM v10_plugin_installations
           WHERE tenant_id=? AND installation_id=? AND plugin_id=?
             AND artifact_sha256=?""",
        (
            identity.tenant_id, identity.installation_id, identity.plugin_id,
            identity.artifact_sha256,
        ),
    ).fetchone()
    return row is not None and row["enabled"] == 1 and row["generation"] == identity.generation


def _assert_active(db: sqlite3.Connection, identity: ScopedInstallation) -> None:
    try:
        if not _active(db, identity):
            raise PluginPermissionDenied("installed plugin unavailable")
    except sqlite3.OperationalError as exc:
        # The trusted installation ledger must be initialized. A plugin
        # grant may never be created before the installation is registered.
        raise PluginPermissionDenied("trusted installation ledger unavailable") from exc


class ScopedPermissionBroker:
    """Strict Core-only v10 grant plane over the existing PermissionBroker DB."""

    def __init__(self, broker: PermissionBroker) -> None:
        if not isinstance(broker, PermissionBroker):
            raise TypeError("Core-owned PermissionBroker required")
        self._broker = broker

    def grant_by_host(
        self, identity: ScopedInstallation, request: PermissionRequest, *,
        scope: str, visibility: str = "none",
        allowed_resources: tuple[str, ...] = (),
        authorized_actor: str, user_confirmed: bool,
        approver: TrustedCaller,
        expires_at: int | None = None,
    ) -> int:
        if not isinstance(identity, ScopedInstallation) or not isinstance(request, PermissionRequest):
            raise InvalidPluginPermission("host verified scoped identity/request required")
        if (
            user_confirmed is not True
            or not isinstance(approver, TrustedCaller)
            or approver.tenant_id != identity.tenant_id
            or approver.principal_id != authorized_actor
            or not isinstance(authorized_actor, str)
            or not authorized_actor
            or authorized_actor.startswith("plugin:")
        ):
            raise PluginPermissionDenied("host-side actor approval required")
        _validate_grant(
            request.service, request.operation, scope, visibility, allowed_resources,
        )
        if request.service in {"plugin.storage", "plugin.database"} or scope == "plugin_only":
            raise InvalidPluginPermission(
                "scoped shared-resource grants cannot imply plugin-owned access"
            )
        if expires_at is not None and (
            type(expires_at) is not int or expires_at <= int(time.time())
        ):
            raise InvalidPluginPermission("expiration must be in the future")
        now = int(time.time())
        with self._broker._lock, self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            _assert_active(db, identity)
            row = db.execute(
                """INSERT INTO v10_scoped_plugin_grants
                   (tenant_id, installation_id, plugin_id, artifact_sha256,
                    generation, service, operation, scope, visibility,
                    allowed_resources, expires_at, granted_by, granted_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    identity.tenant_id, identity.installation_id,
                    identity.plugin_id, identity.artifact_sha256, identity.generation,
                    request.service, request.operation, scope, visibility,
                    json.dumps(sorted(set(allowed_resources))), expires_at,
                    authorized_actor, now,
                ),
            )
            grant_id = int(row.lastrowid)
            db.execute(
                """INSERT INTO v10_scoped_permission_audit
                   (grant_id, tenant_id, installation_id, plugin_id,
                    artifact_sha256, generation, event, actor, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    grant_id, identity.tenant_id, identity.installation_id,
                    identity.plugin_id, identity.artifact_sha256,
                    identity.generation, "granted", authorized_actor, now,
                ),
            )
            return grant_id

    def revoke_by_host(
        self, identity: ScopedInstallation, grant_id: int, *,
        authorized_actor: str, user_confirmed: bool,
        approver: TrustedCaller,
    ) -> None:
        if (
            not isinstance(identity, ScopedInstallation)
            or type(grant_id) is not int or grant_id <= 0
            or user_confirmed is not True
            or not isinstance(approver, TrustedCaller)
            or approver.tenant_id != identity.tenant_id
            or approver.principal_id != authorized_actor
            or not isinstance(authorized_actor, str)
            or not authorized_actor or authorized_actor.startswith("plugin:")
        ):
            raise PluginPermissionDenied("host-approved exact scoped grant required")
        now = int(time.time())
        with self._broker._lock, self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute(
                """UPDATE v10_scoped_plugin_grants SET revoked_at=?
                   WHERE id=? AND tenant_id=? AND installation_id=?
                     AND plugin_id=? AND artifact_sha256=? AND generation=?
                     AND revoked_at IS NULL""",
                (
                    now, grant_id, identity.tenant_id, identity.installation_id,
                    identity.plugin_id, identity.artifact_sha256, identity.generation,
                ),
            )
            if result.rowcount != 1:
                raise PluginPermissionDenied("scoped grant unavailable or stale")
            db.execute(
                """INSERT INTO v10_scoped_permission_audit
                   (grant_id, tenant_id, installation_id, plugin_id,
                    artifact_sha256, generation, event, actor, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    grant_id, identity.tenant_id, identity.installation_id,
                    identity.plugin_id, identity.artifact_sha256,
                    identity.generation, "revoked", authorized_actor, now,
                ),
            )

    def verify_decision_under_broker_fence(
        self, db: sqlite3.Connection,
        decision: ScopedPermissionDecision,
        request: PermissionRequest,
    ) -> None:
        """Revalidate the *original* grant row under broker BEGIN IMMEDIATE.

        For pure proposal results which have no Core domain mutation, this is
        a per-tenant, per-incarnation revocation barrier. The Core separately
        fences its session/actor ACL/installation snapshot in the same DB
        transaction. It does NOT make remote/streaming effects atomic.
        """
        if (
            not isinstance(db, sqlite3.Connection) or not db.in_transaction
            or not isinstance(decision, ScopedPermissionDecision)
            or not isinstance(request, PermissionRequest)
            or not isinstance(decision.installation, ScopedInstallation)
            or type(decision.grant_id) is not int or decision.grant_id < 1
            or decision.service != request.service
            or decision.operation != request.operation
            or decision.resource_id != request.resource_id
        ):
            raise PluginPermissionDenied("invalid fenced scoped grant decision")
        identity = decision.installation
        _assert_active(db, identity)
        row = db.execute(
            """SELECT tenant_id, installation_id, plugin_id,
                      artifact_sha256, generation, service, operation,
                      scope, visibility, allowed_resources, revoked_at,
                      expires_at
               FROM v10_scoped_plugin_grants WHERE id=?""",
            (decision.grant_id,),
        ).fetchone()
        if (
            row is None
            or row["tenant_id"] != identity.tenant_id
            or row["installation_id"] != identity.installation_id
            or row["plugin_id"] != identity.plugin_id
            or row["artifact_sha256"] != identity.artifact_sha256
            or row["generation"] != identity.generation
            or row["service"] != request.service
            or row["operation"] != request.operation
            or row["scope"] != decision.scope
            or row["visibility"] != decision.visibility
            or row["revoked_at"] is not None
            or (row["expires_at"] is not None
                and row["expires_at"] <= int(time.time()))
        ):
            raise PluginPermissionDenied("scoped grant revoked or replaced")
        try:
            resources = json.loads(row["allowed_resources"])
        except (ValueError, TypeError) as exc:
            raise PluginPermissionDenied("invalid scoped grant allowlist") from exc
        if row["scope"] == "selected":
            if (
                not isinstance(resources, list) or not resources
                or request.resource_id is None
                or request.resource_id not in resources
            ):
                raise PluginPermissionDenied("Core resource not in scoped allowlist")
        elif row["scope"] == "all_authorized":
            if resources != []:
                raise PluginPermissionDenied("invalid unrestricted resource scope")
        else:
            raise PluginPermissionDenied("unsupported scoped grant category")
        if not _owner_consent_still_valid(db,decision.grant_id):
            raise PluginPermissionDenied("original resource owner consent is stale or revoked")

    def authorize(
        self, identity: ScopedInstallation, request: PermissionRequest,
    ) -> ScopedPermissionDecision:
        if not isinstance(identity, ScopedInstallation) or not isinstance(request, PermissionRequest):
            raise PluginPermissionDenied("host-scoped installation required")
        if request.service in {"plugin.storage", "plugin.database"}:
            raise PluginPermissionDenied("plugin-owned resources require separate Core ownership service")
        with self._broker._lock, self._broker._connect() as db:
            _assert_active(db, identity)
            rows = db.execute(
                """SELECT * FROM v10_scoped_plugin_grants
                   WHERE tenant_id=? AND installation_id=? AND plugin_id=?
                     AND artifact_sha256=? AND generation=? AND service=?
                     AND operation=? AND revoked_at IS NULL
                     AND (expires_at IS NULL OR expires_at>?)
                   ORDER BY id DESC""",
                (
                    identity.tenant_id, identity.installation_id, identity.plugin_id,
                    identity.artifact_sha256, identity.generation,
                    request.service, request.operation, int(time.time()),
                ),
            ).fetchall()
            # These decisions are sourced from the SAME broker SQLite
            # snapshot, never an owner/guest-provided cached permission.
            rows=[
                row for row in rows
                if _owner_consent_still_valid(db,int(row["id"]))
            ]
        for row in rows:
            try:
                resources = json.loads(row["allowed_resources"])
            except (TypeError, ValueError):
                continue
            if row["scope"] == "selected":
                if (
                    not isinstance(resources, list)
                    or request.resource_id is None
                    or request.resource_id not in resources
                ):
                    continue
            elif row["scope"] == "all_authorized":
                if resources != []:
                    continue
            else:
                continue
            return ScopedPermissionDecision(
                identity, request.service, request.operation, str(row["scope"]),
                str(row["visibility"]), request.resource_id, int(row["id"]),
            )
        raise PluginPermissionDenied("scoped plugin permission denied or approval required")


def revoke_installation_scoped_grants(
    db: sqlite3.Connection, *, tenant_id: str, installation_id: str,
    plugin_id: str, artifact_sha256: str, actor: str,
) -> int:
    """Core-only exact install revoke inside SAME activation/disable transaction.

    Runs only after the Core has checked ownership and approval. Never revokes
    another tenant's installation even when plugin_id/digest are identical.
    """
    now = int(time.time())
    rows = db.execute(
        """SELECT id, generation FROM v10_scoped_plugin_grants
           WHERE tenant_id=? AND installation_id=? AND plugin_id=?
             AND artifact_sha256=? AND revoked_at IS NULL""",
        (tenant_id, installation_id, plugin_id, artifact_sha256),
    ).fetchall()
    for row in rows:
        db.execute(
            "UPDATE v10_scoped_plugin_grants SET revoked_at=? WHERE id=?",
            (now, row["id"]),
        )
        db.execute(
            """INSERT INTO v10_scoped_permission_audit
               (grant_id, tenant_id, installation_id, plugin_id,
                artifact_sha256, generation, event, actor, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                row["id"], tenant_id, installation_id, plugin_id,
                artifact_sha256, row["generation"],
                "revoked", actor, now,
            ),
        )
    return len(rows)


__all__ = [
    "ScopedInstallation", "ScopedPermissionDecision", "ScopedPermissionBroker",
    "revoke_installation_scoped_grants",
]

"""Postmaster v10 plugin Permission Broker (development API v1).

This is a *core-side* capability gate, not a Python process sandbox.
Plugin RPCs must enter this broker with a HOST-AUTHENTICATED identity; a
plugin must never be permitted to supply its own principal, artifact digest
or to call the privileged grant-mutation API directly.

No core databases, credentials, file paths or SQLite handles are exposed.
The legacy unscoped v1 grants remain readable solely through the original
prototype API. Protected v10 paths must use the separate scoped grant ledger.
The broker's service handlers must independently enforce the resolved scope.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

API_VERSION = 1

PLUGIN_ID = re.compile(r"^[a-z][a-z0-9]*(?:[.-][a-z0-9]+){1,30}$")
CAPABILITY = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,8}$")
RESOURCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,255}$")
DIGEST = re.compile(r"^[a-f0-9]{64}$")
DENIED_CAPABILITY_PREFIXES = (
    "core.sqlite.raw", "host.filesystem", "secrets.master",
    "security.grants", "updates.core.execute", "plugins.install",
)
# These are plugin-v1 default capabilities, not a whitelist allowing
# extension packages to access arbitrary services by naming a capability.
RESERVED_PRIVILEGED = frozenset({
    "runtime.logs.core.read",
    "security.audit.export",
    "mail.credentials.raw",
    "core.sqlite.raw_read",
    "core.sqlite.raw_write",
    "core.sqlite.ddl",
    "host.filesystem.read",
    "host.filesystem.write",
    "host.filesystem.delete",
    "security.grants.self_approve",
    "security.grants.write",
    "updates.core.execute",
    "plugins.install",
})

# Minimal first-party service contract: plugin-owned resources by default.
# Other service handlers are added after core API-specific authorization.
SERVICE_OPERATIONS: dict[str, frozenset[str]] = {
    "plugin.storage": frozenset({"read", "write", "delete"}),
    "plugin.database": frozenset({"read", "write", "migrate"}),
    "knowledge.memories": frozenset({"list_metadata", "read", "create", "edit", "delete"}),
    "knowledge.skills": frozenset({"list_metadata", "read", "create", "edit", "delete"}),
    "files.shared": frozenset({"list_metadata", "read", "create", "edit", "delete"}),
    "mail.identities": frozenset({"count", "aliases", "masked", "full"}),
    "mail.messages": frozenset({"headers", "subject", "body", "attachments", "draft", "send", "delete"}),
    "contacts": frozenset({"list_masked", "list_full", "priority_view", "create", "edit", "delete"}),
    "scheduler.tasks": frozenset({"list", "read_payload", "create", "edit", "cancel", "execute"}),
    "tracking.events": frozenset({"summary", "read", "raw_ip", "export"}),
    "structured.tables": frozenset({"schema", "read", "insert", "update", "delete"}),
    "network.http": frozenset({"request", "upload"}),
    # Strictly typed Core-owned read projection, NOT a generic remote HTTP RPC.
    "provider": frozenset({"read_scalar"}),
    "mcp.tools": frozenset({"register", "invoke_core"}),
    "webgui": frozenset({"sidebar", "render", "notification"}),
}

SCOPES = frozenset({"plugin_only", "selected", "all_authorized"})
VISIBILITY = frozenset({"none", "count", "opaque_alias", "masked", "full"})
DEFAULT_SCOPE = "plugin_only"


class PluginPermissionDenied(PermissionError):
    """Permission refusal. Never include secret arguments or raw resource IDs."""


class InvalidPluginPermission(ValueError):
    """Malformed capabilities, missing identity, invalid scope or digest."""


@dataclass(frozen=True)
class PluginIdentity:
    """Trusted identity from the isolated plugin supervisor, never plugin input."""
    plugin_id: str
    artifact_sha256: str

    def __post_init__(self) -> None:
        if not PLUGIN_ID.fullmatch(self.plugin_id):
            raise InvalidPluginPermission("invalid plugin id")
        if not DIGEST.fullmatch(self.artifact_sha256):
            raise InvalidPluginPermission("invalid plugin artifact digest")


@dataclass(frozen=True)
class PermissionRequest:
    """Request from untrusted plugin: core chooses the identity and handler."""
    service: str
    operation: str
    resource_id: str | None = None

    def __post_init__(self) -> None:
        ops = SERVICE_OPERATIONS.get(self.service)
        if ops is None or self.operation not in ops:
            raise InvalidPluginPermission("unsupported service or operation")
        if self.resource_id is not None and not RESOURCE_ID.fullmatch(self.resource_id):
            raise InvalidPluginPermission("invalid resource id")


@dataclass(frozen=True)
class PermissionDecision:
    plugin_id: str
    service: str
    operation: str
    scope: str
    visibility: str
    resource_id: str | None
    grant_id: int | None


def _validate_grant(service: str, operation: str, scope: str,
                    visibility: str, allowed_resources: tuple[str, ...]) -> None:
    if service not in SERVICE_OPERATIONS or operation not in SERVICE_OPERATIONS[service]:
        raise InvalidPluginPermission("unknown service/operation")
    if service + "." + operation in RESERVED_PRIVILEGED:
        raise InvalidPluginPermission("privileged capability not grantable to plugins")
    if scope not in SCOPES or visibility not in VISIBILITY:
        raise InvalidPluginPermission("invalid scope/visibility")
    if not isinstance(allowed_resources, tuple):
        raise InvalidPluginPermission("resource scope must be a tuple")
    if any(not isinstance(x, str) or not RESOURCE_ID.fullmatch(x) for x in allowed_resources):
        raise InvalidPluginPermission("invalid scoped resource id")
    if scope == "selected" and not allowed_resources:
        raise InvalidPluginPermission("selected scope requires explicit resource ids")
    if scope != "selected" and allowed_resources:
        raise InvalidPluginPermission("resource ids require selected scope")
    # Network requests must be explicitly restricted to destinations. The
    # future HTTP broker must independently validate DNS, IPs, redirects,
    # URL scheme and method before actual network access.
    if service == "network.http" and scope != "selected":
        raise InvalidPluginPermission("network requires selected destination allowlist")
    if service == "provider" and (
        operation != "read_scalar" or scope != "selected" or visibility != "full"
    ):
        raise InvalidPluginPermission(
            "typed provider WIT read requires selected full scalar visibility"
        )
    # Identity visibility is separate from ability to invoke email functions:
    # e.g. masking an address never grants ability to send.
    if service == "mail.identities":
        permitted = {
            "count": {"count"}, "aliases": {"opaque_alias"},
            "masked": {"masked"}, "full": {"full"},
        }[operation]
        if visibility not in permitted:
            raise InvalidPluginPermission("identity visibility mismatch")


class PermissionBroker:
    """Private core-owned SQLite registry + exact-digest runtime authorization.

    IMPORTANT: inject this only into trusted Postmaster host services.
    Plugin code must never possess the SQLite path or PermissionBroker object.
    """

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._lock = threading.RLock()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS plugin_grants (
                  id INTEGER PRIMARY KEY,
                  plugin_id TEXT NOT NULL,
                  artifact_sha256 TEXT NOT NULL,
                  service TEXT NOT NULL,
                  operation TEXT NOT NULL,
                  scope TEXT NOT NULL,
                  visibility TEXT NOT NULL,
                  allowed_resources TEXT NOT NULL,
                  expires_at INTEGER,
                  granted_by TEXT NOT NULL,
                  granted_at INTEGER NOT NULL,
                  revoked_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_plugin_grants_lookup
                  ON plugin_grants(plugin_id, artifact_sha256, service, operation, revoked_at);
                CREATE TABLE IF NOT EXISTS plugin_permission_audit (
                  id INTEGER PRIMARY KEY,
                  grant_id INTEGER,
                  plugin_id TEXT NOT NULL,
                  event TEXT NOT NULL,
                  actor TEXT NOT NULL,
                  created_at INTEGER NOT NULL
                );
                -- v10 scoped security plane. New grants are never inferred from
                -- legacy global plugin ID+digest grants. No automatic migration.
                CREATE TABLE IF NOT EXISTS v10_scoped_plugin_grants (
                  id INTEGER PRIMARY KEY,
                  tenant_id TEXT NOT NULL,
                  installation_id TEXT NOT NULL,
                  plugin_id TEXT NOT NULL,
                  artifact_sha256 TEXT NOT NULL,
                  generation INTEGER NOT NULL CHECK(generation > 0),
                  service TEXT NOT NULL,
                  operation TEXT NOT NULL,
                  scope TEXT NOT NULL,
                  visibility TEXT NOT NULL,
                  allowed_resources TEXT NOT NULL,
                  expires_at INTEGER,
                  granted_by TEXT NOT NULL,
                  granted_at INTEGER NOT NULL,
                  revoked_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_v10_scoped_grants_exact
                  ON v10_scoped_plugin_grants (
                    tenant_id, installation_id, plugin_id,
                    artifact_sha256, generation, service, operation, revoked_at
                  );
                CREATE TABLE IF NOT EXISTS v10_scoped_permission_audit (
                  id INTEGER PRIMARY KEY,
                  grant_id INTEGER NOT NULL,
                  tenant_id TEXT NOT NULL,
                  installation_id TEXT NOT NULL,
                  plugin_id TEXT NOT NULL,
                  artifact_sha256 TEXT NOT NULL,
                  generation INTEGER NOT NULL,
                  event TEXT NOT NULL,
                  actor TEXT NOT NULL,
                  created_at INTEGER NOT NULL
                );
                -- Optional v10 resource-owner consent provenance over the
                -- SAME scoped grant ledger. Runtime authorization must
                -- recheck original owner ACL revision for consent-backed
                -- grants, including final decision-fence revalidation.
                CREATE TABLE IF NOT EXISTS v10_scoped_owner_consent (
                  grant_id INTEGER PRIMARY KEY,
                  tenant_id TEXT NOT NULL,
                  owner_principal_id TEXT NOT NULL,
                  resource_id TEXT NOT NULL,
                  capability TEXT NOT NULL,
                  owner_acl_revision INTEGER NOT NULL CHECK(owner_acl_revision>0),
                  signed_review_digest TEXT NOT NULL,
                  request_id TEXT NOT NULL UNIQUE,
                  created_at INTEGER NOT NULL
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self._path), timeout=5.0, factory=OwnedSQLiteConnection)
        con.row_factory = sqlite3.Row
        return con

    def grant_by_host(
        self, identity: PluginIdentity, request: PermissionRequest, *,
        scope: str, visibility: str = "none",
        allowed_resources: tuple[str, ...] = (),
        authorized_actor: str,
        user_confirmed: bool,
        expires_at: int | None = None,
    ) -> int:
        """HOST ONLY: used after independent user approval tied to exact artifact.

        This function does not implement a UI/chat approval; the caller must
        prove the approver was authenticated and the approval was fresh.
        """
        if not user_confirmed or not authorized_actor or authorized_actor.startswith("plugin:"):
            raise PluginPermissionDenied("host-side user approval required")
        _validate_grant(request.service, request.operation, scope,
                        visibility, allowed_resources)
        if expires_at is not None and (
            not isinstance(expires_at, int) or expires_at <= int(time.time())
        ):
            raise InvalidPluginPermission("expiration must be in the future")
        now = int(time.time())
        with self._lock, self._connect() as db:
            cursor = db.execute(
                """INSERT INTO plugin_grants
                   (plugin_id, artifact_sha256, service, operation, scope,
                    visibility, allowed_resources, expires_at, granted_by, granted_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (identity.plugin_id, identity.artifact_sha256, request.service,
                 request.operation, scope, visibility,
                 json.dumps(sorted(set(allowed_resources))), expires_at,
                 authorized_actor, now),
            )
            ident = int(cursor.lastrowid)
            db.execute(
                """INSERT INTO plugin_permission_audit
                   (grant_id, plugin_id, event, actor, created_at) VALUES (?, ?, ?, ?, ?)""",
                (ident, identity.plugin_id, "granted", authorized_actor, now),
            )
            return ident

    def revoke_by_host(self, grant_id: int, *, authorized_actor: str,
                       user_confirmed: bool) -> None:
        if not user_confirmed or not authorized_actor or authorized_actor.startswith("plugin:"):
            raise PluginPermissionDenied("host-side user approval required")
        now = int(time.time())
        with self._lock, self._connect() as db:
            result = db.execute(
                "UPDATE plugin_grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                (now, grant_id),
            )
            if result.rowcount != 1:
                raise InvalidPluginPermission("grant not found or already revoked")
            row = db.execute(
                "SELECT plugin_id FROM plugin_grants WHERE id=?", (grant_id,),
            ).fetchone()
            db.execute(
                """INSERT INTO plugin_permission_audit
                   (grant_id, plugin_id, event, actor, created_at) VALUES (?, ?, ?, ?, ?)""",
                (grant_id, row["plugin_id"], "revoked", authorized_actor, now),
            )

    def authorize(
        self, identity: PluginIdentity, request: PermissionRequest,
        *, allowed_plugin_resource: bool = False,
    ) -> PermissionDecision:
        """Return a constrained decision or fail closed.

        `allowed_plugin_resource` may be asserted ONLY by trusted host code
        which resolved and checked a plugin-owned resource. Never accept this
        boolean from the plugin's wire payload.
        """
        if request.service in ("plugin.storage", "plugin.database"):
            if not allowed_plugin_resource:
                raise PluginPermissionDenied("plugin resource ownership not verified")
            return PermissionDecision(identity.plugin_id, request.service,
                                      request.operation, "plugin_only", "full",
                                      request.resource_id, None)

        with self._lock, self._connect() as db:
            rows = db.execute(
                """SELECT * FROM plugin_grants
                   WHERE plugin_id=? AND artifact_sha256=? AND service=?
                     AND operation=? AND revoked_at IS NULL
                     AND (expires_at IS NULL OR expires_at>?)
                   ORDER BY id DESC""",
                (identity.plugin_id, identity.artifact_sha256,
                 request.service, request.operation, int(time.time())),
            ).fetchall()
        for row in rows:
            scope = str(row["scope"])
            resources = json.loads(row["allowed_resources"])
            if scope == "selected":
                if request.resource_id is None or request.resource_id not in resources:
                    continue
            elif scope == "plugin_only":
                # Shared resources cannot be declared plugin-owned by the
                # caller. Add explicit host-verified ownership in adapters.
                continue
            elif scope == "all_authorized":
                # The actual service adapter must still verify account,
                # project and user ACLs before exposing data.
                pass
            else:
                continue
            return PermissionDecision(identity.plugin_id, request.service,
                                      request.operation, scope,
                                      str(row["visibility"]),
                                      request.resource_id, int(row["id"]))
        raise PluginPermissionDenied("plugin permission denied or approval required")

    def invoke(
        self, identity: PluginIdentity, request: PermissionRequest,
        handler: Callable[[PermissionDecision], Any],
        *, allowed_plugin_resource: bool = False,
    ) -> Any:
        """Host-registered service adapter applies decision and final ACLs."""
        decision = self.authorize(identity, request,
                                  allowed_plugin_resource=allowed_plugin_resource)
        return handler(decision)


__all__ = [
    "API_VERSION", "PluginIdentity", "PermissionRequest",
    "PermissionBroker", "PluginPermissionDenied", "InvalidPluginPermission",
    "PermissionDecision", "SERVICE_OPERATIONS",
]

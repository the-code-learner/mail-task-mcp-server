"""Durable v10 Core-only session/actor ACL/installation authority ledger.

Development-only SQLite authority extension on the *same* local Broker DB used
by SqliteAtomicGrantFence. These tables are host-owned. A guest cannot grant,
mint a session, enable itself or access the ledger over WIT/IPC/MCP.

TrustedCaller and VerifiedArtifact are host assertions, not authentication
mechanisms. The caller session ID MUST originate from a verified Core login,
never from a plugin argument. The ledger is an illustrative Core policy store,
not a replacement for existing production Postmaster auth.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import secrets
import sqlite3
import time

from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact

_SUBJECT = re.compile(r"[A-Za-z][A-Za-z0-9_.:@-]{0,127}\Z")
_RESOURCE = re.compile(r"[A-Za-z][A-Za-z0-9_.:@-]{1,127}\Z")
_CAP = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,5}\Z")
_SESSION = re.compile(r"[A-Za-z0-9_-]{32,64}\Z")
_MAX_SESSION_SECONDS = 86400


class AuthorityDenied(PermissionError):
    """Core session, installation, or actor resource grant is unavailable."""


@dataclass(frozen=True)
class AuthorityTicket:
    """Host-internal immutable preflight snapshot; NEVER a guest wire token."""
    session_id: str
    session_revision: int
    tenant_id: str
    principal_id: str
    installation_id: str
    plugin_id: str
    artifact_sha256: str
    installation_generation: int
    installation_revision: int
    resource_id: str
    capability: str
    acl_revision: int


def _valid(value: object, pattern: re.Pattern) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _host(actor: str, approved: bool) -> None:
    if (
        not isinstance(actor, str) or not actor or actor.startswith("plugin:")
        or approved is not True
    ):
        raise AuthorityDenied("authenticated Core host approval required")


def _fetch_verified(
    db: sqlite3.Connection, prefix: str, ticket: AuthorityTicket,
) -> None:
    """Pure DB recheck. Must run under caller's existing write-reservation."""
    if prefix not in {"main", "pm_permission"}:
        raise AuthorityDenied("invalid authority ledger alias")
    if (
        not isinstance(ticket, AuthorityTicket)
        or not _valid(ticket.session_id, _SESSION)
        or not _valid(ticket.tenant_id, _SUBJECT)
        or not _valid(ticket.principal_id, _SUBJECT)
        or not _valid(ticket.resource_id, _RESOURCE)
        or not _valid(ticket.capability, _CAP)
        or any(
            type(value) is not int or value < 1
            for value in (ticket.session_revision, ticket.installation_generation,
                          ticket.installation_revision, ticket.acl_revision)
        )
    ):
        raise AuthorityDenied("invalid Core-issued authority ticket")
    session = db.execute(
        f"""SELECT principal_id, tenant_id, revision, expires_at, revoked_at
           FROM {prefix}.v10_core_sessions WHERE session_id=?""",
        (ticket.session_id,),
    ).fetchone()
    if (
        session is None
        or session["principal_id"] != ticket.principal_id
        or session["tenant_id"] != ticket.tenant_id
        or session["revision"] != ticket.session_revision
        or session["revoked_at"] is not None
        or session["expires_at"] <= int(time.time())
    ):
        raise AuthorityDenied("Core session expired or revoked")
    plugin = db.execute(
        f"""SELECT plugin_id, artifact_sha256, generation, revision, enabled
           FROM {prefix}.v10_plugin_installations
           WHERE installation_id=? AND tenant_id=?""",
        (ticket.installation_id, ticket.tenant_id),
    ).fetchone()
    if (
        plugin is None
        or plugin["plugin_id"] != ticket.plugin_id
        or plugin["artifact_sha256"] != ticket.artifact_sha256
        or plugin["generation"] != ticket.installation_generation
        or plugin["revision"] != ticket.installation_revision
        or plugin["enabled"] != 1
    ):
        raise AuthorityDenied("plugin installation disabled or replaced")
    acl = db.execute(
        f"""SELECT allowed, revision FROM {prefix}.v10_actor_resource_acl
           WHERE tenant_id=? AND principal_id=? AND resource_id=? AND capability=?""",
        (ticket.tenant_id, ticket.principal_id,
         ticket.resource_id, ticket.capability),
    ).fetchone()
    if (
        acl is None
        or acl["allowed"] != 1
        or acl["revision"] != ticket.acl_revision
    ):
        raise AuthorityDenied("Core actor ACL revoked or updated")


def verify_authority_under_fence(
    db: sqlite3.Connection,
    ticket: AuthorityTicket,
    *,
    caller: TrustedCaller,
    artifact: VerifiedArtifact,
    resource_id: str,
    capability: str,
) -> None:
    """Called ONLY inside the paired transaction after BEGIN IMMEDIATE.

    Enforces that the ticket refers to the same host-authenticated caller and
    installed artifact used at the actual Core domain mutation boundary.
    """
    if (
        not isinstance(db, sqlite3.Connection)
        or not db.in_transaction
        or not isinstance(caller, TrustedCaller)
        or not isinstance(artifact, VerifiedArtifact)
        or not isinstance(ticket, AuthorityTicket)
        or ticket.principal_id != caller.principal_id
        or ticket.tenant_id != caller.tenant_id
        or ticket.plugin_id != artifact.plugin_id
        or ticket.installation_id != artifact.installation_id
        or ticket.artifact_sha256 != artifact.artifact_sha256
        or ticket.resource_id != resource_id
        or ticket.capability != capability
    ):
        raise AuthorityDenied("Core authority context mismatch")
    _fetch_verified(db, "pm_permission", ticket)



def verify_authority_under_broker_fence(
    db: sqlite3.Connection,
    ticket: AuthorityTicket,
    *,
    caller: TrustedCaller,
    artifact: VerifiedArtifact,
    resource_id: str,
    capability: str,
) -> None:
    """Verify a Core-issued ticket under BEGIN IMMEDIATE of the BROKER DB.

    For a *pure* WIT proposal, the trusted Core may fence revocation just
    before returning data without opening a Core domain DB. Unlike
    verify_authority_under_fence(), the authority tables are in main, not
    the pm_permission attached alias. No remote effect or streaming response
    is made transactional by this check.
    """
    if (
        not isinstance(db, sqlite3.Connection)
        or not db.in_transaction
        or not isinstance(caller, TrustedCaller)
        or not isinstance(artifact, VerifiedArtifact)
        or not isinstance(ticket, AuthorityTicket)
        or ticket.principal_id != caller.principal_id
        or ticket.tenant_id != caller.tenant_id
        or ticket.plugin_id != artifact.plugin_id
        or ticket.installation_id != artifact.installation_id
        or ticket.artifact_sha256 != artifact.artifact_sha256
        or ticket.resource_id != resource_id
        or ticket.capability != capability
    ):
        raise AuthorityDenied("Core authority context mismatch")
    _fetch_verified(db, "main", ticket)



def _revoke_digest_grants(
    db: sqlite3.Connection, plugin_id: str,
    artifact_sha256: str, *, actor: str,
) -> None:
    """Atomically revoke old code grants; prevent re-enable inheriting them."""
    now = int(time.time())
    rows = db.execute(
        """SELECT id FROM plugin_grants WHERE plugin_id=?
           AND artifact_sha256=? AND revoked_at IS NULL""",
        (plugin_id, artifact_sha256),
    ).fetchall()
    for row in rows:
        grant_id = int(row["id"])
        db.execute(
            "UPDATE plugin_grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
            (now, grant_id),
        )
        db.execute(
            """INSERT INTO plugin_permission_audit
               (grant_id, plugin_id, event, actor, created_at)
               VALUES (?, ?, 'revoked', ?, ?)""",
            (grant_id, plugin_id, actor, now),
        )


class CoreAuthorityLedger:
    """Trusted Core-only persistently revocable session + actor + plugin state."""

    def __init__(self, broker: PermissionBroker) -> None:
        if not isinstance(broker, PermissionBroker):
            raise TypeError("trusted Permission Broker required")
        self._broker = broker
        with broker._lock, broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_sessions (
                    session_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS v10_external_access_sessions (
                    token_fingerprint TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL UNIQUE,
                    principal_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    jwt_expires_at INTEGER NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES v10_core_sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS v10_plugin_lifecycle_audit (
                    id INTEGER PRIMARY KEY,
                    installation_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    revision INTEGER NOT NULL,
                    event TEXT NOT NULL,
                    authorized_actor TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS v10_plugin_installations (
                    installation_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    revision INTEGER NOT NULL,
                    enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
                );
                CREATE UNIQUE INDEX IF NOT EXISTS v10_one_plugin_per_tenant
                  ON v10_plugin_installations(tenant_id, plugin_id);
                CREATE TABLE IF NOT EXISTS v10_actor_resource_acl (
                    tenant_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    capability TEXT NOT NULL,
                    allowed INTEGER NOT NULL CHECK (allowed IN (0,1)),
                    revision INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, principal_id, resource_id, capability)
                );
            """)

    def start_session_by_host(
        self, caller: TrustedCaller, *, ttl_seconds: int,
        authenticated_actor: str, verified_login: bool,
    ) -> str:
        """Caller identity is sourced from host authentication, not a plugin."""
        _host(authenticated_actor, verified_login)
        if (
            not isinstance(caller, TrustedCaller)
            or not _valid(caller.tenant_id, _SUBJECT)
            or not _valid(caller.principal_id, _SUBJECT)
            or type(ttl_seconds) is not int
            or not 1 <= ttl_seconds <= _MAX_SESSION_SECONDS
        ):
            raise AuthorityDenied("invalid authenticated Core session")
        session_id = secrets.token_urlsafe(24)
        with self._broker._lock, self._broker._connect() as db:
            db.execute(
                """INSERT INTO v10_core_sessions
                   (session_id, principal_id, tenant_id, revision, expires_at)
                   VALUES (?, ?, ?, 1, ?)""",
                (session_id, caller.principal_id, caller.tenant_id,
                 int(time.time()) + ttl_seconds),
            )
        return session_id

    def bind_access_session_by_host(
        self, caller: TrustedCaller, *,
        token_fingerprint: str, jwt_expires_at: int,
    ) -> str:
        """Bind a *verified* Access JWT to ONE revocable Core session.

        Called exclusively by the opt-in CoreAccessSessionBridge immediately
        after verifying the JWT signature/issuer/audience and host tenant map.
        Stores a SHA256 fingerprint, NEVER the raw JWT. Revoked or expired
        bindings cannot be silently resurrected with the same JWT; Access
        must issue a different signed token for a new session.
        """
        if (
            not isinstance(caller, TrustedCaller)
            or not _valid(caller.principal_id, _SUBJECT)
            or not _valid(caller.tenant_id, _SUBJECT)
            or not isinstance(token_fingerprint, str)
            or re.fullmatch(r"[a-f0-9]{64}", token_fingerprint) is None
            or type(jwt_expires_at) is not int
            or jwt_expires_at <= int(time.time())
        ):
            raise AuthorityDenied("verified Core Access identity required")
        now = int(time.time())
        with self._broker._lock, self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT token_fingerprint, session_id, principal_id,
                          tenant_id, jwt_expires_at
                   FROM v10_external_access_sessions
                   WHERE token_fingerprint=?""",
                (token_fingerprint,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["principal_id"] != caller.principal_id
                    or existing["tenant_id"] != caller.tenant_id
                    or existing["jwt_expires_at"] != jwt_expires_at
                ):
                    raise AuthorityDenied("Access token replay with mismatched Core scope")
                session = db.execute(
                    """SELECT principal_id, tenant_id, revoked_at, expires_at
                       FROM v10_core_sessions WHERE session_id=?""",
                    (existing["session_id"],),
                ).fetchone()
                if (
                    session is None
                    or session["principal_id"] != caller.principal_id
                    or session["tenant_id"] != caller.tenant_id
                    or session["revoked_at"] is not None
                    or session["expires_at"] <= now
                ):
                    raise AuthorityDenied("Access session locally revoked or expired")
                return str(existing["session_id"])
            session_id = secrets.token_urlsafe(24)
            expiry = min(jwt_expires_at, now + _MAX_SESSION_SECONDS)
            db.execute(
                """INSERT INTO v10_core_sessions
                   (session_id, principal_id, tenant_id, revision, expires_at)
                   VALUES (?, ?, ?, 1, ?)""",
                (session_id, caller.principal_id, caller.tenant_id, expiry),
            )
            db.execute(
                """INSERT INTO v10_external_access_sessions
                   (token_fingerprint, session_id, principal_id, tenant_id,
                    jwt_expires_at) VALUES (?, ?, ?, ?, ?)""",
                (token_fingerprint, session_id, caller.principal_id,
                 caller.tenant_id, jwt_expires_at),
            )
            return session_id

    def revoke_session_by_host(
        self, session_id: str, *, authorized_actor: str, user_confirmed: bool,
    ) -> None:
        _host(authorized_actor, user_confirmed)
        if not _valid(session_id, _SESSION):
            raise AuthorityDenied("invalid Core session reference")
        with self._broker._lock, self._broker._connect() as db:
            changed = db.execute(
                """UPDATE v10_core_sessions SET revoked_at=?, revision=revision+1
                   WHERE session_id=? AND revoked_at IS NULL""",
                (int(time.time()), session_id),
            ).rowcount
            if changed != 1:
                raise AuthorityDenied("Core session unavailable")

    def activate_installation_by_host(
        self, artifact: VerifiedArtifact, *,
        tenant_id: str, generation: int,
        authorized_actor: str, user_confirmed: bool,
    ) -> None:
        _host(authorized_actor, user_confirmed)
        if (
            not isinstance(artifact, VerifiedArtifact)
            or not _valid(tenant_id, _SUBJECT)
            or type(generation) is not int or generation < 1
        ):
            raise AuthorityDenied("invalid verified plugin installation")
        with self._broker._lock, self._broker._connect() as db:
            existing = db.execute(
                """SELECT tenant_id, plugin_id, artifact_sha256, generation
                   FROM v10_plugin_installations WHERE installation_id=?""",
                (artifact.installation_id,),
            ).fetchone()
            if existing is not None and (
                existing["tenant_id"] != tenant_id
                or existing["plugin_id"] != artifact.plugin_id
                or generation <= existing["generation"]
            ):
                raise AuthorityDenied("installation ownership or generation mismatch")
            if existing is None:
                db.execute(
                    """INSERT INTO v10_plugin_installations
                       (installation_id, tenant_id, plugin_id, artifact_sha256,
                        generation, revision, enabled) VALUES (?, ?, ?, ?, ?, 1, 1)""",
                    (artifact.installation_id, tenant_id, artifact.plugin_id,
                     artifact.artifact_sha256, generation),
                )
            else:
                # Any activation of an existing installation must not revive
                # grants approved for an earlier lifecycle generation.
                _revoke_digest_grants(
                    db, existing["plugin_id"], existing["artifact_sha256"],
                    actor=authorized_actor,
                )
                from .plugin_scoped_permissions_v10 import revoke_installation_scoped_grants
                revoke_installation_scoped_grants(
                    db, tenant_id=tenant_id,
                    installation_id=artifact.installation_id,
                    plugin_id=existing["plugin_id"],
                    artifact_sha256=existing["artifact_sha256"],
                    actor=authorized_actor,
                )
                db.execute(
                    """UPDATE v10_plugin_installations
                       SET artifact_sha256=?, generation=?, revision=revision+1, enabled=1
                       WHERE installation_id=?""",
                    (artifact.artifact_sha256, generation, artifact.installation_id),
                )
            lifecycle = db.execute(
                """SELECT revision FROM v10_plugin_installations WHERE installation_id=?""",
                (artifact.installation_id,),
            ).fetchone()
            db.execute(
                """INSERT INTO v10_plugin_lifecycle_audit
                   (installation_id, tenant_id, plugin_id, artifact_sha256,
                    generation, revision, event, authorized_actor, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (artifact.installation_id, tenant_id, artifact.plugin_id,
                 artifact.artifact_sha256, generation, int(lifecycle["revision"]),
                 "activate", authorized_actor, int(time.time())),
            )

    def disable_installation_by_host(
        self, artifact: VerifiedArtifact, *, tenant_id: str,
        authorized_actor: str, user_confirmed: bool,
        event: str = "disable",
        expected_generation: int | None = None,
    ) -> None:
        _host(authorized_actor, user_confirmed)
        if event not in {"disable", "remove"}:
            raise AuthorityDenied("unsupported lifecycle action")
        if not isinstance(artifact, VerifiedArtifact) or not _valid(tenant_id, _SUBJECT):
            raise AuthorityDenied("invalid installation identity")
        if expected_generation is not None and (type(expected_generation) is not int or expected_generation < 1):
            raise AuthorityDenied("invalid exact expected installation generation")
        with self._broker._lock, self._broker._connect() as db:
            changed = db.execute(
                """UPDATE v10_plugin_installations
                   SET enabled=0, revision=revision+1
                   WHERE installation_id=? AND tenant_id=? AND plugin_id=?
                     AND artifact_sha256=? AND enabled=1
                     AND (? IS NULL OR generation=?)""",
                (artifact.installation_id, tenant_id, artifact.plugin_id,
                 artifact.artifact_sha256, expected_generation, expected_generation),
            ).rowcount
            if changed != 1:
                raise AuthorityDenied("exact plugin installation unavailable")
            # Keep grant revoke in the SAME SQLite commit as disable/remove.
            _revoke_digest_grants(
                db, artifact.plugin_id, artifact.artifact_sha256,
                actor=authorized_actor,
            )
            from .plugin_scoped_permissions_v10 import revoke_installation_scoped_grants
            revoke_installation_scoped_grants(
                db, tenant_id=tenant_id,
                installation_id=artifact.installation_id,
                plugin_id=artifact.plugin_id,
                artifact_sha256=artifact.artifact_sha256,
                actor=authorized_actor,
            )
            installed = db.execute(
                """SELECT generation, revision FROM v10_plugin_installations
                   WHERE installation_id=? AND tenant_id=?""",
                (artifact.installation_id, tenant_id),
            ).fetchone()
            db.execute(
                """INSERT INTO v10_plugin_lifecycle_audit
                   (installation_id, tenant_id, plugin_id, artifact_sha256,
                    generation, revision, event, authorized_actor, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (artifact.installation_id, tenant_id, artifact.plugin_id,
                 artifact.artifact_sha256, int(installed["generation"]),
                 int(installed["revision"]), event, authorized_actor,
                 int(time.time())),
            )

    def is_active_installation(
        self, artifact: VerifiedArtifact, *, tenant_id: str,
        generation: int | None = None,
    ) -> bool:
        """Trusted host query; grants and actor ACL are still separate."""
        if not isinstance(artifact, VerifiedArtifact) or not _valid(tenant_id, _SUBJECT):
            return False
        if generation is not None and (type(generation) is not int or generation < 1):
            return False
        with self._broker._lock, self._broker._connect() as db:
            row = db.execute(
                """SELECT generation, enabled FROM v10_plugin_installations
                   WHERE installation_id=? AND tenant_id=? AND plugin_id=?
                     AND artifact_sha256=?""",
                (artifact.installation_id, tenant_id,
                 artifact.plugin_id, artifact.artifact_sha256),
            ).fetchone()
        return (
            row is not None and row["enabled"] == 1
            and (generation is None or row["generation"] == generation)
        )

    def set_actor_access_by_host(
        self, caller: TrustedCaller, *,
        resource_id: str, capability: str, allowed: bool,
        authorized_actor: str, user_confirmed: bool,
    ) -> None:
        _host(authorized_actor, user_confirmed)
        if (
            not isinstance(caller, TrustedCaller)
            or not _valid(caller.tenant_id, _SUBJECT)
            or not _valid(caller.principal_id, _SUBJECT)
            or not _valid(resource_id, _RESOURCE)
            or not _valid(capability, _CAP)
            or type(allowed) is not bool
        ):
            raise AuthorityDenied("invalid host actor/resource access change")
        with self._broker._lock, self._broker._connect() as db:
            db.execute(
                """INSERT INTO v10_actor_resource_acl
                   (tenant_id, principal_id, resource_id, capability, allowed, revision)
                   VALUES (?, ?, ?, ?, ?, 1)
                   ON CONFLICT(tenant_id, principal_id, resource_id, capability)
                   DO UPDATE SET allowed=excluded.allowed, revision=revision+1""",
                (caller.tenant_id, caller.principal_id,
                 resource_id, capability, int(allowed)),
            )

    def issue_ticket(
        self, caller: TrustedCaller, artifact: VerifiedArtifact, *,
        host_session_id: str, resource_id: str, capability: str,
    ) -> AuthorityTicket:
        """Trusted Core host only; the session ID is never a guest argument."""
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(artifact, VerifiedArtifact)
            or not _valid(host_session_id, _SESSION)
            or not _valid(resource_id, _RESOURCE)
            or not _valid(capability, _CAP)
        ):
            raise AuthorityDenied("invalid trusted Core authorization context")
        with self._broker._lock, self._broker._connect() as db:
            session = db.execute(
                """SELECT revision FROM v10_core_sessions
                   WHERE session_id=? AND tenant_id=? AND principal_id=?
                     AND revoked_at IS NULL AND expires_at>?""",
                (host_session_id, caller.tenant_id, caller.principal_id,
                 int(time.time())),
            ).fetchone()
            plugin = db.execute(
                """SELECT generation, revision FROM v10_plugin_installations
                   WHERE installation_id=? AND tenant_id=? AND plugin_id=?
                     AND artifact_sha256=? AND enabled=1""",
                (artifact.installation_id, caller.tenant_id,
                 artifact.plugin_id, artifact.artifact_sha256),
            ).fetchone()
            acl = db.execute(
                """SELECT revision FROM v10_actor_resource_acl
                   WHERE tenant_id=? AND principal_id=? AND resource_id=?
                     AND capability=? AND allowed=1""",
                (caller.tenant_id, caller.principal_id, resource_id, capability),
            ).fetchone()
            if session is None or plugin is None or acl is None:
                raise AuthorityDenied("Core session, plugin or actor ACL unavailable")
            ticket = AuthorityTicket(
                host_session_id, int(session["revision"]),
                caller.tenant_id, caller.principal_id,
                artifact.installation_id, artifact.plugin_id, artifact.artifact_sha256,
                int(plugin["generation"]), int(plugin["revision"]),
                resource_id, capability, int(acl["revision"]),
            )
            # Fail closed on any state change while taking the snapshot.
            _fetch_verified(db, "main", ticket)
            return ticket


__all__ = [
    "CoreAuthorityLedger", "AuthorityTicket", "AuthorityDenied",
    "verify_authority_under_fence",
]

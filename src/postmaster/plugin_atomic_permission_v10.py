"""SQLite transactional grant fence for v10 trusted Core mutations.

Used ONLY by Core service adapters on dedicated local SQLite rollback-journal
files, never guest code, WIT, MCP arguments or a plugin-visible API.

A transaction locks both the domain DB and the separate Permission Broker DB
before revalidating artifact-bound grants and optional Core actor/session/install revisions. A host revocation that
commits first is denied; one that races after BEGIN IMMEDIATE waits until the
domain write/outbox commit (or rolls back). This gives a defined SQLite commit
ordering for grant, session, actor ACL and plugin-installation rows hosted in
that ledger. It is not a distributed lock or HTTP/database fencing protocol.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Iterator, Sequence

from .plugin_permissions_v10 import (
    PermissionBroker, PermissionDecision, PluginIdentity, PluginPermissionDenied,
)


class AtomicFenceUnavailable(RuntimeError):
    """Refuse a configuration without safe SQLite cross-file locking."""


def _db_file(db: sqlite3.Connection, name: str) -> Path:
    rows = db.execute("PRAGMA database_list").fetchall()
    for row in rows:
        if row[1] == name:
            path = str(row[2])
            if not path:
                raise AtomicFenceUnavailable("in-memory database is not supported")
            return Path(path).resolve(strict=True)
    raise AtomicFenceUnavailable("expected attached SQLite database missing")


class LockedGrantView:
    """Trusted Core-only view, valid within the paired transaction."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def verify_scoped(
        self, installation: object, decisions: object,
    ) -> None:
        """Check exact host-scoped grant ID and installation under SQL lock.

        Legacy unscoped v1 grants are not consulted, even if they have the
        same plugin ID, digest, service and resource. Every decision is tied
        to tenant, install ID, artifact SHA and generation. No guest can mint
        or broaden these rows.
        """
        from .plugin_scoped_permissions_v10 import (
            ScopedInstallation, ScopedPermissionDecision, _active,
        )
        if (
            not isinstance(installation, ScopedInstallation)
            or not isinstance(decisions, tuple)
            or not decisions or not self._db.in_transaction
        ):
            raise PluginPermissionDenied("host-scoped locked grants required")
        if not _active(self._db, installation):
            raise PluginPermissionDenied("scoped installation disabled or replaced")
        for decision in decisions:
            if (
                not isinstance(decision, ScopedPermissionDecision)
                or decision.installation != installation
                or type(decision.grant_id) is not int
                or decision.grant_id <= 0
                or decision.service in {"plugin.database", "plugin.storage"}
            ):
                raise PluginPermissionDenied("invalid host scoped grant decision")
            row = self._db.execute(
                """SELECT tenant_id, installation_id, plugin_id,
                          artifact_sha256, generation, service, operation,
                          scope, visibility, allowed_resources, expires_at,
                          revoked_at
                   FROM pm_permission.v10_scoped_plugin_grants WHERE id=?""",
                (decision.grant_id,),
            ).fetchone()
            if (
                row is None
                or row["tenant_id"] != installation.tenant_id
                or row["installation_id"] != installation.installation_id
                or row["plugin_id"] != installation.plugin_id
                or row["artifact_sha256"] != installation.artifact_sha256
                or row["generation"] != installation.generation
                or row["service"] != decision.service
                or row["operation"] != decision.operation
                or row["scope"] != decision.scope
                or row["visibility"] != decision.visibility
                or row["revoked_at"] is not None
                or (row["expires_at"] is not None
                    and row["expires_at"] <= int(time.time()))
            ):
                raise PluginPermissionDenied("scoped grant revoked or stale")
            try:
                resources = json.loads(row["allowed_resources"])
            except (TypeError, ValueError) as exc:
                raise PluginPermissionDenied("invalid scoped grant resources") from exc
            if row["scope"] == "selected":
                if (
                    not isinstance(resources, list)
                    or decision.resource_id is None
                    or decision.resource_id not in resources
                ):
                    raise PluginPermissionDenied("scoped grant resource denied")
            elif row["scope"] == "all_authorized":
                if resources != []:
                    raise PluginPermissionDenied("invalid broad scoped grant")
            else:
                raise PluginPermissionDenied("unsupported scoped grant category")

    def verify_authority(
        self, ticket: object, *, caller: object, artifact: object,
        resource_id: str, capability: str,
    ) -> None:
        """Verify session + actor ACL + plugin installation inside the lock.

        No Python host policy or network callback is invoked while SQLite
        write-reserves the permission ledger. All authority sources must be
        persisted in that ledger to be atomically fenced.
        """
        from .plugin_authority_ledger_v10 import (
            AuthorityTicket, verify_authority_under_fence,
        )
        from .plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact
        if (
            not isinstance(ticket, AuthorityTicket)
            or not isinstance(caller, TrustedCaller)
            or not isinstance(artifact, VerifiedArtifact)
            or not self._db.in_transaction
        ):
            raise AtomicFenceUnavailable("trusted locked Core authority required")
        verify_authority_under_fence(
            self._db, ticket, caller=caller, artifact=artifact,
            resource_id=resource_id, capability=capability,
        )

    def verify(
        self, identity: PluginIdentity, decisions: Sequence[PermissionDecision],
    ) -> None:
        if not isinstance(identity, PluginIdentity):
            raise PluginPermissionDenied("host plugin identity required")
        if not isinstance(decisions, tuple) or not decisions:
            raise PluginPermissionDenied("host grant decisions required")
        if not self._db.in_transaction:
            raise AtomicFenceUnavailable("grant ledger must be locked by transaction")
        for decision in decisions:
            if (
                not isinstance(decision, PermissionDecision)
                or type(decision.grant_id) is not int
                or decision.grant_id <= 0
                or decision.plugin_id != identity.plugin_id
                or decision.service in {"plugin.database", "plugin.storage"}
            ):
                raise PluginPermissionDenied("invalid fenced grant")
            row = self._db.execute(
                """SELECT plugin_id, artifact_sha256, service, operation, scope,
                          visibility, allowed_resources, expires_at, revoked_at
                   FROM pm_permission.plugin_grants WHERE id=?""",
                (decision.grant_id,),
            ).fetchone()
            if (
                row is None
                or row["plugin_id"] != identity.plugin_id
                or row["artifact_sha256"] != identity.artifact_sha256
                or row["service"] != decision.service
                or row["operation"] != decision.operation
                or row["scope"] != decision.scope
                or row["visibility"] != decision.visibility
                or row["revoked_at"] is not None
                or (row["expires_at"] is not None and row["expires_at"] <= int(time.time()))
            ):
                raise PluginPermissionDenied("grant revoked, expired or changed")
            try:
                resources = json.loads(row["allowed_resources"])
            except (TypeError, ValueError) as exc:
                raise PluginPermissionDenied("invalid grant resources") from exc
            if row["scope"] == "selected":
                if (
                    not isinstance(resources, list)
                    or decision.resource_id is None
                    or decision.resource_id not in resources
                ):
                    raise PluginPermissionDenied("resource not covered by grant")
            elif row["scope"] == "all_authorized":
                if resources != []:
                    raise PluginPermissionDenied("invalid broad grant scope")
            else:
                raise PluginPermissionDenied("unsupported fenced grant scope")


class SqliteAtomicGrantFence:
    """Core-only gate for a local domain DB plus the broker grant ledger.

    Rollback-journal databases on one filesystem are required. The Core write
    and its outbox share the same transaction. The Broker grant is re-read
    on the SAME SQLite connection, while its DB is write-reserved.
    """

    def __init__(self, broker: PermissionBroker) -> None:
        if not isinstance(broker, PermissionBroker):
            raise TypeError("trusted Permission Broker required")
        self._broker = broker

    @contextmanager
    def transaction(self, domain_db: sqlite3.Connection) -> Iterator[LockedGrantView]:
        if not isinstance(domain_db, sqlite3.Connection) or domain_db.in_transaction:
            raise AtomicFenceUnavailable("fresh SQLite connection required")
        broker_path = self._broker._path.resolve(strict=True)
        domain_path = _db_file(domain_db, "main")
        if domain_path == broker_path:
            raise AtomicFenceUnavailable("domain and permission DB must be separate")
        if not domain_path.is_file() or not broker_path.is_file():
            raise AtomicFenceUnavailable("missing broker or domain DB")
        if os.stat(domain_path).st_dev != os.stat(broker_path).st_dev:
            raise AtomicFenceUnavailable("cross-filesystem atomic commits unsupported")
        # No untrusted identifiers are interpolated in SQL; the alias is fixed.
        domain_db.execute("ATTACH DATABASE ? AS pm_permission", (str(broker_path),))
        try:
            for alias in ("main", "pm_permission"):
                mode = str(domain_db.execute(f"PRAGMA {alias}.journal_mode").fetchone()[0]).lower()
                if mode not in {"delete", "truncate", "persist"}:
                    raise AtomicFenceUnavailable("rollback journal required; WAL/OFF/MEMORY refused")
                sync = int(domain_db.execute(f"PRAGMA {alias}.synchronous").fetchone()[0])
                if sync < 2:
                    raise AtomicFenceUnavailable("SQLite FULL synchronous required")
            # Write-reserve ALL attached databases. Competing grant revokes
            # cannot commit until this transaction completes.
            domain_db.execute("BEGIN IMMEDIATE")
            try:
                # The optional external monotonic whole-broker snapshot fence
                # is checked UNDER the same attached SQLite write reservation
                # as the original Core service permission grants. A restored
                # old grant/owner/session snapshot cannot authorize domain
                # writes without the independent witness agreeing.
                witness_check=getattr(
                    self._broker,"assert_snapshot_under_domain_fence_by_host",None,
                )
                if witness_check is not None:
                    witness_check(domain_db)
                yield LockedGrantView(domain_db)
                domain_db.commit()
            except BaseException:
                domain_db.rollback()
                raise
        finally:
            # Always detach; never let attached security ledger escape to plugin.
            if domain_db.in_transaction:
                domain_db.rollback()
            domain_db.execute("DETACH DATABASE pm_permission")


__all__ = ["SqliteAtomicGrantFence", "AtomicFenceUnavailable", "LockedGrantView"]

"""Host-owned CRM WIT vertical slice: proposal is not an authorization.

Synthetic SQLite domain service ONLY. The real WIT component sees a bounded
engagement integer; no contact identifiers, messages, credentials, or DB.
The Core rechecks actor+plugin grants and validates domain invariants before
committing a contact priority update and an outbox entry atomically.

Not activated by the v9 MCP runtime. A strict opt-in can now fence grants,
sessions, actor ACLs and plugin installation revisions persisted in the broker
ledger. It cannot cover external APIs or authority changed outside the ledger.
"""
from __future__ import annotations

import re
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import threading
from pathlib import Path
from typing import Any, Callable

from .plugin_runner_ipc_v10 import RunnerProbeClient
from .plugin_atomic_permission_v10 import SqliteAtomicGrantFence
from .plugin_authority_ledger_v10 import (
    AuthorityDenied, AuthorityTicket, CoreAuthorityLedger,
)
from .plugin_permissions_v10 import PermissionBroker, PermissionDecision, PluginIdentity, PluginPermissionDenied
from .plugin_scoped_permissions_v10 import ScopedInstallation, ScopedPermissionDecision
from .plugin_tool_catalog_v10 import CatalogDenied, ToolEntry, TrustedCaller, VerifiedArtifact

CONTACT_RE = re.compile(r"[a-z][a-z0-9_]{2,63}\Z")
_VALID_PRIORITIES = frozenset({0, 1, 2, 3})
_EXPECTED_PLUGIN = "com.postmaster.crm"
_EXPECTED_EXPORT = "propose_priority"


class ProposalRejected(ValueError):
    """The guest proposal or Core entity revision is unacceptable."""


class ContactStore:
    """Example Core-owned service with authoritative tenant + revision checks."""

    def __init__(
        self, path: Path, *, broker: PermissionBroker,
        authority_required: bool = True,
        scoped_required: bool | None = None,
    ) -> None:
        if type(authority_required) is not bool:
            raise TypeError("authority_required must be a boolean")
        if scoped_required is None:
            scoped_required = authority_required
        if type(scoped_required) is not bool or (authority_required and not scoped_required):
            raise TypeError("protected Core effects require tenant/install scoped grants")
        self._authority_required = authority_required
        self._scoped_required = scoped_required
        self._path = Path(path)
        self._fence = SqliteAtomicGrantFence(broker)
        self._lock = threading.RLock()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS crm_fixture_contacts (
                    contact_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    engagement_level INTEGER NOT NULL,
                    priority INTEGER NOT NULL,
                    revision INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS crm_fixture_outbox (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    contact_id TEXT NOT NULL,
                    prior_priority INTEGER NOT NULL,
                    proposed_priority INTEGER NOT NULL,
                    contact_revision INTEGER NOT NULL,
                    event_type TEXT NOT NULL
                );
            """)

    def _db(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self._path), timeout=5.0, factory=OwnedSQLiteConnection)
        con.row_factory = sqlite3.Row
        return con

    def seed_by_host(
        self, *, contact_id: str, tenant_id: str,
        engagement_level: int, priority: int = 0,
    ) -> None:
        """Trusted test bootstrap ONLY: never publish as guest/RPC tool."""
        if not isinstance(contact_id, str) or not CONTACT_RE.fullmatch(contact_id):
            raise ValueError("invalid contact")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("invalid tenant")
        if type(engagement_level) is not int or not 0 <= engagement_level <= 5:
            raise ValueError("invalid engagement")
        if type(priority) is not int or priority not in _VALID_PRIORITIES:
            raise ValueError("invalid initial priority")
        with self._lock, self._db() as db:
            db.execute(
                "INSERT INTO crm_fixture_contacts VALUES (?, ?, ?, ?, 1)",
                (contact_id, tenant_id, engagement_level, priority),
            )

    def read_for(self, caller: TrustedCaller, contact_id: str) -> dict[str, int]:
        if not isinstance(caller, TrustedCaller) or not isinstance(contact_id, str):
            raise CatalogDenied("contact unavailable")
        if not CONTACT_RE.fullmatch(contact_id):
            raise CatalogDenied("contact unavailable")
        with self._db() as db:
            row = db.execute(
                """SELECT engagement_level, priority, revision
                   FROM crm_fixture_contacts
                   WHERE tenant_id=? AND contact_id=?""",
                (caller.tenant_id, contact_id),
            ).fetchone()
        if row is None:
            raise CatalogDenied("contact unavailable")
        return {
            "engagement_level": int(row["engagement_level"]),
            "priority": int(row["priority"]),
            "revision": int(row["revision"]),
        }

    def commit_proposal(
        self,
        *,
        caller: TrustedCaller,
        contact_id: str,
        expected_revision: int,
        candidate: int,
        artifact: VerifiedArtifact,
        pre_effect: Callable[[], tuple[PermissionDecision | ScopedPermissionDecision, ...]],
        authority_ticket: AuthorityTicket | None = None,
    ) -> dict[str, int | str]:
        """Host-only mutation, fenced against concurrent broker grant revokes.

        Preflight runs BEFORE the SQLite fence to avoid the broker's Python
        write-lock -> SQLite lock inversion. Then BEGIN IMMEDIATE reserves both
        the Core domain and attached grant ledger, and verifies the exact
        decision/digest under that reservation. No RPC/await occurs inside.
        """
        if type(candidate) is not int or candidate not in _VALID_PRIORITIES:
            raise ProposalRejected("untrusted guest priority must be rejected")
        if type(expected_revision) is not int or not 1 <= expected_revision <= 2_000_000_000:
            raise ProposalRejected("invalid expected contact revision")
        if not isinstance(caller, TrustedCaller) or not isinstance(contact_id, str) or not CONTACT_RE.fullmatch(contact_id):
            raise CatalogDenied("contact unavailable")
        if not isinstance(artifact, VerifiedArtifact):
            raise CatalogDenied("verified installed plugin required")
        # Host policy checks actual caller, resource ACL and catalog incarnation.
        # This is deliberately BEFORE SQLite write-reservation: broker grant
        # operations hold a Python lock while waiting for a SQLite write lock.
        try:
            decisions = pre_effect()
        except PluginPermissionDenied as exc:
            # Lifecycle disable/remove/replace atomically revokes grants.
            # Do not expose internal PermissionBroker exceptions to Core users.
            raise CatalogDenied("Core plugin grant revoked before mutation") from exc
        if (
            not isinstance(decisions, tuple) or len(decisions) != 1
            or not isinstance(decisions[0], (
                ScopedPermissionDecision if self._scoped_required else PermissionDecision,
            ))
            or decisions[0].service != "contacts"
            or decisions[0].operation != "edit"
            or decisions[0].resource_id != contact_id
        ):
            raise CatalogDenied("unexpected permission scope")
        if self._authority_required and not isinstance(authority_ticket, AuthorityTicket):
            raise CatalogDenied("persisted Core authority required")
        if authority_ticket is not None and not isinstance(authority_ticket, AuthorityTicket):
            raise CatalogDenied("invalid Core authority ticket")
        identity = PluginIdentity(artifact.plugin_id, artifact.artifact_sha256)
        with self._lock, self._db() as db:
            with self._fence.transaction(db) as locked:
                row = db.execute(
                    """SELECT priority, revision FROM crm_fixture_contacts
                       WHERE contact_id=? AND tenant_id=?""",
                    (contact_id, caller.tenant_id),
                ).fetchone()
                if row is None:
                    raise CatalogDenied("contact unavailable")
                if int(row["revision"]) != expected_revision:
                    raise ProposalRejected("stale contact revision")
                # Linearization: revocation either committed BEFORE this lock
                # (deny) or will commit AFTER our domain+outbox commit.
                try:
                    if self._scoped_required:
                        if authority_ticket is None:
                            raise CatalogDenied("scoped installation generation required")
                        installation = ScopedInstallation.from_host(
                            caller.tenant_id, artifact,
                            authority_ticket.installation_generation,
                        )
                        locked.verify_scoped(installation, decisions)
                    else:
                        locked.verify(identity, decisions)
                    if authority_ticket is not None:
                        locked.verify_authority(
                            authority_ticket, caller=caller, artifact=artifact,
                            resource_id=contact_id, capability="contacts.edit",
                        )
                except (PluginPermissionDenied, AuthorityDenied) as exc:
                    raise CatalogDenied("Core authority revoked during mutation") from exc
                updated = db.execute(
                    """UPDATE crm_fixture_contacts SET priority=?, revision=revision+1
                       WHERE tenant_id=? AND contact_id=? AND revision=?""",
                    (candidate, caller.tenant_id, contact_id, expected_revision),
                )
                if updated.rowcount != 1:
                    raise ProposalRejected("contact revision conflict")
                db.execute(
                    """INSERT INTO crm_fixture_outbox
                       (tenant_id, contact_id, prior_priority, proposed_priority,
                        contact_revision, event_type) VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        caller.tenant_id, contact_id, int(row["priority"]),
                        candidate, expected_revision + 1, "crm.priority.updated.v1",
                    ),
                )
                return {
                    "contact_id": contact_id,
                    "priority": candidate,
                    "revision": expected_revision + 1,
                }

    def outbox_for(self, caller: TrustedCaller) -> list[dict[str, Any]]:
        """Host-only test inspection, not an MCP/plugin public read API."""
        with self._db() as db:
            rows = db.execute(
                """SELECT contact_id, prior_priority, proposed_priority,
                          contact_revision, event_type
                   FROM crm_fixture_outbox WHERE tenant_id=? ORDER BY id""",
                (caller.tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]


class CrmWitProposalDispatcher:
    """A trusted Core dispatcher for exactly one typed CRM WIT export."""

    def __init__(
        self, *,
        runner: RunnerProbeClient,
        runner_generation: int,
        contacts: ContactStore,
        authority: CoreAuthorityLedger | None = None,
        host_session_for: Callable[[TrustedCaller], str] | None = None,
    ) -> None:
        if not isinstance(runner, RunnerProbeClient) or not isinstance(contacts, ContactStore):
            raise TypeError("trusted Runner client and Core contact store required")
        if type(runner_generation) is not int or runner_generation <= 0:
            raise ValueError("invalid installed Runner generation")
        if contacts._authority_required and (
            not isinstance(authority, CoreAuthorityLedger)
            or not callable(host_session_for)
        ):
            raise TypeError("protected Core contact writes require host session authority")
        if authority is not None and (
            not isinstance(authority, CoreAuthorityLedger)
            or not callable(host_session_for)
        ):
            raise TypeError("invalid Core authority session provider")
        self.runner = runner
        self.runner_generation = runner_generation
        self.contacts = contacts
        self.authority = authority
        self._session = host_session_for

    async def __call__(
        self,
        caller: TrustedCaller,
        entry: ToolEntry,
        args: dict[str, Any],
        pre_effect: Callable[[], Any],
    ) -> dict[str, int | str]:
        if (
            entry.identity.plugin_id != _EXPECTED_PLUGIN
            or entry.export_name != _EXPECTED_EXPORT
            or entry.risk != "write"
            or entry.required_capabilities != ("contacts.edit",)
        ):
            raise CatalogDenied("unrecognized CRM service export")
        contact = args.get("target")
        expected = args.get("expected_revision")
        if not isinstance(contact, str) or not CONTACT_RE.fullmatch(contact):
            raise CatalogDenied("contact unavailable")
        if type(expected) is not int:
            raise ProposalRejected("expected revision required")
        # BrokeredToolHost grants and actor ACL checked BEFORE this callback.
        # The guest receives ONLY the numeric engagement, not the contact.
        data = self.contacts.read_for(caller, contact)
        if data["revision"] != expected:
            raise ProposalRejected("stale contact revision")
        # Persisted authority snapshot must be issued BEFORE guest execution.
        # The trusted session provider is host-injected, never a guest field.
        authority_ticket = None
        if self.authority is not None:
            try:
                authority_ticket = self.authority.issue_ticket(
                    caller, entry.identity,
                    host_session_id=self._session(caller),
                    resource_id=contact, capability="contacts.edit",
                )
            except AuthorityDenied as exc:
                raise CatalogDenied("Core session, actor or plugin authorization denied") from exc
            if authority_ticket.installation_generation != self.runner_generation:
                raise CatalogDenied("Runner and installation generation mismatch")
        # No untrusted host callback is ever linked to the guest.
        import asyncio
        proposed = await asyncio.to_thread(
            self.runner.propose_priority,
            entry.identity,
            runner_generation=self.runner_generation,
            engagement_level=data["engagement_level"],
        )
        return self.contacts.commit_proposal(
            caller=caller, contact_id=contact, expected_revision=expected,
            candidate=proposed, artifact=entry.identity, pre_effect=pre_effect,
            authority_ticket=authority_ticket,
        )


__all__ = ["ContactStore", "CrmWitProposalDispatcher", "ProposalRejected"]

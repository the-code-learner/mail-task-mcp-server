"""Postmaster v10 Core-owned contact read service -> pure WIT extension adapter.

This is a REAL cross-process read from the isolated synthetic Core contact
SQLite domain service, NOT a direct guest database access or a connection to
production Postmaster data. No new Rust host imports: Core performs a
fully brokered read and passes ONLY one deliberately approved u32 scalar into
the existing real import-free Wasmtime extension WIT fixture.

Every read validates an authenticated Core session, actor/resource ACL,
exact tenant+installation+digest+generation scoped grant and Core subject
under one paired-domain SQLite BEGIN IMMEDIATE reservation. A revoked grant
may NOT be reused by an in-flight WIT reply. Tenant and contact revision
are rechecked before a proposal is returned to trusted Core code.

The guest never receives a Core handle, tenant, contact ID, session, API
credential, SQLite path, grant ID or unrestricted contact object.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .plugin_atomic_permission_v10 import (
    SqliteAtomicGrantFence, AtomicFenceUnavailable,
)
from .plugin_authority_ledger_v10 import (
    CoreAuthorityLedger, AuthorityTicket, AuthorityDenied,
)
from .plugin_crm_wit_adapter_v10 import CONTACT_RE, ContactStore
from .plugin_extension_surfaces_v10 import (
    ActiveContribution, SurfaceDenied,
)
from .plugin_permissions_v10 import (
    PermissionRequest, PluginPermissionDenied,
)
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation, ScopedPermissionDecision,
)
from .plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact
from .plugin_wit_extension_dispatch_v10 import CoreWitExtensionDispatcher


_READ_CAPABILITY = "contacts.list_full"
_READ_REQUEST = "list_full"
_SERVICE_SURFACE = "contacts.service.lookup"
_EXTENSION_PLUGIN = "com.postmaster.extensions"


@dataclass(frozen=True, repr=False)
class _AuthorizedContactSnapshot:
    """Trusted Core-only auth evidence; NEVER serialize to guest/MCP/UI."""

    caller: TrustedCaller
    artifact: VerifiedArtifact
    contact_id: str
    revision: int
    engagement_level: int
    ticket: AuthorityTicket = field(repr=False)
    decision: ScopedPermissionDecision = field(repr=False)


@dataclass(frozen=True)
class CoreContactServiceProposal:
    """Host-visible bounded, revision-aware WIT proposal, not a Core write."""

    tenant_id: str
    contact_id: str
    contact_revision: int
    proposed_scalar: int


class CoreContactReadGateway:
    """Fixed Core-owned read endpoint; read capability never granted by WIT.

    Intentionally tied to the synthetic ContactStore service for this
    development vertical slice. A real Core service would need its own
    independently attested database/schema and producer/consumer contracts.
    """

    def __init__(
        self, *, contacts: ContactStore,
        authority: CoreAuthorityLedger,
        scoped: ScopedPermissionBroker,
        runner_generation: int,
        host_session_for: Callable[[TrustedCaller], str],
        actor_may_read: Callable[[TrustedCaller, str], bool],
        expected_plugin_id: str = "com.postmaster.extensions",
    ) -> None:
        if (
            not isinstance(contacts, ContactStore)
            or not contacts._authority_required
            or not contacts._scoped_required
            or not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(scoped, ScopedPermissionBroker)
            or contacts._fence._broker is not scoped._broker
            or authority._broker is not scoped._broker
            or type(runner_generation) is not int or runner_generation < 1
            or not callable(host_session_for)
            or not callable(actor_may_read)
            or expected_plugin_id not in {
                "com.postmaster.extensions", "com.postmaster.brokered-contact",
            }
        ):
            raise TypeError("paired Core contact service, ACL and scoped grant broker required")
        self._contacts = contacts
        self._authority = authority
        self._scoped = scoped
        self._generation = runner_generation
        self._session_for = host_session_for
        self._actor_read = actor_may_read
        self._expected_plugin_id = expected_plugin_id
        self._fence = SqliteAtomicGrantFence(scoped._broker)

    def _validate(
        self, caller: TrustedCaller, artifact: VerifiedArtifact, contact_id: str,
    ) -> None:
        if (
            not isinstance(caller, TrustedCaller)
            or not isinstance(artifact, VerifiedArtifact)
            or artifact.plugin_id != self._expected_plugin_id
            or not isinstance(contact_id, str)
            or not CONTACT_RE.fullmatch(contact_id)
            or self._actor_read(caller, contact_id) is not True
        ):
            raise SurfaceDenied("Core contact read not authorized")

    def read(
        self, caller: TrustedCaller,
        artifact: VerifiedArtifact,
        contact_id: str,
    ) -> _AuthorizedContactSnapshot:
        """Read a single bounded field AFTER Core session and grant preflight.

        Locks domain DB and broker DB in one transaction. A revocation racing
        with this read is serializable: either it commits before our read and
        denies the read, or it waits until the read transaction completes.
        The guest sees only an integer AFTER this fence succeeds.
        """
        self._validate(caller, artifact, contact_id)
        request = PermissionRequest("contacts", _READ_REQUEST, contact_id)
        try:
            ticket = self._authority.issue_ticket(
                caller, artifact, host_session_id=self._session_for(caller),
                resource_id=contact_id, capability=_READ_CAPABILITY,
            )
            if ticket.installation_generation != self._generation:
                raise SurfaceDenied("contact reader installation generation mismatch")
            installation = ScopedInstallation.from_host(
                caller.tenant_id, artifact, self._generation,
            )
            decision = self._scoped.authorize(installation, request)
            # Reading an actual Core field is never allowed by an approval
            # that deliberately requested zero visibility or a broad implicit
            # all-resources scope. This first adapter requires the user to
            # select the contact AND explicitly approve full visibility.
            if (
                decision.installation != installation
                or decision.resource_id != contact_id
                or decision.scope != "selected"
                or decision.visibility != "full"
            ):
                raise SurfaceDenied("explicit selected contact read visibility required")
            # Avoid holding Python broker lock during paired SQLite
            # reservation: the broker writer can otherwise deadlock.
            with self._contacts._lock, self._contacts._db() as db:
                with self._fence.transaction(db) as locked:
                    locked.verify_authority(
                        ticket, caller=caller, artifact=artifact,
                        resource_id=contact_id, capability=_READ_CAPABILITY,
                    )
                    locked.verify_scoped(installation, (decision,))
                    row = db.execute(
                        """SELECT engagement_level, revision
                           FROM crm_fixture_contacts
                           WHERE tenant_id=? AND contact_id=?""",
                        (caller.tenant_id, contact_id),
                    ).fetchone()
                    if row is None:
                        raise SurfaceDenied("Core contact unavailable")
                    engagement = int(row["engagement_level"])
                    revision = int(row["revision"])
                    if not (0 <= engagement <= 5 and 1 <= revision <= 2_000_000_000):
                        raise SurfaceDenied("Core contact scalar outside WIT contract")
                    return _AuthorizedContactSnapshot(
                        caller, artifact, contact_id, revision, engagement,
                        ticket, decision,
                    )
        except (AuthorityDenied, PluginPermissionDenied, AtomicFenceUnavailable) as exc:
            raise SurfaceDenied("Core contact read authorization unavailable") from exc

    def revalidate(self, snapshot: _AuthorizedContactSnapshot) -> None:
        """Fence original ticket+grant and Core record revision AFTER Wasmtime.

        No fresh grant is substituted if the user revoked and reapproved
        access during guest execution. This is a local SQLite response
        barrier, not a guarantee of transactional remote delivery.
        """
        if not isinstance(snapshot, _AuthorizedContactSnapshot):
            raise SurfaceDenied("trusted Core read snapshot required")
        self._validate(snapshot.caller, snapshot.artifact, snapshot.contact_id)
        if (
            snapshot.ticket.tenant_id != snapshot.caller.tenant_id
            or snapshot.ticket.principal_id != snapshot.caller.principal_id
            or snapshot.ticket.resource_id != snapshot.contact_id
            or snapshot.ticket.capability != _READ_CAPABILITY
            or snapshot.decision.installation != ScopedInstallation.from_host(
                snapshot.caller.tenant_id, snapshot.artifact,
                snapshot.ticket.installation_generation,
            )
            or snapshot.decision.service != "contacts"
            or snapshot.decision.operation != _READ_REQUEST
            or snapshot.decision.resource_id != snapshot.contact_id
            or snapshot.decision.scope != "selected"
            or snapshot.decision.visibility != "full"
        ):
            raise SurfaceDenied("Core read snapshot does not match scoped grant")
        try:
            with self._contacts._lock, self._contacts._db() as db:
                with self._fence.transaction(db) as locked:
                    locked.verify_authority(
                        snapshot.ticket,
                        caller=snapshot.caller, artifact=snapshot.artifact,
                        resource_id=snapshot.contact_id, capability=_READ_CAPABILITY,
                    )
                    locked.verify_scoped(
                        snapshot.decision.installation, (snapshot.decision,),
                    )
                    row = db.execute(
                        """SELECT engagement_level, revision
                           FROM crm_fixture_contacts
                           WHERE tenant_id=? AND contact_id=?""",
                        (snapshot.caller.tenant_id, snapshot.contact_id),
                    ).fetchone()
                    if (
                        row is None
                        or int(row["revision"]) != snapshot.revision
                        or int(row["engagement_level"]) != snapshot.engagement_level
                    ):
                        raise SurfaceDenied("Core contact changed during WIT execution")
        except (AuthorityDenied, PluginPermissionDenied, AtomicFenceUnavailable) as exc:
            raise SurfaceDenied("Core contact read revoked during WIT execution") from exc


class CoreContactWitServiceAdapter:
    """The first service → real typed WIT guest → brokered Core reply chain.

    The guest does NOT request arbitrary Core service operations. Trusted
    caller+surface determine the only supported Core read and safe scalar.
    """

    def __init__(
        self, *, gateway: CoreContactReadGateway,
        extension_dispatcher: CoreWitExtensionDispatcher,
    ) -> None:
        if (
            not isinstance(gateway, CoreContactReadGateway)
            or not isinstance(extension_dispatcher, CoreWitExtensionDispatcher)
            or gateway._authority is not extension_dispatcher._authority
            or gateway._scoped is not extension_dispatcher._scoped
            or gateway._generation != extension_dispatcher._generation
        ):
            raise TypeError("Core read and WIT adapter must share trusted installation authority")
        self._gateway = gateway
        self._dispatch = extension_dispatcher

    async def evaluate(
        self, caller: TrustedCaller,
        entry: ActiveContribution,
        *,
        contact_id: str,
    ) -> CoreContactServiceProposal:
        if (
            not isinstance(entry, ActiveContribution)
            or entry.tenant_id != getattr(caller, "tenant_id", None)
            or entry.declaration.surface_name != _SERVICE_SURFACE
            or entry.declaration.export_name != "on_service"
            or entry.identity.plugin_id != _EXTENSION_PLUGIN
        ):
            raise SurfaceDenied("unrecognized authorized Core contact WIT service")
        # Verify the exact Core-owned surface contract BEFORE touching even
        # the permitted read-only Core domain. A guest cannot repurpose an
        # unrelated UI/filter/CRM edit surface into an implicit read.
        point = self._dispatch._authorize_surface(
            caller, entry, "service", contact_id,
        )
        if point.name != _SERVICE_SURFACE or point.required_capability != _READ_CAPABILITY:
            raise SurfaceDenied("contact WIT service requires exact read capability")
        # Host-only read. No guest or MCP argument chooses the service.
        # The gateway requires exactly contacts.list_full on this contact.
        snapshot = self._gateway.read(caller, entry.identity, contact_id)
        # Reuse the existing real Rust WIT extension path. Its surface must
        # ALSO be declared with the read capability, not contacts.edit.
        proposal = await self._dispatch.propose(
            caller, entry, surface_kind="service",
            resource_id=contact_id, scalar_input=snapshot.engagement_level,
        )
        self._gateway.revalidate(snapshot)
        if (
            proposal.surface_name != _SERVICE_SURFACE
            or proposal.tenant_id != caller.tenant_id
            or proposal.installation_id != entry.identity.installation_id
            or proposal.scalar_value != 48 + snapshot.engagement_level
        ):
            # Fixed trusted fixture contract: reject untrusted guest
            # transformations unless specifically approved by the host.
            raise SurfaceDenied("untrusted WIT service proposal rejected")
        return CoreContactServiceProposal(
            tenant_id=caller.tenant_id,
            contact_id=contact_id,
            contact_revision=snapshot.revision,
            proposed_scalar=proposal.scalar_value,
        )


__all__ = [
    "CoreContactReadGateway", "CoreContactWitServiceAdapter",
    "CoreContactServiceProposal",
]

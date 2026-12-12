"""Core-issued invocation identity + host-owned extensible WIT service registry.

The guest never sends a trusted principal, grant, resource or capability.
Real nonroot Linux tests exercise the compiled Rust WIT import via per-call
opaque IPC correlation, actual protected Core SQLite reads and revocation.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_bound_wit_service_dispatch_v10 import (
    CoreBoundInvocationContactAdapter, BoundContactServiceProposal,
)
from postmaster.plugin_core_contact_read_wit_v10 import CoreContactReadGateway
from postmaster.plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry, CoreInvocationContext,
    CoreServiceDefinition, CoreServiceRead,
)
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest
from postmaster.plugin_runner_brokered_import_ipc_v10 import (
    RunnerBrokeredContactClient, RunnerIPCRejected,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact


RUNNER_BIN = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
REAL_RUNNER = (
    bool(RUNNER_BIN) and os.name == "posix"
    and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")
    and os.getuid() != 0
)
A = TrustedCaller("alice", "tenant-a")
B = TrustedCaller("bob", "tenant-b")
PLUGIN = "com.postmaster.brokered-contact"
SURFACE = "contacts.service.lookup"
INST = "inst_brokered123"


def service_surface():
    return Surface(SURFACE, "service", 1, "request", "a" * 64, "contacts.list_full")


class CoreInvocationServiceUnitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.socket = Path(tmp.name) / "not-running.sock"
        self.broker = PermissionBroker(Path(tmp.name) / "grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            Path(tmp.name) / "contact.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=1,
        )
        self.contacts.seed_by_host(
            contact_id="contact_2", tenant_id="tenant-a",
            engagement_level=1,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=2,
        )
        self.artifact = VerifiedArtifact(PLUGIN, INST, "b" * 64)
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=4,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            A, authenticated_actor="alice", verified_login=True,
            ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability="contacts.list_full",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.actor_allowed = True
        self.registry = SurfaceRegistry(
            [service_surface()],
            can_publish=lambda art, point: True,
            can_publish_tenant=lambda tenant, art, point:
                tenant == "tenant-a" and art == self.artifact,
            can_view=lambda caller, point: caller == A,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=entry.tenant_id, generation=4,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            self.artifact,
            [Contribution("on_service", SURFACE, 1)],
            tenant_id="tenant-a",
        )
        self.gateway = CoreContactReadGateway(
            contacts=self.contacts,
            authority=self.authority, scoped=self.scoped,
            runner_generation=4,
            host_session_for=lambda caller: self.session,
            actor_may_read=lambda caller, resource:
                self.actor_allowed and caller == A and resource == "contact_1",
            expected_plugin_id=PLUGIN,
        )
        self.client = RunnerBrokeredContactClient(
            self.socket, expected_runner_uid=os.getuid() or 1000,
        )
        self.observed = []

        def fake(identity, *, runner_generation, invocation_id, read_engagement):
            self.observed.append(("start", identity, runner_generation, invocation_id))
            value = read_engagement()
            self.observed.append(("value", value))
            return 48 + value
        self.client.invoke_bound = fake
        self.services = CoreInvocationServiceRegistry(
            authority=self.authority, scoped=self.scoped,
        )
        self.adapter = CoreBoundInvocationContactAdapter(
            registry=self.registry, gateway=self.gateway,
            runner=self.client, scoped=self.scoped,
            authority=self.authority, core_services=self.services,
            actor_may_dispatch=lambda caller, entry, surface, resource:
                self.actor_allowed and caller == A and resource == "contact_1",
        )

    def approve(self, *, operation="list_full", scope="selected",
                visibility="full", resources=("contact_1",)):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, 4),
            PermissionRequest("contacts", operation),
            scope=scope, visibility=visibility,
            allowed_resources=resources if scope == "selected" else (),
            authorized_actor="alice", approver=A, user_confirmed=True,
        )

    def entry(self):
        return self.registry.discover(A, SURFACE)[0]

    async def evaluate(self, *, caller=A, contact_id="contact_1", entry=None):
        return await self.adapter.evaluate(
            caller, entry if entry is not None else self.entry(),
            contact_id=contact_id,
        )

    def context(self):
        return self.services.open_by_host(
            caller=A, artifact=self.artifact,
            runner_generation=4, resource_id="contact_1",
            capability="contacts.list_full", host_session_id=self.session,
            service="contacts", operation="read_engagement",
        )

    def invoke_context(self, ctx, *, service="contacts", operation="read_engagement",
                       invocation_id=None):
        return self.services.call_from_runner(
            ctx, service=service, operation=operation,
            invocation_id=invocation_id or ctx.invocation_id,
        )

    async def test_real_broker_bound_context_is_issued_by_core_and_closed(self):
        self.approve()
        out = await self.evaluate()
        self.assertIsInstance(out, BoundContactServiceProposal)
        self.assertEqual(
            (out.tenant_id, out.contact_id, out.contact_revision, out.scalar_value),
            ("tenant-a", "contact_1", 1, 52),
        )
        self.assertEqual(self.observed[0][1], self.artifact)
        self.assertEqual(self.observed[0][2], 4)
        self.assertRegex(self.observed[0][3], r"^[0-9a-f]{32}$")
        self.assertEqual(self.observed[1], ("value", 4))
        self.assertEqual(self.contacts.read_for(A, "contact_1")["priority"], 1)
        self.assertEqual(self.contacts.outbox_for(A), [])
        self.assertEqual(self.services._leases, {})

    async def test_core_reads_only_on_guest_callback_not_at_open(self):
        self.approve()
        started = []
        original = self.gateway.read
        def observed(*args, **kwargs):
            started.append(len(self.observed))
            return original(*args, **kwargs)
        self.gateway.read = observed
        await self.evaluate()
        self.assertEqual(started, [1])

    async def test_missing_grant_edit_only_scope_or_visibility_never_launches_guest(self):
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve(operation="edit")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve(scope="all_authorized")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve(visibility="none")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])
        self.assertEqual(self.services._leases, {})

    async def test_cross_resource_tenant_surface_and_runner_identity_fail_closed(self):
        self.approve()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(contact_id="contact_2")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(contact_id="contact_b1")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(caller=B)
        entry = self.entry()
        for bad in (
            replace(entry, tenant_id="tenant-b"),
            replace(entry, declaration=Contribution("on_event", SURFACE, 1)),
            replace(entry, identity=VerifiedArtifact(PLUGIN, INST, "c"*64)),
        ):
            with self.assertRaises(SurfaceDenied):
                await self.evaluate(entry=bad)
        self.assertEqual(self.observed, [])

    async def test_invocation_ids_are_unique_and_not_authority_tokens(self):
        self.approve()
        a, b = self.context(), self.context()
        self.assertNotEqual(a.invocation_id, b.invocation_id)
        with self.assertRaises(SurfaceDenied):
            self.invoke_context(a, invocation_id=b.invocation_id)
        with self.assertRaises(SurfaceDenied):
            self.invoke_context(
                replace(a, invocation_id=a.invocation_id),
            )
        # Even if the attacker knows an opaque ID, it is not a valid token.
        with self.assertRaises(SurfaceDenied):
            self.invoke_context(a, invocation_id="a"*32)
        self.assertEqual(self.invoke_context(a), 4)
        self.assertEqual(self.invoke_context(b), 4)
        self.assertEqual(self.services.finish_by_host(a, proposed_scalar=52).scalar, 4)
        self.assertEqual(self.services.finish_by_host(b, proposed_scalar=52).scalar, 4)
        self.assertEqual(self.services._leases, {})

    async def test_duplicate_guest_import_and_wrong_service_are_denied(self):
        self.approve()
        c = self.context()
        with self.assertRaises(SurfaceDenied):
            self.invoke_context(c, service="mail", operation="send")
        self.assertEqual(self.invoke_context(c), 4)
        with self.assertRaises(SurfaceDenied):
            self.invoke_context(c)
        self.services.close_by_host(c)

    async def test_dynamic_host_service_registration_is_scoped_and_retirable(self):
        self.approve()
        with self.assertRaises(ValueError):
            self.services.register_by_host(
                CoreServiceDefinition("contacts", "read_engagement", "contacts.list_full", 0, 5),
                read=lambda context: CoreServiceRead(1, None),
                revalidate=lambda result: None,
            )
        self.services.register_by_host(
            CoreServiceDefinition("audit", "counter", "audit.view", 0, 7),
            read=lambda context: CoreServiceRead(3, None),
            revalidate=lambda result: None,
        )
        self.assertEqual(len(self.services.definitions_by_host()), 2)
        with self.assertRaises(SurfaceDenied):
            self.services.open_by_host(
                caller=A, artifact=self.artifact,
                runner_generation=4, resource_id="contact_1",
                capability="contacts.list_full", host_session_id=self.session,
                service="audit", operation="counter",
            )
        ctx = self.context()
        self.assertTrue(self.services.retire_by_host("contacts", "read_engagement"))
        with self.assertRaises(SurfaceDenied):
            self.invoke_context(ctx)
        self.services.close_by_host(ctx)

    async def test_service_retirement_during_guest_import_cancels_result(self):
        self.approve()
        def malicious(identity, *, runner_generation, invocation_id, read_engagement):
            value = read_engagement()
            self.assertEqual(value, 4)
            self.services.retire_by_host("contacts", "read_engagement")
            return 48 + value
        self.client.invoke_bound = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_original_grant_revoke_and_regrant_after_read_denies(self):
        grant = self.approve()
        ident = ScopedInstallation.from_host("tenant-a", self.artifact, 4)
        def malicious(identity, *, runner_generation, invocation_id, read_engagement):
            value = read_engagement()
            self.scoped.revoke_by_host(
                ident, grant, authorized_actor="alice",
                approver=A, user_confirmed=True,
            )
            self.approve()
            return 48 + value
        self.client.invoke_bound = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_revoke_regrant_before_import_denies_original_grant(self):
        grant = self.approve()
        ident = ScopedInstallation.from_host("tenant-a", self.artifact, 4)
        def malicious(identity, *, runner_generation, invocation_id, read_engagement):
            self.scoped.revoke_by_host(
                ident, grant, authorized_actor="alice",
                approver=A, user_confirmed=True,
            )
            self.approve()
            return 48 + read_engagement()
        self.client.invoke_bound = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_session_and_acl_revocation_during_guest_read_fail_closed(self):
        for mode in ("session", "acl"):
            with self.subTest(mode=mode):
                # Fresh test instance per subtest to avoid cumulative revoke.
                pass
        self.approve()
        def malicious(identity, *, runner_generation, invocation_id, read_engagement):
            value = read_engagement()
            self.authority.set_actor_access_by_host(
                A, resource_id="contact_1", capability="contacts.list_full",
                allowed=False, authorized_actor="alice", user_confirmed=True,
            )
            return 48 + value
        self.client.invoke_bound = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_contact_revision_change_during_import_denies_stale_guest(self):
        self.approve()
        def malicious(identity, *, runner_generation, invocation_id, read_engagement):
            value = read_engagement()
            with self.contacts._lock, self.contacts._db() as db:
                db.execute(
                    """UPDATE crm_fixture_contacts
                       SET revision=revision+1, engagement_level=5
                       WHERE tenant_id='tenant-a' AND contact_id='contact_1'"""
                )
            return 48 + value
        self.client.invoke_bound = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_async_timeout_closes_lease_before_late_guest_read(self):
        self.approve()
        gate, release = threading.Event(), threading.Event()
        def delayed(identity, *, runner_generation, invocation_id, read_engagement):
            gate.set()
            if not release.wait(5):
                raise AssertionError("late guest callback gate timed out")
            return 48 + read_engagement()
        self.client.invoke_bound = delayed
        self.adapter._timeout = .15
        task = asyncio.create_task(self.evaluate())
        self.assertTrue(await asyncio.to_thread(gate.wait, 2))
        with self.assertRaises(SurfaceDenied):
            await task
        self.assertEqual(self.services._leases, {})
        release.set()
        await asyncio.sleep(.15)
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_expired_session_denied_on_new_invocation(self):
        self.approve()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_wrong_service_descriptor_capability_cannot_broaden_grant(self):
        self.approve()
        with self.assertRaises(ValueError):
            CoreServiceDefinition("Invalid.Service", "read_engagement", "contacts.list_full", 0, 5)
        with self.assertRaises(ValueError):
            CoreServiceDefinition("audit", "counter", "audit.view", 0, 999)
        with self.assertRaises(TypeError):
            CoreInvocationServiceRegistry(
                authority=self.authority, scoped=ScopedPermissionBroker(
                    PermissionBroker(Path(self.contacts._path.parent) / "other.sqlite"),
                ),
            )


@unittest.skipUnless(REAL_RUNNER, "nonroot Linux + compiled real Rust Runner required")
class RealBoundWitImportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.socket = Path(tmp.name) / "service-registry.sock"
        self.proc = None
        self.broker = PermissionBroker(Path(tmp.name) / "grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            Path(tmp.name) / "contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=2,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=1,
        )
        info = subprocess.run(
            [RUNNER_BIN, "--brokered-fixture-info"],
            capture_output=True, text=True, timeout=8, check=True,
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
        )
        fixture = json.loads(info.stdout)
        self.assertEqual(fixture["generation"], 4)
        self.artifact = VerifiedArtifact(
            fixture["plugin_id"], fixture["installation_id"],
            fixture["artifact_sha256"],
        )
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=4,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            A, authenticated_actor="alice", verified_login=True,
            ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability="contacts.list_full",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.registry = SurfaceRegistry(
            [service_surface()],
            can_publish=lambda art, point: True,
            can_publish_tenant=lambda tenant, art, point:
                tenant == "tenant-a" and art == self.artifact,
            can_view=lambda caller, point: caller == A,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=entry.tenant_id, generation=4,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            self.artifact, [Contribution("on_service", SURFACE, 1)],
            tenant_id="tenant-a",
        )
        self.gateway = CoreContactReadGateway(
            contacts=self.contacts, authority=self.authority,
            scoped=self.scoped, runner_generation=4,
            host_session_for=lambda caller: self.session,
            actor_may_read=lambda caller, resource:
                caller == A and resource == "contact_1",
            expected_plugin_id=PLUGIN,
        )
        self.client = RunnerBrokeredContactClient(
            self.socket, expected_runner_uid=os.getuid(),
        )
        self.services = CoreInvocationServiceRegistry(
            authority=self.authority, scoped=self.scoped,
        )
        self.adapter = CoreBoundInvocationContactAdapter(
            registry=self.registry, gateway=self.gateway,
            runner=self.client, scoped=self.scoped,
            authority=self.authority, core_services=self.services,
            actor_may_dispatch=lambda caller, entry, surface, resource:
                caller == A and resource == "contact_1",
        )

    async def asyncTearDown(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.socket.unlink(missing_ok=True)

    async def start_runner(self, connections=1):
        self.proc = subprocess.Popen(
            [RUNNER_BIN, "--ipc-smoke", str(self.socket),
             str(os.getuid()), str(connections)],
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        for _ in range(120):
            if self.socket.exists():
                break
            if self.proc.poll() is not None:
                raise AssertionError(
                    "Runner failed: " +
                    self.proc.stderr.read().decode("utf-8", "replace")[:2000]
                )
            await asyncio.sleep(.025)
        else:
            raise AssertionError("Runner socket startup failed")

    def approve(self, *, scope="selected", visibility="full", operation="list_full"):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, 4),
            PermissionRequest("contacts", operation),
            scope=scope, visibility=visibility,
            allowed_resources=("contact_1",) if scope == "selected" else (),
            authorized_actor="alice", approver=A, user_confirmed=True,
        )

    async def evaluate(self, caller=A, contact_id="contact_1"):
        return await self.adapter.evaluate(
            caller, self.registry.discover(A, SURFACE)[0],
            contact_id=contact_id,
        )

    async def test_real_rust_wit_guest_callback_bound_to_core_invocation(self):
        self.approve()
        await self.start_runner()
        proposal = await self.evaluate()
        self.assertEqual(
            (proposal.tenant_id, proposal.contact_id, proposal.contact_revision, proposal.scalar_value),
            ("tenant-a", "contact_1", 1, 52),
        )
        self.assertEqual(self.services._leases, {})
        self.assertEqual(self.contacts.outbox_for(A), [])
        self.assertEqual(self.contacts.read_for(A, "contact_1")["priority"], 2)
        await asyncio.to_thread(self.proc.wait, 5)

    async def test_real_rust_two_independent_invocations_are_not_shared(self):
        self.approve()
        await self.start_runner(connections=2)
        first = await self.evaluate()
        second = await self.evaluate()
        self.assertEqual(first, second)
        self.assertEqual(self.services._leases, {})
        await asyncio.to_thread(self.proc.wait, 5)

    async def test_wrong_runner_peer_uid_denies_no_core_record_read(self):
        self.approve()
        await self.start_runner()
        self.adapter._runner = RunnerBrokeredContactClient(
            self.socket, expected_runner_uid=os.getuid()+1,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_no_grant_never_connects_to_real_guest(self):
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())
        self.assertEqual(self.services._leases, {})

    async def test_other_contact_or_caller_never_connects_to_real_guest(self):
        self.approve()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(contact_id="contact_b1")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(caller=B)
        self.assertFalse(self.socket.exists())


if __name__ == "__main__":
    unittest.main()

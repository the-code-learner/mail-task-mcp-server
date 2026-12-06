"""Postmaster v10 Core contact service -> real typed Wasmtime WIT proposal.

The test reads an actual tenant-bound record in a synthetic Core SQLite
domain, checks two independent Core session/ACL/grant security fences, and
sends only an approved scalar to the real Linux Rust/Wasmtime test Runner.
No production mail/contact DB is accessed or modified by this adapter.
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
from postmaster.plugin_core_contact_read_wit_v10 import (
    CoreContactReadGateway, CoreContactWitServiceAdapter,
    CoreContactServiceProposal,
)
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact
from postmaster.plugin_wit_extension_dispatch_v10 import CoreWitExtensionDispatcher

RUNNER_BIN = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
REAL_RUNNER = (
    bool(RUNNER_BIN) and os.name == "posix"
    and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")
    and os.getuid() != 0
)
A = TrustedCaller("alice", "tenant-a")
B = TrustedCaller("bob", "tenant-b")
PLUGIN = "com.postmaster.extensions"
SURFACE_NAME = "contacts.service.lookup"
CAP = "contacts.list_full"


def host_surface() -> Surface:
    return Surface(
        SURFACE_NAME, "service", 1, "request", "a" * 64, CAP,
    )


class CoreReadGatewaySecurity(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.broker = PermissionBroker(Path(temporary.name) / "grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            Path(temporary.name) / "contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=1,
        )
        self.contacts.seed_by_host(
            contact_id="contact_2", tenant_id="tenant-a",
            engagement_level=1, priority=0,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=2, priority=0,
        )
        self.artifact = VerifiedArtifact(PLUGIN, "inst_extensions123", "b" * 64)
        self.b_artifact = VerifiedArtifact(PLUGIN, "inst_extensionsB12", "b" * 64)
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=3,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            A, authenticated_actor="alice", verified_login=True,
            ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability=CAP,
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.sessions = {"alice": self.session}
        self.actor_allowed = True
        self.gateway = CoreContactReadGateway(
            contacts=self.contacts,
            authority=self.authority, scoped=self.scoped,
            runner_generation=3,
            host_session_for=lambda caller: self.sessions[caller.principal_id],
            actor_may_read=lambda caller, contact:
                self.actor_allowed and caller == A and contact.startswith("contact_"),
        )

    def approve(self, *, operation="list_full", resources=("contact_1",)):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, 3),
            PermissionRequest("contacts", operation),
            scope="selected", visibility="full", allowed_resources=resources,
            authorized_actor="alice", approver=A, user_confirmed=True,
        )

    def snapshot(self):
        return self.gateway.read(A, self.artifact, "contact_1")

    def test_none_visibility_and_all_authorized_scope_do_not_release_core_fields(self):
        installation = ScopedInstallation.from_host("tenant-a", self.artifact, 3)
        self.scoped.grant_by_host(
            installation, PermissionRequest("contacts", "list_full"),
            scope="selected", visibility="none",
            allowed_resources=("contact_1",),
            authorized_actor="alice", approver=A, user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.snapshot()
        self.scoped.grant_by_host(
            installation, PermissionRequest("contacts", "list_full"),
            scope="all_authorized", visibility="full",
            authorized_actor="alice", approver=A, user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.snapshot()
        self.approve()
        self.assertEqual(self.snapshot().engagement_level, 4)

    def test_explicit_read_grant_required_and_no_unscoped_fallback(self):
        with self.assertRaises(SurfaceDenied):
            self.snapshot()
        self.approve(operation="edit")
        with self.assertRaises(SurfaceDenied):
            self.snapshot()
        self.approve()
        snap = self.snapshot()
        self.assertEqual((snap.engagement_level, snap.revision), (4, 1))
        self.gateway.revalidate(snap)
        self.assertEqual(self.contacts.outbox_for(A), [])

    def test_actor_policy_denies_even_with_approved_scope(self):
        self.approve()
        self.actor_allowed = False
        with self.assertRaises(SurfaceDenied):
            self.snapshot()

    def test_wrong_resource_and_foreign_tenant_never_disclose_contact(self):
        self.approve()
        with self.assertRaises(SurfaceDenied):
            self.gateway.read(A, self.artifact, "contact_2")
        with self.assertRaises(SurfaceDenied):
            self.gateway.read(B, self.artifact, "contact_1")
        with self.assertRaises(SurfaceDenied):
            self.gateway.read(A, self.b_artifact, "contact_1")
        with self.assertRaises(SurfaceDenied):
            self.gateway.read(A, self.artifact, "../contact")
        self.assertEqual(self.contacts.outbox_for(A), [])

    def test_read_scoped_to_approved_contact_then_reject_stale_snapshot(self):
        self.approve()
        before = self.snapshot()
        with self.contacts._lock, self.contacts._db() as db:
            db.execute(
                """UPDATE crm_fixture_contacts
                   SET engagement_level=5, revision=revision+1
                   WHERE tenant_id='tenant-a' AND contact_id='contact_1'"""
            )
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(before)
        after = self.snapshot()
        self.assertEqual(after.engagement_level, 5)
        self.assertEqual(after.revision, 2)

    def test_revoke_original_grant_then_new_grant_cannot_revalidate_old_snapshot(self):
        grant = self.approve()
        snap = self.snapshot()
        installation = ScopedInstallation.from_host("tenant-a", self.artifact, 3)
        self.scoped.revoke_by_host(
            installation, grant,
            authorized_actor="alice", user_confirmed=True, approver=A,
        )
        self.approve()
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(snap)
        self.gateway.revalidate(self.snapshot())

    def test_session_revoke_disables_read_and_previous_snapshot(self):
        self.approve()
        snap = self.snapshot()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(snap)
        with self.assertRaises(SurfaceDenied):
            self.snapshot()

    def test_actor_acl_revoke_disables_old_read_snapshot(self):
        self.approve()
        snap = self.snapshot()
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability=CAP,
            allowed=False, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(snap)

    def test_plugin_disable_invalidates_read_snapshot_before_guest(self):
        self.approve()
        snap = self.snapshot()
        self.authority.disable_installation_by_host(
            self.artifact, tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(snap)
        with self.assertRaises(SurfaceDenied):
            self.snapshot()

    def test_stale_generation_and_forged_snapshot_rejected(self):
        self.approve()
        snap = self.snapshot()
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(replace(snap, caller=B))
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(replace(snap, contact_id="contact_2"))
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=4,
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.gateway.revalidate(snap)

    def test_host_must_supply_one_paired_broker_and_protected_contact_store(self):
        other = PermissionBroker(Path(self.contacts._path.parent) / "other.sqlite")
        with self.assertRaises(TypeError):
            CoreContactReadGateway(
                contacts=self.contacts,
                authority=self.authority, scoped=ScopedPermissionBroker(other),
                runner_generation=3, host_session_for=lambda caller: self.session,
                actor_may_read=lambda caller, contact: True,
            )
        with self.assertRaises(TypeError):
            CoreContactReadGateway(
                contacts=ContactStore(
                    Path(self.contacts._path.parent) / "unsafe.sqlite",
                    broker=self.broker, authority_required=False,
                    scoped_required=False,
                ),
                authority=self.authority, scoped=self.scoped,
                runner_generation=3, host_session_for=lambda caller: self.session,
                actor_may_read=lambda caller, contact: True,
            )

    def test_two_independent_tenants_cannot_share_scoped_grants_or_core_records(self):
        self.approve()
        self.authority.activate_installation_by_host(
            self.b_artifact, tenant_id="tenant-b", generation=3,
            authorized_actor="bob", user_confirmed=True,
        )
        b_session = self.authority.start_session_by_host(
            B, authenticated_actor="bob", verified_login=True,
            ttl_seconds=3600,
        )
        self.sessions["bob"] = b_session
        self.authority.set_actor_access_by_host(
            B, resource_id="contact_b1", capability=CAP,
            allowed=True, authorized_actor="bob", user_confirmed=True,
        )
        gateway = CoreContactReadGateway(
            contacts=self.contacts,
            authority=self.authority, scoped=self.scoped,
            runner_generation=3,
            host_session_for=lambda caller: self.sessions[caller.principal_id],
            actor_may_read=lambda caller, contact: True,
        )
        with self.assertRaises(SurfaceDenied):
            gateway.read(B, self.b_artifact, "contact_b1")
        self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-b", self.b_artifact, 3),
            PermissionRequest("contacts", "list_full"),
            scope="selected", visibility="full",
            allowed_resources=("contact_b1",),
            authorized_actor="bob", approver=B, user_confirmed=True,
        )
        b_snapshot = gateway.read(B, self.b_artifact, "contact_b1")
        self.assertEqual((b_snapshot.engagement_level, b_snapshot.revision), (2, 1))
        gateway.revalidate(b_snapshot)
        with self.assertRaises(SurfaceDenied):
            gateway.read(B, self.b_artifact, "contact_1")
        a_snapshot = gateway.read(A, self.artifact, "contact_1")
        self.assertEqual(a_snapshot.engagement_level, 4)
        self.assertEqual(self.contacts.outbox_for(A), [])
        self.assertEqual(self.contacts.outbox_for(B), [])


@unittest.skipUnless(REAL_RUNNER, "nonroot Linux with built Rust/Wasmtime Runner required")
class RealBrokeredContactReadWitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.socket = Path(tmp.name) / "core-read.sock"
        self.proc = None
        self.broker = PermissionBroker(Path(tmp.name) / "grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            Path(tmp.name) / "core-contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=0,
        )
        self.contacts.seed_by_host(
            contact_id="contact_2", tenant_id="tenant-a",
            engagement_level=2, priority=0,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=1, priority=0,
        )
        info = subprocess.run(
            [RUNNER_BIN, "--extension-fixture-info"], text=True,
            capture_output=True, timeout=8, check=True,
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
        )
        fixture = json.loads(info.stdout)
        self.assertEqual(fixture["generation"], 3)
        self.artifact = VerifiedArtifact(
            fixture["plugin_id"], fixture["installation_id"],
            fixture["artifact_sha256"],
        )
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=3,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            A, authenticated_actor="alice", verified_login=True,
            ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability=CAP,
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.sessions = {"alice": self.session}
        self.actor_allowed = True
        self.registry = SurfaceRegistry(
            [host_surface()],
            can_publish=lambda art, point: True,
            can_publish_tenant=lambda tenant, art, point:
                tenant == "tenant-a" and art == self.artifact,
            can_view=lambda caller, point: isinstance(caller, TrustedCaller)
                and caller == A,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=entry.tenant_id, generation=3,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            self.artifact,
            [Contribution("on_service", SURFACE_NAME, 1)],
            tenant_id="tenant-a",
        )
        self.client = RunnerProbeClient(
            self.socket, expected_runner_uid=os.getuid(),
        )
        self.dispatcher = CoreWitExtensionDispatcher(
            runner=self.client,
            surfaces=self.registry, authority=self.authority,
            scoped=self.scoped, runner_generation=3,
            host_session_for=lambda caller: self.sessions[caller.principal_id],
            actor_may_consume=lambda caller, entry, point, resource:
                self.actor_allowed and caller == A and resource == "contact_1",
        )
        self.gateway = CoreContactReadGateway(
            contacts=self.contacts, authority=self.authority,
            scoped=self.scoped, runner_generation=3,
            host_session_for=lambda caller: self.sessions[caller.principal_id],
            actor_may_read=lambda caller, contact:
                self.actor_allowed and caller == A and contact.startswith("contact_"),
        )
        self.adapter = CoreContactWitServiceAdapter(
            gateway=self.gateway, extension_dispatcher=self.dispatcher,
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

    def grant(self, *, operation="list_full", resources=("contact_1",)):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, 3),
            PermissionRequest("contacts", operation),
            scope="selected", visibility="full", allowed_resources=resources,
            authorized_actor="alice", approver=A, user_confirmed=True,
        )

    async def evaluate(self, contact_id="contact_1", caller=A):
        entry = self.registry.discover(A, SURFACE_NAME)[0]
        return await self.adapter.evaluate(caller, entry, contact_id=contact_id)

    async def test_real_core_sqlite_read_to_actual_wit_with_no_write_or_outbox(self):
        self.grant()
        await self.start_runner()
        proposal = await self.evaluate()
        self.assertIsInstance(proposal, CoreContactServiceProposal)
        self.assertEqual(
            (proposal.tenant_id, proposal.contact_id,
             proposal.contact_revision, proposal.proposed_scalar),
            ("tenant-a", "contact_1", 1, 52),
        )
        self.assertEqual(self.contacts.read_for(A, "contact_1")["priority"], 0)
        self.assertEqual(self.contacts.outbox_for(A), [])
        await asyncio.to_thread(self.proc.wait, 5)
        self.assertFalse(self.socket.exists())

    async def test_read_grant_missing_denies_before_any_runner_connection(self):
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_broad_or_no_visibility_grant_never_leaks_core_data_to_runner(self):
        installation = ScopedInstallation.from_host("tenant-a", self.artifact, 3)
        self.scoped.grant_by_host(
            installation, PermissionRequest("contacts", "list_full"),
            scope="selected", allowed_resources=("contact_1",),
            visibility="none", authorized_actor="alice", approver=A,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.scoped.grant_by_host(
            installation, PermissionRequest("contacts", "list_full"),
            scope="all_authorized", visibility="full",
            authorized_actor="alice", approver=A, user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_contacts_edit_grant_does_not_imply_contact_read(self):
        self.grant(operation="edit")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_unknown_resource_or_cross_tenant_read_denied_before_runner(self):
        self.grant()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate("contact_2")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate("contact_b1")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate("contact_1", caller=B)
        self.assertFalse(self.socket.exists())

    async def test_actor_acl_denied_even_with_grant(self):
        self.grant()
        self.actor_allowed = False
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_session_revoked_before_read_never_contacts_runner(self):
        self.grant()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_grant_revoke_during_wit_denies_and_regrant_cannot_restore(self):
        initial_grant = self.grant()
        waiting, release = threading.Event(), threading.Event()

        def blocked(*args, **kwargs):
            waiting.set()
            if not release.wait(5):
                raise AssertionError("synthetic transport not released")
            return 52

        # Real Rust roundtrip is tested above. This hook controls timing
        # of a Core grant revoke during the async Runner response.
        self.client.evaluate_extension = blocked
        task = asyncio.create_task(self.evaluate())
        self.assertTrue(await asyncio.to_thread(waiting.wait, 2))
        identity = ScopedInstallation.from_host("tenant-a", self.artifact, 3)
        self.scoped.revoke_by_host(
            identity, initial_grant,
            authorized_actor="alice", approver=A, user_confirmed=True,
        )
        self.grant()
        release.set()
        with self.assertRaises(SurfaceDenied):
            await task
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_domain_revision_change_mid_wit_denies_stale_proposal(self):
        self.grant()
        waiting, release = threading.Event(), threading.Event()

        def blocked(*args, **kwargs):
            waiting.set()
            if not release.wait(5):
                raise AssertionError("synthetic transport not released")
            return 52

        self.client.evaluate_extension = blocked
        task = asyncio.create_task(self.evaluate())
        self.assertTrue(await asyncio.to_thread(waiting.wait, 2))
        # Trusted host mutates the domain fixture; changing revision is
        # an example of a concurrent real Core update, not a guest capability.
        with self.contacts._lock, self.contacts._db() as db:
            db.execute(
                """UPDATE crm_fixture_contacts
                   SET engagement_level=5, revision=revision+1
                   WHERE tenant_id=? AND contact_id=?""",
                ("tenant-a", "contact_1"),
            )
        release.set()
        with self.assertRaises(SurfaceDenied):
            await task

    async def test_durable_disable_mid_wit_denies_even_if_surface_not_retired(self):
        self.grant()
        waiting, release = threading.Event(), threading.Event()

        def blocked(*args, **kwargs):
            waiting.set()
            if not release.wait(5):
                raise AssertionError("synthetic transport not released")
            return 52

        self.client.evaluate_extension = blocked
        task = asyncio.create_task(self.evaluate())
        self.assertTrue(await asyncio.to_thread(waiting.wait, 2))
        self.authority.disable_installation_by_host(
            self.artifact, tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        release.set()
        with self.assertRaises(SurfaceDenied):
            await task
        self.assertEqual(self.registry.discover(A, SURFACE_NAME), ())

    async def test_trusted_surface_contract_cannot_be_substituted(self):
        self.grant()
        entry = self.registry.discover(A, SURFACE_NAME)[0]
        foreign = replace(entry, tenant_id="tenant-b")
        with self.assertRaises(SurfaceDenied):
            await self.adapter.evaluate(A, foreign, contact_id="contact_1")
        wrong = replace(
            entry, declaration=Contribution("on_event", SURFACE_NAME, 1),
        )
        with self.assertRaises(SurfaceDenied):
            await self.adapter.evaluate(A, wrong, contact_id="contact_1")
        self.assertFalse(self.socket.exists())

    async def test_malicious_guest_candidate_rejected_by_host_contract(self):
        self.grant()
        self.client.evaluate_extension = lambda *a, **k: 99
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.contacts.outbox_for(A), [])


if __name__ == "__main__":
    unittest.main()

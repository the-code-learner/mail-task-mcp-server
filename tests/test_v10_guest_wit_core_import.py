"""Guest-initiated WIT imported Core service: real Rust IPC and SQLite ACL.

This is NOT production Postmaster contacts. It exercises a real isolated Core
SQLite domain read triggered by a live typed Wasmtime Component Model import.
All data/permission context is Core-owned; guest requests zero-argument
read-engagement only.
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
from postmaster.plugin_core_contact_read_wit_v10 import CoreContactReadGateway
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from postmaster.plugin_guest_core_contact_import_v10 import (
    CoreGuestImportContactAdapter, BrokeredContactProposal,
)
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest
from postmaster.plugin_runner_brokered_import_ipc_v10 import (
    RunnerBrokeredContactClient, RunnerIPCError, RunnerIPCRejected,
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
CAP = "contacts.list_full"
INST = "inst_brokered123"


def surface():
    return Surface(SURFACE, "service", 1, "request", "a" * 64, CAP)


class FakeCoreGuestImportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.socket = Path(tmp.name) / "not-running.sock"
        self.broker = PermissionBroker(Path(tmp.name) / "grant.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            Path(tmp.name) / "contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=0,
        )
        self.contacts.seed_by_host(
            contact_id="contact_2", tenant_id="tenant-a",
            engagement_level=1, priority=1,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=2, priority=2,
        )
        self.artifact = VerifiedArtifact(PLUGIN, INST, "b" * 64)
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=4,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            A, authenticated_actor="alice", verified_login=True, ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability=CAP,
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.sessions = {"alice": self.session}
        self.actor_allowed = True
        self.registry = SurfaceRegistry(
            [surface()], can_publish=lambda art, point: True,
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
            contacts=self.contacts,
            authority=self.authority, scoped=self.scoped,
            runner_generation=4,
            host_session_for=lambda caller: self.sessions[caller.principal_id],
            actor_may_read=lambda caller, contact:
                self.actor_allowed and caller == A and contact.startswith("contact_"),
            expected_plugin_id=PLUGIN,
        )
        self.client = RunnerBrokeredContactClient(
            self.socket, expected_runner_uid=os.getuid() or 1000,
        )
        self.calls = []
        def fixed_import(identity, *, runner_generation, read_engagement):
            self.calls.append(("started", identity, runner_generation))
            value = read_engagement()
            self.calls.append(("import", value))
            return 48 + value
        self.client.invoke = fixed_import
        self.adapter = CoreGuestImportContactAdapter(
            registry=self.registry, gateway=self.gateway,
            runner=self.client, scoped=self.scoped,
            authority=self.authority,
            actor_may_dispatch=lambda caller, entry, point, resource:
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

    async def run_import(self, *, contact="contact_1", caller=A, entry=None):
        return await self.adapter.evaluate(
            caller, entry if entry is not None else self.entry(),
            contact_id=contact,
        )

    async def test_real_core_sql_record_is_only_read_inside_guest_host_import(self):
        self.approve()
        original = self.gateway.read
        observations = []
        def observe(*args, **kwargs):
            observations.append(len(self.calls))
            return original(*args, **kwargs)
        self.gateway.read = observe
        result = await self.run_import()
        self.assertIsInstance(result, BrokeredContactProposal)
        self.assertEqual((result.tenant_id, result.contact_id, result.contact_revision,
                          result.scalar_value), ("tenant-a", "contact_1", 1, 52))
        self.assertEqual(observations, [1])  # guest callback started before Core read
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.contacts.read_for(A, "contact_1")["priority"], 0)
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_no_grant_denies_before_any_guest_or_core_contact_read(self):
        with self.assertRaises(SurfaceDenied):
            await self.run_import()
        self.assertEqual(self.calls, [])

    async def test_edit_grant_does_not_authorize_contact_read_import(self):
        self.approve(operation="edit")
        with self.assertRaises(SurfaceDenied):
            await self.run_import()
        self.assertEqual(self.calls, [])

    async def test_all_authorized_or_none_visibility_never_disclose_to_guest(self):
        self.approve(scope="all_authorized")
        with self.assertRaises(SurfaceDenied):
            await self.run_import()
        self.approve(visibility="none")
        with self.assertRaises(SurfaceDenied):
            await self.run_import()
        self.assertEqual(self.calls, [])

    async def test_other_tenant_and_wrong_contact_never_contact_runner(self):
        self.approve()
        with self.assertRaises(SurfaceDenied):
            await self.run_import(contact="contact_2")
        with self.assertRaises(SurfaceDenied):
            await self.run_import(contact="contact_b1")
        with self.assertRaises(SurfaceDenied):
            await self.run_import(caller=B)
        self.assertEqual(self.calls, [])

    async def test_forged_surface_plugin_export_or_visibility_fails(self):
        self.approve()
        entry = self.entry()
        for bad in (
            replace(entry, tenant_id="tenant-b"),
            replace(entry, declaration=Contribution("on_event", SURFACE, 1)),
            replace(entry, identity=VerifiedArtifact(PLUGIN, INST, "c" * 64)),
        ):
            with self.subTest(bad=bad), self.assertRaises(SurfaceDenied):
                await self.run_import(entry=bad)
        self.assertEqual(self.calls, [])

    async def test_unauthorized_actor_policy_blocks_even_approved_grant(self):
        self.approve()
        self.actor_allowed = False
        with self.assertRaises(SurfaceDenied):
            await self.run_import()
        self.assertEqual(self.calls, [])

    async def test_guest_must_request_import_not_just_forge_proposal(self):
        self.approve()
        self.client.invoke = lambda *a, **k: 52
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_guest_second_import_is_denied(self):
        self.approve()
        def malicious(identity, *, runner_generation, read_engagement):
            value = read_engagement()
            self.assertEqual(value, 4)
            read_engagement()  # Host has already consumed one-time context
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_out_of_bounds_guest_candidate_denied_no_core_effect(self):
        self.approve()
        self.client.invoke = lambda identity, *, runner_generation, read_engagement: (
            read_engagement() + 100
        )
        with self.assertRaises(SurfaceDenied):
            await self.run_import()
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_grant_revoke_and_regrant_after_guest_import_blocks_old_reply(self):
        grant = self.approve()
        waiting, release = threading.Event(), threading.Event()
        def paused(identity, *, runner_generation, read_engagement):
            scalar = read_engagement()
            waiting.set()
            if not release.wait(5):
                raise AssertionError("import release timeout")
            return 48 + scalar
        self.client.invoke = paused
        pending = asyncio.create_task(self.run_import())
        self.assertTrue(await asyncio.to_thread(waiting.wait, 2))
        installation = ScopedInstallation.from_host("tenant-a", self.artifact, 4)
        self.scoped.revoke_by_host(
            installation, grant,
            authorized_actor="alice", approver=A, user_confirmed=True,
        )
        self.approve()
        release.set()
        with self.assertRaises(SurfaceDenied):
            await pending
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_preflight_grant_revocation_before_import_blocks_guest_data(self):
        grant = self.approve()
        installation = ScopedInstallation.from_host("tenant-a", self.artifact, 4)
        def revoked_before_import(identity, *, runner_generation, read_engagement):
            self.scoped.revoke_by_host(
                installation, grant,
                authorized_actor="alice", approver=A, user_confirmed=True,
            )
            self.approve()
            return 48 + read_engagement()
        self.client.invoke = revoked_before_import
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_session_revocation_during_guest_import_blocks_response(self):
        self.approve()
        def revoke(identity, *, runner_generation, read_engagement):
            scalar = read_engagement()
            self.authority.revoke_session_by_host(
                self.session, authorized_actor="alice", user_confirmed=True,
            )
            return 48 + scalar
        self.client.invoke = revoke
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_contact_revision_change_after_guest_read_blocks_reply(self):
        self.approve()
        def change(identity, *, runner_generation, read_engagement):
            scalar = read_engagement()
            with self.contacts._lock, self.contacts._db() as db:
                db.execute(
                    """UPDATE crm_fixture_contacts
                       SET engagement_level=5, revision=revision+1
                       WHERE tenant_id='tenant-a' AND contact_id='contact_1'"""
                )
            return 48 + scalar
        self.client.invoke = change
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_disabled_install_during_guest_import_blocks_reply(self):
        self.approve()
        def disable(identity, *, runner_generation, read_engagement):
            scalar = read_engagement()
            self.authority.disable_installation_by_host(
                self.artifact, tenant_id="tenant-a",
                authorized_actor="alice", user_confirmed=True,
            )
            return 48 + scalar
        self.client.invoke = disable
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_core_acl_change_during_guest_import_blocks_reply(self):
        self.approve()
        def deny(identity, *, runner_generation, read_engagement):
            scalar = read_engagement()
            self.authority.set_actor_access_by_host(
                A, resource_id="contact_1", capability=CAP,
                allowed=False, authorized_actor="alice", user_confirmed=True,
            )
            return 48 + scalar
        self.client.invoke = deny
        with self.assertRaises(SurfaceDenied):
            await self.run_import()

    async def test_can_only_bind_exact_protected_core_gateway(self):
        with self.assertRaises(TypeError):
            CoreGuestImportContactAdapter(
                registry=self.registry,
                gateway=CoreContactReadGateway(
                    contacts=self.contacts, authority=self.authority,
                    scoped=self.scoped, runner_generation=4,
                    host_session_for=lambda caller: self.session,
                    actor_may_read=lambda caller, contact: True,
                ),
                runner=self.client, scoped=self.scoped,
                authority=self.authority,
                actor_may_dispatch=lambda *args: True,
            )


@unittest.skipUnless(REAL_RUNNER, "nonroot Linux and compiled real Rust Runner required")
class RealBrokeredGuestImportWitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.socket = Path(tmp.name) / "brokered-import.sock"
        self.proc = None
        self.broker = PermissionBroker(Path(tmp.name) / "grant.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            Path(tmp.name) / "contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=0,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=1, priority=0,
        )
        info = subprocess.run(
            [RUNNER_BIN, "--brokered-fixture-info"],
            capture_output=True, text=True, timeout=8, check=True,
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
        )
        f = json.loads(info.stdout)
        self.assertEqual(f["plugin_id"], PLUGIN)
        self.assertEqual(f["generation"], 4)
        self.assertEqual(
            f["import"], "postmaster:brokered-contact/contact-read@0.1.0#read-engagement",
        )
        self.artifact = VerifiedArtifact(
            f["plugin_id"], f["installation_id"], f["artifact_sha256"],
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
            A, resource_id="contact_1", capability=CAP,
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.registry = SurfaceRegistry(
            [surface()], can_publish=lambda art, point: True,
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
            actor_may_read=lambda caller, contact:
                caller == A and contact == "contact_1",
            expected_plugin_id=PLUGIN,
        )
        self.client = RunnerBrokeredContactClient(
            self.socket, expected_runner_uid=os.getuid(),
        )
        self.adapter = CoreGuestImportContactAdapter(
            registry=self.registry, gateway=self.gateway,
            runner=self.client, scoped=self.scoped,
            authority=self.authority,
            actor_may_dispatch=lambda caller, entry, point, resource:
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

    def approve(self, *, scope="selected", visibility="full"):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, 4),
            PermissionRequest("contacts", "list_full"),
            scope=scope, visibility=visibility,
            allowed_resources=("contact_1",) if scope == "selected" else (),
            authorized_actor="alice", approver=A, user_confirmed=True,
        )

    async def evaluate(self, *, caller=A, contact_id="contact_1"):
        entry = self.registry.discover(A, SURFACE)[0]
        return await self.adapter.evaluate(
            caller, entry, contact_id=contact_id,
        )

    async def test_real_guest_initiates_wit_contact_import_and_brokered_core_read(self):
        self.approve()
        await self.start_runner()
        proposal = await self.evaluate()
        self.assertEqual((proposal.tenant_id, proposal.contact_id,
                          proposal.contact_revision, proposal.scalar_value),
                         ("tenant-a", "contact_1", 1, 52))
        self.assertEqual(self.contacts.read_for(A, "contact_1")["priority"], 0)
        self.assertEqual(self.contacts.outbox_for(A), [])
        await asyncio.to_thread(self.proc.wait, 5)
        self.assertFalse(self.socket.exists())

    async def test_without_grant_guest_cannot_connect_or_read_core_service(self):
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_foreign_tenant_and_contact_denied_before_runner(self):
        self.approve()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(caller=B)
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(contact_id="contact_b1")
        self.assertFalse(self.socket.exists())

    async def test_no_visibility_and_broad_grants_cannot_read_contact(self):
        self.approve(visibility="none")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve(scope="all_authorized")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_unauthenticated_runner_peer_is_rejected(self):
        self.approve()
        await self.start_runner()
        bad = RunnerBrokeredContactClient(
            self.socket, expected_runner_uid=os.getuid() + 1,
        )
        self.adapter._runner = bad
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_real_runner_denies_dev_metadata_without_opt_in(self):
        env = dict(os.environ)
        env.pop("POSTMASTER_V10_DEV_ONLY", None)
        run = subprocess.run(
            [RUNNER_BIN, "--brokered-fixture-info"],
            capture_output=True, text=True, timeout=8, env=env,
        )
        self.assertNotEqual(run.returncode, 0)


if __name__ == "__main__":
    unittest.main()

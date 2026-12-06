"""Real typed guest-selected Core service slots with independent ACL/grants.

A fixed Wasmtime guest requests contacts.read_engagement (slot 0) and
contacts.read_priority (slot 1). The Runner cannot grant itself access:
Core separately checks both exact installation-scoped grants and actor ACLs.
No live Postmaster contacts or production runtime is used.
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
from postmaster.plugin_core_service_registry_v10 import CoreInvocationServiceRegistry
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from postmaster.plugin_multi_wit_service_dispatch_v10 import (
    CoreMultiWitServiceAdapter, MultiServiceProposal,
)
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest
from postmaster.plugin_runner_multiservice_ipc_v10 import (
    RunnerMultiServiceClient,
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
PLUGIN = "com.postmaster.multi-service"
INSTALL = "inst_multi1234"
SURFACE = "contacts.service.lookup"


def service_surface():
    return Surface(SURFACE, "service", 1, "request", "a" * 64, "contacts.list_full")


class SetupMixin:
    """Same paired real Core SQLite services for unit and actual Wasmtime."""

    def make_stack(self, path: Path, artifact: VerifiedArtifact, *,
                   generation: int, real: bool) -> None:
        self.socket = path / "service.sock"
        self.broker = PermissionBroker(path / "broker.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.contacts = ContactStore(
            path / "contacts.sqlite",
            broker=self.broker, authority_required=True,
        )
        self.contacts.seed_by_host(
            contact_id="contact_1", tenant_id="tenant-a",
            engagement_level=4, priority=2,
        )
        self.contacts.seed_by_host(
            contact_id="contact_2", tenant_id="tenant-a",
            engagement_level=1, priority=3,
        )
        self.contacts.seed_by_host(
            contact_id="contact_b1", tenant_id="tenant-b",
            engagement_level=0, priority=1,
        )
        self.artifact = artifact
        self.generation = generation
        self.authority.activate_installation_by_host(
            artifact, tenant_id="tenant-a", generation=generation,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            A, authenticated_actor="alice", verified_login=True,
            ttl_seconds=3600,
        )
        for operation in ("list_full", "priority_view"):
            self.authority.set_actor_access_by_host(
                A, resource_id="contact_1", capability=f"contacts.{operation}",
                allowed=True, authorized_actor="alice", user_confirmed=True,
            )
        self.allowed = True
        self.registry = SurfaceRegistry(
            [service_surface()],
            can_publish=lambda art, point: True,
            can_publish_tenant=lambda tenant, art, point:
                tenant == "tenant-a" and art == artifact,
            can_view=lambda caller, point: caller == A,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=entry.tenant_id, generation=generation,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            artifact, [Contribution("on_service", SURFACE, 1)],
            tenant_id="tenant-a",
        )
        self.client = RunnerMultiServiceClient(
            self.socket, expected_runner_uid=os.getuid() or 1000,
        )
        self.observed = []
        if not real:
            def fixture(identity, *, runner_generation, invocation_id, read_slot):
                self.observed.append(("start", identity, runner_generation, invocation_id))
                zero = read_slot(0)
                one = read_slot(1)
                self.observed.extend((("slot", 0, zero), ("slot", 1, one)))
                return 100 + zero * 8 + one
            self.client.invoke = fixture
        self.services = CoreInvocationServiceRegistry(
            authority=self.authority, scoped=self.scoped,
        )
        self.adapter = CoreMultiWitServiceAdapter(
            contacts=self.contacts,
            authority=self.authority, scoped=self.scoped,
            registry=self.registry, runner=self.client,
            services=self.services, runner_generation=generation,
            host_session_for=lambda caller: self.session,
            actor_may_read=lambda caller, resource, slot:
                self.allowed and caller == A and resource == "contact_1" and slot in (0, 1),
            actor_may_dispatch=lambda caller, entry, surface, resource:
                self.allowed and caller == A and resource == "contact_1",
        )

    def approve(self, operation: str, *, scope="selected", visibility="full"):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, self.generation),
            PermissionRequest("contacts", operation),
            scope=scope, visibility=visibility,
            allowed_resources=("contact_1",) if scope == "selected" else (),
            authorized_actor="alice", approver=A, user_confirmed=True,
        )

    def approve_both(self):
        return self.approve("list_full"), self.approve("priority_view")

    async def evaluate(self, caller=A, contact_id="contact_1", entry=None):
        return await self.adapter.evaluate(
            caller,
            entry if entry is not None else self.registry.discover(A, SURFACE)[0],
            contact_id=contact_id,
        )

    def revoke(self, grant: int):
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, self.generation),
            grant,
            authorized_actor="alice", approver=A, user_confirmed=True,
        )


class UnitCoreMultiServiceTests(SetupMixin, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.make_stack(
            Path(temp.name), VerifiedArtifact(PLUGIN, INSTALL, "b" * 64),
            generation=5, real=False,
        )

    async def test_real_domain_values_disclosed_only_on_two_guest_callbacks(self):
        self.approve_both()
        read_slots = []
        old = self.adapter._read_field
        def observed(ctx, slot):
            read_slots.append((slot, len(self.observed)))
            return old(ctx, slot)
        self.adapter._read_field = observed
        result = await self.evaluate()
        self.assertIsInstance(result, MultiServiceProposal)
        self.assertEqual(
            (result.tenant_id, result.contact_id, result.contact_revision, result.proposed_scalar),
            ("tenant-a", "contact_1", 1, 134),
        )
        self.assertEqual(read_slots, [(0, 1), (1, 1)])
        self.assertRegex(self.observed[0][3], "^[0-9a-f]{32}$")
        self.assertEqual(self.contacts.read_for(A, "contact_1")["priority"], 2)
        self.assertEqual(self.contacts.outbox_for(A), [])
        self.assertEqual(self.services._leases, {})

    async def test_both_operations_require_independent_explicit_grants(self):
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve("priority_view")
        result = await self.evaluate()
        self.assertEqual(result.proposed_scalar, 134)

    async def test_only_priority_permission_is_not_equivalent_to_contact_list(self):
        self.approve("priority_view")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_broad_or_no_visibility_grants_are_never_sufficient(self):
        self.approve("list_full")
        self.approve("priority_view", scope="all_authorized")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.approve("priority_view", visibility="none")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_read_permission_not_enough_for_priority_actor_acl(self):
        self.approve_both()
        self.authority.set_actor_access_by_host(
            A, resource_id="contact_1", capability="contacts.priority_view",
            allowed=False, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_other_contact_tenant_principal_cannot_reach_runner(self):
        self.approve_both()
        for contact, caller in (
            ("contact_2", A), ("contact_b1", A), ("contact_1", B),
        ):
            with self.assertRaises(SurfaceDenied):
                await self.evaluate(caller=caller, contact_id=contact)
        self.assertEqual(self.observed, [])

    async def test_wrong_service_surface_or_artifact_denied(self):
        self.approve_both()
        entry = self.registry.discover(A, SURFACE)[0]
        for forged in (
            replace(entry, tenant_id="tenant-b"),
            replace(entry, declaration=Contribution("on_event", SURFACE, 1)),
            replace(entry, identity=VerifiedArtifact(PLUGIN, INSTALL, "c"*64)),
        ):
            with self.assertRaises(SurfaceDenied):
                await self.evaluate(entry=forged)
        self.assertEqual(self.observed, [])

    async def test_guest_cannot_request_unregistered_service_slot(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            return 100 + read_slot(99)
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_guest_cannot_call_a_slot_twice(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            read_slot(0)
            read_slot(0)
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_guest_cannot_skip_second_service_even_with_valid_looking_scalar(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            return 134 if read_slot(0) == 4 else 0
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_guest_cannot_forge_proposal_from_authorized_fields(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            read_slot(0)
            read_slot(1)
            return 141
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_revoke_regrant_priority_between_callbacks_blocks_data(self):
        _, old = self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            engagement = read_slot(0)
            self.revoke(old)
            self.approve("priority_view")
            return 100 + engagement * 8 + read_slot(1)
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_revoke_regrant_engagement_after_both_reads_blocks_result(self):
        old, _ = self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            a, b = read_slot(0), read_slot(1)
            self.revoke(old)
            self.approve("list_full")
            return 100 + a * 8 + b
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_revoke_priority_acl_between_slots_fails_closed(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            first = read_slot(0)
            self.authority.set_actor_access_by_host(
                A, resource_id="contact_1", capability="contacts.priority_view",
                allowed=False, authorized_actor="alice", user_confirmed=True,
            )
            return 100 + first * 8 + read_slot(1)
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_contact_revision_change_after_first_service_blocks_final_reply(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            value0 = read_slot(0)
            with self.contacts._lock, self.contacts._db() as db:
                db.execute(
                    """UPDATE crm_fixture_contacts SET revision=revision+1, priority=3
                       WHERE tenant_id='tenant-a' AND contact_id='contact_1'"""
                )
            value1 = read_slot(1)
            return 100 + value0 * 8 + value1
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_service_retirement_after_callback_invalidates_proposal(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            a, b = read_slot(0), read_slot(1)
            self.services.retire_by_host("contacts", "read_priority")
            return 100 + a * 8 + b
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_session_revoke_after_both_callbacks_invalidates_proposal(self):
        self.approve_both()
        def malicious(identity, *, runner_generation, invocation_id, read_slot):
            a, b = read_slot(0), read_slot(1)
            self.authority.revoke_session_by_host(
                self.session, authorized_actor="alice", user_confirmed=True,
            )
            return 100 + a * 8 + b
        self.client.invoke = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_timeout_closes_both_contexts_and_denies_late_service_import(self):
        self.approve_both()
        started, resumed = threading.Event(), threading.Event()
        outcomes = []
        def delayed(identity, *, runner_generation, invocation_id, read_slot):
            started.set()
            resumed.wait(timeout=4)
            try:
                read_slot(0)
            except SurfaceDenied:
                outcomes.append("denied")
            return 0
        self.client.invoke = delayed
        self.adapter._timeout = .15
        task = asyncio.create_task(self.evaluate())
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        with self.assertRaises(SurfaceDenied):
            await task
        self.assertEqual(self.services._leases, {})
        resumed.set()
        for _ in range(25):
            if outcomes:
                break
            await asyncio.sleep(.02)
        self.assertEqual(outcomes, ["denied"])
        self.assertEqual(self.contacts.outbox_for(A), [])

    async def test_two_successful_invocations_have_fresh_service_receipts(self):
        self.approve_both()
        first, second = await self.evaluate(), await self.evaluate()
        self.assertEqual(first, second)
        self.assertNotEqual(self.observed[0][3], self.observed[3][3])
        self.assertEqual(self.services._leases, {})

    async def test_guest_domain_read_does_not_mutate_core_contact_or_outbox(self):
        self.approve_both()
        before = self.contacts.read_for(A, "contact_1")
        await self.evaluate()
        self.assertEqual(self.contacts.read_for(A, "contact_1"), before)
        self.assertEqual(self.contacts.outbox_for(A), [])


@unittest.skipUnless(REAL_RUNNER, "nonroot Linux and compiled real Rust Runner required")
class RealMultiServiceWitTests(SetupMixin, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.proc = None
        info = subprocess.run(
            [RUNNER_BIN, "--multi-service-fixture-info"],
            capture_output=True, text=True, timeout=8, check=True,
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
        )
        fixture = json.loads(info.stdout)
        self.assertEqual(fixture["plugin_id"], PLUGIN)
        self.assertEqual(fixture["generation"], 5)
        self.assertEqual(
            fixture["slots"], ["contacts.list_full", "contacts.priority_view"],
        )
        self.make_stack(
            Path(temp.name),
            VerifiedArtifact(
                fixture["plugin_id"], fixture["installation_id"],
                fixture["artifact_sha256"],
            ),
            generation=fixture["generation"], real=True,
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

    async def test_real_wasmtime_guest_selects_both_authorized_core_services(self):
        self.approve_both()
        await self.start_runner()
        proposal = await self.evaluate()
        self.assertEqual(proposal.proposed_scalar, 134)
        self.assertEqual(proposal.contact_revision, 1)
        self.assertEqual(self.services._leases, {})
        self.assertEqual(self.contacts.outbox_for(A), [])
        await asyncio.to_thread(self.proc.wait, 5)

    async def test_real_wasmtime_guest_two_fresh_core_invocations(self):
        self.approve_both()
        await self.start_runner(connections=2)
        a, b = await self.evaluate(), await self.evaluate()
        self.assertEqual((a.proposed_scalar, b.proposed_scalar), (134, 134))
        self.assertEqual(self.services._leases, {})
        await asyncio.to_thread(self.proc.wait, 5)

    async def test_no_priority_grant_refuses_start_before_real_guest(self):
        self.approve("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())
        self.assertEqual(self.services._leases, {})

    async def test_broad_priority_grant_refuses_start_before_real_guest(self):
        self.approve("list_full")
        self.approve("priority_view", scope="all_authorized")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())

    async def test_revoked_priority_during_first_real_guest_import_traps(self):
        _, priority_grant = self.approve_both()
        original = self.adapter._read_field
        def revoke_after_read(ctx, slot):
            result = original(ctx, slot)
            if slot == 0:
                self.revoke(priority_grant)
                self.approve("priority_view")
            return result
        self.adapter._read_field = revoke_after_read
        await self.start_runner()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})
        self.assertEqual(self.contacts.outbox_for(A), [])
        await asyncio.to_thread(self.proc.wait, 5)

    async def test_wrong_runner_uid_cannot_supply_core_service_data(self):
        self.approve_both()
        await self.start_runner()
        self.adapter._runner = RunnerMultiServiceClient(
            self.socket, expected_runner_uid=os.getuid()+1,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_real_wasmtime_fixture_requires_dev_opt_in(self):
        env = dict(os.environ)
        env.pop("POSTMASTER_V10_DEV_ONLY", None)
        run = subprocess.run(
            [RUNNER_BIN, "--multi-service-fixture-info"],
            capture_output=True, text=True, timeout=8, env=env,
        )
        self.assertNotEqual(run.returncode, 0)


if __name__ == "__main__":
    unittest.main()

"""Real typed Rust/Wasmtime extension WIT -> Core authority/grant fence tests.

No production plugin, email, WebGUI or network effect. The Runner is a
development-only import-free fixture with one bounded scalar export. When the
compiled Rust binary is unavailable, real-IPC tests are explicitly skipped.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from postmaster.plugin_authority_ledger_v10 import (
    CoreAuthorityLedger, verify_authority_under_broker_fence, AuthorityDenied,
)
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, Surface, SurfaceDenied, SurfaceRegistry,
)
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginPermissionDenied,
)
from postmaster.plugin_runner_ipc_v10 import (
    RunnerIPCError, RunnerIPCRejected, RunnerProbeClient,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact
from postmaster.plugin_wit_extension_dispatch_v10 import (
    CoreWitExtensionDispatcher, ExtensionProposal, ExtensionProposalRejected,
)

RUNNER_BIN = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
LINUX_NONROOT = (
    bool(RUNNER_BIN) and os.name == "posix"
    and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")
    and os.getuid() != 0
)
KINDS = ("event", "filter", "guard", "service", "provider", "ui_slot")


def surface_definitions():
    return [
        Surface(
            name="crm." + kind, kind=kind, version=1,
            phase={
                "event": "after_commit",
                "filter": "before_validate",
                "guard": "before_commit",
                "service": "request",
                "provider": "request",
                "ui_slot": "request",
            }[kind],
            schema_digest="a"*64,
            required_capability="contacts.edit",
        ) for kind in KINDS
    ]


def contributions():
    return [
        Contribution("on_" + kind, "crm." + kind, 1)
        for kind in KINDS
    ]


class CoreExtensionFenceWithoutRunner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.broker = PermissionBroker(Path(tmp.name) / "grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.artifact = VerifiedArtifact(
            "com.postmaster.extensions", "inst_extensions123", "a" * 64,
        )
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=3,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            self.caller, authenticated_actor="alice",
            verified_login=True, ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.identity = ScopedInstallation.from_host(
            "tenant-a", self.artifact, 3,
        )
        self.grant_id = self.scoped.grant_by_host(
            self.identity, PermissionRequest("contacts", "edit"),
            scope="selected", allowed_resources=("contact_1",),
            authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )

    def ticket(self):
        return self.authority.issue_ticket(
            self.caller, self.artifact, host_session_id=self.session,
            resource_id="contact_1", capability="contacts.edit",
        )

    def decision(self):
        return self.scoped.authorize(
            self.identity, PermissionRequest("contacts", "edit", "contact_1"),
        )

    def fenced(self, ticket, decision):
        with self.broker._lock, self.broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            verify_authority_under_broker_fence(
                db, ticket, caller=self.caller, artifact=self.artifact,
                resource_id="contact_1", capability="contacts.edit",
            )
            self.scoped.verify_decision_under_broker_fence(
                db, decision, PermissionRequest("contacts", "edit", "contact_1"),
            )

    def test_scoped_extension_grant_and_authority_verified_same_reservation(self):
        self.fenced(self.ticket(), self.decision())

    def test_post_preflight_grant_revocation_fails_closed(self):
        ticket, decision = self.ticket(), self.decision()
        self.scoped.revoke_by_host(
            self.identity, self.grant_id,
            authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.fenced(ticket, decision)

    def test_post_preflight_session_revocation_fails_closed(self):
        ticket, decision = self.ticket(), self.decision()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(AuthorityDenied):
            self.fenced(ticket, decision)

    def test_post_preflight_actor_acl_revocation_fails_closed(self):
        ticket, decision = self.ticket(), self.decision()
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=False, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(AuthorityDenied):
            self.fenced(ticket, decision)

    def test_post_preflight_install_disable_fails_closed(self):
        ticket, decision = self.ticket(), self.decision()
        self.authority.disable_installation_by_host(
            self.artifact, tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(AuthorityDenied):
            self.fenced(ticket, decision)

    def test_generation_change_invalidates_ticket_and_previous_grant(self):
        ticket, decision = self.ticket(), self.decision()
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=4,
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(AuthorityDenied):
            self.fenced(ticket, decision)

    def test_other_tenant_decision_cannot_replace_approved_grant(self):
        ticket, decision = self.ticket(), self.decision()
        evil = ScopedInstallation.from_host("tenant-b", self.artifact, 3)
        from dataclasses import replace
        with self.assertRaises(PluginPermissionDenied):
            self.fenced(ticket, replace(decision, installation=evil))

    def test_concurrent_revoke_blocks_on_broker_write_reservation(self):
        ticket, decision = self.ticket(), self.decision()
        entered = threading.Event()
        release = threading.Event()
        order = []

        def hold_reservation():
            with self.broker._lock, self.broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                verify_authority_under_broker_fence(
                    db, ticket, caller=self.caller,
                    artifact=self.artifact, resource_id="contact_1",
                    capability="contacts.edit",
                )
                self.scoped.verify_decision_under_broker_fence(
                    db, decision, PermissionRequest("contacts", "edit", "contact_1"),
                )
                entered.set()
                if not release.wait(6):
                    raise AssertionError("test release timed out")
            order.append("fence")

        def revoke():
            self.scoped.revoke_by_host(
                self.identity, self.grant_id,
                authorized_actor="alice", user_confirmed=True,
                approver=self.caller,
            )
            order.append("revoke")

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(hold_reservation)
            self.assertTrue(entered.wait(4))
            b = pool.submit(revoke)
            try:
                time.sleep(0.10)
                self.assertFalse(b.done(), "grant revoke bypassed held fence")
            finally:
                release.set()
            a.result(timeout=5)
            b.result(timeout=5)
        self.assertEqual(order, ["fence", "revoke"])
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                self.identity, PermissionRequest("contacts", "edit", "contact_1"),
            )


@unittest.skipUnless(LINUX_NONROOT, "nonroot Linux + compiled real Rust Runner required")
class RealWitExtensionRunnerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.socket = Path(self.temp.name) / "extensions.sock"
        self.proc = None
        self.broker = PermissionBroker(Path(self.temp.name) / "grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.foreign = TrustedCaller("bob", "tenant-b")
        result = subprocess.run(
            [RUNNER_BIN, "--extension-fixture-info"],
            capture_output=True, text=True, timeout=8, check=True,
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
        )
        import json
        self.fixture = json.loads(result.stdout)
        self.artifact = VerifiedArtifact(
            self.fixture["plugin_id"], self.fixture["installation_id"],
            self.fixture["artifact_sha256"],
        )
        self.assertEqual(self.artifact.plugin_id, "com.postmaster.extensions")
        self.assertEqual(self.fixture["generation"], 3)
        self.assertEqual(tuple(self.fixture["supported_kinds"]), KINDS)
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=3,
            authorized_actor="alice", user_confirmed=True,
        )
        self.session = self.authority.start_session_by_host(
            self.caller, ttl_seconds=3600,
            authenticated_actor="alice", verified_login=True,
        )
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.sessions = {"alice": self.session}
        self.actor_allowed = True
        self.registry = SurfaceRegistry(
            surface_definitions(),
            can_publish=lambda art, point: True,
            can_publish_tenant=lambda tenant, art, point:
                tenant == "tenant-a" and art == self.artifact,
            can_view=lambda caller, point:
                isinstance(caller, TrustedCaller)
                and caller == self.caller,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity, tenant_id=entry.tenant_id, generation=3,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            self.artifact, contributions(), tenant_id="tenant-a",
        )
        self.client = RunnerProbeClient(
            self.socket, expected_runner_uid=os.getuid(),
        )
        self.dispatcher = CoreWitExtensionDispatcher(
            runner=self.client,
            surfaces=self.registry,
            authority=self.authority, scoped=self.scoped,
            runner_generation=3,
            host_session_for=lambda caller: self.sessions[caller.principal_id],
            actor_may_consume=lambda caller, entry, point, resource:
                self.actor_allowed and caller == self.caller and resource == "contact_1",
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
            raise AssertionError("Runner socket did not start")

    def approve(self, resources=("contact_1",), *, scope="selected"):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a", self.artifact, 3),
            PermissionRequest("contacts", "edit"),
            scope=scope,
            allowed_resources=resources if scope == "selected" else (),
            authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )

    async def propose(self, kind, value=3, *, resource="contact_1"):
        entry = self.registry.discover(self.caller, "crm." + kind)[0]
        return await self.dispatcher.propose(
            self.caller, entry, surface_kind=kind,
            resource_id=resource, scalar_input=value,
        )

    async def test_real_wit_executes_six_kinds_with_no_core_effect(self):
        self.approve()
        await self.start_runner(6)
        for kind_id, kind in enumerate(KINDS):
            result = await self.propose(kind, 3)
            self.assertIsInstance(result, ExtensionProposal)
            self.assertEqual(result.scalar_value, kind_id * 16 + 3)
            self.assertEqual(result.surface_name, "crm." + kind)
            self.assertEqual(result.surface_kind, kind)
            self.assertEqual(result.tenant_id, "tenant-a")
            self.assertEqual(result.installation_id, self.artifact.installation_id)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_permission_audit WHERE event='granted'"
            ).fetchone()[0], 1)
        await asyncio.to_thread(self.proc.wait, 5)
        self.assertFalse(self.socket.exists(), "bounded six-connection Runner completed")

    async def test_no_grant_denies_before_real_runner_transport(self):
        with self.assertRaises(SurfaceDenied):
            await self.propose("event")
        self.assertFalse(self.socket.exists())

    async def test_other_tenant_does_not_discover_or_dispatch(self):
        for kind in KINDS:
            with self.assertRaises(SurfaceDenied):
                self.registry.discover(self.foreign, "crm." + kind)
            entry = self.registry.discover(self.caller, "crm." + kind)[0]
            with self.assertRaises(SurfaceDenied):
                await self.dispatcher.propose(
                    self.foreign, entry, surface_kind=kind,
                    resource_id="contact_1", scalar_input=3,
                )
        self.assertFalse(self.socket.exists())

    async def test_broad_grant_does_not_override_actor_acl(self):
        self.approve(scope="all_authorized")
        self.actor_allowed = False
        with self.assertRaises(SurfaceDenied):
            await self.propose("service")
        self.assertFalse(self.socket.exists())

    async def test_cross_resource_selected_scope_denied_without_runner(self):
        self.approve()
        entry = self.registry.discover(self.caller, "crm.event")[0]
        with self.assertRaises(SurfaceDenied):
            await self.dispatcher.propose(
                self.caller, entry, surface_kind="event",
                resource_id="contact_2", scalar_input=2,
            )
        self.assertFalse(self.socket.exists())

    async def test_invalid_input_and_surface_export_are_denied_before_runner(self):
        self.approve()
        entry = self.registry.discover(self.caller, "crm.service")[0]
        for kind, scalar in (
            ("other", 2), ("service", 8), ("service", -1),
            ("service", True), ("service", "3"), ("service", 3.5),
        ):
            with self.subTest(kind=kind, scalar=scalar):
                with self.assertRaises(SurfaceDenied):
                    await self.dispatcher.propose(
                        self.caller, entry, surface_kind=kind,
                        resource_id="contact_1", scalar_input=scalar,
                    )
        with self.assertRaises(SurfaceDenied):
            await self.dispatcher.propose(
                self.caller, entry, surface_kind="event",
                resource_id="contact_1", scalar_input=3,
            )
        self.assertFalse(self.socket.exists())

    async def test_missing_session_denied_before_runner(self):
        self.approve()
        self.authority.revoke_session_by_host(
            self.session, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.propose("guard")

    async def test_real_runner_stale_generation_denied_before_wit(self):
        self.approve()
        self.authority.activate_installation_by_host(
            self.artifact, tenant_id="tenant-a", generation=4,
            authorized_actor="alice", user_confirmed=True,
        )
        # Persisted install generation has advanced; strict surface becomes hidden.
        self.assertEqual(self.registry.discover(self.caller, "crm.service"), ())

    async def test_real_ipc_rejects_wrong_runner_uid(self):
        await self.start_runner(1)
        attacker = RunnerProbeClient(
            self.socket, expected_runner_uid=os.getuid() + 1,
        )
        with self.assertRaises(RunnerIPCRejected):
            await asyncio.to_thread(
                attacker.evaluate_extension, self.artifact,
                runner_generation=3, surface_kind="event", input_value=2,
            )

    async def test_real_ipc_rejects_unknown_kind_or_scalar(self):
        with self.assertRaises(ValueError):
            self.client.evaluate_extension(
                self.artifact, runner_generation=3,
                surface_kind="delete_mail", input_value=1,
            )
        with self.assertRaises(ValueError):
            self.client.evaluate_extension(
                self.artifact, runner_generation=3,
                surface_kind="event", input_value=8,
            )

    async def test_revocation_after_wit_preflight_does_not_return_proposal(self):
        self.approve()
        started, release = threading.Event(), threading.Event()

        def delayed(*args, **kwargs):
            started.set()
            if not release.wait(5):
                raise AssertionError("synthetic transport not released")
            return 35

        # Artificial pause covers the real async preflight->response gap,
        # while test_real_wit_executes... covers actual Wasmtime execution.
        self.client.evaluate_extension = delayed
        entry = self.registry.discover(self.caller, "crm.guard")[0]
        pending = asyncio.create_task(self.dispatcher.propose(
            self.caller, entry, surface_kind="guard",
            resource_id="contact_1", scalar_input=3,
        ))
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        grant = self.scoped.authorize(
            ScopedInstallation.from_host("tenant-a", self.artifact, 3),
            PermissionRequest("contacts", "edit", "contact_1"),
        )
        self.scoped.revoke_by_host(
            grant.installation, grant.grant_id,
            authorized_actor="alice", user_confirmed=True, approver=self.caller,
        )
        release.set()
        with self.assertRaises(SurfaceDenied):
            await pending

    async def test_actor_acl_revocation_mid_guest_execution_fails_closed(self):
        self.approve()
        started, release = threading.Event(), threading.Event()

        def delayed(*args, **kwargs):
            started.set()
            if not release.wait(5):
                raise AssertionError("synthetic transport not released")
            return 35

        self.client.evaluate_extension = delayed
        pending = asyncio.create_task(self.propose("guard"))
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        self.authority.set_actor_access_by_host(
            self.caller, resource_id="contact_1",
            capability="contacts.edit", allowed=False,
            authorized_actor="alice", user_confirmed=True,
        )
        release.set()
        with self.assertRaises(SurfaceDenied):
            await pending

    async def test_plugin_disable_mid_guest_execution_blocks_all_surfaces(self):
        self.approve()
        started, release = threading.Event(), threading.Event()

        def delayed(*args, **kwargs):
            started.set()
            if not release.wait(5):
                raise AssertionError("synthetic transport not released")
            return 3

        self.client.evaluate_extension = delayed
        pending = asyncio.create_task(self.propose("event"))
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        self.authority.disable_installation_by_host(
            self.artifact, tenant_id="tenant-a",
            authorized_actor="alice", user_confirmed=True,
        )
        release.set()
        with self.assertRaises(SurfaceDenied):
            await pending
        for kind in KINDS:
            self.assertEqual(self.registry.discover(self.caller, "crm." + kind), ())

    async def test_guest_output_cannot_exceed_core_contract(self):
        self.approve()
        self.client.evaluate_extension = lambda *a, **k: 0xFFFF_FFFF
        with self.assertRaises(ExtensionProposalRejected):
            await self.propose("guard")

    async def test_dev_gate_refuses_fixture_metadata_without_explicit_opt_in(self):
        env = dict(os.environ)
        env.pop("POSTMASTER_V10_DEV_ONLY", None)
        result = subprocess.run(
            [RUNNER_BIN, "--extension-fixture-info"],
            capture_output=True, text=True, timeout=8, env=env,
        )
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

"""End-to-end typed WIT guest -> Core domain change with independently checked ACLs.

All fixtures are synthetic, use a real Rust/Wasmtime child and real SQLite
Permission Broker, but do not touch live mail/contacts. No production wiring.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from postmaster.plugin_access_jwt_v10 import (
    AccessAuthenticationDenied, CloudflareAccessVerifier, CoreAccessSessionBridge,
)
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore, CrmWitProposalDispatcher, ProposalRejected
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest, PluginIdentity
from postmaster.plugin_scoped_permissions_v10 import ScopedPermissionBroker, ScopedInstallation
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient, RunnerIPCRejected
from postmaster.plugin_tool_catalog_v10 import CatalogDenied, ToolDeclaration, TrustedCaller, VerifiedArtifact

RUNNER_BIN = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
LINUX_NONROOT = (
    bool(RUNNER_BIN)
    and os.name == "posix"
    and hasattr(socket, "SO_PEERCRED")
    and hasattr(os, "getuid")
    and os.getuid() != 0
)


@unittest.skipUnless(LINUX_NONROOT, "compiled Rust Runner and nonroot Linux required")
class CrmWitVerticalSlice(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.socket = Path(self.temp.name) / "runner.sock"
        self.proc = None
        self.caller = TrustedCaller("alice", "tenant-a")
        self.foreign = TrustedCaller("mallory", "tenant-b")
        self.broker = PermissionBroker(Path(self.temp.name) / "plugin_grants.sqlite")
        self.scoped = ScopedPermissionBroker(self.broker)
        self.authority = CoreAuthorityLedger(self.broker)
        self.store = ContactStore(Path(self.temp.name) / "core_contacts.sqlite", broker=self.broker, authority_required=True)
        self.store.seed_by_host(contact_id="contact_1", tenant_id="tenant-a", engagement_level=2)
        self.store.seed_by_host(contact_id="contact_2", tenant_id="tenant-a", engagement_level=5)
        self.store.seed_by_host(contact_id="contact_3", tenant_id="tenant-b", engagement_level=2)
        self.store.seed_by_host(contact_id="contact_4", tenant_id="tenant-a", engagement_level=4)
        info = subprocess.run(
            [RUNNER_BIN, "--fixture-info"],
            capture_output=True, text=True, timeout=8,
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
            check=True,
        )
        self.fixture = json.loads(info.stdout)
        self.identity = VerifiedArtifact(
            self.fixture["plugin_id"], self.fixture["installation_id"],
            self.fixture["artifact_sha256"],
        )
        self.assertEqual(self.identity.plugin_id, "com.postmaster.crm")
        self.assertEqual(self.fixture["generation"], 2)
        self.session = self.authority.start_session_by_host(
            self.caller, ttl_seconds=3600, authenticated_actor="alice",
            verified_login=True,
        )
        self.verified_core_sessions = {"alice": self.session}
        self.verified_principals = {"alice"}
        self.authority.activate_installation_by_host(
            self.identity, tenant_id="tenant-a",
            generation=self.fixture["generation"],
            authorized_actor="alice", user_confirmed=True,
        )
        for contact_id in ("contact_1", "contact_2", "contact_4"):
            self.authority.set_actor_access_by_host(
                self.caller, resource_id=contact_id,
                capability="contacts.edit", allowed=True,
                authorized_actor="alice", user_confirmed=True,
            )
        self.client = RunnerProbeClient(self.socket, expected_runner_uid=os.getuid())
        self.allowed = {"contact_1", "contact_2", "contact_4"}
        self.actor_allowed = True
        self.tenant = "tenant-a"
        self.audit = []
        self.runner_dispatches = 0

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
            [RUNNER_BIN, "--ipc-smoke", str(self.socket), str(os.getuid()), str(connections)],
            env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="1"),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        for _ in range(120):
            if self.socket.exists():
                break
            if self.proc.poll() is not None:
                raise AssertionError("runner failed: " + self.proc.stderr.read().decode("utf-8", "replace")[:2000])
            await asyncio.sleep(.025)
        else:
            raise AssertionError("Runner socket startup failed")

    def grant(self, *, scope="selected", resources=("contact_1", "contact_2", "contact_4"), identity=None):
        target = identity or self.identity
        installation = ScopedInstallation.from_host(
            self.tenant, target, self.fixture["generation"],
        )
        return self.scoped.grant_by_host(
            installation,
            PermissionRequest("contacts", "edit"),
            scope=scope, allowed_resources=resources if scope == "selected" else (),
            visibility="none", authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )

    def host_catalog(self, *, transport=None):
        dispatcher = CrmWitProposalDispatcher(
            runner=self.client, runner_generation=self.fixture["generation"], contacts=self.store,
            authority=self.authority, host_session_for=lambda caller: self.verified_core_sessions[caller.principal_id],
        )

        def allowed_resource(caller, entry, request, decision):
            if request.resource_id not in self.allowed:
                return False
            try:
                self.store.read_for(caller, request.resource_id)
            except CatalogDenied:
                return False
            return True

        async def counted(caller, entry, args, pre_effect):
            self.runner_dispatches += 1
            return await (transport or dispatcher)(caller, entry, args, pre_effect)

        host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: self.tenant,
            can_discover=lambda caller, entry: caller.principal_id in self.verified_principals,
            actor_may_invoke=lambda caller, entry: self.actor_allowed,
            resource_for_capability=lambda caller, entry, request, args: args.get("target"),
            actor_resource_acl=allowed_resource,
            audit=lambda event, caller, entry: self.audit.append(event),
            dispatch_to_runner=counted,
            scoped_broker=self.scoped,
            installation_generation=lambda entry: self.fixture["generation"],
            installation_active=lambda caller, entry: self.authority.is_active_installation(
                entry.identity, tenant_id=caller.tenant_id,
                generation=self.fixture["generation"],
            ),
        )
        catalog = host.catalog(multi_tenant=True)
        self.declare(catalog)
        return catalog

    def declare(self, catalog, identity=None):
        catalog.register(identity or self.identity, [
            ToolDeclaration(
                export_name="propose_priority",
                title="CRM prioritize contact",
                purpose="Propose contact priority via sandboxed WIT then Core validates and writes",
                category="crm", risk="write", required_capabilities=("contacts.edit",),
                input_schema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "minLength": 3, "maxLength": 64},
                        "expected_revision": {"type": "integer", "minimum": 1, "maximum": 2000000000},
                    },
                    "required": ["target", "expected_revision"], "additionalProperties": False,
                },
            )
        ], tenant_id=self.tenant)

    async def call(self, catalog, *, contact="contact_1", revision=1, caller=None):
        user = caller or self.caller
        visible = catalog.search(self.caller, "prioritize")["results"]
        if not visible:
            raise CatalogDenied("plugin unavailable under persisted installation authority")
        visible = visible[0]
        return await catalog.invoke(
            user, visible["tool_id"],
            {"target": contact, "expected_revision": revision},
            visible["schema_digest"],
        )

    def record(self, contact="contact_1"):
        return self.store.read_for(self.caller, contact)

    async def test_real_wit_executes_then_core_validates_and_commits(self):
        self.grant()
        await self.start_runner()
        catalog = self.host_catalog()
        result = await self.call(catalog)
        self.assertEqual(result, {"contact_id": "contact_1", "priority": 3, "revision": 2})
        self.assertEqual(self.record()["priority"], 3)
        events = self.store.outbox_for(self.caller)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "crm.priority.updated.v1")
        self.assertEqual(events[0]["proposed_priority"], 3)
        self.assertEqual(self.audit, ["attempt", "authorized", "pre_effect", "completed"])

    async def test_guest_returns_invalid_priority_core_rejects_without_write(self):
        self.grant()
        await self.start_runner()
        catalog = self.host_catalog()
        with self.assertRaises(ProposalRejected):
            await self.call(catalog, contact="contact_2")
        self.assertEqual(self.record("contact_2")["priority"], 0)
        self.assertEqual(self.record("contact_2")["revision"], 1)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    async def test_no_grant_never_contacts_runner_or_db(self):
        catalog = self.host_catalog()
        with self.assertRaises(CatalogDenied):
            await self.call(catalog)
        self.assertEqual(self.runner_dispatches, 0)
        self.assertEqual(self.record()["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    async def test_broad_grant_does_not_override_core_resource_acl(self):
        self.grant(scope="all_authorized")
        self.allowed.discard("contact_1")
        catalog = self.host_catalog()
        with self.assertRaises(CatalogDenied):
            await self.call(catalog)
        self.assertEqual(self.runner_dispatches, 0)
        self.assertEqual(self.record()["revision"], 1)

    async def test_cross_tenant_records_never_disclosed_or_written(self):
        self.grant(scope="all_authorized")
        catalog = self.host_catalog()
        self.assertEqual(catalog.search(self.foreign, "priority")["results"], [])
        with self.assertRaises(CatalogDenied):
            await self.call(catalog, contact="contact_3")
        with self.assertRaises(CatalogDenied):
            await self.call(catalog, caller=self.foreign)
        self.assertEqual(self.runner_dispatches, 0)

    async def test_selected_scope_does_not_expand_on_new_contacts(self):
        self.grant(resources=("contact_1",))
        catalog = self.host_catalog()
        with self.assertRaises(CatalogDenied):
            await self.call(catalog, contact="contact_4")
        self.assertEqual(self.runner_dispatches, 0)

    async def test_stale_revision_refused_before_wasm_execution(self):
        self.grant()
        catalog = self.host_catalog()
        with self.assertRaises(ProposalRejected):
            await self.call(catalog, revision=3)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    async def test_replay_does_not_double_mutate_or_duplicate_outbox(self):
        self.grant()
        await self.start_runner()
        catalog = self.host_catalog()
        await self.call(catalog)
        with self.assertRaises(ProposalRejected):
            await self.call(catalog, revision=1)
        self.assertEqual(self.record()["revision"], 2)
        self.assertEqual(len(self.store.outbox_for(self.caller)), 1)

    async def test_revocation_after_real_wasm_call_prevents_core_write(self):
        grant = self.grant()
        await self.start_runner()
        proposed, resume = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            ticket = self.authority.issue_ticket(
                caller, entry.identity, host_session_id=self.session,
                resource_id=args["target"], capability="contacts.edit",
            )
            row = self.store.read_for(caller, args["target"])
            candidate = await asyncio.to_thread(
                self.client.propose_priority, entry.identity,
                runner_generation=self.fixture["generation"],
                engagement_level=row["engagement_level"],
            )
            proposed.set()
            await resume.wait()
            return self.store.commit_proposal(
                caller=caller, contact_id=args["target"],
                expected_revision=args["expected_revision"],
                candidate=candidate, artifact=entry.identity, pre_effect=pre_effect,
                authority_ticket=ticket,
            )

        catalog = self.host_catalog(transport=deferred)
        task = asyncio.create_task(self.call(catalog))
        await asyncio.wait_for(proposed.wait(), 3)
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host(self.tenant, self.identity, self.fixture["generation"]),
            grant, authorized_actor="alice", user_confirmed=True,
            approver=self.caller,
        )
        resume.set()
        with self.assertRaises(CatalogDenied):
            await task
        self.assertEqual(self.record()["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    async def test_plugin_retirement_after_wasm_prevents_core_write(self):
        self.grant()
        await self.start_runner()
        proposed, resume = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            ticket = self.authority.issue_ticket(
                caller, entry.identity, host_session_id=self.session,
                resource_id=args["target"], capability="contacts.edit",
            )
            level = self.store.read_for(caller, args["target"])["engagement_level"]
            candidate = await asyncio.to_thread(
                self.client.propose_priority, entry.identity,
                runner_generation=self.fixture["generation"], engagement_level=level,
            )
            proposed.set()
            await resume.wait()
            return self.store.commit_proposal(
                caller=caller, contact_id=args["target"],
                expected_revision=args["expected_revision"],
                candidate=candidate, artifact=entry.identity, pre_effect=pre_effect,
                authority_ticket=ticket,
            )

        catalog = self.host_catalog(transport=deferred)
        task = asyncio.create_task(self.call(catalog))
        await asyncio.wait_for(proposed.wait(), 3)
        self.assertTrue(catalog.retire(self.identity, tenant_id=self.tenant))
        resume.set()
        with self.assertRaises(CatalogDenied):
            await task
        self.assertEqual(self.record()["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    async def test_stale_runner_artifact_denies_effect_even_if_broker_approved(self):
        self.grant()
        await self.start_runner()
        catalog = self.host_catalog()
        bad = VerifiedArtifact("com.postmaster.crm", "inst_crm12345", "b"*64)
        self.declare(catalog, bad)
        # A stale new digest cannot acquire a scoped grant from the Core:
        # only the exact active Runner installation can be approved.
        from postmaster.plugin_permissions_v10 import PluginPermissionDenied
        with self.assertRaises(PluginPermissionDenied):
            self.grant(identity=bad)
        with self.assertRaises(CatalogDenied):
            await self.call(catalog)
        self.assertEqual(self.record()["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])


    async def test_real_signed_access_jwt_auth_to_rust_wit_core_commit(self):
        """Real RSA signed Access JWT -> Core session -> broker -> WASM -> DB."""
        def enc(data):
            return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = key.public_key().public_numbers()
        jwks = {"keys": [{
            "kid": "test-key-0001", "kty": "RSA", "alg": "RS256",
            "use": "sig", "n": enc(public.n.to_bytes(
                (public.n.bit_length() + 7) // 8, "big"
            )), "e": enc(public.e.to_bytes(3, "big")),
        }]}
        issuer = "https://sample-team.cloudflareaccess.com"
        aud = "a" * 64
        now = int(time.time())
        first = enc(json.dumps(
            {"alg": "RS256", "kid": "test-key-0001", "typ": "JWT"},
            separators=(",", ":"),
        ).encode())
        second = enc(json.dumps({
            "iss": issuer, "aud": [aud], "type": "app",
            "sub": "access-user-01", "iat": now - 60,
            "exp": now + 1200, "nbf": now - 60,
        }, separators=(",", ":")).encode())
        signature = enc(key.sign(
            (first + "." + second).encode(),
            padding.PKCS1v15(), hashes.SHA256(),
        ))
        token = first + "." + second + "." + signature
        auth = CoreAccessSessionBridge(
            verifier=CloudflareAccessVerifier(
                issuer=issuer, audience=aud, jwks=jwks,
            ),
            authority=self.authority,
            tenant_for_subject=lambda principal:
                "tenant-a" if principal.provider_subject == "access-user-01" else None,
        )
        with self.assertRaises(AccessAuthenticationDenied):
            auth.authenticate_headers({"Cf-Access-Jwt-Assertion": token[:-3] + "AAA"})
        self.assertEqual(self.runner_dispatches, 0)
        verified = auth.authenticate_headers({"Cf-Access-Jwt-Assertion": token})
        self.assertEqual(
            auth.authenticate_headers({"cf-access-jwt-assertion": token}),
            verified,
        )
        self.assertNotEqual(verified.caller.principal_id, "alice")
        self.verified_principals.add(verified.caller.principal_id)
        self.verified_core_sessions[verified.caller.principal_id] = verified.host_session_id
        self.authority.set_actor_access_by_host(
            verified.caller, resource_id="contact_1", capability="contacts.edit",
            allowed=True, authorized_actor="alice", user_confirmed=True,
        )
        self.grant()
        await self.start_runner()
        catalog = self.host_catalog()
        result = await self.call(catalog, caller=verified.caller)
        self.assertEqual(result["priority"], 3)
        self.assertEqual(self.record()["revision"], 2)
        self.assertEqual(len(self.store.outbox_for(self.caller)), 1)
        self.assertEqual(self.runner_dispatches, 1)


    async def _change_authority_after_real_wasm(self, revoke):
        self.grant()
        await self.start_runner()
        proposal_done, resume = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            ticket = self.authority.issue_ticket(
                caller, entry.identity, host_session_id=self.session,
                resource_id=args["target"], capability="contacts.edit",
            )
            level = self.store.read_for(caller, args["target"])["engagement_level"]
            proposed_priority = await asyncio.to_thread(
                self.client.propose_priority, entry.identity,
                runner_generation=self.fixture["generation"],
                engagement_level=level,
            )
            proposal_done.set()
            await resume.wait()
            return self.store.commit_proposal(
                caller=caller, contact_id=args["target"],
                expected_revision=args["expected_revision"],
                candidate=proposed_priority, artifact=entry.identity,
                pre_effect=pre_effect, authority_ticket=ticket,
            )

        catalog = self.host_catalog(transport=deferred)
        call = asyncio.create_task(self.call(catalog))
        await asyncio.wait_for(proposal_done.wait(), 3)
        try:
            revoke()
        finally:
            resume.set()
        with self.assertRaises(CatalogDenied):
            await call
        self.assertEqual(self.record()["priority"], 0)
        self.assertEqual(self.record()["revision"], 1)
        self.assertEqual(self.store.outbox_for(self.caller), [])

    async def test_real_wasm_session_logout_before_commit_is_denied(self):
        await self._change_authority_after_real_wasm(
            lambda: self.authority.revoke_session_by_host(
                self.session, authorized_actor="alice", user_confirmed=True,
            )
        )

    async def test_real_wasm_actor_acl_revocation_before_commit_is_denied(self):
        await self._change_authority_after_real_wasm(
            lambda: self.authority.set_actor_access_by_host(
                self.caller, resource_id="contact_1",
                capability="contacts.edit", allowed=False,
                authorized_actor="alice", user_confirmed=True,
            )
        )

    async def test_real_wasm_plugin_disable_before_commit_is_denied(self):
        await self._change_authority_after_real_wasm(
            lambda: self.authority.disable_installation_by_host(
                self.identity, tenant_id="tenant-a",
                authorized_actor="alice", user_confirmed=True,
            )
        )

    async def test_real_wasm_rejects_replaced_installation_generation(self):
        self.grant()
        await self.start_runner()
        upgraded = VerifiedArtifact(
            self.identity.plugin_id, self.identity.installation_id, "b" * 64
        )
        self.authority.activate_installation_by_host(
            upgraded, tenant_id="tenant-a", generation=3,
            authorized_actor="alice", user_confirmed=True,
        )
        catalog = self.host_catalog()
        with self.assertRaises(CatalogDenied):
            await self.call(catalog)
        self.assertEqual(self.record()["priority"], 0)
        self.assertEqual(self.store.outbox_for(self.caller), [])


if __name__ == "__main__":
    unittest.main()

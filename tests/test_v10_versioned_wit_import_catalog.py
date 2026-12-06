"""Pinned versioned WIT import catalog: real Rust, Core ACL and per-slot grants.

This suite reuses the established v10 synthetic Core contact SQLite fixture,
but exercises a separate versioned ABI/manifest-digest path. No production
mail/contact data are used and installer pinning is trusted host-only.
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

from test_v10_wit_typed_multiservice import (
    SetupMixin, A, B, PLUGIN, INSTALL, SURFACE, REAL_RUNNER, RUNNER_BIN,
)
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry, CoreServiceDefinition,
)
from postmaster.plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog, WitImportDefinition, WitImportManifest,
    WIT_ABI, contact_fixture_manifest,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_multi_wit_service_dispatch_v10 import (
    MultiServiceProposal,
)
from postmaster.plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from postmaster.plugin_runner_ipc_v10 import RunnerIPCError
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_versioned_wit_service_dispatch_v10 import (
    CoreVersionedMultiWitServiceAdapter,
)


def install_versioned_adapter(stack, *, fixture_client: bool) -> None:
    services = CoreInvocationServiceRegistry(
        authority=stack.authority, scoped=stack.scoped,
    )
    stack.adapter = CoreVersionedMultiWitServiceAdapter(
        contacts=stack.contacts,
        authority=stack.authority, scoped=stack.scoped,
        registry=stack.registry, runner=stack.client,
        services=services, runner_generation=stack.generation,
        host_session_for=lambda caller: stack.session,
        actor_may_read=lambda caller, resource, slot:
            stack.allowed and caller == A and resource == "contact_1" and slot in (0, 1),
        actor_may_dispatch=lambda caller, entry, surface, resource:
            stack.allowed and caller == A and resource == "contact_1",
    )
    stack.services = stack.adapter.services
    stack.catalog = stack.adapter.catalog
    stack.manifest = contact_fixture_manifest()
    if fixture_client:
        def fixture(identity, *, runner_generation, invocation_id,
                    abi, manifest_sha256, read_slot):
            stack.observed.append(
                ("start", identity, runner_generation,
                 invocation_id, abi, manifest_sha256),
            )
            first = read_slot(0)
            second = read_slot(1)
            stack.observed.extend((("slot", 0, first), ("slot", 1, second)))
            return 100 + 8 * first + second
        stack.client.invoke_versioned = fixture


class VersionedCatalogUnitTests(SetupMixin, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.make_stack(
            Path(temp.name), VerifiedArtifact(PLUGIN, INSTALL, "b" * 64),
            generation=5, real=False,
        )
        install_versioned_adapter(self, fixture_client=True)

    def pin(self, manifest=None, *, installer=True):
        return self.catalog.pin_by_host(
            tenant_id="tenant-a", artifact=self.artifact,
            generation=self.generation,
            manifest=manifest or self.manifest,
            verified_installer=installer,
        )

    async def test_canonical_manifest_has_stable_digest_and_exact_version(self):
        a = contact_fixture_manifest()
        b = contact_fixture_manifest()
        self.assertEqual(a, b)
        self.assertEqual(a.abi, WIT_ABI)
        self.assertEqual(a.digest, b.digest)
        self.assertRegex(a.digest, "^[0-9a-f]{64}$")
        self.assertEqual(
            [(x.slot,x.operation,x.required_capability,x.max_value)
             for x in a.imports],
            [(0,"read_engagement","contacts.list_full",5),
             (1,"read_priority","contacts.priority_view",3)],
        )

    async def test_installer_declarations_are_not_plugin_grants(self):
        self.pin()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])
        self.assertEqual(self.services._leases, {})

    async def test_exact_pinned_manifest_and_both_user_grants_run_guest(self):
        self.approve_both()
        snap = self.pin()
        result = await self.evaluate()
        self.assertIsInstance(result, MultiServiceProposal)
        self.assertEqual((result.tenant_id, result.contact_id,
                          result.contact_revision, result.proposed_scalar),
                         ("tenant-a", "contact_1", 1, 134))
        self.assertEqual(self.observed[0][4:], (WIT_ABI, snap.digest))
        self.assertEqual(self.contacts.outbox_for(A), [])
        self.assertEqual(self.services._leases, {})

    async def test_no_catalog_snapshot_denies_even_when_both_grants_exist(self):
        self.approve_both()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_one_grant_does_not_authorize_another_import(self):
        self.pin()
        self.approve("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])
        self.approve("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar, 134)

    async def test_changed_wit_version_is_rejected_at_manifest_validation(self):
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI.replace("0.1.0", "0.2.0"), 1,
                              self.manifest.imports)
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI, 2, self.manifest.imports)
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI, 1, tuple())
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI, 1,
                              tuple(reversed(self.manifest.imports)))
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI, 1,
                              (self.manifest.imports[0],)*2)

    async def test_undeclared_or_invalid_capability_is_not_pinnable(self):
        with self.assertRaises(ValueError):
            WitImportDefinition(16,"contacts","read_priority","contacts.priority_view",0,3)
        with self.assertRaises(ValueError):
            WitImportDefinition(0,"contacts","read_priority","contacts.priority_view",0,3,2)
        with self.assertRaises(ValueError):
            WitImportDefinition(0,"contacts","read_priority","contacts.priority_view",0,33)
        with self.assertRaises(ValueError):
            WitImportDefinition(0,"contacts","read_priority","contacts.priority_view",True,3)

    async def test_wrong_service_capability_or_return_bounds_cannot_be_pinned(self):
        changed = replace(self.manifest.imports[1],
                          required_capability="contacts.list_full")
        wrong = WitImportManifest(WIT_ABI,1,
                                  (self.manifest.imports[0], changed))
        with self.assertRaises(SurfaceDenied):
            self.pin(wrong)
        changed = replace(self.manifest.imports[1], max_value=5)
        with self.assertRaises(SurfaceDenied):
            self.pin(WitImportManifest(
                WIT_ABI,1,(self.manifest.imports[0],changed),
            ))

    async def test_installer_must_be_explicit_and_active(self):
        with self.assertRaises(SurfaceDenied):
            self.pin(installer=False)
        with self.assertRaises(SurfaceDenied):
            self.catalog.pin_by_host(
                tenant_id="tenant-b", artifact=self.artifact,
                generation=5, manifest=self.manifest,
                verified_installer=True,
            )
        self.assertEqual(self.catalog.pinned_count_by_host(), 0)

    async def test_foreign_plugin_or_generation_cannot_reuse_manifest(self):
        snap = self.pin()
        with self.assertRaises(SurfaceDenied):
            self.catalog.current_for_host(
                tenant_id="tenant-b", artifact=self.artifact,
                generation=5, abi=WIT_ABI,
            )
        with self.assertRaises(SurfaceDenied):
            self.catalog.current_for_host(
                tenant_id="tenant-a", artifact=self.artifact,
                generation=6, abi=WIT_ABI,
            )
        with self.assertRaises(SurfaceDenied):
            self.catalog.current_for_host(
                tenant_id="tenant-a",
                artifact=VerifiedArtifact(PLUGIN, INSTALL, "f"*64),
                generation=5, abi=WIT_ABI,
            )
        self.assertIs(self.catalog.current_for_host(
            tenant_id="tenant-a", artifact=self.artifact,
            generation=5, abi=WIT_ABI,
        ),snap)

    async def test_duplicate_active_pin_requires_explicit_retirement(self):
        a = self.pin()
        with self.assertRaises(SurfaceDenied):
            self.pin()
        self.assertFalse(self.catalog.retire_by_host(
            tenant_id="tenant-a", artifact=self.artifact, generation=4,
        ))
        self.assertTrue(self.catalog.retire_by_host(
            tenant_id="tenant-a", artifact=self.artifact, generation=5,
        ))
        with self.assertRaises(SurfaceDenied):
            self.catalog.assert_current(a)
        b = self.pin()
        self.assertIsNot(a,b)
        self.assertEqual(a.digest,b.digest)

    async def test_old_manifest_does_not_survive_plugin_upgrade(self):
        self.approve_both()
        snap = self.pin()
        old_entry = self.registry.discover(A, SURFACE)[0]
        replacement = VerifiedArtifact(PLUGIN, INSTALL, "f"*64)
        self.authority.activate_installation_by_host(
            replacement, tenant_id="tenant-a", generation=6,
            authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.catalog.assert_current(snap)
        with self.assertRaises(SurfaceDenied):
            await self.evaluate(entry=old_entry)
        with self.assertRaises(SurfaceDenied):
            self.catalog.current_for_host(
                tenant_id="tenant-a", artifact=replacement,
                generation=6, abi=WIT_ABI,
            )
        new = self.catalog.pin_by_host(
            tenant_id="tenant-a", artifact=replacement,
            generation=6, manifest=self.manifest, verified_installer=True,
        )
        self.assertIsNot(new,snap)
        self.assertFalse(self.catalog.retire_by_host(
            tenant_id="tenant-a", artifact=self.artifact, generation=5,
        ))
        self.assertIs(self.catalog.current_for_host(
            tenant_id="tenant-a", artifact=replacement,
            generation=6, abi=WIT_ABI,
        ),new)

    async def test_retired_contract_blocks_inflight_guest_before_second_read(self):
        self.approve_both()
        self.pin()
        def malicious(identity, *, runner_generation, invocation_id,
                      abi, manifest_sha256, read_slot):
            value = read_slot(0)
            self.catalog.retire_by_host(
                tenant_id="tenant-a", artifact=identity,
                generation=runner_generation,
            )
            return 100 + 8*value + read_slot(1)
        self.client.invoke_versioned = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_retirement_after_both_calls_blocks_final_return(self):
        self.approve_both()
        self.pin()
        def malicious(identity, *, runner_generation, invocation_id,
                      abi, manifest_sha256, read_slot):
            a,b = read_slot(0),read_slot(1)
            self.catalog.retire_by_host(
                tenant_id="tenant-a", artifact=identity,
                generation=runner_generation,
            )
            return 100 + 8*a + b
        self.client.invoke_versioned = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases, {})

    async def test_user_revocation_then_regrant_cannot_reuse_old_import_ticket(self):
        first, _ = self.approve_both()
        self.pin()
        def malicious(identity, *, runner_generation, invocation_id,
                      abi, manifest_sha256, read_slot):
            a,b = read_slot(0),read_slot(1)
            self.revoke(first)
            self.approve("list_full")
            return 100 + 8*a + b
        self.client.invoke_versioned = malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_priority_service_disappearing_invalidates_catalog(self):
        self.approve_both()
        self.pin()
        self.services.retire_by_host("contacts","read_priority")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_broad_permission_not_granted_by_pinned_import(self):
        self.pin()
        self.approve("list_full")
        self.approve("priority_view",scope="all_authorized")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.observed, [])

    async def test_fake_guest_cannot_change_snapshot_after_preflight(self):
        self.approve_both()
        snap = self.pin()
        def malicious(identity, *, runner_generation, invocation_id,
                      abi, manifest_sha256, read_slot):
            a,b=read_slot(0),read_slot(1)
            self.catalog.retire_by_host(
                tenant_id="tenant-a", artifact=identity,
                generation=runner_generation,
            )
            self.pin()
            return 100 + 8*a + b
        self.client.invoke_versioned=malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertIsNot(snap, self.catalog.current_for_host(
            tenant_id="tenant-a", artifact=self.artifact,
            generation=5, abi=WIT_ABI,
        ))

    async def test_two_separate_invocations_use_original_contract_but_fresh_ids(self):
        self.approve_both()
        self.pin()
        a,b = await self.evaluate(), await self.evaluate()
        self.assertEqual(a,b)
        self.assertNotEqual(self.observed[0][3], self.observed[3][3])
        self.assertEqual(self.services._leases, {})

    async def test_changed_contact_revision_invalidates_previous_host_reads(self):
        self.approve_both()
        self.pin()
        def malicious(identity, *, runner_generation, invocation_id,
                      abi, manifest_sha256, read_slot):
            first = read_slot(0)
            with self.contacts._lock, self.contacts._db() as db:
                db.execute(
                    "UPDATE crm_fixture_contacts SET revision=revision+1, priority=3 "
                    "WHERE tenant_id='tenant-a' AND contact_id='contact_1'"
                )
            second = read_slot(1)
            return 100 + 8*first + second
        self.client.invoke_versioned=malicious
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_catalog_selected_service_does_not_mutate_domain_or_outbox(self):
        self.approve_both()
        self.pin()
        before=self.contacts.read_for(A,"contact_1")
        await self.evaluate()
        self.assertEqual(self.contacts.read_for(A,"contact_1"),before)
        self.assertEqual(self.contacts.outbox_for(A),[])


@unittest.skipUnless(
    REAL_RUNNER, "nonroot Linux with compiled Rust Wasmtime Runner required",
)
class RealVersionedWitCatalogTests(SetupMixin, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.proc=None
        info=subprocess.run(
            [RUNNER_BIN,"--multi-service-fixture-info"],
            check=True, capture_output=True, text=True, timeout=8,
            env=dict(os.environ,POSTMASTER_V10_DEV_ONLY="1"),
        )
        meta=json.loads(info.stdout)
        self.assertEqual(meta["generation"],5)
        self.make_stack(
            Path(temp.name),
            VerifiedArtifact(
                meta["plugin_id"],meta["installation_id"],
                meta["artifact_sha256"],
            ), generation=meta["generation"],real=True,
        )
        install_versioned_adapter(self,fixture_client=False)
        self.catalog.pin_by_host(
            tenant_id="tenant-a", artifact=self.artifact,
            generation=self.generation,
            manifest=contact_fixture_manifest(),
            verified_installer=True,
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
                    self.proc.stderr.read().decode("utf-8","replace")[:2000]
                )
            await asyncio.sleep(.025)
        else:
            raise AssertionError("Runner startup timed out")

    async def test_actual_rust_guest_both_imports_match_pinned_wit_digest(self):
        self.approve_both()
        await self.start_runner()
        proposal=await self.evaluate()
        self.assertEqual(proposal.proposed_scalar,134)
        self.assertEqual(proposal.contact_revision,1)
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.contacts.outbox_for(A),[])
        await asyncio.to_thread(self.proc.wait,5)

    async def test_two_real_wit_invocations_same_manifest_distinct_contexts(self):
        self.approve_both()
        await self.start_runner(connections=2)
        a,b=await self.evaluate(),await self.evaluate()
        self.assertEqual((a.proposed_scalar,b.proposed_scalar),(134,134))
        self.assertEqual(self.services._leases,{})
        await asyncio.to_thread(self.proc.wait,5)

    async def test_real_guest_revoke_contract_after_first_import_fails_closed(self):
        self.approve_both()
        original=self.adapter._read_field
        def retired(ctx,slot):
            result=original(ctx,slot)
            if slot==0:
                self.catalog.retire_by_host(
                    tenant_id="tenant-a",artifact=self.artifact,
                    generation=self.generation,
                )
            return result
        self.adapter._read_field=retired
        await self.start_runner()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})
        await asyncio.to_thread(self.proc.wait,5)

    async def test_real_guest_missing_second_grant_cannot_start(self):
        self.approve("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertFalse(self.socket.exists())
        self.assertEqual(self.services._leases,{})

    async def test_real_guest_wrong_uid_cannot_supply_core_service_data(self):
        self.approve_both()
        await self.start_runner()
        self.adapter._runner=RunnerMultiServiceClient(
            self.socket,expected_runner_uid=os.getuid()+1,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})


if __name__=="__main__":
    unittest.main()

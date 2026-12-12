"""Real signed Wasmtime WIT contact+provider-GET integration and revocations.

One verified signed multi-service component calls the established WIT
read-scalar(0) contact and read-scalar(1) provider import. The provider
fetch uses a deterministic synthetic TLS peer, but the Rust/Wasmtime,
Ed25519 installer, authenticated Unix IPC, Core SQLite grant ledger and
WIT callbacks are REAL in the optional compiled-Runner CI job.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from postmaster.plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner, CoreHttpsDestination, EgressDenied,
)
from postmaster.plugin_core_egress_quota_v10 import CoreEgressQuotaGate
from postmaster.plugin_core_pinned_https_v10 import CorePinnedHttpsTransport
from postmaster.plugin_core_typed_provider_v10 import (
    CoreTypedProviderWitBridge,CoreTypedProviderDefinition,
    CoreJsonScalarProjection,
)
from postmaster.plugin_core_service_registry_v10 import CoreServiceDefinition
from postmaster.plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog,WIT_ABI, signed_mixed_provider_read_manifest,
)
from postmaster.plugin_signed_mixed_wit_provider_v10 import (
    CoreSignedMixedWitProviderAdapter,MixedTypedProviderProposal,
)
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from test_v10_wit_typed_multiservice import (
    A,PLUGIN,INSTALL,SetupMixin,
)
from test_v10_signed_external_wasm_installer import (
    RUNNER_BIN,REAL_RUNNER,RealSignedWasmInstallerTests,
    signed_bundle,
)
from test_v10_core_pinned_https import (
    FakeConnection,FakeResponse,dns,
)


def install_mixed_service_bindings(stack,*,generation,fixture_client):
    """Trusted Core-only registration, not a guest API."""
    # The signed installer owns the generation; synthetic and real fixtures
    # retain the same exact incarnation for independent grant approvals.
    stack.generation=generation
    services=stack.services
    for name in ("read_engagement","read_priority"):
        services.retire_by_host("contacts",name)
    stack.planner=CoreEgressPolicyPlanner(
        authority=stack.authority,scoped=stack.scoped,
    )
    stack.planner.register_by_host(
        CoreHttpsDestination(
            "linkedin_api","https://api.linkedin.com","/v2/me",
            method="GET",
        ),
        tenant_id="tenant-a",authorized_actor="alice",user_confirmed=True,
    )
    stack.quota=CoreEgressQuotaGate()
    stack.transport=CorePinnedHttpsTransport(
        timeout_seconds=2,max_response_bytes=1024,
        total_deadline_seconds=2,
    )
    stack.provider_definition=CoreTypedProviderDefinition(
        CoreServiceDefinition(
            "provider","read_scalar","provider.read_scalar",0,1,
        ),
        "linkedin_api",
        CoreJsonScalarProjection(("ok",),"boolean"),
    )
    stack.provider_bridge=CoreTypedProviderWitBridge(
        registry=services,planner=stack.planner,
        transport=stack.transport,quota_gate=stack.quota,
    )
    stack.provider_bridge.register_by_host(
        stack.provider_definition,
        authorized_actor="alice",user_confirmed=True,
    )
    stack.catalog=CoreWitImportCatalog(
        authority=stack.authority,services=services,
    )
    stack.adapter=CoreSignedMixedWitProviderAdapter(
        contacts=stack.contacts,
        authority=stack.authority,scoped=stack.scoped,
        registry=stack.registry,runner=stack.client,
        services=stack.services,runner_generation=generation,
        host_session_for=lambda caller:stack.session,
        actor_may_read=lambda caller,resource,slot:
            caller==A and resource=="contact_1" and slot==0,
        actor_may_dispatch=lambda caller,entry,surface,resource:
            caller==A and resource=="contact_1",
        catalog=stack.catalog,
        provider_definition=stack.provider_definition,
    )
    stack.synthetic_events=[]
    if fixture_client:
        def dev_wit(identity,*,runner_generation,invocation_id,
                    abi,manifest_sha256,read_slot):
            stack.synthetic_events.append(("invoked",abi,manifest_sha256))
            first=read_slot(0)
            second=read_slot(1)
            return 100+8*first+second
        stack.client.invoke_versioned=dev_wit
    stack.tls_patch=mock.patch(
        "postmaster.plugin_core_pinned_https_v10._PinnedHttpsConnection",
        FakeConnection,
    )
    stack.resolver_patch=mock.patch(
        "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
        return_value=[dns("8.8.8.8")],
    )
    stack.tls_patch.start()
    stack.resolver_patch.start()
    stack.addCleanup(stack.tls_patch.stop)
    stack.addCleanup(stack.resolver_patch.stop)
    FakeConnection.events=[]
    FakeConnection.on_connect=None
    FakeConnection.response=FakeResponse(
        headers=[("Content-Type","application/json")],
        data=b'{"ok":true,"secret":"RAW_PROVIDER_TOKEN_MUST_NOT_LEAK"}',
    )


def grant_host_permissions(stack,*,network=True,provider=True,contact=True):
    """Three independent host approvals, none minted by signed manifest."""
    identity=ScopedInstallation.from_host(
        "tenant-a",stack.artifact,stack.generation,
    )
    grants={}
    for role,service,operation,resource,visibility in (
        ("contact","contacts","list_full","contact_1","full"),
        ("provider","provider","read_scalar","linkedin_api","full"),
        ("network","network.http","request","linkedin_api","none"),
    ):
        if not {"contact":contact,"provider":provider,"network":network}[role]:
            continue
        capability=service+"."+operation
        stack.authority.set_actor_access_by_host(
            A,resource_id=resource,capability=capability,
            allowed=True,authorized_actor="alice",user_confirmed=True,
        )
        grants[role]=stack.scoped.grant_by_host(
            identity,PermissionRequest(service,operation),
            scope="selected",visibility=visibility,
            allowed_resources=(resource,),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
    return grants


class MixedSignedWitSyntheticTests(SetupMixin,unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.make_stack(
            Path(temp.name),
            VerifiedArtifact(PLUGIN,INSTALL,"b"*64),
            generation=5,real=False,
        )
        install_mixed_service_bindings(
            self,generation=5,fixture_client=True,
        )
        self.snapshot=self.catalog.pin_by_host(
            tenant_id="tenant-a",artifact=self.artifact,
            generation=self.generation,
            manifest=signed_mixed_provider_read_manifest(),
            verified_installer=True,
        )

    async def evaluate(self):
        entry=self.registry.discover(A,"contacts.service.lookup")[0]
        return await self.adapter.evaluate(A,entry,contact_id="contact_1")

    async def test_exact_three_independent_user_approvals_and_raw_provider_isolation(self):
        grant_host_permissions(self)
        result=await self.evaluate()
        self.assertIsInstance(result,MixedTypedProviderProposal)
        self.assertEqual(
            (result.tenant_id,result.contact_id,result.contact_revision,
             result.provider_scalar,result.proposed_scalar),
            ("tenant-a","contact_1",1,1,133),
        )
        self.assertEqual(
            self.synthetic_events,
            [("invoked",WIT_ABI,self.snapshot.digest)],
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(result))
        self.assertNotIn("api.linkedin.com",repr(result))
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.quota.status_by_host().in_flight,0)
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.planner.pending_count_by_host(),0)

    async def test_missing_contact_WIT_grant_never_opens_runner(self):
        grant_host_permissions(self,contact=False)
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.synthetic_events,[])
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})

    async def test_missing_provider_WIT_grant_never_opens_runner(self):
        grant_host_permissions(self,provider=False)
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.synthetic_events,[])
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})

    async def test_missing_network_grant_denies_without_dns_or_socket(self):
        grant_host_permissions(self,network=False)
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.assertEqual(self.services._leases,{})

    async def test_original_network_grant_revoke_after_HTTP_denies_final_result(self):
        grants=grant_host_permissions(self)
        def racing(identity,*,runner_generation,invocation_id,
                   abi,manifest_sha256,read_slot):
            first=read_slot(0)
            second=read_slot(1)
            self.scoped.revoke_by_host(
                ScopedInstallation.from_host("tenant-a",self.artifact,5),
                grants["network"],
                authorized_actor="alice",approver=A,user_confirmed=True,
            )
            return 100+8*first+second
        self.client.invoke_versioned=racing
        with self.assertRaises(EgressDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_original_provider_WIT_grant_revoke_after_HTTP_denies_final_result(self):
        grants=grant_host_permissions(self)
        def racing(identity,*,runner_generation,invocation_id,
                   abi,manifest_sha256,read_slot):
            first=read_slot(0)
            second=read_slot(1)
            self.scoped.revoke_by_host(
                ScopedInstallation.from_host("tenant-a",self.artifact,5),
                grants["provider"],
                authorized_actor="alice",approver=A,user_confirmed=True,
            )
            return 100+8*first+second
        self.client.invoke_versioned=racing
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_signed_manifest_retirement_during_HTTP_denies_final(self):
        grant_host_permissions(self)
        def racing(identity,*,runner_generation,invocation_id,
                   abi,manifest_sha256,read_slot):
            first=read_slot(0)
            second=read_slot(1)
            self.catalog.retire_by_host(
                tenant_id="tenant-a",artifact=self.artifact,generation=5,
            )
            return 100+8*first+second
        self.client.invoke_versioned=racing
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_signed_manifest_cannot_be_substituted_after_preflight(self):
        grant_host_permissions(self)
        self.catalog.retire_by_host(
            tenant_id="tenant-a",artifact=self.artifact,generation=5,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.synthetic_events,[])
        self.assertEqual(FakeConnection.events,[])

    async def test_token_input_and_remote_POST_are_never_passed_to_WIT(self):
        grant_host_permissions(self)
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        self.planner.register_by_host(
            CoreHttpsDestination(
                "linkedin_api","https://api.linkedin.com","/v2/me",
                method="POST",
            ),tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})


@unittest.skipUnless(
    REAL_RUNNER,"nonroot Linux with compiled Rust Wasmtime Runner required",
)
class RealSignedMixedProviderRunnerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.base=RealSignedWasmInstallerTests(
            "test_real_unsigned_or_tampered_component_never_activates_or_loads"
        )
        await self.base.asyncSetUp()
        self.addAsyncCleanup(self.base.asyncTearDown)
        # Reuse the full real Ed25519 publisher fixture but replace the
        # fixed contacts-only WIT contract before any Core activation.
        base=self.base
        base.client=base.adapter._runner
        install_mixed_service_bindings(
            base,generation=1,fixture_client=False,
        )
        # The verified installer must pin the SAME catalog used by the
        # Core dispatcher; a stale contact-only catalog cannot authorize.
        base.installer._catalog=base.catalog
        self.addCleanup(base.tls_patch.stop)
        self.addCleanup(base.resolver_patch.stop)
        mixed=signed_mixed_provider_read_manifest()
        base.package=signed_bundle(
            base.private,base.component,
            wit_changes={"imports":json.loads(
                __import__(
                    "postmaster.plugin_signed_wasm_package_v10",
                    fromlist=["canonical_wit_bytes"],
                ).canonical_wit_bytes(mixed)
            )["imports"]},
            manifest_changes={
                "wit_manifest_sha256":mixed.digest,
                "requested_capabilities":[
                    "contacts.list_full","provider.read_scalar",
                ],
            },
        )

    async def test_real_ed25519_signed_component_calls_core_contact_and_provider(self):
        base=self.base
        installed=base.installer.install_by_host(
            package=base.package,tenant_id="tenant-a",
            installation_id=base.artifact.installation_id,
            actor="alice",user_confirmed=True,
            connections=3,
        )
        base.installed=installed
        base.client=installed.runner.client()
        base.adapter._runner=base.client
        base.registry.install(
            base.artifact,
            [__import__(
                "postmaster.plugin_extension_surfaces_v10",
                fromlist=["Contribution"],
            ).Contribution(
                "on_service","contacts.service.lookup",1,
            )],
            tenant_id="tenant-a",
        )
        base.session=base.authority.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,
            ttl_seconds=3600,
        )
        grants=grant_host_permissions(base)
        entry=base.registry.discover(A,"contacts.service.lookup")[0]
        result=await base.adapter.evaluate(A,entry,contact_id="contact_1")
        self.assertEqual(
            (result.contact_revision,result.provider_scalar,result.proposed_scalar),
            (1,1,133),
        )
        self.assertEqual(len([x for x in FakeConnection.events if x[0]=="send"]),1)
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(result))
        self.assertEqual(base.services._leases,{})
        # The second real signed WASM invocation is NOT allowed to inherit
        # a revoked network grant from the first invocation.
        base.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a",base.artifact,1),
            grants["network"],
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await base.adapter.evaluate(A,entry,contact_id="contact_1")
        self.assertEqual(len([x for x in FakeConnection.events if x[0]=="send"]),1)

    async def test_signed_unreviewed_manifest_cannot_activate_runner(self):
        base=self.base
        mixed=signed_mixed_provider_read_manifest()
        # Correct Ed25519 signature over a contract the Core did not
        # explicitly review: arbitrary grant strings still fail closed.
        alien=signed_bundle(
            base.private,base.component,
            manifest_changes={
                "wit_manifest_sha256":hashlib.sha256(b"alien").hexdigest(),
                "requested_capabilities":["contacts.list_full","provider.read_scalar"],
            },
        )
        with self.assertRaises(SurfaceDenied):
            base.installer.install_by_host(
                package=alien,tenant_id="tenant-a",
                installation_id=base.artifact.installation_id,
                actor="alice",user_confirmed=True,
            )
        self.assertEqual(base.services._leases,{})


if __name__=="__main__":
    unittest.main()

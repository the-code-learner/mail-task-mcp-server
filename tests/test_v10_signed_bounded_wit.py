"""Signed v2 bounded Core WIT: three real selected services and 4 grants.

When a compiled Rust Runner is available, the tests use an actual Ephemeral
Ed25519 signature, an actual 3-slot Wasmtime Component Model, a private
SO_PEERCRED-authenticated socket and Core SQLite grant/contacts ledgers.
Only the Core HTTPS endpoint is synthetic; previous signed v1 real TLS tests
remain independent and are rerun in CI.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner, CoreHttpsDestination, EgressDenied,
)
from postmaster.plugin_core_egress_quota_v10 import CoreEgressQuotaGate
from postmaster.plugin_core_pinned_https_v10 import CorePinnedHttpsTransport
from postmaster.plugin_core_typed_provider_v10 import (
    CoreJsonScalarProjection, CoreTypedProviderDefinition,
    CoreTypedProviderWitBridge,
)
from postmaster.plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry,CoreServiceDefinition,
)
from postmaster.plugin_core_wit_import_catalog_v10 import (
    WIT_ABI,CoreWitImportCatalog,WitImportDefinition,WitImportManifest,
    bounded_three_slot_manifest,
)
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution,SurfaceDenied,
)
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,InvalidPluginPermission,
)
from postmaster.plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_signed_bounded_wit_v10 import (
    CoreSignedBoundedWitAdapter,BoundedWitThreeServiceProposal,
)
from postmaster.plugin_signed_wasm_package_v10 import (
    canonical_wit_bytes, SignedWasmPackageDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from test_v10_core_pinned_https import FakeConnection,FakeResponse,dns
from test_v10_wit_typed_multiservice import (
    A,PLUGIN,INSTALL,SetupMixin,
)
from test_v10_signed_external_wasm_installer import (
    RUNNER_BIN,REAL_RUNNER,RealSignedWasmInstallerTests,signed_bundle,
)


def configure_bounded_provider(stack,*,generation:int,synthetic:bool,host_caller=None):
    # The original 125 cases use default A. A new source-verified JWT Core
    # acceptance may explicitly bind an authenticated distinct principal.
    approved_caller=A if host_caller is None else host_caller
    if not isinstance(approved_caller,TrustedCaller) or approved_caller.tenant_id!="tenant-a":
        raise TypeError("explicit verified tenant-a Core WIT caller required")
    stack.generation=generation
    for name in ("read_engagement","read_priority"):
        stack.services.retire_by_host("contacts",name)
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
        "linkedin_api",CoreJsonScalarProjection(("ok",),"boolean"),
    )
    stack.provider_bridge=CoreTypedProviderWitBridge(
        registry=stack.services,planner=stack.planner,
        transport=stack.transport,quota_gate=stack.quota,
    )
    stack.provider_bridge.register_by_host(
        stack.provider_definition,authorized_actor="alice",
        user_confirmed=True,
    )
    stack.catalog=CoreWitImportCatalog(
        authority=stack.authority,services=stack.services,
    )
    stack.client=RunnerFlexibleServiceClient(
        stack.socket if synthetic else stack.runner_path,
        expected_runner_uid=os.getuid() or 1000,
    )
    stack.adapter=CoreSignedBoundedWitAdapter(
        contacts=stack.contacts,authority=stack.authority,
        scoped=stack.scoped,registry=stack.registry,
        runner=stack.client,services=stack.services,
        runner_generation=generation,
        host_session_for=lambda caller:stack.session,
        actor_may_read=lambda caller,resource,slot:
            caller==approved_caller and resource=="contact_1" and slot in (0,1),
        actor_may_dispatch=lambda caller,entry,surface,resource:
            caller==approved_caller and resource=="contact_1",
        catalog=stack.catalog,
        provider_definition=stack.provider_definition,
    )
    if synthetic:
        def fixture(identity,*,runner_generation,invocation_id,
                    contract,read_slot):
            first=read_slot(0)
            second=read_slot(1)
            third=read_slot(2)
            return 1000+64*first+8*second+third
        stack.client.invoke_signed=fixture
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
        data=b'{"ok":true,"secret":"RAW_PROVIDER_TOKEN_NEVER_GUEST"}',
    )


def grant_approved_services(stack,*,omit:str|None=None):
    approved={}
    incarnation=ScopedInstallation.from_host(
        "tenant-a",stack.artifact,stack.generation,
    )
    for kind,service,operation,resource,visibility in (
        ("contact","contacts","list_full","contact_1","full"),
        ("priority","contacts","priority_view","contact_1","full"),
        ("provider","provider","read_scalar","linkedin_api","full"),
        ("network","network.http","request","linkedin_api","none"),
    ):
        if kind==omit:
            continue
        capability=service+"."+operation
        stack.authority.set_actor_access_by_host(
            A,resource_id=resource,capability=capability,allowed=True,
            authorized_actor="alice",user_confirmed=True,
        )
        approved[kind]=stack.scoped.grant_by_host(
            incarnation,PermissionRequest(service,operation),
            scope="selected",visibility=visibility,
            allowed_resources=(resource,),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
    return approved


class BoundedWitCoreUnitTests(SetupMixin,unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.make_stack(
            Path(tmp.name),VerifiedArtifact(PLUGIN,INSTALL,"b"*64),
            generation=5,real=False,
        )
        configure_bounded_provider(self,generation=5,synthetic=True)
        self.snap=self.catalog.pin_by_host(
            tenant_id="tenant-a",artifact=self.artifact,
            generation=5,manifest=bounded_three_slot_manifest(),
            verified_installer=True,
        )

    async def evaluate(self):
        entry=self.registry.discover(A,"contacts.service.lookup")[0]
        return await self.adapter.evaluate(A,entry,contact_id="contact_1")

    async def test_real_Core_domain_contact_and_three_WIT_scalars_with_four_grants(self):
        grant_approved_services(self)
        result=await self.evaluate()
        self.assertIsInstance(result,BoundedWitThreeServiceProposal)
        self.assertEqual(
            (result.contact_revision,result.provider_scalar,
             result.proposed_scalar),
            (1,1,1273),
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(result))
        self.assertNotIn("api.linkedin.com",repr(result))
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.assertEqual(self.quota.status_by_host().in_flight,0)

    async def test_missing_contact_grant_never_invokes_runner_or_network(self):
        grant_approved_services(self,omit="contact")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})

    async def test_missing_priority_grant_never_invokes_runner_or_network(self):
        grant_approved_services(self,omit="priority")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})

    async def test_missing_provider_grant_never_invokes_runner_or_network(self):
        grant_approved_services(self,omit="provider")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})

    async def test_missing_network_grant_never_opens_TCP(self):
        grant_approved_services(self,omit="network")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.planner.pending_count_by_host(),0)

    async def test_original_network_grant_revocation_after_READ_fails_final(self):
        grants=grant_approved_services(self)
        def racing(identity,*,runner_generation,invocation_id,
                   contract,read_slot):
            a,b,c=read_slot(0),read_slot(1),read_slot(2)
            self.scoped.revoke_by_host(
                ScopedInstallation.from_host("tenant-a",self.artifact,5),
                grants["network"],
                authorized_actor="alice",approver=A,user_confirmed=True,
            )
            return 1000+64*a+8*b+c
        self.client.invoke_signed=racing
        with self.assertRaises(EgressDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_contact_revision_change_during_provider_read_denies(self):
        grant_approved_services(self)
        def racing(identity,*,runner_generation,invocation_id,
                   contract,read_slot):
            a,b=read_slot(0),read_slot(1)
            with self.contacts._lock,self.contacts._db() as db:
                db.execute(
                    "UPDATE crm_fixture_contacts SET revision=revision+1 "
                    "WHERE tenant_id='tenant-a' AND contact_id='contact_1'"
                )
            c=read_slot(2)
            return 1000+64*a+8*b+c
        self.client.invoke_signed=racing
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_original_provider_grant_revocation_after_remote_read(self):
        grants=grant_approved_services(self)
        def racing(identity,*,runner_generation,invocation_id,
                   contract,read_slot):
            a,b,c=read_slot(0),read_slot(1),read_slot(2)
            self.scoped.revoke_by_host(
                ScopedInstallation.from_host("tenant-a",self.artifact,5),
                grants["provider"],
                authorized_actor="alice",approver=A,user_confirmed=True,
            )
            return 1000+64*a+8*b+c
        self.client.invoke_signed=racing
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()

    async def test_version_two_manifest_and_noncontiguous_or_ninth_slot_rejected(self):
        reviewed=bounded_three_slot_manifest()
        self.assertEqual(
            (reviewed.contract_version,tuple(e.slot for e in reviewed.imports)),
            (2,(0,1,2)),
        )
        self.assertRegex(reviewed.digest,r"^[0-9a-f]{64}$")
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI,2,reviewed.imports[:2])
        with self.assertRaises(ValueError):
            WitImportManifest(
                WIT_ABI,2,(reviewed.imports[0],reviewed.imports[2],
                           reviewed.imports[1]),
            )
        with self.assertRaises(ValueError):
            WitImportManifest(WIT_ABI,2,reviewed.imports*3)

    async def test_duplicate_guest_slot_denied_by_Core_service_lease(self):
        grant_approved_services(self)
        def duplicate(identity,*,runner_generation,invocation_id,
                      contract,read_slot):
            read_slot(0)
            read_slot(0)
            return 1000
        self.client.invoke_signed=duplicate
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})


@unittest.skipUnless(
    REAL_RUNNER,"nonroot Linux with compiled Rust Wasmtime Runner required",
)
class RealSignedThreeSlotWitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        base=RealSignedWasmInstallerTests(
            "test_real_unsigned_or_tampered_component_never_activates_or_loads",
        )
        await base.asyncSetUp()
        self.base=base
        self.addAsyncCleanup(base.asyncTearDown)
        # Reuse the signed package verifier and publisher key, but compile
        # the distinct THREE-slot Component Model, never bypass its ABI.
        base.component=subprocess.run(
            [RUNNER_BIN,"--emit-flex-three-slot-component"],
            check=True,capture_output=True,timeout=10,
            env=dict(os.environ,POSTMASTER_V10_DEV_ONLY="1"),
        ).stdout
        base.artifact=VerifiedArtifact(
            PLUGIN,base.artifact.installation_id,
            hashlib.sha256(base.component).hexdigest(),
        )
        configure_bounded_provider(base,generation=1,synthetic=False)
        self.addCleanup(base.tls_patch.stop)
        self.addCleanup(base.resolver_patch.stop)
        signed=bounded_three_slot_manifest()
        base.package=signed_bundle(
            base.private,base.component,
            wit_changes={
                "contract_version":2,
                "imports":json.loads(canonical_wit_bytes(signed))["imports"],
            },
            manifest_changes={
                "wit_manifest_sha256":signed.digest,
                "requested_capabilities":[
                    "contacts.list_full","contacts.priority_view",
                    "provider.read_scalar",
                ],
            },
        )
        base.installer._catalog=base.catalog

    def install(self,*,connections=4):
        base=self.base
        base.installed=base.installer.install_by_host(
            package=base.package,tenant_id="tenant-a",
            installation_id=base.artifact.installation_id,
            actor="alice",user_confirmed=True,
            connections=connections,
        )
        base.adapter._runner=base.installed.runner.flex_client()
        base.registry.install(
            base.artifact,
            [Contribution("on_service","contacts.service.lookup",1)],
            tenant_id="tenant-a",
        )
        base.session=base.authority.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,
            ttl_seconds=3600,
        )
        return grant_approved_services(base)

    async def evaluate(self):
        base=self.base
        entry=base.registry.discover(A,"contacts.service.lookup")[0]
        return await base.adapter.evaluate(A,entry,contact_id="contact_1")

    async def test_real_signed_Wasm_all_three_independent_imports(self):
        grants=self.install()
        first=await self.evaluate()
        self.assertEqual(
            (first.contact_revision,first.provider_scalar,first.proposed_scalar),
            (1,1,1273),
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(first))
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.base.scoped.revoke_by_host(
            ScopedInstallation.from_host(
                "tenant-a",self.base.artifact,1,
            ),
            grants["network"],authorized_actor="alice",approver=A,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})

    async def test_real_signed_Wasm_denied_without_third_WIT_grant(self):
        grants=self.install()
        self.base.scoped.revoke_by_host(
            ScopedInstallation.from_host(
                "tenant-a",self.base.artifact,1,
            ),
            grants["provider"],
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.base.services._leases,{})


if __name__=="__main__":
    unittest.main()

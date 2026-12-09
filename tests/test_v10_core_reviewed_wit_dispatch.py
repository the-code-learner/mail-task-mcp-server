"""Real signed four-slot WIT host review and five independent grants.

Two contact fields, a typed provider HTTPS boolean and a newly registered
masked contact service cross real Rust/Wasmtime via FOUR numeric callbacks.
Original selected grants and service/publisher review remain Core-owned.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from postmaster.plugin_authority_ledger_v10 import (
    AuthorityDenied,
)
from postmaster.plugin_core_egress_policy_v10 import EgressDenied
from postmaster.plugin_core_reviewed_wit_policy_v10 import (
    CoreReviewedSignedWitPolicy,
)
from postmaster.plugin_core_reviewed_wit_dispatch_v10 import (
    CoreReviewedSignedWitServiceAdapter,ReviewedWitNumericProposal,
)
from postmaster.plugin_core_service_registry_v10 import (
    CoreInvocationContext,CoreServiceDefinition,CoreServiceRead,
)
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution,SurfaceDenied,
)
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_signed_wasm_package_v10 import canonical_wit_bytes
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from test_v10_core_pinned_https import FakeConnection
from test_v10_core_reviewed_wit_policy import (
    four_slot_reviewed_manifest,
)
from test_v10_signed_external_wasm_installer import (
    RUNNER_BIN,REAL_RUNNER,RealSignedWasmInstallerTests,
    PublisherFixture,signed_bundle,
)
from test_v10_signed_bounded_wit import (
    configure_bounded_provider,grant_approved_services,
)
from test_v10_wit_typed_multiservice import (
    A,PLUGIN,INSTALL,SetupMixin,
)


@dataclass(frozen=True)
class _MaskedContactReceipt:
    context:CoreInvocationContext
    revision:int
    scalar:int


def configure_four_slot_host(stack,*,generation:int,synthetic:bool,host_caller=None):
    """Trusted Core service registration; not callable by the WASM guest."""
    stack.generation=generation
    approved_caller=A if host_caller is None else host_caller
    if not isinstance(approved_caller,TrustedCaller) or approved_caller.tenant_id!="tenant-a":
        raise TypeError("explicit verified tenant-a Core WIT caller required")
    # Test fixture only: a previously built original four-slot reviewed
    # service must be able to follow a verified external JWT identity,
    # without re-registering its implementation and invalidating signed
    # review fingerprints. This reference is only advanced by an original
    # signed Access bridge in the integrated MCP/Wasmtime acceptance.
    stack._host_caller_ref=[approved_caller]
    # The existing two-service adapter registered the original handlers;
    # each must be explicitly replaced by one host-owned binding before
    # the new signer review captures its implementation identity.
    for service in ("read_engagement","read_priority"):
        stack.services.retire_by_host("contacts",service)

    runner=RunnerFlexibleServiceClient(
        stack.socket if synthetic else stack.runner_path,
        expected_runner_uid=os.getuid() or 1000,
    )
    stack.adapter=CoreReviewedSignedWitServiceAdapter(
        contacts=stack.contacts,authority=stack.authority,
        scoped=stack.scoped,registry=stack.registry,
        runner=runner,services=stack.services,
        runner_generation=generation,
        host_session_for=lambda caller:stack.session,
        actor_may_read=lambda caller,resource,slot:
            caller==stack._host_caller_ref[0] and resource=="contact_1" and slot in (0,1),
        actor_may_dispatch=lambda caller,entry,surface,resource:
            caller==stack._host_caller_ref[0] and resource=="contact_1",
        catalog=stack.catalog,
        policy=stack.policy,
        resource_for_slot=lambda caller,entry,contact_id,snapshot,slot:
            "linkedin_api" if slot==2 else contact_id,
        validate_proposal=lambda values,proposal:
            len(values)==4 and proposal==(
                1000+64*values[0]+8*values[1]+values[2]+512*values[3]
            ),
    )

    def read_masked(context:CoreInvocationContext)->CoreServiceRead:
        if (
            context.resource_id!="contact_1"
            or context.caller!=stack._host_caller_ref[0]
            or context.installation_generation!=generation
            or context.capability!="contacts.list_masked"
            or context.artifact!=stack.artifact
        ):
            raise SurfaceDenied("masked contact Core resource actor denied")
        try:
            with stack.contacts._lock,stack.contacts._db() as db:
                with stack.adapter._fence.transaction(db) as locked:
                    locked.verify_authority(
                        context.authority_ticket,
                        caller=context.caller,artifact=context.artifact,
                        resource_id=context.resource_id,
                        capability=context.capability,
                    )
                    locked.verify_scoped(
                        context.decision.installation,(context.decision,),
                    )
                    row=db.execute(
                        "SELECT engagement_level, revision "
                        "FROM crm_fixture_contacts "
                        "WHERE tenant_id=? AND contact_id=?",
                        (context.caller.tenant_id,context.resource_id),
                    ).fetchone()
                    if row is None:
                        raise SurfaceDenied("Core masked contact unavailable")
                    revision=int(row["revision"])
                    scalar=min(2,int(row["engagement_level"])//2)
                    if revision<1 or not 0<=scalar<=2:
                        raise SurfaceDenied("Core masked contact snapshot invalid")
                    return CoreServiceRead(
                        scalar,_MaskedContactReceipt(
                            context,revision,scalar,
                        ),
                    )
        except (AuthorityDenied,PluginPermissionDenied) as exc:
            raise SurfaceDenied("Core masked domain permission revoked") from exc

    def revalidate_masked(read:CoreServiceRead)->None:
        receipt=read.receipt if isinstance(read,CoreServiceRead) else None
        if (
            not isinstance(receipt,_MaskedContactReceipt)
            or read.scalar!=receipt.scalar
        ):
            raise SurfaceDenied("Core masked contact revision receipt invalid")
        current=read_masked(receipt.context)
        if (
            current.receipt.revision!=receipt.revision
            or current.scalar!=receipt.scalar
        ):
            raise SurfaceDenied("Core masked contact changed during WIT call")

    stack.services.register_by_host(
        CoreServiceDefinition(
            "contacts","read_masked","contacts.list_masked",0,2,
        ),
        read=read_masked,revalidate=revalidate_masked,
    )
    if synthetic:
        def imported(identity,*,runner_generation,invocation_id,
                     contract,read_slot):
            values=tuple(read_slot(slot) for slot in (0,1,2,3))
            return 1000+64*values[0]+8*values[1]+values[2]+512*values[3]
        stack.adapter._runner.invoke_signed=imported


def grant_four_plus_network(stack,*,omit:str|None=None):
    """Return original selected user-approved grant IDs for revocation tests."""
    grants=grant_approved_services(
        stack,omit=omit if omit in (
            "contact","priority","provider","network",
        ) else None,
    )
    # Earlier helper grants original engagement/priority/provider/HTTP,
    # including network visibility=none. Add fifth independently approved
    # Core mask view grant, unless host deliberately withheld it.
    if omit!="masked":
        stack.authority.set_actor_access_by_host(
            A,resource_id="contact_1",capability="contacts.list_masked",
            allowed=True,authorized_actor="alice",user_confirmed=True,
        )
        grants["masked"]=stack.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",stack.artifact,stack.generation),
            PermissionRequest("contacts","list_masked"),
            scope="selected",visibility="full",
            allowed_resources=("contact_1",),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
    return grants


def approve_four_slot_wit_policy(stack,package:bytes):
    verified=stack.verifier.verify(
        package,installation_id=stack.artifact.installation_id,
    )
    reviewed=stack.policy.review_by_host(
        caller=A,tenant_id="tenant-a",
        verified=verified,host_authenticated=True,
        host_is_administrator=True,user_confirmed=True,
    )
    return verified,reviewed


class SyntheticFourSlotWitTests(SetupMixin,PublisherFixture,unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.configure()
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        component=b"\x00asm\x0d\x00\x01\x00"+b"four_slot_signed"
        artifact=VerifiedArtifact(
            PLUGIN,INSTALL,hashlib.sha256(component).hexdigest(),
        )
        self.make_stack(Path(folder.name),artifact,generation=5,real=False)
        configure_bounded_provider(self,generation=5,synthetic=True)
        self.policy=CoreReviewedSignedWitPolicy(
            verifier=self.verifier,catalog=self.catalog,
        )
        configure_four_slot_host(self,generation=5,synthetic=True)
        manifest=four_slot_reviewed_manifest()
        package=signed_bundle(
            self.private,component,
            wit_changes={
                "contract_version":2,
                "imports":json.loads(canonical_wit_bytes(manifest))["imports"],
            },
            manifest_changes={
                "wit_manifest_sha256":manifest.digest,
                "requested_capabilities":[
                    "contacts.list_full","contacts.list_masked",
                    "contacts.priority_view","provider.read_scalar",
                ],
            },
        )
        verified,reviewed=approve_four_slot_wit_policy(self,package)
        snap=self.catalog.pin_by_host(
            tenant_id="tenant-a",artifact=self.artifact,
            generation=5,manifest=verified.wit_contract,
            verified_installer=True,
        )
        self.catalog.bind_signed_package_by_host(
            snapshot=snap,verifier=self.verifier,verified=verified,
        )
        self.catalog.bind_reviewed_policy_by_host(
            snapshot=snap,policy=self.policy,
            review=reviewed,verified=verified,
        )
        self.verified=verified
        self.reviewed=reviewed

    async def evaluate(self):
        entry=self.registry.discover(A,"contacts.service.lookup")[0]
        return await self.adapter.evaluate(A,entry,contact_id="contact_1")

    async def test_real_Core_domain_four_slot_proposal_and_five_grants(self):
        grant_four_plus_network(self)
        result=await self.evaluate()
        self.assertIsInstance(result,ReviewedWitNumericProposal)
        self.assertEqual(
            (result.contact_revision,result.slot_count,result.proposed_scalar),
            (1,4,2297),
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(result))
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.assertEqual(self.quota.status_by_host().in_flight,0)

    async def test_missing_fifth_masked_grant_prevents_guest_execution(self):
        grant_four_plus_network(self,omit="masked")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.services._leases,{})

    async def test_missing_network_grant_prevents_provider_Core_TCP(self):
        grant_four_plus_network(self,omit="network")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.planner.pending_count_by_host(),0)

    async def test_revoked_original_review_after_all_four_reads_denies_finish(self):
        grant_four_plus_network(self)
        original=self.adapter._runner.invoke_signed
        def reenter(*args,**kwargs):
            result=original(*args,**kwargs)
            self.policy.retire_by_host(
                self.reviewed,caller=A,host_authenticated=True,
                host_is_administrator=True,user_confirmed=True,
            )
            return result
        self.adapter._runner.invoke_signed=reenter
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})
        self.assertEqual(self.quota.status_by_host().in_flight,0)

    async def test_original_network_grant_revoke_after_HTTP_denies_final(self):
        grants=grant_four_plus_network(self)
        original=self.adapter._runner.invoke_signed
        def revoke(*args,**kwargs):
            result=original(*args,**kwargs)
            self.scoped.revoke_by_host(
                ScopedInstallation.from_host("tenant-a",self.artifact,5),
                grants["network"],authorized_actor="alice",
                approver=A,user_confirmed=True,
            )
            return result
        self.adapter._runner.invoke_signed=revoke
        with self.assertRaises(EgressDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})

    async def test_replacing_same_named_masked_Core_service_denies_old_review(self):
        grant_four_plus_network(self)
        self.services.retire_by_host("contacts","read_masked")
        self.services.register_by_host(
            CoreServiceDefinition(
                "contacts","read_masked","contacts.list_masked",0,2,
            ),
            read=lambda ctx:CoreServiceRead(1,object()),
            revalidate=lambda read:None,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(self.services._leases,{})


@unittest.skipUnless(
    REAL_RUNNER,"nonroot Linux with compiled signed Rust Wasmtime Runner required",
)
class RealSignedFourSlotWitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        base=RealSignedWasmInstallerTests(
            "test_real_unsigned_or_tampered_component_never_activates_or_loads",
        )
        await base.asyncSetUp()
        self.base=base
        self.addAsyncCleanup(base.asyncTearDown)
        base.component=subprocess.run(
            [RUNNER_BIN,"--emit-flex-four-slot-component"],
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
        base.policy=CoreReviewedSignedWitPolicy(
            verifier=base.verifier,catalog=base.catalog,
        )
        configure_four_slot_host(base,generation=1,synthetic=False)
        manifest=four_slot_reviewed_manifest()
        base.package=signed_bundle(
            base.private,base.component,
            wit_changes={
                "contract_version":2,
                "imports":json.loads(canonical_wit_bytes(manifest))["imports"],
            },
            manifest_changes={
                "wit_manifest_sha256":manifest.digest,
                "requested_capabilities":[
                    "contacts.list_full","contacts.list_masked",
                    "contacts.priority_view","provider.read_scalar",
                ],
            },
        )
        base.verified,base.reviewed=approve_four_slot_wit_policy(
            base,base.package,
        )
        base.installer._catalog=base.catalog
        base.installer._reviewed_policy=base.policy
        base.launcher._reviewed_policy=base.policy

    def install_and_approve(self):
        base=self.base
        base.installed=base.installer.install_by_host(
            package=base.package,tenant_id="tenant-a",
            installation_id=base.artifact.installation_id,
            actor="alice",user_confirmed=True,connections=4,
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
        return grant_four_plus_network(base)

    async def evaluate(self):
        base=self.base
        entry=base.registry.discover(A,"contacts.service.lookup")[0]
        return await base.adapter.evaluate(A,entry,contact_id="contact_1")

    async def test_real_ed25519_four_WIT_imports_and_proposal_with_host_policy(self):
        grants=self.install_and_approve()
        result=await self.evaluate()
        self.assertEqual(
            (result.contact_revision,result.slot_count,result.proposed_scalar),
            (1,4,2297),
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(result))
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})
        self.base.policy.retire_by_host(
            self.base.reviewed,caller=A,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})

    async def test_real_fourth_service_grant_refusal_prevents_WIT_execution(self):
        grants=self.install_and_approve()
        self.base.scoped.revoke_by_host(
            ScopedInstallation.from_host(
                "tenant-a",self.base.artifact,1,
            ),
            grants["masked"],authorized_actor="alice",
            approver=A,user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.base.services._leases,{})


if __name__=="__main__":
    unittest.main()

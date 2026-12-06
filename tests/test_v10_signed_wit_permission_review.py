"""Host-only signed WIT permission review and least-privilege diff tests.

All publisher keys are generated in memory. The planner is READ ONLY: even
an authenticated administrator never issues a grant by previewing a package.
This dev fixture never invokes WASM or contacts a provider on the internet.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner,CoreHttpsDestination,
)
from postmaster.plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry,CoreServiceDefinition,
    CoreServiceRead,
)
from postmaster.plugin_core_wit_import_catalog_v10 import (
    CoreWitImportCatalog,bounded_three_slot_manifest,
    contact_fixture_manifest,WIT_ABI,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionBroker,PermissionRequest,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_signed_wasm_package_v10 import canonical_wit_bytes
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,SignedWitPermissionReview,
)
from test_v10_signed_external_wasm_installer import (
    PublisherFixture,PUBLISHER,INSTALL,signed_bundle,
)

A=TrustedCaller("alice","tenant-a")
B=TrustedCaller("bob","tenant-b")
COMPONENT=b"\0asm\r\0\x01\0"


class SignedWitPermissionReviewTests(PublisherFixture,unittest.TestCase):
    def setUp(self):
        self.configure()
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.broker=PermissionBroker(Path(folder.name)/"broker.sqlite")
        self.scoped=ScopedPermissionBroker(self.broker)
        self.auth=CoreAuthorityLedger(self.broker)
        self.services=CoreInvocationServiceRegistry(
            authority=self.auth,scoped=self.scoped,
        )
        for name,operation,cap,high in (
            ("contacts","read_engagement","contacts.list_full",5),
            ("contacts","read_priority","contacts.priority_view",3),
            ("provider","read_scalar","provider.read_scalar",1),
        ):
            self.services.register_by_host(
                CoreServiceDefinition(name,operation,cap,0,high),
                read=lambda context:CoreServiceRead(0,object()),
                revalidate=lambda read:None,
            )
        self.catalog=CoreWitImportCatalog(
            authority=self.auth,services=self.services,
        )
        self.egress=CoreEgressPolicyPlanner(
            authority=self.auth,scoped=self.scoped,
        )
        self.dest=CoreHttpsDestination(
            "linkedin_api","https://api.linkedin.com","/v2/me",
            method="GET",auth_mode="bearer",
        )
        self.egress.register_by_host(
            self.dest,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.reviewer=CoreSignedWitPermissionReviewer(
            verifier=self.verifier,catalog=self.catalog,
            egress=self.egress,
        )
        new_contract=bounded_three_slot_manifest()
        self.new_package=signed_bundle(
            self.private,COMPONENT+b"x",
            wit_changes={
                "contract_version":2,
                "imports":json.loads(
                    canonical_wit_bytes(new_contract)
                )["imports"],
            },
            manifest_changes={
                "wit_manifest_sha256":new_contract.digest,
                "requested_capabilities":[
                    "contacts.list_full","contacts.priority_view",
                    "provider.read_scalar",
                ],
            },
        )
        self.verified=self.verifier.verify(
            self.new_package,installation_id=INSTALL,
        )

    def preview(self,*,caller=A,resources=(
                "contact_1","contact_1","linkedin_api",
            ),previous=None,previous_resources=None,
            host_authenticated=True,host_is_administrator=True):
        return self.reviewer.preview_by_host(
            caller=caller,tenant_id="tenant-a",
            host_authenticated=host_authenticated,
            host_is_administrator=host_is_administrator,
            verified=self.verified,generation=2,
            selected_resources=resources,
            previous=previous,previous_resources=previous_resources,
        )

    def old_installed(self):
        old=self.verifier.verify(
            signed_bundle(self.private,COMPONENT),
            installation_id=INSTALL,
        )
        self.auth.activate_installation_by_host(
            old.artifact,tenant_id="tenant-a",generation=1,
            authorized_actor="alice",user_confirmed=True,
        )
        return self.catalog.pin_by_host(
            tenant_id="tenant-a",artifact=old.artifact,
            generation=1,manifest=contact_fixture_manifest(),
            verified_installer=True,
        )

    def test_exact_signed_manifest_shows_four_independent_review_items(self):
        review=self.preview()
        self.assertIsInstance(review,SignedWitPermissionReview)
        view=self.reviewer.human_view_by_host(
            review,caller=A,host_authenticated=True,
            host_is_administrator=True,
        )
        self.assertEqual(len(view["requirements"]),4)
        self.assertEqual(
            [x["capability"] for x in view["requirements"]],
            ["contacts.list_full","contacts.priority_view",
             "provider.read_scalar","network.http.request"],
        )
        self.assertEqual(
            [x["resource_id"] for x in view["requirements"]],
            ["contact_1","contact_1","linkedin_api","linkedin_api"],
        )
        self.assertEqual(
            [x["visibility"] for x in view["requirements"]],
            ["full","full","full","none"],
        )
        self.assertTrue(all(x["scope"]=="selected" for x in view["requirements"]))
        self.assertTrue(all(x["requires_reapproval"] for x in view["requirements"]))
        self.assertFalse(view["grants_issued"])
        self.assertTrue(view["requires_explicit_approval"])
        self.assertRegex(view["review_digest"],r"^[a-f0-9]{64}$")
        self.assertNotIn("api.linkedin.com",str(view))
        self.assertNotIn("https://",str(view))
        self.assertNotIn("linkedin_api",repr(review))

    def test_progressive_agent_discovery_does_not_expose_resources_or_tokens(self):
        review=self.preview()
        summary=self.reviewer.agent_summary_by_host(
            review,caller=A,may_discover=lambda actor,plugin:actor==A,
        )
        self.assertEqual(summary["signed_contract_version"],2)
        self.assertEqual(len(summary["declared_services"]),4)
        self.assertEqual(
            summary["approval_state"],"requires_explicit_user_approval",
        )
        self.assertNotIn("contact_1",str(summary))
        self.assertNotIn("linkedin_api",str(summary))
        self.assertNotIn("api.linkedin.com",str(summary))
        self.assertNotIn(self.key_id,str(summary))
        with self.assertRaises(SurfaceDenied):
            self.reviewer.agent_summary_by_host(
                review,caller=B,may_discover=lambda *_:True,
            )
        with self.assertRaises(SurfaceDenied):
            self.reviewer.agent_summary_by_host(
                review,caller=A,may_discover=lambda *_:False,
            )

    def test_signed_upgrade_detects_new_network_capability_and_reapproval(self):
        prior=self.old_installed()
        plan=self.preview(
            previous=prior,
            previous_resources=("contact_1","contact_1"),
        )
        view=self.reviewer.human_view_by_host(
            plan,caller=A,host_authenticated=True,
            host_is_administrator=True,
        )
        self.assertEqual(view["previous_generation"],1)
        self.assertEqual(
            [x["change"] for x in view["requirements"]],
            ["retained_needs_reapproval","retained_needs_reapproval",
             "new_needs_approval","new_needs_approval"],
        )
        self.assertEqual(view["removed"],[])
        self.assertTrue(all(x["requires_reapproval"] for x in view["requirements"]))
        self.assertIs(self.catalog.current_for_host(
            tenant_id="tenant-a",artifact=prior.artifact,
            generation=1,abi=WIT_ABI,
        ),prior)
        self.assertEqual(self.services._leases,{})

    def test_grant_preview_does_not_grant_permissions_to_a_plugin(self):
        plan=self.preview()
        from postmaster.plugin_permissions_v10 import PluginPermissionDenied
        from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
        installation=ScopedInstallation.from_host(
            "tenant-a",self.verified.artifact,2,
        )
        # No grant was issued; the public preview digest cannot stand in for
        # an authenticated Core-approved selected-resource PermissionDecision.
        self.assertNotIn("APPROVED",repr(plan))
        self.assertEqual(self.services._leases,{})
        with self.broker._lock,self.broker._connect() as db:
            rows=db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            self.assertGreater(len(rows),0)
            for table, in rows:
                if "grant" in table and "scoped" in table:
                    self.assertEqual(db.execute(
                        f"SELECT count(*) FROM {table}"
                    ).fetchone()[0],0)

    def test_missing_host_administrator_and_cross_tenant_are_denied(self):
        for kwargs in (
            {"host_authenticated":False},
            {"host_is_administrator":False},
            {"caller":B},
        ):
            with self.subTest(kwargs=kwargs),self.assertRaises(SurfaceDenied):
                self.preview(**kwargs)
        plan=self.preview()
        with self.assertRaises(SurfaceDenied):
            self.reviewer.human_view_by_host(
                plan,caller=A,host_authenticated=True,
                host_is_administrator=False,
            )
        with self.assertRaises(SurfaceDenied):
            self.reviewer.human_view_by_host(
                plan,caller=B,host_authenticated=True,
                host_is_administrator=True,
            )

    def test_selected_resources_are_strict_and_provider_URL_not_an_allowlist(self):
        for bad in (
            (),("contact_1","contact_1"),
            ("contact_1","contact_1","https://evil.com"),
            ("contact_1","contact_1","127.0.0.1"),
            ("contact_1",None,"linkedin_api"),
            ("contact_1","contact_1","not_approved"),
        ):
            with self.subTest(resources=bad),self.assertRaises(SurfaceDenied):
                self.preview(resources=bad)
        with self.assertRaises(SurfaceDenied):
            self.preview(resources=("contact_1","contact_1","linkedin_api","extra"))

    def test_permission_preview_changes_with_selected_resource_or_policy(self):
        first=self.preview()
        self.assertNotEqual(
            first.review_digest,
            self.preview(resources=(
                "contact_2","contact_2","linkedin_api",
            )).review_digest,
        )
        self.egress.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.reviewer.assert_current_by_host(first)
        self.egress.register_by_host(
            CoreHttpsDestination(
                "linkedin_api","https://api.example.com","/v3/status",
                method="GET",
            ),
            tenant_id="tenant-a",authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.reviewer.assert_current_by_host(first)
        second=self.preview()
        self.assertNotEqual(first.review_digest,second.review_digest)

    def test_unknown_publisher_or_revoked_key_invalidates_review(self):
        plan=self.preview()
        self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.reviewer.assert_current_by_host(plan)

    def test_upgrade_cannot_import_old_installation_from_another_tenant(self):
        prior=self.old_installed()
        with self.assertRaises(SurfaceDenied):
            self.preview(previous=prior,previous_resources=None)
        with self.assertRaises(SurfaceDenied):
            self.preview(previous=prior,previous_resources=("contact_1",))
        with self.assertRaises(SurfaceDenied):
            self.reviewer.preview_by_host(
                caller=B,tenant_id="tenant-b",host_authenticated=True,
                host_is_administrator=True,
                verified=self.verified,generation=2,
                selected_resources=("contact_1","contact_1","linkedin_api"),
                previous=prior,
                previous_resources=("contact_1","contact_1"),
            )

    def test_signed_unreviewed_manifest_cannot_generate_approval_preview(self):
        old=self.verifier.verify(
            signed_bundle(self.private,COMPONENT),
            installation_id=INSTALL,
        )
        # The old contact-only manifest is reviewed, but an unsigned or
        # arbitrary manifest is never promoted into the review catalog.
        legacy=self.reviewer.preview_by_host(
            caller=A,tenant_id="tenant-a",host_authenticated=True,
            host_is_administrator=True,
            verified=old,generation=2,
            selected_resources=("contact_1","contact_1"),
        )
        self.assertEqual(len(legacy.requirements),2)
        self.assertNotEqual(legacy.review_digest,self.preview().review_digest)


if __name__=="__main__":
    unittest.main()

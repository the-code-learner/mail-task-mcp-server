"""Host-reviewed signed WIT contract policy: real Ed25519 + Core grant boundary.

The approved contract in this suite has FOUR distinct typed Core services.
Unlike the three development fixtures, only a trusted Core administrator can
enable its exact signed v2 manifest for one publisher key and tenant.
No WASM worker is started by these fast policy tests; the signed four-slot
real Wasmtime test is exercised in the following stacked integration PR.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from postmaster.plugin_core_reviewed_wit_policy_v10 import (
    CoreReviewedSignedWitPolicy,ReviewedSignedWitContract,
)
from postmaster.plugin_core_service_registry_v10 import (
    CoreServiceDefinition,CoreServiceRead,
)
from postmaster.plugin_core_wit_import_catalog_v10 import (
    WitImportManifest,WitImportDefinition,WIT_ABI,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_signed_wasm_installer_v10 import (
    CoreSignedExternalRunnerLauncher,CoreSignedWasmInstaller,
)
from postmaster.plugin_signed_wasm_package_v10 import (
    canonical_wit_bytes,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from test_v10_signed_external_wasm_installer import (
    PUBLISHER,INSTALL,signed_bundle,
)
from test_v10_signed_wit_permission_review import (
    SignedWitPermissionReviewTests,A,COMPONENT,
)

REVIEWER=TrustedCaller("alice","tenant-a")


def four_slot_reviewed_manifest()->WitImportManifest:
    return WitImportManifest(WIT_ABI,2,(
        WitImportDefinition(
            0,"contacts","read_engagement","contacts.list_full",0,5,
        ),
        WitImportDefinition(
            1,"contacts","read_priority","contacts.priority_view",0,3,
        ),
        WitImportDefinition(
            2,"provider","read_scalar","provider.read_scalar",0,1,
        ),
        WitImportDefinition(
            3,"contacts","read_masked","contacts.list_masked",0,2,
        ),
    ))


class CoreReviewedWitPolicyTests(unittest.TestCase):
    def setUp(self):
        fixture=SignedWitPermissionReviewTests(
            "test_exact_signed_manifest_shows_four_independent_review_items",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.catalog=fixture.catalog
        self.auth=fixture.auth
        self.scoped=fixture.scoped
        self.services=fixture.services
        self.verifier=fixture.verifier
        self.egress=fixture.egress
        self.services.register_by_host(
            CoreServiceDefinition(
                "contacts","read_masked","contacts.list_masked",0,2,
            ),
            read=lambda ctx:CoreServiceRead(1,object()),
            revalidate=lambda read:None,
        )
        self.manifest=four_slot_reviewed_manifest()
        self.package=signed_bundle(
            fixture.private,COMPONENT+b"four_slots",
            wit_changes={
                "contract_version":2,
                "imports":json.loads(canonical_wit_bytes(self.manifest))["imports"],
            },
            manifest_changes={
                "wit_manifest_sha256":self.manifest.digest,
                "requested_capabilities":[
                    "contacts.list_full","contacts.list_masked",
                    "contacts.priority_view","provider.read_scalar",
                ],
            },
        )
        self.verified=self.verifier.verify(
            self.package,installation_id=INSTALL,
        )
        self.policy=CoreReviewedSignedWitPolicy(
            verifier=self.verifier,catalog=self.catalog,
        )
        self.reviewer=CoreSignedWitPermissionReviewer(
            verifier=self.verifier,catalog=self.catalog,
            egress=self.egress,reviewed_policy=self.policy,
        )

    def approve(self,*,caller=REVIEWER,tenant_id="tenant-a",
                host_authenticated=True,host_is_administrator=True,
                user_confirmed=True):
        return self.policy.review_by_host(
            caller=caller,tenant_id=tenant_id,
            verified=self.verified,
            host_authenticated=host_authenticated,
            host_is_administrator=host_is_administrator,
            user_confirmed=user_confirmed,
        )

    def plan(self):
        return self.reviewer.preview_by_host(
            caller=REVIEWER,tenant_id="tenant-a",
            verified=self.verified,generation=1,
            selected_resources=(
                "contact_1","contact_1","linkedin_api","contact_1",
            ),
            host_authenticated=True,host_is_administrator=True,
        )

    def test_signed_package_is_not_a_permission_or_an_install_review(self):
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.manifest.contract_version,2)
        self.assertEqual(len(self.manifest.imports),4)
        with self.assertRaises(SurfaceDenied):
            self.policy.match_signed_package_by_host(
                tenant_id="tenant-a",verified=self.verified,
            )
        with self.assertRaises(SurfaceDenied):
            self.plan()
        self.assertEqual(self.services._leases,{})

    def test_admin_explicitly_reviews_four_slot_signed_contract_and_fifth_network_grant(self):
        reviewed=self.approve()
        self.assertIsInstance(reviewed,ReviewedSignedWitContract)
        self.assertEqual(reviewed.slot_maxima,(5,3,1,2))
        self.assertEqual(self.policy.reviewed_count_by_host(),1)
        self.assertFalse(reviewed.metadata_by_host()["permissions_granted"])
        self.assertNotIn("contact_1",repr(reviewed))
        self.assertNotIn("linkedin_api",repr(reviewed))
        self.assertIs(
            self.policy.match_signed_package_by_host(
                tenant_id="tenant-a",verified=self.verified,
            ),reviewed,
        )
        plan=self.plan()
        human=self.reviewer.human_view_by_host(
            plan,caller=REVIEWER,host_authenticated=True,
            host_is_administrator=True,
        )
        self.assertEqual(
            [x["capability"] for x in human["requirements"]],
            ["contacts.list_full","contacts.priority_view",
             "provider.read_scalar","network.http.request",
             "contacts.list_masked"],
        )
        self.assertFalse(human["grants_issued"])
        self.assertTrue(all(x["requires_reapproval"] for x in human["requirements"]))
        summary=self.reviewer.agent_summary_by_host(
            plan,caller=REVIEWER,may_discover=lambda *_:True,
        )
        self.assertEqual(summary["signed_contract_version"],2)
        self.assertNotIn("contact_1",str(summary))
        self.assertNotIn("linkedin_api",str(summary))

    def test_tenant_publisher_and_admin_authority_cannot_be_substituted(self):
        for kwargs in (
            {"caller":TrustedCaller("bob","tenant-b")},
            {"caller":TrustedCaller("plugin:guest","tenant-a")},
            {"tenant_id":"tenant-b"},
            {"host_authenticated":False},
            {"host_is_administrator":False},
            {"user_confirmed":False},
        ):
            with self.subTest(kwargs=kwargs),self.assertRaises(SurfaceDenied):
                self.approve(**kwargs)
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        self.approve()
        with self.assertRaises(SurfaceDenied):
            self.policy.match_signed_package_by_host(
                tenant_id="tenant-b",verified=self.verified,
            )

    def test_same_signed_contract_cannot_be_approved_silently_twice(self):
        self.approve()
        with self.assertRaises(SurfaceDenied):
            self.approve()
        self.assertEqual(self.policy.reviewed_count_by_host(),1)

    def test_policy_pinned_in_Core_catalog_is_revoked_even_for_active_installation(self):
        review=self.approve()
        self.auth.activate_installation_by_host(
            self.verified.artifact,tenant_id="tenant-a",
            generation=1,authorized_actor="alice",
            user_confirmed=True,
        )
        snap=self.catalog.pin_by_host(
            tenant_id="tenant-a",artifact=self.verified.artifact,
            generation=1,manifest=self.verified.wit_contract,
            verified_installer=True,
        )
        self.catalog.bind_signed_package_by_host(
            snapshot=snap,verifier=self.verifier,
            verified=self.verified,
        )
        self.catalog.bind_reviewed_policy_by_host(
            snapshot=snap,policy=self.policy,
            review=review,verified=self.verified,
        )
        self.catalog.assert_current(snap)
        self.assertEqual(self.catalog.resolve_by_host(snap,3).required_capability,
                         "contacts.list_masked")
        self.assertTrue(self.policy.retire_by_host(
            review,caller=REVIEWER,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        ))
        with self.assertRaises(SurfaceDenied):
            self.catalog.assert_current(snap)
        with self.assertRaises(SurfaceDenied):
            self.catalog.resolve_by_host(snap,0)
        with self.assertRaises(SurfaceDenied):
            self.plan()
        replacement=self.approve()
        self.assertIsNot(review,replacement)
        with self.assertRaises(SurfaceDenied):
            self.catalog.assert_current(snap)

    def test_original_permission_review_is_invalidated_on_policy_revoke(self):
        review=self.approve()
        prior=self.plan()
        self.policy.retire_by_host(
            review,caller=REVIEWER,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.reviewer.assert_current_by_host(prior)
        # Re-review creates a distinct immutable Core witness; the old
        # preview cannot be promoted just because its digest is identical.
        self.approve()
        with self.assertRaises(SurfaceDenied):
            self.reviewer.assert_current_by_host(prior)

    def test_same_named_replaced_Core_service_invalidates_review(self):
        review=self.approve()
        self.services.retire_by_host("contacts","read_masked")
        self.services.register_by_host(
            CoreServiceDefinition(
                "contacts","read_masked","contacts.list_masked",0,2,
            ),
            read=lambda ctx:CoreServiceRead(2,object()),
            revalidate=lambda read:None,
        )
        with self.assertRaises(SurfaceDenied):
            self.policy.assert_current_by_host(
                review,tenant_id="tenant-a",verified=self.verified,
            )
        with self.assertRaises(SurfaceDenied):
            self.plan()

    def test_publisher_key_revoke_invalidates_current_registry_policy(self):
        review=self.approve()
        self.fixture.trust.revoke_by_host(
            publisher_id=PUBLISHER,
            key_id=self.fixture.key_id,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(Exception):
            self.policy.assert_current_by_host(
                review,tenant_id="tenant-a",verified=self.verified,
            )

    def test_host_installer_and_launcher_need_same_exact_policy_object(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path)
            launcher=CoreSignedExternalRunnerLauncher(
                runner_binary=Path("/bin/true"),
                private_socket_dir=root,
                reviewed_policy=self.policy,
            )
            installer=CoreSignedWasmInstaller(
                verifier=self.verifier,launcher=launcher,
                authority=self.auth,catalog=self.catalog,
                reviewed_policy=self.policy,
            )
            with self.assertRaises(TypeError):
                CoreSignedWasmInstaller(
                    verifier=self.verifier,launcher=launcher,
                    authority=self.auth,catalog=self.catalog,
                    reviewed_policy=CoreReviewedSignedWitPolicy(
                        verifier=self.verifier,catalog=self.catalog,
                    ),
                )
            # No reviewed contract: fresh installer refuses *before*
            # accessing the simulated Runner executable/Unix socket.
            with mock.patch.object(
                launcher,"launch_verified",side_effect=AssertionError(
                    "Runner must not spawn before signed policy review",
                ),
            ) as spawn:
                with self.assertRaises(SurfaceDenied):
                    installer.install_by_host(
                        package=self.package,tenant_id="tenant-a",
                        installation_id=INSTALL,actor="alice",
                        user_confirmed=True,
                    )
                spawn.assert_not_called()
            self.approve()
            with mock.patch.object(
                launcher,"launch_verified",side_effect=RuntimeError(
                    "review passed, simulated runner unavailable",
                ),
            ) as spawn:
                with self.assertRaises(RuntimeError):
                    installer.install_by_host(
                        package=self.package,tenant_id="tenant-a",
                        installation_id=INSTALL,actor="alice",
                        user_confirmed=True,
                    )
                spawn.assert_called_once()
            self.assertEqual(self.catalog.pinned_count_by_host(),0)


if __name__=="__main__":
    unittest.main()

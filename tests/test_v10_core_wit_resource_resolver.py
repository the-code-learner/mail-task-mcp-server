"""Real tenant-scoped Core CRM SQLite + Core HTTPS selection, NOT text allowlists.

Ed25519 signed four-slot host-approved WIT, RSA Cloudflare Access JWT
admin+owner WebUI, actual Core-owned tenant contact database and approved
EgressPlanner destination registry. Resolver never reads contact body or
performs network requests to determine whether resources exist.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import re
import sqlite3
import unittest

from postmaster.plugin_core_wit_resource_resolver_v10 import (
    CoreWitHostResourceResolver,
)
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_core_egress_policy_v10 import CoreHttpsDestination
from postmaster.plugin_signed_wit_host_resource_inventory_v10 import (
    CoreHostWitInventoryDenied,
)
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,
)
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_signed_wit_admin_save_resource_web import (
    VerifiedAdminSelectedWitWebTests,
)
from test_v10_signed_wit_access_gateway import ADMIN,OWNER_PATH


class RealCoreSignedWitResourceResolverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        VerifiedAdminSelectedWitWebTests.setUpClass()

    def setUp(self):
        base=VerifiedAdminSelectedWitWebTests(
            "test_real_verified_admin_selects_then_owner_can_approve_exact_saved_resources",
        )
        base.setUp()
        self.addCleanup(base.doCleanups)
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ui=base
        self.broker=base.fixture.broker
        self.contacts=ContactStore(
            Path(temp.name)/"core-real-contact-records.sqlite",
            broker=self.broker,authority_required=True,
        )
        self.contacts.seed_by_host(
            tenant_id="tenant-a",contact_id="contact_1",
            engagement_level=4,priority=2,
        )
        self.contacts.seed_by_host(
            tenant_id="tenant-b",contact_id="contact_2",
            engagement_level=1,priority=1,
        )
        self.planner=base.fixture.flow._reviewer._egress
        self.resolver=CoreWitHostResourceResolver(
            contacts=self.contacts,
            egress=self.planner,broker=self.broker,
        )
        self.ui.trusted_exists=self.resolver.may_select_by_host
        self.ui.inventory=self.ui.new_inventory()
        self.ui.fixture.flow=CoreSignedWitOwnerGrantFlow(
            authority=self.ui.fixture.auth,
            scoped=self.ui.fixture.scoped,
            reviewer=self.ui.reviewer,
            review_key=b"O"*32,
            ttl_seconds=180,grant_ttl_seconds=900,
            selected_inventory=self.ui.inventory,
        )
        self.ui.gateway=self.ui.new_gateway()
        self.ui.base.gateway=self.ui.gateway

    def test_real_Core_contact_exists_exact_tenant_and_capability_only(self):
        resolver=self.resolver
        for capability in (
            "contacts.list_full","contacts.priority_view",
            "contacts.list_masked",
        ):
            self.assertTrue(resolver.may_select_by_host(
                "tenant-a",capability,"contact_1",
            ))
            self.assertFalse(resolver.may_select_by_host(
                "tenant-b",capability,"contact_1",
            ))
            self.assertTrue(resolver.may_select_by_host(
                "tenant-b",capability,"contact_2",
            ))
            self.assertFalse(resolver.may_select_by_host(
                "tenant-a",capability,"contact_2",
            ))
        self.assertTrue(resolver.may_select_by_host(
            "tenant-a","provider.read_scalar","linkedin_api",
        ))
        self.assertFalse(resolver.may_select_by_host(
            "tenant-b","provider.read_scalar","linkedin_api",
        ))
        self.assertFalse(resolver.may_select_by_host(
            "tenant-a","contacts.list_full","linkedin_api",
        ))
        for capability,resource in (
            ("contacts.edit","contact_1"),
            ("contacts.list_full","missing_contact"),
            ("provider.read_scalar","contact_1"),
            ("network.http.request","linkedin_api"),
            ("host.filesystem.read","contact_1"),
            ("contacts.list_full","https://api.evil.example"),
            ("contacts.list_full","*"),
        ):
            with self.subTest(capability=capability,resource=resource):
                self.assertFalse(resolver.may_select_by_host(
                    "tenant-a",capability,resource,
                ))
        self.assertEqual(self.contacts.outbox_for(
            TrustedCaller("alice","tenant-a"),
        ),[])

    def test_signed_JWT_admin_and_owner_only_after_verified_Core_source_exists(self):
        digest,page=self.ui.stage_admin_selection()
        self.assertIn("contact_1",page)
        self.assertNotIn("api.linkedin.com",page)
        self.assertNotIn("RAW_PROVIDER_TOKEN",page)
        status,result,_=self.ui.save_admin_selection(digest)
        self.assertEqual(status,"200 OK")
        self.assertIn("No user permissions have been issued",result)
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertEqual(html.count("Review this one permission"),5)
        self.assertNotIn("api.linkedin.com",html)
        approved=[]
        for index in range(5):
            staged=self.ui.stage_owner(index)
            status,body,_=self.ui.base.approve_owner(staged)
            self.assertEqual(status,"200 OK")
            approved.append(int(re.search(
                r"Original scoped grant ID: (\d+)",body,
            ).group(1)))
        self.assertEqual(len(set(approved)),5)
        self.assertEqual(
            self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest(
                    "network.http","request","linkedin_api",
                ),
            ).grant_id,approved[3],
        )
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent",
            ).fetchone()[0],5)
            row=db.execute(
                "SELECT selected_json FROM v10_signed_wit_selected_plan "
                "WHERE tenant_id='tenant-a'",
            ).fetchone()
            self.assertEqual(row["selected_json"],
                '["contact_1","contact_1","linkedin_api","contact_1"]')

    def test_missing_contact_rejected_at_source_before_admin_can_save(self):
        self.ui.selected=(
            "contact_absent","contact_1","linkedin_api","contact_1",
        )
        status,html,_=self.ui.base.request(
            ADMIN+"/select-resources","POST",
            fields={
                "csrf":self.ui.base.csrf(ADMIN),
                "installation_id":self.ui.fixture.base.verified.artifact.installation_id,
                "artifact_sha256":self.ui.fixture.base.verified.artifact.artifact_sha256,
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",html)
        self.assertNotIn("contact_absent",html)
        self.assertEqual(
            self.ui.inventory.audit_status_by_host("tenant-a")["selection_events"],
            0,
        )

    def test_other_project_group_contact_cannot_be_selected_as_own(self):
        self.ui.selected=(
            "contact_2","contact_2","linkedin_api","contact_2",
        )
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.ui.inventory.host_preview_by_host(
                caller=self.ui.base.caller,
                session_id=self.ui.base.bridge.authenticate_headers({
                    "Cf-Access-Jwt-Assertion":self.ui.base.token,
                }).host_session_id,
                verified=self.ui.fixture.base.verified,
            )
        self.assertEqual(
            self.ui.inventory.plans_for_tenant_by_host("tenant-a"),(),
        )

    def test_deleted_or_transferred_real_contact_no_longer_appears_in_owner_page(self):
        self.ui.persist()
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertIn("contact_1",html)
        # Removal/movement in original Core domain source must deny
        # reconstruction of a CURRENT host-selected review. This is not
        # merely a stale in-memory string allowlist.
        with self.contacts._lock,self.contacts._db() as db:
            db.execute(
                "UPDATE crm_fixture_contacts SET tenant_id=? "
                "WHERE tenant_id=? AND contact_id=?",
                ("tenant-b","tenant-a","contact_1"),
            )
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.ui.inventory.plans_for_tenant_by_host("tenant-a")
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",html)
        self.assertNotIn("linkedin_api",html)

    def test_staged_owner_consent_cannot_commit_after_contact_deleted(self):
        self.ui.persist()
        staged=self.ui.stage_owner(0)
        # Reuse the CSRF from an ALREADY OPEN owner page. After the Core
        # contact disappears a new GET correctly denies/omits the plan,
        # but an old browser must also fail the pending POST approval.
        old_csrf=self.ui.base.csrf()
        with self.contacts._lock,self.contacts._db() as db:
            db.execute(
                "DELETE FROM crm_fixture_contacts "
                "WHERE tenant_id=? AND contact_id=?",
                ("tenant-a","contact_1"),
            )
        status,body,_=self.ui.base.approve_owner(
            staged,csrf=old_csrf,
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent"
            ).fetchone()[0],0)

    def test_original_provider_destination_retirement_blocks_new_selection(self):
        self.ui.persist()
        self.assertTrue(self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        ))
        self.assertFalse(self.resolver.may_select_by_host(
            "tenant-a","provider.read_scalar","linkedin_api",
        ))
        with self.assertRaises((CoreHostWitInventoryDenied,SurfaceDenied)):
            self.ui.inventory.plans_for_tenant_by_host("tenant-a")
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",html)
        self.assertNotIn("linkedin_api",html)

    def test_existing_broker_key_mismatch_and_unavailable_Core_domain_fail_closed(self):
        from postmaster.plugin_permissions_v10 import PermissionBroker
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        wrong=PermissionBroker(Path(temp.name)/"other.sqlite")
        with self.assertRaises(TypeError):
            CoreWitHostResourceResolver(
                contacts=self.contacts,egress=self.planner,broker=wrong,
            )
        with self.contacts._lock,self.contacts._db() as db:
            db.execute("DROP TABLE crm_fixture_contacts")
        self.assertFalse(self.resolver.may_select_by_host(
            "tenant-a","contacts.list_full","contact_1",
        ))
        self.assertFalse(self.resolver.may_select_by_host(
            "tenant-a","contacts.list_masked","contact_1",
        ))

    def test_no_contact_content_or_remote_HTTP_processed_by_resolver(self):
        from test_v10_core_pinned_https import FakeConnection
        FakeConnection.events=[]
        self.assertTrue(self.resolver.may_select_by_host(
            "tenant-a","contacts.list_full","contact_1",
        ))
        self.assertTrue(self.resolver.may_select_by_host(
            "tenant-a","provider.read_scalar","linkedin_api",
        ))
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(
            self.ui.fixture.base.fixture.services._leases,
            {},
        )


if __name__=="__main__":
    unittest.main()

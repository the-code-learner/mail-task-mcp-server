"""Real signed Access JWT admin WebUI saves HMAC host-selected WIT resources.

Both original WSGI pages are accessed through the single verified JWT/Core
session gateway. The administrator explicitly persists ONLY a signed
installed resource selection, never an owner grant. Owner consent must then
use precisely that current saved selected-resource inventory.
"""
from __future__ import annotations

import re
import unittest

from postmaster.plugin_signed_wit_admin_console_v10 import (
    HostSelectedWitResourcePlan,
)
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from postmaster.plugin_signed_wit_host_resource_inventory_v10 import (
    CoreSignedWitHostResourceInventory,
)
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,
)
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from test_v10_signed_wit_access_gateway import (
    VerifiedCoreAccessWitGatewayTests,ADMIN,OWNER_PATH,ORIGIN,
)


class VerifiedAdminSelectedWitWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        VerifiedCoreAccessWitGatewayTests.setUpClass()

    def setUp(self):
        base=VerifiedCoreAccessWitGatewayTests(
            "test_signed_access_router_shows_both_real_pages_from_one_auth_session",
        )
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.base=base
        self.fixture=base.fixture
        self.selected=(
            "contact_1","contact_1","linkedin_api","contact_1",
        )
        self.current_generation=1
        self.verified_inventory=lambda:(self.fixture.base.verified,)
        self.trusted_select=self._trusted_select
        self.trusted_exists=self._trusted_exists
        self.inventory=self.new_inventory()
        self.reviewer=self.fixture.flow._reviewer
        self.fixture.flow=CoreSignedWitOwnerGrantFlow(
            authority=self.fixture.auth,scoped=self.fixture.scoped,
            reviewer=self.reviewer,review_key=b"O"*32,
            ttl_seconds=180,grant_ttl_seconds=900,
            selected_inventory=self.inventory,
        )
        self.gateway=self.new_gateway()
        base.gateway=self.gateway

    def _trusted_select(self,caller,verified):
        if caller!=self.base.caller or verified is not self.fixture.base.verified:
            raise RuntimeError("unapproved host admin selected resource lookup")
        return HostSelectedWitResourcePlan(
            generation=self.current_generation,
            selected_resources=self.selected,
        )

    def _trusted_exists(self,tenant,capability,resource):
        return (
            tenant=="tenant-a"
            and (
                (capability=="provider.read_scalar" and resource=="linkedin_api")
                or (capability in (
                    "contacts.list_full","contacts.priority_view",
                    "contacts.list_masked",
                ) and resource in ("contact_1","contact_2"))
            )
        )

    def new_inventory(self,*,seal_key=b"I"*32):
        return CoreSignedWitHostResourceInventory(
            authority=self.fixture.auth,scoped=self.fixture.scoped,
            admin_flow=self.base.admin_flow,
            reviewer=self.fixture.flow._reviewer,
            trusted_verified_inventory=self.verified_inventory,
            trusted_resource_selection=self.trusted_select,
            resource_may_be_selected=self.trusted_exists,
            host_seal_key=seal_key,
        )

    def new_gateway(self,*,inventory=None,plans=None,owner_flow=None,
                    selection=None):
        return CoreSignedWitAccessGateway(
            bridge=self.base.bridge,
            admin_flow=self.base.admin_flow,
            reviewed_policy=self.fixture.base.policy,
            owner_flow=self.fixture.flow if owner_flow is None else owner_flow,
            verified_inventory=self.verified_inventory,
            trusted_signed_plans=self.inventory.plans_for_owner_by_host
                if plans is None else plans,
            permission_reviewer=self.reviewer,
            trusted_resource_selection=self.trusted_select
                if selection is None else selection,
            allowed_origin=ORIGIN,
            admin_csrf_host_key=b"C"*32,
            owner_csrf_host_key=b"U"*32,
            explicit_development_opt_in=True,
            selected_inventory=self.inventory if inventory is None else inventory,
        )

    def stage_admin_selection(self):
        package=self.fixture.base.verified.artifact
        status,page,_=self.base.request(
            ADMIN+"/select-resources","POST",
            fields={
                "csrf":self.base.csrf(ADMIN),
                "installation_id":package.installation_id,
                "artifact_sha256":package.artifact_sha256,
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Confirm host-selected resources",page)
        self.assertIn("NOT a user data grant",page)
        match=re.search(
            r'name="review_digest" value="([a-f0-9]{64})"',page,
        )
        self.assertIsNotNone(match)
        return match.group(1),page

    def save_admin_selection(self,digest,*,confirm="yes",csrf=None,extra=None):
        package=self.fixture.base.verified.artifact
        return self.base.request(
            ADMIN+"/save-resources","POST",
            fields={
                "csrf":self.base.csrf(ADMIN) if csrf is None else csrf,
                "installation_id":package.installation_id,
                "artifact_sha256":package.artifact_sha256,
                "review_digest":digest,
                "confirm":confirm,
                **(extra or {}),
            },
        )

    def persist(self):
        digest,_=self.stage_admin_selection()
        status,page,_=self.save_admin_selection(digest)
        self.assertEqual(status,"200 OK")
        self.assertIn("Host-selected resources saved",page)
        return digest

    def stage_owner(self,index:int):
        plan=self.inventory.plans_for_tenant_by_host("tenant-a")[0]
        status,page,_=self.base.request(
            OWNER_PATH+"/stage","POST",
            fields={
                "csrf":self.base.csrf(),
                "installation_id":plan.installation_id,
                "artifact_sha256":plan.artifact_sha256,
                "generation":str(plan.generation),
                "signed_review_digest":plan.review_digest,
                "requirement_index":str(index),
            },
        )
        self.assertEqual(status,"200 OK")
        values={}
        for name in ("request_id","review_digest"):
            match=re.search(
                r'name="'+name+r'" value="([a-f0-9]+)"',page,
            )
            self.assertIsNotNone(match)
            values[name]=match.group(1)
        return values

    def test_real_verified_admin_selects_then_owner_can_approve_exact_saved_resources(self):
        status,admin,_=self.base.request(ADMIN)
        self.assertEqual(status,"200 OK")
        self.assertIn("Review and save installed resource selection",admin)
        status,owner,_=self.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("Review this one permission",owner)
        self.assertEqual(self.inventory.plans_for_tenant_by_host("tenant-a"),())
        digest,page=self.stage_admin_selection()
        self.assertIn("contacts.list_full",page)
        self.assertIn("network.http.request",page)
        self.assertIn("linkedin_api",page)
        self.assertEqual(page.count("new_needs_approval"),5)
        self.assertIn("Save this exact installed resource selection",page)
        self.assertNotIn("RAW_PROVIDER_TOKEN",page)
        self.assertNotIn("api.linkedin.com",page)
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        status,_,_=self.save_admin_selection(digest,confirm="no")
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            0,
        )
        status,page,_=self.save_admin_selection(digest)
        self.assertEqual(status,"200 OK")
        self.assertIn("Host-selected resources saved",page)
        self.assertIn("No user permissions have been issued",page)
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            1,
        )
        status,owner,_=self.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertEqual(owner.count("Review this one permission"),5)
        self.assertNotIn("api.linkedin.com",owner)
        grants=[]
        for index in range(5):
            staged=self.stage_owner(index)
            status,result,_=self.base.approve_owner(staged)
            self.assertEqual(status,"200 OK")
            receipt=re.search(r"Original scoped grant ID: (\d+)",result)
            self.assertIsNotNone(receipt)
            grants.append(int(receipt.group(1)))
        self.assertEqual(len(set(grants)),5)
        self.assertEqual(
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("network.http","request","linkedin_api"),
            ).grant_id,grants[3],
        )
        status,owner,_=self.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertEqual(owner.count("Review this one permission"),0)
        self.assertEqual(owner.count("Revoke my permission"),5)
        self.assertEqual(self.fixture.base.policy.audit_status_by_host()["events"],1)

    def test_browser_cannot_override_resources_capabilities_wildcards_generation_or_digest(self):
        digest,_=self.stage_admin_selection()
        for fields in (
            {"resource_id":"contact_2"},
            {"url":"https://evil.example.com"},
            {"capability":"network.http.upload"},
            {"scope":"all_authorized"},
            {"tenant_id":"tenant-b"},
            {"generation":"9"},
            {"approved":"true"},
        ):
            with self.subTest(fields=fields):
                status,body,_=self.save_admin_selection(digest,extra=fields)
                self.assertEqual(status,"403 Forbidden")
                self.assertNotIn("contact_1",body)
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            0,
        )

    def test_stale_review_digest_rejected_after_trusted_host_scope_changes(self):
        original,_=self.stage_admin_selection()
        self.selected=(
            "contact_2","contact_2","linkedin_api","contact_2",
        )
        status,body,_=self.save_admin_selection(original)
        self.assertEqual(status,"403 Forbidden")
        new,_=self.stage_admin_selection()
        self.assertNotEqual(new,original)
        status,body,_=self.save_admin_selection(new)
        self.assertEqual(status,"200 OK")
        self.assertEqual(
            self.inventory.plans_for_tenant_by_host("tenant-a")[0].requirements[0].resource_id,
            "contact_2",
        )

    def test_resource_reselection_revokes_old_grant_and_outstanding_owner_confirmation(self):
        self.persist()
        old=self.stage_owner(0)
        status,body,_=self.base.approve_owner(old)
        self.assertEqual(status,"200 OK")
        original_id=int(re.search(
            r"Original scoped grant ID: (\d+)",body,
        ).group(1))
        open_stage=self.stage_owner(1)
        self.selected=(
            "contact_2","contact_2","linkedin_api","contact_2",
        )
        self.persist()
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        status,body,_=self.base.approve_owner(open_stage)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)
        with self.fixture.broker._connect() as db:
            self.assertIsNotNone(db.execute(
                "SELECT revoked_at FROM v10_scoped_plugin_grants WHERE id=?",
                (original_id,),
            ).fetchone()["revoked_at"])
        status,body,_=self.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("contact_2",body)
        # A previously trusted owner's rights do not magically extend to
        # newly selected contact_2 just because a host admin changed scope.
        self.fixture.auth.set_actor_access_by_host(
            self.base.caller,resource_id="contact_2",
            capability=self.fixture.flow.owner_capability,
            allowed=True,authorized_actor="alice",
            user_confirmed=True,
        )
        status,body,_=self.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertIn("contact_2",body)
        staged=self.stage_owner(0)
        status,result,_=self.base.approve_owner(staged)
        self.assertEqual(status,"200 OK")
        self.assertIn("One selected-resource permission granted",result)

    def test_valid_other_tenant_JWT_must_not_see_host_selected_resource(self):
        self.persist()
        other=self.base.sign(subject="person-2")
        status,body,_=self.base.request(OWNER_PATH,token=other)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("contact_1",body)
        self.assertNotIn("linkedin_api",body)
        status,body,_=self.base.request(ADMIN,token=other)
        self.assertEqual(status,"403 Forbidden")

    def test_two_pages_refuse_mismatched_host_inventory_or_unsafe_unpersisted_closure(self):
        another=self.new_inventory()
        with self.assertRaises(TypeError):
            self.new_gateway(inventory=another)
        with self.assertRaises(TypeError):
            self.new_gateway(plans=lambda actor:(self.fixture.plan,))
        with self.assertRaises(TypeError):
            self.new_gateway(selection=lambda actor,verified:
                             HostSelectedWitResourcePlan(1,self.selected))
        independent_owner=CoreSignedWitOwnerGrantFlow(
            authority=self.fixture.auth,scoped=self.fixture.scoped,
            reviewer=self.reviewer,review_key=b"Z"*32,
        )
        with self.assertRaises(TypeError):
            self.new_gateway(owner_flow=independent_owner)

    def test_logout_revokes_saved_admin_and_owner_routes(self):
        self.persist()
        self.base.request(OWNER_PATH)
        with self.fixture.broker._connect() as db:
            session=db.execute(
                "SELECT session_id FROM v10_external_access_sessions "
                "WHERE principal_id=?",(self.base.admin_principal,),
            ).fetchone()[0]
        self.fixture.auth.revoke_session_by_host(
            session,authorized_actor=self.base.admin_principal,
            user_confirmed=True,
        )
        for path in (ADMIN,OWNER_PATH):
            status,body,_=self.base.request(path)
            self.assertEqual(status,"403 Forbidden")
            self.assertNotIn("contact_1",body)


if __name__=="__main__":
    unittest.main()

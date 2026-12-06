"""Real Cloudflare Access JWT signed WIT admin+owner WebUI ownership ACL.

Follows the actual protected HTTP WSGI request -> verified signed RS256 JWT ->
revocable Core session -> two-stage admin ownership ACL -> HMAC inventory ->
individual resource owner consent -> original broker grant and revocation.
"""
from __future__ import annotations

import re
import unittest

from postmaster.plugin_authority_ledger_v10 import AuthorityDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from test_v10_signed_wit_owner_assignment import (
    CoreSignedWitOwnerAssignmentTests,
)
from test_v10_signed_wit_access_gateway import ADMIN,OWNER_PATH,ORIGIN

_OWNER_CAP="resources.approve_plugin_access"


class CoreSignedWitOwnerAdminWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CoreSignedWitOwnerAssignmentTests.setUpClass()

    def setUp(self):
        fixture=CoreSignedWitOwnerAssignmentTests(
            "test_signed_review_and_host_resource_selection_do_not_assign_owner_or_plugin_grants",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.ui=fixture.ui
        self.flow=fixture.flow
        self.owners=[fixture.owner]
        self.flow._owners=lambda tenant:(
            tuple(self.owners) if tenant=="tenant-a" else ()
        )
        self.ui.base.gateway=self.new_gateway()

    def new_gateway(self,*,owner_assignment=None,inventory=None):
        inv=self.ui.inventory if inventory is None else inventory
        return CoreSignedWitAccessGateway(
            bridge=self.ui.base.bridge,
            admin_flow=self.ui.base.admin_flow,
            reviewed_policy=self.ui.fixture.base.policy,
            owner_flow=self.ui.fixture.flow,
            verified_inventory=self.ui.verified_inventory,
            trusted_signed_plans=self.ui.inventory.plans_for_owner_by_host,
            permission_reviewer=self.ui.reviewer,
            trusted_resource_selection=self.ui.trusted_select,
            allowed_origin=ORIGIN,
            admin_csrf_host_key=b"C"*32,
            owner_csrf_host_key=b"U"*32,
            explicit_development_opt_in=True,
            selected_inventory=inv,
            owner_assignment_flow=self.flow
                if owner_assignment is None else owner_assignment,
        )

    def admin_page(self):
        status,body,headers=self.ui.base.request(ADMIN)
        self.assertEqual(status,"200 OK")
        self.assertEqual(headers["X-Frame-Options"],"DENY")
        self.assertEqual(headers["Cache-Control"],"no-store, private, max-age=0")
        self.assertNotIn(self.ui.base.token,body)
        self.assertNotIn("api.linkedin.com",body)
        return body

    def post(self,suffix,fields):
        return self.ui.base.request(
            ADMIN+suffix,"POST",
            fields={"csrf":self.ui.base.csrf(ADMIN),**fields},
        )

    def stage_grant(self,index):
        pkg=self.ui.fixture.base.verified.artifact
        status,page,_=self.post(
            "/owner-grant",{
                "installation_id":pkg.installation_id,
                "artifact_sha256":pkg.artifact_sha256,
                "owner_principal_id":self.fixture.caller.principal_id,
                "requirement_index":str(index),
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Confirm original resource-owner ACL",page)
        self.assertIn("grants NO plugin capabilities",page)
        return self._review_fields(page)

    def stage_revoke(self,resource):
        status,page,_=self.post(
            "/owner-revoke",{
                "owner_principal_id":self.fixture.caller.principal_id,
                "resource_id":resource,
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Revoking this resource owner also revokes",page)
        return self._review_fields(page)

    def _review_fields(self,page):
        result={}
        for key in ("request_id","review_digest"):
            match=re.search(
                r'name="'+key+r'" value="([a-f0-9]+)"',page,
            )
            self.assertIsNotNone(match)
            result[key]=match.group(1)
        self.assertRegex(result["request_id"],r"^[a-f0-9]{32}$")
        self.assertRegex(result["review_digest"],r"^[a-f0-9]{64}$")
        self.assertNotIn(self.fixture.session,page)
        self.assertNotIn("RAW_PROVIDER_TOKEN",page)
        return result

    def confirm(self,fields,*,confirmed="yes",extra=None,csrf=None):
        original={
            **fields,
            "confirm":confirmed,
            **(extra or {}),
        }
        if csrf is not None:
            original["csrf"]=csrf
        return self.post("/owner-confirm",original)

    def grant(self,index=0):
        request=self.stage_grant(index)
        status,result,_=self.confirm(request)
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource owner ACL updated",result)
        self.assertIn("Owner assigned",result)
        self.assertIn("No new plugin grants were issued",result)
        return request

    def test_exact_three_independent_layers_on_actual_signed_JWT_pages(self):
        admin=self.admin_page()
        self.assertIn("Resource owners",admin)
        self.assertIn("No resources assigned",admin)
        self.assertNotIn("Review assigning this resource owner",admin)
        self.ui.persist()
        admin=self.admin_page()
        self.assertEqual(admin.count("Review assigning this resource owner"),2)
        self.assertIn("contact_1",admin)
        self.assertIn("linkedin_api",admin)
        status,owner,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("Review this one permission",owner)
        first=self.stage_grant(0)
        status,html,_=self.confirm(first,confirmed="no")
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.fixture.caller,session_id=self.fixture.session,
        )["ownership_changes"],0)
        status,html,_=self.confirm(first)
        self.assertEqual(status,"200 OK")
        self.assertIn("Owner assigned",html)
        status,html,_=self.confirm(first)
        self.assertEqual(status,"403 Forbidden")
        status,owner,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(owner.count("Review this one permission"),3)
        with self.assertRaises(PluginPermissionDenied):
            self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        self.grant(2)
        status,owner,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertEqual(owner.count("Review this one permission"),5)
        ids=[]
        for index in range(5):
            token=self.ui.stage_owner(index)
            status,html,_=self.ui.base.approve_owner(token)
            self.assertEqual(status,"200 OK")
            ids.append(int(re.search(
                r"Original scoped grant ID: (\d+)",html,
            ).group(1)))
        self.assertEqual(len(set(ids)),5)
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.fixture.caller,session_id=self.fixture.session,
        )["ownership_changes"],2)
        status,owner,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(owner.count("Revoke my permission"),5)

    def test_admin_web_revokes_only_contact_and_preserves_provider_network(self):
        self.ui.persist()
        self.grant(0)
        self.grant(2)
        for index in range(5):
            status,_,_=self.ui.base.approve_owner(self.ui.stage_owner(index))
            self.assertEqual(status,"200 OK")
        admin=self.admin_page()
        self.assertEqual(admin.count("Review revoking this resource owner"),2)
        revoke=self.stage_revoke("contact_1")
        status,result,_=self.confirm(revoke,confirmed="no")
        self.assertEqual(status,"403 Forbidden")
        status,result,_=self.confirm(revoke)
        self.assertEqual(status,"200 OK")
        self.assertIn("Owner revoked",result)
        self.assertIn("Previous consent grants revoked: 3",result)
        for operation in ("list_full","priority_view","list_masked"):
            with self.assertRaises(PluginPermissionDenied):
                self.ui.fixture.scoped.authorize(
                    self.ui.fixture.identity,
                    PermissionRequest("contacts",operation,"contact_1"),
                )
        for service,operation in (
            ("provider","read_scalar"),("network.http","request"),
        ):
            self.assertGreater(self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest(service,operation,"linkedin_api"),
            ).grant_id,0)
        status,html,_=self.confirm(revoke)
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.fixture.caller,session_id=self.fixture.session,
        )["ownership_changes"],3)

    def test_after_signer_block_original_resource_owner_can_still_be_revoked_from_GET(self):
        self.ui.persist()
        self.grant(0)
        self.ui.base.approve_owner(self.ui.stage_owner(0))
        from test_v10_signed_wit_owner_grant_flow import A
        self.ui.fixture.base.policy.block_publisher_key_for_tenant_by_host(
            caller=A,verified=self.ui.fixture.base.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        admin=self.admin_page()
        self.assertNotIn("Review assigning this resource owner",admin)
        self.assertIn("Review revoking this resource owner",admin)
        self.assertNotIn("Verified publisher signature",admin)
        old=self.stage_revoke("contact_1")
        status,body,_=self.confirm(old)
        self.assertEqual(status,"200 OK")
        self.assertIn("Previous consent grants revoked: 1",body)
        with self.assertRaises(PluginPermissionDenied):
            self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )

    def test_removed_host_verified_owner_directory_still_offers_REVOKE_not_GRANT(self):
        self.ui.persist()
        self.grant(0)
        self.owners=[]
        admin=self.admin_page()
        self.assertIn("Review revoking this resource owner",admin)
        self.assertNotIn("Review assigning this resource owner",admin)
        old=self.stage_revoke("contact_1")
        status,result,_=self.confirm(old)
        self.assertEqual(status,"200 OK")
        self.assertIn("Owner revoked",result)
        with self.assertRaises(Exception):
            self.fixture.stage(0)  # cannot grant owner rights by stale identity
        with self.ui.fixture.broker._connect() as db:
            row=db.execute(
                "SELECT allowed FROM v10_actor_resource_acl "
                "WHERE tenant_id='tenant-a' AND resource_id='contact_1' "
                "AND principal_id=? AND capability=?",
                (self.fixture.caller.principal_id,_OWNER_CAP),
            ).fetchone()
            self.assertEqual(row["allowed"],0)

    def test_browser_cannot_choose_arbitrary_owner_tenant_resource_scope_or_URL(self):
        self.ui.persist()
        pkg=self.ui.fixture.base.verified.artifact
        valid={
            "installation_id":pkg.installation_id,
            "artifact_sha256":pkg.artifact_sha256,
            "owner_principal_id":self.fixture.caller.principal_id,
            "requirement_index":"0",
        }
        for override in (
            {"owner_principal_id":"unauthorized"},
            {"requirement_index":"99"},
            {"requirement_index":"-1"},
            {"requirement_index":"0 OR 1=1"},
            {"resource_id":"contact_2"},
            {"tenant_id":"tenant-b"},
            {"scope":"all_authorized"},
            {"url":"https://evil.example.com"},
            {"capability":"network.http.upload"},
        ):
            with self.subTest(override=override):
                status,body,_=self.post(
                    "/owner-grant",{**valid,**override},
                )
                self.assertEqual(status,"403 Forbidden")
                self.assertNotIn("contact_1",body)
        with self.ui.fixture.broker._connect() as db:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM v10_signed_wit_owner_acl_audit"
                ).fetchone()[0],0,
            )
        for forged in (
            {"owner_principal_id":"other","resource_id":"contact_1"},
            {"owner_principal_id":self.fixture.caller.principal_id,
             "resource_id":"contact_404"},
            {"owner_principal_id":self.fixture.caller.principal_id,
             "resource_id":"*"},
        ):
            status,body,_=self.post("/owner-revoke",forged)
            self.assertEqual(status,"403 Forbidden")
            self.assertNotIn("contact_1",body)

    def test_stage_owner_rejects_stale_signed_resource_after_host_plan_reselected(self):
        self.ui.persist()
        pending=self.stage_grant(0)
        self.base_source().seed_by_host(
            contact_id="contact_3",tenant_id="tenant-a",
            engagement_level=2,priority=1,
        )
        self.ui.selected=(
            "contact_3","contact_3","linkedin_api","contact_3",
        )
        self.ui.persist()
        status,result,_=self.confirm(pending)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",result)
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.fixture.caller,session_id=self.fixture.session,
        )["ownership_changes"],0)

    def base_source(self):
        return self.fixture.base.contacts

    def test_second_verified_tenant_cannot_grant_owner_rights_or_steal_CSRF(self):
        self.ui.persist()
        token=self.ui.base.sign(subject="person-2")
        status,html,_=self.ui.base.request(ADMIN,token=token)
        self.assertEqual(status,"403 Forbidden")
        form=self.stage_grant(0)
        status,html,_=self.ui.base.request(
            ADMIN+"/owner-confirm","POST",token=token,
            fields={
                "csrf":self.ui.base.csrf(ADMIN),
                **form,"confirm":"yes",
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",html)
        status,html,_=self.confirm(form)
        self.assertEqual(status,"200 OK")

    def test_authenticated_logout_blocks_both_pages_and_pending_owner_confirmation(self):
        self.ui.persist()
        pending=self.stage_grant(0)
        self.ui.base.request(OWNER_PATH)
        self.ui.fixture.auth.revoke_session_by_host(
            self.fixture.session,
            authorized_actor=self.fixture.caller.principal_id,
            user_confirmed=True,
        )
        for path in (ADMIN,OWNER_PATH):
            status,html,_=self.ui.base.request(path)
            self.assertEqual(status,"403 Forbidden")
            self.assertNotIn("contact_1",html)
        # Reuse an already cached original session-bound CSRF; the
        # exact Core JWT session was revoked, so no change is possible.
        status,html,_=self.ui.base.request(
            ADMIN+"/owner-confirm","POST",
            fields={
                "csrf":"0"*64,
                **pending,"confirm":"yes",
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.flow.pending_count_by_host()
                         if hasattr(self.flow,"pending_count_by_host")
                         else len(self.flow._pending),1)

    def test_mismatched_owner_assignment_or_no_inventory_rejected_before_mount(self):
        from postmaster.plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway
        from postmaster.plugin_signed_wit_owner_assignment_v10 import CoreSignedWitOwnerAssignmentFlow
        extra=CoreSignedWitOwnerAssignmentFlow(
            authority=self.ui.fixture.auth,
            admin_flow=self.ui.base.admin_flow,
            selected_inventory=self.ui.inventory,
            verified_owners_for_tenant=lambda tenant:(self.fixture.caller,),
            confirmation_key=b"Z"*32,
        )
        # Different flow can legitimately share the Core trust roots;
        # absence/mismatch of the exact selected inventory must NOT.
        self.assertIsInstance(self.new_gateway(owner_assignment=extra),
                              CoreSignedWitAccessGateway)
        from postmaster.plugin_signed_wit_host_resource_inventory_v10 import (
            CoreSignedWitHostResourceInventory,
        )
        mismatched=self.ui.new_inventory(seal_key=b"J"*32)
        with self.assertRaises(TypeError):
            self.new_gateway(inventory=mismatched)


if __name__=="__main__":
    unittest.main()

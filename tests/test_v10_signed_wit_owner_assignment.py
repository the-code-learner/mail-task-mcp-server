"""Original signed-JWT Core admin assigns real selected owner ACL in 2 steps.

The REAL Core v10 CRM SQLite contact source, approved HTTPS egress
resource, current HMAC selected WIT inventory, verified Access JWT
and original per-resource owner grant broker are all exercised together.
"""
from __future__ import annotations

import unittest

from postmaster.plugin_authority_ledger_v10 import AuthorityDenied
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_signed_wit_owner_assignment_v10 import (
    CoreSignedWitOwnerAssignmentFlow,CoreWitOwnershipDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_core_wit_resource_resolver import (
    RealCoreSignedWitResourceResolverTests,
)
from test_v10_signed_wit_access_gateway import ADMIN,OWNER_PATH

_OWNER_CAP="resources.approve_plugin_access"


class CoreSignedWitOwnerAssignmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealCoreSignedWitResourceResolverTests.setUpClass()

    def setUp(self):
        base=RealCoreSignedWitResourceResolverTests(
            "test_signed_JWT_admin_and_owner_only_after_verified_Core_source_exists",
        )
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.base=base
        self.ui=base.ui
        self.caller=base.ui.base.caller
        self.auth=base.ui.fixture.auth
        self.owner=self.caller
        # The older WSGI fixtures provisioned one resource ACL for their
        # own consent tests. Here the verified user begins with no owner
        # assignment and the new protected two-step Core flow must grant it.
        for resource in ("contact_1","linkedin_api"):
            self.auth.set_actor_access_by_host(
                self.owner,resource_id=resource,
                capability=_OWNER_CAP,allowed=False,
                authorized_actor="bootstrap",user_confirmed=True,
            )
        # The original signed CF Access JWT is locally validated/paired
        # with the exact revocable Core session in the same broker DB.
        identity=self.ui.base.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self.ui.base.token,
        })
        self.session=identity.host_session_id
        self.assertEqual(identity.caller,self.caller)
        self.clock=[100.0]
        self.trusted_owners=lambda tenant: (
            (self.caller,) if tenant=="tenant-a" else ()
        )
        self.flow=CoreSignedWitOwnerAssignmentFlow(
            authority=self.auth,admin_flow=self.ui.base.admin_flow,
            selected_inventory=self.ui.inventory,
            verified_owners_for_tenant=self.trusted_owners,
            confirmation_key=b"M"*32,ttl_seconds=60,
            monotonic_clock=lambda:self.clock[0],
        )

    def save_selection(self):
        return self.ui.persist()

    def stage(self,index=0):
        return self.flow.stage_grant_by_host(
            caller=self.caller,session_id=self.session,
            verified=self.ui.fixture.base.verified,
            owner=self.owner,requirement_index=index,
        )

    def preview(self,request):
        return self.flow.preview_by_host(
            caller=self.caller,session_id=self.session,
            request_id=request,
        )

    def commit(self,request,*,digest=None,confirmed=True,caller=None,
               session=None):
        if digest is None:
            digest=self.preview(request)["review_digest"]
        return self.flow.commit_by_host(
            caller=self.caller if caller is None else caller,
            session_id=self.session if session is None else session,
            request_id=request,displayed_review_digest=digest,
            user_confirmed=confirmed,
        )

    def grant(self,index=0):
        token=self.stage(index)
        return self.commit(token)

    def test_signed_review_and_host_resource_selection_do_not_assign_owner_or_plugin_grants(self):
        self.save_selection()
        self.assertEqual(self.flow.active_assignments_by_host(
            caller=self.caller,session_id=self.session,
        ),())
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("Review this one permission",html)
        with self.assertRaises(CoreWitOwnershipDenied):
            self.stage(99)
        with self.assertRaises(PluginPermissionDenied):
            self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.caller,session_id=self.session,
        )["ownership_changes"],0)

    def test_verified_admin_two_explicit_decisions_then_owner_five_individual_grants(self):
        self.save_selection()
        request=self.stage(0)
        view=self.preview(request)
        self.assertEqual(view["resource_id"],"contact_1")
        self.assertEqual(view["capability"],_OWNER_CAP)
        self.assertTrue(view["requires_explicit_confirmation"])
        self.assertFalse(view["plugin_permissions_granted"])
        self.assertNotIn(self.session,str(view))
        with self.assertRaises(CoreWitOwnershipDenied):
            self.commit(request,confirmed=False)
        with self.assertRaises(CoreWitOwnershipDenied):
            self.commit(request,digest="0"*64)
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.caller,session_id=self.session,
        )["ownership_changes"],0)
        receipt=self.commit(request)
        self.assertTrue(receipt.allowed)
        self.assertEqual(receipt.resource_id,"contact_1")
        self.assertEqual(receipt.retired_scoped_grants,0)
        with self.assertRaises(CoreWitOwnershipDenied):
            self.commit(request,digest=view["review_digest"])
        with self.assertRaises(CoreWitOwnershipDenied):
            self.stage(1)  # same resource is already owned
        rows=self.flow.active_assignments_by_host(
            caller=self.caller,session_id=self.session,
        )
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["resource_id"],"contact_1")
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertEqual(html.count("Review this one permission"),3)
        self.grant(2)
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(html.count("Review this one permission"),5)
        grants=[]
        for index in range(5):
            ticket=self.ui.stage_owner(index)
            status,body,_=self.ui.base.approve_owner(ticket)
            self.assertEqual(status,"200 OK")
            import re
            grants.append(int(re.search(
                r"Original scoped grant ID: (\d+)",body,
            ).group(1)))
        self.assertEqual(len(set(grants)),5)
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.caller,session_id=self.session,
        )["ownership_changes"],2)
        with self.ui.fixture.broker._connect() as db:
            rows=db.execute(
                "SELECT resource_id,capability,allowed FROM "
                "v10_actor_resource_acl WHERE tenant_id=? AND principal_id=? "
                "AND allowed=1 AND capability=?",
                ("tenant-a",self.caller.principal_id,_OWNER_CAP),
            ).fetchall()
            self.assertEqual(
                {(r["resource_id"],r["capability"]) for r in rows},
                {("contact_1",_OWNER_CAP),("linkedin_api",_OWNER_CAP)},
            )

    def test_revoking_one_original_owner_retires_only_their_contact_grants(self):
        self.save_selection()
        self.grant(0)
        self.grant(2)
        for index in range(5):
            self.ui.base.approve_owner(self.ui.stage_owner(index))
        req=self.flow.stage_revoke_by_host(
            caller=self.caller,session_id=self.session,
            owner=self.owner,resource_id="contact_1",
        )
        preview=self.preview(req)
        self.assertEqual(preview["signed_review_digest"],"")
        self.assertFalse(preview["allow"])
        with self.assertRaises(CoreWitOwnershipDenied):
            self.commit(req,digest="0"*64)
        receipt=self.commit(req)
        self.assertFalse(receipt.allowed)
        self.assertEqual(receipt.retired_scoped_grants,3)
        for operation in ("list_full","priority_view","list_masked"):
            with self.assertRaises(PluginPermissionDenied):
                self.ui.fixture.scoped.authorize(
                    self.ui.fixture.identity,
                    PermissionRequest("contacts",operation,"contact_1"),
                )
        for service,operation in (
            ("provider","read_scalar"),("network.http","request"),
        ):
            self.assertGreater(
                self.ui.fixture.scoped.authorize(
                    self.ui.fixture.identity,
                    PermissionRequest(service,operation,"linkedin_api"),
                ).grant_id,0,
            )
        with self.ui.fixture.broker._connect() as db:
            events=db.execute(
                "SELECT event FROM v10_scoped_permission_audit "
                "WHERE event='owner_acl_revoked'",
            ).fetchall()
            self.assertEqual(len(events),3)
        status,html,_=self.ui.base.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("contact_1",html)
        self.assertIn("linkedin_api",html)
        # Reapproving the same identity increments the ACL revision, so
        # the previous owner consents are NOT resurrected.
        old_revision=receipt.acl_revision
        new=self.grant(0)
        self.assertGreater(new.acl_revision,old_revision)
        with self.assertRaises(PluginPermissionDenied):
            self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )

    def test_revoke_original_owner_remains_possible_when_publisher_key_blocked(self):
        self.save_selection()
        self.grant(0)
        grant=self.ui.base.approve_owner(self.ui.stage_owner(0))
        self.assertEqual(grant[0],"200 OK")
        self.ui.fixture.base.policy.block_publisher_key_for_tenant_by_host(
            caller=self.ui.base.admin_flow._admins and next(iter(
                [TrustedCaller("alice","tenant-a")]
            )),
            verified=self.ui.fixture.base.verified,
            host_authenticated=True,
            host_is_administrator=True,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.stage(2)
        request=self.flow.stage_revoke_by_host(
            caller=self.caller,session_id=self.session,
            owner=self.owner,resource_id="contact_1",
        )
        receipt=self.commit(request)
        self.assertEqual(receipt.retired_scoped_grants,1)
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.caller,session_id=self.session,
        )["ownership_changes"],2)

    def test_cross_tenant_unknown_owner_plugin_principal_and_bad_resource_denied(self):
        self.save_selection()
        for bad in (
            TrustedCaller("rogue","tenant-a"),
            TrustedCaller("someone","tenant-b"),
            TrustedCaller("plugin:rogue","tenant-a"),
        ):
            with self.subTest(bad=bad),self.assertRaises(CoreWitOwnershipDenied):
                self.flow.stage_grant_by_host(
                    caller=self.caller,session_id=self.session,
                    verified=self.ui.fixture.base.verified,owner=bad,
                    requirement_index=0,
                )
        with self.assertRaises(CoreWitOwnershipDenied):
            self.flow.stage_revoke_by_host(
                caller=self.caller,session_id=self.session,
                owner=self.owner,resource_id="contact_404",
            )
        with self.assertRaises(CoreWitOwnershipDenied):
            self.flow.stage_grant_by_host(
                caller=self.caller,session_id=self.session,
                verified=self.ui.fixture.base.verified,
                owner=self.owner,requirement_index=100,
            )
        self.assertEqual(self.flow.active_assignments_by_host(
            caller=self.caller,session_id=self.session,
        ),())

    def test_concurrent_acl_revision_change_prevents_old_confirm(self):
        self.save_selection()
        first=self.stage(0)
        second=self.stage(0)
        old=self.preview(second)["review_digest"]
        self.commit(first)
        with self.assertRaises(CoreWitOwnershipDenied):
            self.flow.commit_by_host(
                caller=self.caller,session_id=self.session,
                request_id=second,displayed_review_digest=old,
                user_confirmed=True,
            )
        self.assertEqual(self.flow.audit_status_by_host(
            caller=self.caller,session_id=self.session,
        )["ownership_changes"],1)

    def test_staged_grant_fails_after_resource_reselect(self):
        self.save_selection()
        request=self.stage(0)
        old=self.preview(request)["review_digest"]
        self.ui.selected=(
            "contact_2","contact_2","linkedin_api","contact_2",
        )
        # The other tenant owns contact_2; Core rejects the new host
        # selection, so old pending ownership is still from current plan.
        # The admin page refuses the newly selected foreign-tenant contact
        # without writing a replacement plan. Check the real WSGI status,
        # not the old test helper which expects every stage to succeed.
        package=self.ui.fixture.base.verified.artifact
        status,body,_=self.ui.base.request(
            ADMIN+"/select-resources","POST",
            fields={
                "csrf":self.ui.base.csrf(ADMIN),
                "installation_id":package.installation_id,
                "artifact_sha256":package.artifact_sha256,
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_2",body)
        # Removing the actual contact from tenant-a prevents stage commit.
        with self.base.contacts._lock,self.base.contacts._db() as db:
            db.execute(
                "DELETE FROM crm_fixture_contacts WHERE tenant_id=? "
                "AND contact_id=?",
                ("tenant-a","contact_1"),
            )
        with self.assertRaises(SurfaceDenied):
            self.flow.commit_by_host(
                caller=self.caller,session_id=self.session,
                request_id=request,displayed_review_digest=old,
                user_confirmed=True,
            )

    def test_expired_replayed_and_mismatched_valid_admin_sessions_denied(self):
        self.save_selection()
        request=self.stage(0)
        digest=self.preview(request)["review_digest"]
        another=self.auth.start_session_by_host(
            self.caller,ttl_seconds=180,
            authenticated_actor="alice",verified_login=True,
        )
        with self.assertRaises(CoreWitOwnershipDenied):
            self.flow.commit_by_host(
                caller=self.caller,session_id=another,
                request_id=request,displayed_review_digest=digest,
                user_confirmed=True,
            )
        self.clock[0]+=61
        with self.assertRaises(CoreWitOwnershipDenied):
            self.flow.commit_by_host(
                caller=self.caller,session_id=self.session,
                request_id=request,displayed_review_digest=digest,
                user_confirmed=True,
            )
        with self.assertRaises(CoreWitOwnershipDenied):
            self.preview(request)

    def test_logout_blocks_second_step_without_grant_and_no_audit(self):
        self.save_selection()
        pending=self.stage(0)
        digest=self.preview(pending)["review_digest"]
        self.auth.revoke_session_by_host(
            self.session,authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.flow.commit_by_host(
                caller=self.caller,session_id=self.session,
                request_id=pending,displayed_review_digest=digest,
                user_confirmed=True,
            )
        with self.ui.fixture.broker._connect() as db:
            row=db.execute(
                "SELECT allowed FROM v10_actor_resource_acl WHERE "
                "tenant_id=? AND principal_id=? AND resource_id=? AND capability=?",
                ("tenant-a",self.caller.principal_id,"contact_1",_OWNER_CAP),
            ).fetchone()
            self.assertEqual(row["allowed"],0)

    def test_hmac_protected_owner_audit_tamper_detected(self):
        self.save_selection()
        self.grant(0)
        with self.ui.fixture.broker._connect() as db:
            db.execute(
                "UPDATE v10_signed_wit_owner_acl_audit SET allowed=0 "
                "WHERE tenant_id='tenant-a'",
            )
        with self.assertRaises(CoreWitOwnershipDenied):
            self.flow.audit_status_by_host(
                caller=self.caller,session_id=self.session,
            )

    def test_same_owner_selected_twice_only_one_acl_and_no_auto_user_grants(self):
        self.save_selection()
        self.grant(0)
        with self.assertRaises(CoreWitOwnershipDenied):
            self.stage(4)
        with self.assertRaises(PluginPermissionDenied):
            self.ui.fixture.scoped.authorize(
                self.ui.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        with self.ui.fixture.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent",
            ).fetchone()[0],0)


if __name__=="__main__":
    unittest.main()

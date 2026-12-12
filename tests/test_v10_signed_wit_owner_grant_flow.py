"""Real scoped grant authorization by separate resource owner on signed WIT.

An administrator reviews an Ed25519-signed four-slot package. Only after
activation and a separately authenticated resource owner's explicit session
+ selected ACL consent does the original broker persist five independent
scoped grants. Revoking/transferring ownership invalidates them live.
"""
from __future__ import annotations

import sqlite3
import time
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedInstallation,ScopedPermissionBroker,
)
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,CoreOwnerGrantDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from test_v10_signed_wit_admin_console import (
    CoreSignedWitAdminConsoleTests,A,
)


OWNER=TrustedCaller("carol","tenant-a")
OTHER=TrustedCaller("dave","tenant-a")
FOREIGN=TrustedCaller("carol","tenant-b")
CONTACTS=("contacts.list_full","contacts.priority_view","contacts.list_masked")
RESOURCES=("contact_1","contact_1","linkedin_api","contact_1")


class SignedResourceOwnerGrantTests(unittest.TestCase):
    def setUp(self):
        browser=CoreSignedWitAdminConsoleTests(
            "test_real_render_and_end_to_end_signed_approval_revocation",
        )
        browser.setUp()
        self.addCleanup(browser.doCleanups)
        self.browser=browser
        self.base=browser.base
        self.auth=self.base.fixture.auth
        self.scoped=self.base.fixture.scoped
        self.broker=self.auth._broker
        self.clock=[100.0]
        self.owner_session=self.auth.start_session_by_host(
            OWNER,ttl_seconds=1200,
            authenticated_actor="carol",verified_login=True,
        )
        self.other_session=self.auth.start_session_by_host(
            OTHER,ttl_seconds=1200,
            authenticated_actor="dave",verified_login=True,
        )
        self.flow=CoreSignedWitOwnerGrantFlow(
            authority=self.auth,scoped=self.scoped,
            reviewer=CoreSignedWitPermissionReviewer(
                verifier=self.base.verifier,
                catalog=self.base.catalog,
                egress=self.base.fixture.egress,
                reviewed_policy=self.base.policy,
            ),
            review_key=b"O"*32,
            ttl_seconds=60,grant_ttl_seconds=900,
            monotonic_clock=lambda:self.clock[0],
        )
        # First, a DIFFERENT host administrator explicitly reviews signed
        # publisher WIT imports; still no plugin activation/owner grants.
        request=browser.fixture.stage()
        self.admin_review=browser.fixture.approve(request)
        self.identity=ScopedInstallation.from_host(
            "tenant-a",self.base.verified.artifact,1,
        )
        self.auth.activate_installation_by_host(
            self.base.verified.artifact,tenant_id="tenant-a",
            generation=1,authorized_actor="alice",
            user_confirmed=True,
        )
        self.plan=self.flow._reviewer.preview_by_host(
            caller=A,tenant_id="tenant-a",verified=self.base.verified,
            generation=1,selected_resources=RESOURCES,
            host_authenticated=True,host_is_administrator=True,
        )

    def give_owner(self,owner=OWNER,resources=("contact_1","linkedin_api")):
        for resource in resources:
            self.auth.set_actor_access_by_host(
                owner,resource_id=resource,
                capability=self.flow.owner_capability,allowed=True,
                authorized_actor="alice",user_confirmed=True,
            )

    def stage(self,index=0,*,owner=OWNER,session=None,plan=None):
        return self.flow.stage_by_host(
            owner=owner,session_id=self.owner_session if session is None else session,
            plan=self.plan if plan is None else plan,
            requirement_index=index,
        )

    def preview(self,request,*,owner=OWNER,session=None):
        return self.flow.preview_by_host(
            owner=owner,session_id=self.owner_session if session is None else session,
            request_id=request,
        )

    def approve(self,request,*,owner=OWNER,session=None,
                digest=None,confirmed=True):
        if digest is None:
            digest=self.preview(request,owner=owner,session=session)["review_digest"]
        return self.flow.approve_by_host(
            owner=owner,session_id=self.owner_session if session is None else session,
            request_id=request,displayed_review_digest=digest,
            user_confirmed=confirmed,
        )

    def request(self,index):
        req=self.plan.requirements[index]
        service,_,operation=req.capability.rpartition(".")
        return PermissionRequest(service,operation,req.resource_id)

    def test_resource_owner_not_signed_contract_admin_must_approve_individually(self):
        self.assertEqual(len(self.plan.requirements),5)
        with self.assertRaises(CoreOwnerGrantDenied):
            self.stage(0)
        self.give_owner()
        approved=[]
        for index,requirement in enumerate(self.plan.requirements):
            request=self.stage(index)
            view=self.preview(request)
            self.assertEqual(view["selected_resource"],requirement.resource_id)
            self.assertEqual(view["capability"],requirement.capability)
            self.assertEqual(view["grant_issued"],False)
            self.assertTrue(view["requires_separate_explicit_confirmation"])
            self.assertRegex(view["review_digest"],r"^[a-f0-9]{64}$")
            self.assertNotIn(self.owner_session,str(view))
            self.assertNotIn("api.linkedin.com",str(view))
            grant_id=self.approve(request,digest=view["review_digest"])
            self.assertGreater(grant_id,0)
            approved.append(grant_id)
            result=self.scoped.authorize(self.identity,self.request(index))
            self.assertEqual(result.grant_id,grant_id)
        self.assertEqual(len(set(approved)),5)
        self.assertEqual(
            [x.capability for x in self.plan.requirements],
            ["contacts.list_full","contacts.priority_view",
             "provider.read_scalar","network.http.request",
             "contacts.list_masked"],
        )
        with self.broker._lock,self.broker._connect() as db:
            audit=db.execute(
                "SELECT event,actor FROM v10_scoped_permission_audit "
                "ORDER BY id"
            ).fetchall()
            self.assertEqual(
                [(x["event"],x["actor"]) for x in audit],
                [("owner_granted","carol")]*5,
            )
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent"
            ).fetchone()[0],5)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)
        self.assertEqual(self.flow.pending_count_by_host(),0)
        self.assertNotEqual(self.plan.principal_id,OWNER.principal_id)

    def test_single_user_OSS_host_admin_can_also_be_owner_with_separate_confirmation(self):
        # The same Alice may administer the OSS Core AND own a contact,
        # but the existing signed publisher approval does not grant data
        # access: explicit host owner ACL plus second HMAC consent required.
        self.give_owner(A,resources=("contact_1",))
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.identity,self.request(0))
        staged=self.stage(0,owner=A,session=self.browser.fixture.session)
        view=self.preview(staged,owner=A,session=self.browser.fixture.session)
        self.assertEqual(view["owner_id"],"alice")
        self.assertEqual(view["grant_issued"],False)
        grant=self.approve(
            staged,owner=A,session=self.browser.fixture.session,
            digest=view["review_digest"],
        )
        self.assertEqual(
            self.scoped.authorize(self.identity,self.request(0)).grant_id,
            grant,
        )
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)

    def test_no_explicit_owner_authority_no_grant_and_no_HTTPS_permission(self):
        self.give_owner(resources=("contact_1",))
        self.assertIsNotNone(self.approve(self.stage(0)))
        self.assertIsNotNone(self.approve(self.stage(1)))
        with self.assertRaises(CoreOwnerGrantDenied):
            self.stage(2)  # Provider itself is selected 'linkedin_api'
        with self.assertRaises(CoreOwnerGrantDenied):
            self.stage(3)  # Independently requires the SAME provider owner
        self.assertIsNotNone(self.approve(self.stage(4)))
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.identity,self.request(3))
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent"
            ).fetchone()[0],3)

    def test_other_owner_cannot_replay_staged_request_or_use_same_review_digest(self):
        self.give_owner()
        self.give_owner(OTHER)
        stage=self.stage(0)
        digest=self.preview(stage)["review_digest"]
        with self.assertRaises(CoreOwnerGrantDenied):
            self.preview(stage,owner=OTHER,session=self.other_session)
        with self.assertRaises(CoreOwnerGrantDenied):
            self.approve(
                stage,owner=OTHER,session=self.other_session,
                digest=digest,
            )
        self.assertEqual(self.flow.pending_count_by_host(),1)
        self.assertIsNotNone(self.approve(stage,digest=digest))
        with self.assertRaises(CoreOwnerGrantDenied):
            self.approve(stage,digest=digest)
        with self.assertRaises(CoreOwnerGrantDenied):
            self.stage(0,owner=A,session=self.browser.fixture.session)
        with self.assertRaises(CoreOwnerGrantDenied):
            self.stage(0,owner=FOREIGN,session=self.owner_session)

    def test_owner_session_logout_or_ACL_revision_update_invalidates_stage(self):
        self.give_owner()
        staged=self.stage(0)
        prior_digest=self.preview(staged)["review_digest"]
        self.auth.revoke_session_by_host(
            self.owner_session,authorized_actor="carol",user_confirmed=True,
        )
        with self.assertRaises(CoreOwnerGrantDenied):
            self.approve(staged,digest=prior_digest)
        with self.assertRaises(CoreOwnerGrantDenied):
            self.preview(staged)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_plugin_grants"
            ).fetchone()[0],0)

    def test_ownership_revocation_is_immediate_for_both_original_and_final_grant_fence(self):
        self.give_owner()
        grant=self.approve(self.stage(0))
        decision=self.scoped.authorize(self.identity,self.request(0))
        self.assertEqual(decision.grant_id,grant)
        # Revoke the original owner privilege; existing persisted consent
        # must no longer authorize the signed WASM even though grant row
        # itself has not yet been explicitly revoked by the owner.
        self.auth.set_actor_access_by_host(
            OWNER,resource_id="contact_1",
            capability=self.flow.owner_capability,allowed=False,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.identity,self.request(0))
        with self.broker._lock,self.broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(PluginPermissionDenied):
                self.scoped.verify_decision_under_broker_fence(
                    db,decision,self.request(0),
                )

    def test_ownership_reapproval_never_reactivates_old_consent(self):
        self.give_owner()
        old=self.approve(self.stage(0))
        self.auth.set_actor_access_by_host(
            OWNER,resource_id="contact_1",
            capability=self.flow.owner_capability,allowed=False,
            authorized_actor="alice",user_confirmed=True,
        )
        self.give_owner(resources=("contact_1",))
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.identity,self.request(0))
        new=self.approve(self.stage(0))
        self.assertNotEqual(old,new)
        self.assertEqual(self.scoped.authorize(
            self.identity,self.request(0),
        ).grant_id,new)
        with self.broker._connect() as db:
            oldrow=db.execute(
                "SELECT revoked_at FROM v10_scoped_plugin_grants WHERE id=?",
                (old,),
            ).fetchone()
            self.assertIsNotNone(oldrow["revoked_at"])
            history=db.execute(
                "SELECT event FROM v10_scoped_permission_audit WHERE grant_id=?",
                (old,),
            ).fetchall()
            self.assertIn("stale_owner_consent_retired",
                          [x["event"] for x in history])

    def test_selected_owner_can_revoke_own_grant_without_an_admin_role(self):
        self.give_owner()
        grant=self.approve(self.stage(3))
        with self.assertRaises(CoreOwnerGrantDenied):
            self.flow.revoke_by_host(
                owner=OTHER,session_id=self.other_session,
                plan=self.plan,grant_id=grant,
                displayed_review_digest=self.plan.review_digest,
                user_confirmed=True,
            )
        with self.assertRaises(CoreOwnerGrantDenied):
            self.flow.revoke_by_host(
                owner=OWNER,session_id=self.owner_session,
                plan=self.plan,grant_id=grant,
                displayed_review_digest=self.plan.review_digest,
                user_confirmed=False,
            )
        self.flow.revoke_by_host(
            owner=OWNER,session_id=self.owner_session,
            plan=self.plan,grant_id=grant,
            displayed_review_digest=self.plan.review_digest,
            user_confirmed=True,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.identity,self.request(3))
        with self.broker._connect() as db:
            rows=db.execute(
                "SELECT event,actor FROM v10_scoped_permission_audit "
                "WHERE grant_id=? ORDER BY id",
                (grant,),
            ).fetchall()
            self.assertEqual(
                [(row["event"],row["actor"]) for row in rows],
                [("owner_granted","carol"),("owner_revoked","carol")],
            )
        with self.assertRaises(CoreOwnerGrantDenied):
            self.flow.revoke_by_host(
                owner=OWNER,session_id=self.owner_session,
                plan=self.plan,grant_id=grant,
                displayed_review_digest=self.plan.review_digest,
                user_confirmed=True,
            )

    def test_owner_plan_expires_does_not_authorize_after_publisher_review_retired(self):
        self.give_owner()
        request=self.stage(0)
        displayed=self.preview(request)["review_digest"]
        self.clock[0]+=61
        with self.assertRaises(CoreOwnerGrantDenied):
            self.approve(request,digest=displayed)
        self.clock[0]-=61
        other=self.stage(0)
        digest=self.preview(other)["review_digest"]
        self.base.policy.retire_by_host(
            self.admin_review,caller=A,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.approve(other,digest=digest)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_plugin_grants"
            ).fetchone()[0],0)

    def test_installation_generation_upgrade_requires_new_individual_owner_consent(self):
        self.give_owner()
        staged=self.stage(0)
        cached=self.preview(staged)["review_digest"]
        self.auth.activate_installation_by_host(
            self.base.verified.artifact,tenant_id="tenant-a",
            generation=2,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(CoreOwnerGrantDenied):
            self.approve(staged,digest=cached)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_plugin_grants"
            ).fetchone()[0],0)
        # The old signed review for generation 1 must not directly authorize
        # a generation 2 installation even when plugin SHA is unchanged.

    def test_already_authorized_same_resource_cannot_mint_duplicate_owner_grant(self):
        self.give_owner()
        self.approve(self.stage(0))
        staged=self.stage(0)
        digest=self.preview(staged)["review_digest"]
        with self.assertRaises(CoreOwnerGrantDenied):
            self.approve(staged,digest=digest)
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent"
            ).fetchone()[0],1)

    def test_different_owner_may_independently_approve_provider_and_HTTP_requirements(self):
        self.give_owner(resources=("contact_1",))
        self.give_owner(OTHER,resources=("linkedin_api",))
        for index in (0,1,4):
            self.approve(self.stage(index))
        for index in (2,3):
            grant=self.approve(self.stage(
                index,owner=OTHER,session=self.other_session,
            ),owner=OTHER,session=self.other_session)
            self.assertGreater(grant,0)
        with self.broker._connect() as db:
            providers=db.execute(
                "SELECT g.service,g.operation,c.owner_principal_id "
                "FROM v10_scoped_plugin_grants g "
                "JOIN v10_scoped_owner_consent c ON c.grant_id=g.id "
                "WHERE g.service IN ('provider','network.http')"
            ).fetchall()
            self.assertEqual(
                {(r["service"],r["operation"],r["owner_principal_id"])
                 for r in providers},
                {("provider","read_scalar","dave"),
                 ("network.http","request","dave")},
            )


if __name__=="__main__":
    unittest.main()

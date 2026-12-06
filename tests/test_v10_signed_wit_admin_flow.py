"""Two-step Core admin WIT review flow with live broker session and CAS.

Uses actual signed Ed25519 four-slot WIT packages and HMAC SQLite policy.
The draft does not install plugins or issue user permissions. Host session
revocation, administrator allowlist, one-shot digest and service-code
replacement are independently tested.
"""
from __future__ import annotations

import hashlib
import unittest

from postmaster.plugin_authority_ledger_v10 import AuthorityDenied
from postmaster.plugin_signed_wit_admin_flow_v10 import (
    CoreSignedWitAdminReviewFlow,AdminWitReviewDenied,
)
from postmaster.plugin_core_service_registry_v10 import (
    CoreServiceDefinition,CoreServiceRead,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_core_sqlite_reviewed_wit import (
    SqliteReviewedWitPolicyTests,
)
from test_v10_signed_wit_permission_review import A


class CoreSignedWitAdminReviewTests(unittest.TestCase):
    def setUp(self):
        base=SqliteReviewedWitPolicyTests(
            "test_owner_only_directory_file_and_nonroot_host_key",
        )
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.base=base
        self.authority=base.fixture.auth
        self.clock_now=[100.0]
        self.session=self.authority.start_session_by_host(
            A,ttl_seconds=1200,authenticated_actor="alice",
            verified_login=True,
        )
        self.admins=frozenset({("tenant-a","alice")})
        self.flow=self.new_flow()

    def new_flow(self,*,admins=None):
        return CoreSignedWitAdminReviewFlow(
            authority=self.authority,policy=self.base.policy,
            allowed_admin_principals=self.admins if admins is None else admins,
            monotonic_clock=lambda:self.clock_now[0],
            ttl_seconds=60,
        )

    def stage(self,*,caller=A,session=None):
        return self.flow.stage_by_host(
            caller=caller,session_id=self.session if session is None else session,
            verified=self.base.verified,
        )

    def preview(self,request_id,*,caller=A,session=None):
        return self.flow.preview_by_host(
            caller=caller,session_id=self.session if session is None else session,
            request_id=request_id,
        )

    def approve(self,request_id,*,caller=A,session=None,
                digest=None,user_confirmed=True):
        if digest is None:
            digest=self.preview(request_id)["review_digest"]
        return self.flow.approve_by_host(
            caller=caller,session_id=self.session if session is None else session,
            request_id=request_id,displayed_review_digest=digest,
            user_confirmed=user_confirmed,
        )

    def retire(self,review,*,expected_review_id=None,user_confirmed=True):
        return self.flow.retire_by_host(
            caller=A,session_id=self.session,review=review,
            expected_review_id=review.review_id if expected_review_id is None
            else expected_review_id,
            user_confirmed=user_confirmed,
        )

    def test_preview_includes_four_WIT_and_fifth_network_dependency_but_no_grants(self):
        request=self.stage()
        self.assertRegex(request,r"^[0-9a-f]{32}$")
        preview=self.preview(request)
        self.assertRegex(preview["review_digest"],r"^[0-9a-f]{64}$")
        self.assertEqual(preview["slot_count"],4)
        self.assertEqual(
            [x["capability"] for x in preview["capabilities"]],
            ["contacts.list_full","contacts.priority_view",
             "provider.read_scalar","contacts.list_masked"],
        )
        self.assertEqual(
            preview["additional_permissions"],("network.http.request",),
        )
        self.assertEqual(preview["expires_in_seconds"],60)
        self.assertTrue(preview["needs_explicit_host_confirmation"])
        self.assertFalse(preview["user_permissions_granted"])
        self.assertFalse(preview["plugin_installed"])
        self.assertNotIn("contact_1",str(preview))
        self.assertNotIn("linkedin_api",str(preview))
        self.assertNotIn("api.linkedin.com",str(preview))
        self.assertNotIn(self.session,str(preview))
        self.assertNotIn("RAW_PROVIDER_TOKEN",str(preview))
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)
        self.assertEqual(self.flow.pending_count_by_host(),1)

    def test_explicit_approval_creates_ONLY_policy_review_and_audit(self):
        request=self.stage()
        review=self.approve(request)
        self.assertEqual(self.flow.pending_count_by_host(),0)
        self.assertEqual(self.base.policy.reviewed_count_by_host(),1)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)
        self.base.policy.assert_current_by_host(
            review,tenant_id="tenant-a",verified=self.base.verified,
        )
        self.assertFalse(self.base.fixture.auth.is_active_installation(
            self.base.verified.artifact,tenant_id="tenant-a",generation=1,
        ))
        with self.assertRaises(PluginPermissionDenied):
            self.base.fixture.scoped.authorize(
                ScopedInstallation.from_host(
                    "tenant-a",self.base.verified.artifact,1,
                ),
                PermissionRequest("contacts","list_full","contact_1"),
            )
        with self.assertRaises(AdminWitReviewDenied):
            self.approve(request,digest="0"*64)

    def test_admin_can_explicitly_revoke_original_review_and_audit_stays_authenticated(self):
        review=self.approve(self.stage())
        self.assertTrue(self.retire(review))
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],2)
        with self.assertRaises(SurfaceDenied):
            self.base.policy.assert_current_by_host(
                review,tenant_id="tenant-a",verified=self.base.verified,
            )
        with self.assertRaises(AdminWitReviewDenied):
            self.retire(review,expected_review_id="f"*32)
        new_review=self.approve(self.stage())
        self.assertNotEqual(review.review_id,new_review.review_id)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],3)
        with self.assertRaises(SurfaceDenied):
            self.base.policy.assert_current_by_host(
                review,tenant_id="tenant-a",verified=self.base.verified,
            )

    def test_preview_digest_cannot_authorize_without_same_active_host_session(self):
        request=self.stage()
        preview=self.preview(request)
        other_session=self.authority.start_session_by_host(
            A,ttl_seconds=1000,authenticated_actor="alice",
            verified_login=True,
        )
        with self.assertRaises(AdminWitReviewDenied):
            self.flow.approve_by_host(
                caller=A,session_id=other_session,
                request_id=request,
                displayed_review_digest=preview["review_digest"],
                user_confirmed=True,
            )
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)
        with self.assertRaises(AdminWitReviewDenied):
            self.flow.approve_by_host(
                caller=A,session_id=self.session,
                request_id=request,
                displayed_review_digest=preview["review_digest"],
                user_confirmed=False,
            )
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)
        self.assertIsNotNone(self.approve(request))

    def test_plugin_admin_spoof_and_cross_tenant_stage_are_denied(self):
        for caller in (
            TrustedCaller("plugin:attacker","tenant-a"),
            TrustedCaller("bob","tenant-a"),
            TrustedCaller("alice","tenant-b"),
        ):
            with self.subTest(caller=caller),self.assertRaises(AdminWitReviewDenied):
                self.stage(caller=caller)
        self.assertEqual(self.flow.pending_count_by_host(),0)
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)

    def test_revoked_Core_session_refuses_staged_approval(self):
        request=self.stage()
        digest=self.preview(request)["review_digest"]
        self.authority.revoke_session_by_host(
            self.session,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(AdminWitReviewDenied):
            self.flow.approve_by_host(
                caller=A,session_id=self.session,request_id=request,
                displayed_review_digest=digest,user_confirmed=True,
            )
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)

    def test_staged_review_expires_fail_closed_and_fresh_process_has_no_pending(self):
        request=self.stage()
        self.clock_now[0]+=61
        with self.assertRaises(AdminWitReviewDenied):
            self.preview(request)
        with self.assertRaises(AdminWitReviewDenied):
            self.approve(request,digest="a"*64)
        self.assertEqual(self.flow.pending_count_by_host(),0)
        restarted=self.new_flow()
        with self.assertRaises(AdminWitReviewDenied):
            restarted.preview_by_host(
                caller=A,session_id=self.session,request_id=request,
            )
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)

    def test_service_impl_changed_after_preview_denies_approval(self):
        request=self.stage()
        digest=self.preview(request)["review_digest"]
        services=self.base.fixture.services
        services.retire_by_host("contacts","read_masked")
        services.register_by_host(
            CoreServiceDefinition(
                "contacts","read_masked","contacts.list_masked",0,2,
            ),
            read=lambda ctx:CoreServiceRead(1,object()),
            revalidate=lambda read:None,
        )
        with self.assertRaises(AdminWitReviewDenied):
            self.approve(request,digest=digest)
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)

    def test_digest_tamper_and_second_approval_are_refused(self):
        request=self.stage()
        preview=self.preview(request)
        with self.assertRaises(AdminWitReviewDenied):
            self.approve(request,digest="f"*64)
        self.assertEqual(self.flow.pending_count_by_host(),1)
        self.approve(request,digest=preview["review_digest"])
        with self.assertRaises(AdminWitReviewDenied):
            self.approve(request,digest=preview["review_digest"])
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)

    def test_restart_requires_new_live_session_authenticated_action(self):
        review=self.approve(self.stage())
        second=self.base.new_policy()
        rehydrated=CoreSignedWitAdminReviewFlow(
            authority=self.authority,policy=second,
            allowed_admin_principals=self.admins,
            monotonic_clock=lambda:self.clock_now[0],
        )
        with self.assertRaises(SurfaceDenied):
            second.match_signed_package_by_host(
                tenant_id="tenant-a",verified=self.base.verified,
            )
        with self.assertRaises(AdminWitReviewDenied):
            rehydrated.resume_by_host(
                caller=A,session_id=self.session,
                verified=self.base.verified,user_confirmed=False,
            )
        adopted=rehydrated.resume_by_host(
            caller=A,session_id=self.session,
            verified=self.base.verified,user_confirmed=True,
        )
        self.assertEqual(adopted.review_id,review.review_id)
        self.assertIsNot(adopted,review)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)


if __name__=="__main__":
    unittest.main()

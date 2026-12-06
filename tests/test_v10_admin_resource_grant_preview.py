"""Real signed WIT selected-resource permission diff in opt-in WSGI UI.

No form parameter may choose a contact, destination or network URL. The
trusted Core host supplies exact selected resources and grant generation;
the HTML browser sees an informational diff and NO approve-grant action.
"""
from __future__ import annotations

import unittest

from postmaster.plugin_signed_wit_admin_console_v10 import (
    CoreWitAdminConsoleWSGI,HostSelectedWitResourcePlan,
)
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from test_v10_signed_wit_admin_console import (
    CoreSignedWitAdminConsoleTests,ORIGIN,
)


class WsgiSelectedResourceReviewTests(unittest.TestCase):
    def setUp(self):
        browser=CoreSignedWitAdminConsoleTests(
            "test_real_render_and_end_to_end_signed_approval_revocation",
        )
        browser.setUp()
        self.addCleanup(browser.doCleanups)
        self.browser=browser
        self.resources=(
            "contact_1","contact_1","linkedin_api","contact_1",
        )
        self.generation=1
        self.enabled=True
        self.reviewer=CoreSignedWitPermissionReviewer(
            verifier=browser.base.verifier,
            catalog=browser.base.catalog,
            egress=browser.base.fixture.egress,
            reviewed_policy=browser.base.policy,
        )
        def select_host_resources(caller,verified):
            if not self.enabled:
                raise RuntimeError("Core resource inventory unavailable")
            if (
                caller!=browser.identity.caller
                or verified is not browser.base.verified
            ):
                raise ValueError("unapproved host resource lookup")
            return HostSelectedWitResourcePlan(
                generation=self.generation,
                selected_resources=self.resources,
            )
        browser.console=CoreWitAdminConsoleWSGI(
            flow=browser.fixture.flow,
            policy=browser.base.policy,
            trusted_identity=lambda env:browser.identity,
            verified_inventory=lambda:browser.inventory,
            allowed_origin=ORIGIN,csrf_host_key=b"C"*32,
            permission_reviewer=self.reviewer,
            trusted_resource_selection=select_host_resources,
        )

    def approve_contract(self):
        proposal,_=self.browser.staged()
        status,_,_=self.browser.approve(proposal)
        self.assertEqual(status,"200 OK")
        self.assertEqual(self.browser.base.policy.audit_status_by_host()["events"],1)

    def form(self,*,csrf=None,extra=None):
        verified=self.browser.base.verified
        fields={
            "csrf":self.browser.csrf() if csrf is None else csrf,
            "installation_id":verified.artifact.installation_id,
            "artifact_sha256":verified.artifact.artifact_sha256,
        }
        if extra:
            fields.update(extra)
        return self.browser.request(
            "POST","/permissions",fields=fields,
        )

    def test_browser_shows_five_selected_grants_but_never_issues_one(self):
        self.approve_contract()
        status,list_html,_=self.browser.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Compare selected resource permissions",list_html)
        status,view,headers=self.form()
        self.assertEqual(status,"200 OK")
        self.assertIn("Selected-resource permission comparison",view)
        for capability in (
            "contacts.list_full","contacts.priority_view",
            "provider.read_scalar","network.http.request",
            "contacts.list_masked",
        ):
            self.assertIn(capability,view)
        self.assertEqual(view.count("new_needs_approval"),5)
        self.assertIn("contact_1",view)
        self.assertIn("linkedin_api",view)
        self.assertIn("selected",view)
        self.assertIn("none",view)
        self.assertIn("grants_issued=false",view)
        self.assertIn("requires_explicit_approval=true",view)
        self.assertNotIn("api.linkedin.com",view)
        self.assertNotIn("RAW_PROVIDER_TOKEN",view)
        self.assertNotIn(self.browser.fixture.session,view)
        self.assertNotIn('action="/admin/v10/wit/grant"',view)
        self.assertEqual(self.browser.base.policy.audit_status_by_host()["events"],1)
        self.assertEqual(self.browser.base.fixture.services._leases,{})
        self.assertFalse(self.browser.base.fixture.auth.is_active_installation(
            self.browser.base.verified.artifact,
            tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(headers["Cache-Control"],"no-store, private, max-age=0")

    def test_without_signed_approved_contract_no_selected_resource_ID_leak(self):
        status,body,_=self.form()
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)
        self.assertNotIn("linkedin_api",body)
        self.assertNotIn("api.linkedin.com",body)
        self.assertEqual(self.browser.base.policy.audit_status_by_host()["events"],0)

    def test_host_selected_scope_changes_grant_fingerprint_not_browser_input(self):
        self.approve_contract()
        status,first,_=self.form()
        self.assertEqual(status,"200 OK")
        self.resources=(
            "contact_2","contact_2","linkedin_api","contact_2",
        )
        self.generation=2
        status,second,_=self.form()
        self.assertEqual(status,"200 OK")
        self.assertNotEqual(first,second)
        self.assertIn("contact_2",second)
        self.assertIn("contact_1",first)
        self.assertNotIn("contact_1",second)
        self.assertEqual(self.browser.base.policy.audit_status_by_host()["events"],1)

    def test_browser_cannot_override_selected_contact_or_provider_URL(self):
        self.approve_contract()
        for extra in (
            {"resource_id":"contact_2"},
            {"destination_id":"evil_provider"},
            {"url":"https://evil.example.com"},
            {"capability":"network.http.post"},
            {"approved":"true"},
        ):
            with self.subTest(extra=extra):
                status,body,_=self.form(extra=extra)
                self.assertEqual(status,"403 Forbidden")
                self.assertNotIn("contact_1",body)
        self.assertEqual(self.browser.base.policy.audit_status_by_host()["events"],1)
        self.assertEqual(self.browser.base.fixture.services._leases,{})

    def test_retired_publisher_or_missing_trusted_resource_inventory_denies(self):
        self.approve_contract()
        self.enabled=False
        status,_,_=self.form()
        self.assertEqual(status,"403 Forbidden")
        self.enabled=True
        verified=self.browser.base.verified
        csrf=self.browser.csrf()
        status,_,_=self.browser.request(
            "POST","/block-publisher",fields={
                "csrf":csrf,
                "installation_id":verified.artifact.installation_id,
                "artifact_sha256":verified.artifact.artifact_sha256,
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        status,body,_=self.form(csrf=csrf)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)
        self.assertEqual(self.browser.base.policy.reviewed_count_by_host(),0)

    def test_no_optional_core_reviewer_means_no_permissions_page(self):
        self.approve_contract()
        from postmaster.plugin_signed_wit_admin_console_v10 import (
            CoreWitAdminConsoleWSGI,
        )
        browser=self.browser
        browser.console=CoreWitAdminConsoleWSGI(
            flow=browser.fixture.flow,
            policy=browser.base.policy,
            trusted_identity=lambda env:browser.identity,
            verified_inventory=lambda:browser.inventory,
            allowed_origin=ORIGIN,csrf_host_key=b"C"*32,
        )
        status,body,_=self.form()
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)
        self.assertNotIn("linkedin_api",body)


if __name__=="__main__":
    unittest.main()

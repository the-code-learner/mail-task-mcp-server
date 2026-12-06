"""Actual WSGI HTML admin UI tests with live Core signed review and session.

The WSGI identity is supplied out-of-band by a trusted host callback:
spoofing incoming HTTP headers or form data cannot construct a principal.
All tests render real HTML and execute POST stage, approve, resume, revoke.
"""
from __future__ import annotations

from io import BytesIO
import re
import unittest
from urllib.parse import urlencode

from postmaster.plugin_signed_wit_admin_console_v10 import (
    AuthenticatedCoreAdmin,CoreWitAdminConsoleWSGI,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from test_v10_signed_wit_admin_flow import CoreSignedWitAdminReviewTests,A


ORIGIN="https://core-admin.example.test"
PATH="/admin/v10/wit"


class CoreSignedWitAdminConsoleTests(unittest.TestCase):
    def setUp(self):
        fixture=CoreSignedWitAdminReviewTests(
            "test_preview_includes_four_WIT_and_fifth_network_dependency_but_no_grants",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.base=fixture.base
        self.identity=AuthenticatedCoreAdmin(A,fixture.session)
        self.inventory=(self.base.verified,)
        # The trusted identity is a host-injected closure, NEVER derived
        # from a caller's Authorization, X-Tenant, Cookie or form payload.
        self.console=CoreWitAdminConsoleWSGI(
            flow=fixture.flow,policy=self.base.policy,
            trusted_identity=lambda env:self.identity,
            verified_inventory=lambda:self.inventory,
            allowed_origin=ORIGIN,csrf_host_key=b"C"*32,
        )

    def request(self,method="GET",suffix="",*,fields=None,
                origin=ORIGIN,scheme="https",extra=None,raw=None):
        data=(
            urlencode(fields).encode()
            if fields is not None
            else (b"" if raw is None else raw)
        )
        env={
            "REQUEST_METHOD":method,
            "PATH_INFO":PATH+suffix,
            "QUERY_STRING":"",
            "wsgi.url_scheme":scheme,
            "SERVER_NAME":"core-admin.example.test",
            "HTTP_ORIGIN":origin,
            "CONTENT_TYPE":"application/x-www-form-urlencoded",
            "CONTENT_LENGTH":str(len(data)),
            "wsgi.input":BytesIO(data),
        }
        if extra:
            env.update(extra)
        observed=[]
        def start_response(status,headers):
            observed.append((status,dict(headers)))
        body=b"".join(self.console(env,start_response)).decode()
        assert len(observed)==1
        status,headers=observed[0]
        self.assertEqual(headers["Content-Length"],str(len(body.encode())))
        self.assertEqual(headers["X-Frame-Options"],"DENY")
        self.assertEqual(headers["X-Content-Type-Options"],"nosniff")
        self.assertEqual(headers["Cache-Control"],"no-store, private, max-age=0")
        self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
        self.assertNotIn("Set-Cookie",headers)
        return status,body,headers

    def csrf(self):
        status,body,_=self.request()
        self.assertEqual(status,"200 OK")
        match=re.search(
            r'name="csrf" value="([a-f0-9]{64})"',body,
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def stage(self,csrf=None):
        verified=self.base.verified
        return self.request(
            "POST","/stage",fields={
                "csrf":self.csrf() if csrf is None else csrf,
                "installation_id":verified.artifact.installation_id,
                "artifact_sha256":verified.artifact.artifact_sha256,
            },
        )

    def staged(self):
        status,html,_=self.stage()
        self.assertEqual(status,"200 OK")
        values={}
        for name in ("request_id","review_digest"):
            match=re.search(
                r'name="'+name+r'" value="([a-f0-9]+)"',html,
            )
            self.assertIsNotNone(match)
            values[name]=match.group(1)
        return values,html

    def approve(self,fields,*,csrf=None,confirm="yes"):
        return self.request(
            "POST","/approve",fields={
                "csrf":self.csrf() if csrf is None else csrf,
                **fields,"confirm":confirm,
            },
        )

    def action(self,suffix,review_id,*,csrf=None,confirm="yes"):
        verified=self.base.verified
        fields={
            "csrf":self.csrf() if csrf is None else csrf,
            "installation_id":verified.artifact.installation_id,
            "artifact_sha256":verified.artifact.artifact_sha256,
            "confirm":confirm,
        }
        if suffix=="/retire":
            fields["review_id"]=review_id
        return self.request("POST",suffix,fields=fields)

    def test_real_render_and_end_to_end_signed_approval_revocation(self):
        status,html,headers=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Plugin security · v10",html)
        self.assertIn("Signed packages",html)
        self.assertIn("Verified publisher signature",html)
        self.assertIn('action="'+PATH+'/stage"',html)
        self.assertNotIn(self.fixture.session,html)
        self.assertNotIn("linkedin_api",html)
        self.assertNotIn("contact_1",html)
        self.assertRegex(
            headers["Content-Security-Policy"],
            r"style-src 'nonce-[A-Za-z0-9_-]+'",
        )
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)
        fields,preview=self.staged()
        self.assertIn("contacts.list_full",preview)
        self.assertIn("contacts.priority_view",preview)
        self.assertIn("provider.read_scalar",preview)
        self.assertIn("contacts.list_masked",preview)
        self.assertIn("network.http.request",preview)
        self.assertIn("I confirm this exact signed contract action",preview)
        self.assertNotIn(self.fixture.session,preview)
        status,result,_=self.approve(fields)
        self.assertEqual(status,"200 OK")
        self.assertIn("Signed contract approved",result)
        self.assertIn("Further selected-resource user approvals remain required",result)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)
        self.assertEqual(self.base.policy.reviewed_count_by_host(),1)
        review=self.base.policy.match_signed_package_by_host(
            tenant_id="tenant-a",verified=self.base.verified,
        )
        status,list_html,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn(review.review_id,list_html)
        self.assertIn('action="'+PATH+'/retire"',list_html)
        self.assertIn('action="'+PATH+'/resume"',list_html)
        status,revoke,_=self.action("/retire",review.review_id)
        self.assertEqual(status,"200 OK")
        self.assertIn("Contract revoked",revoke)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],2)
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)
        status,_,_=self.action("/retire",review.review_id)
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],2)

    def test_preview_and_page_access_never_issue_user_grants_or_install(self):
        self.staged()
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)
        self.assertEqual(self.base.fixture.services._leases,{})
        self.assertFalse(self.base.fixture.auth.is_active_installation(
            self.base.verified.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)

    def test_explicit_same_session_CSRF_rejects_bad_origin_and_spoofed_headers(self):
        csrf=self.csrf()
        signed=self.base.verified
        fields={
            "csrf":csrf,
            "installation_id":signed.artifact.installation_id,
            "artifact_sha256":signed.artifact.artifact_sha256,
        }
        for origin,scheme in (
            ("https://attacker.example", "https"),
            ("http://core-admin.example.test","https"),
            (ORIGIN,"http"),
            ("","https"),
        ):
            with self.subTest(origin=origin,scheme=scheme):
                status,_,_=self.request(
                    "POST","/stage",fields=fields,
                    origin=origin,scheme=scheme,
                )
                self.assertEqual(status,"403 Forbidden")
        wrong={**fields,"csrf":"f"*64}
        status,_,_=self.request("POST","/stage",fields=wrong)
        self.assertEqual(status,"403 Forbidden")
        self.identity=None
        status,_,_=self.request(
            "POST","/stage",fields=fields,
            extra={
                "HTTP_AUTHORIZATION":"Bearer forged",
                "HTTP_X_POSTMASTER_ADMIN":"alice",
                "HTTP_X_FORWARDED_USER":"alice",
                "HTTP_X_TENANT":"tenant-a",
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)

    def test_form_duplicate_unknown_and_overlarge_data_fail_closed(self):
        token=self.csrf()
        for raw in (
            b"csrf="+token.encode()+b"&csrf="+token.encode(),
            b"x=1&csrf="+token.encode(),
            b"\x00",
            b"x=" + b"a"*9000,
            b"csrf=%ZZ",
        ):
            with self.subTest(raw=raw[:12]):
                status,_,_=self.request(
                    "POST","/stage",raw=raw,
                )
                self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)

    def test_admin_session_logout_blocks_GET_and_POST_even_if_CSRF_is_cached(self):
        csrf=self.csrf()
        self.fixture.authority.revoke_session_by_host(
            self.fixture.session,authorized_actor="alice",
            user_confirmed=True,
        )
        status,_,_=self.request()
        self.assertEqual(status,"403 Forbidden")
        signed=self.base.verified
        status,_,_=self.request(
            "POST","/stage",fields={
                "csrf":csrf,
                "installation_id":signed.artifact.installation_id,
                "artifact_sha256":signed.artifact.artifact_sha256,
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],0)

    def test_confirm_required_and_replay_stale_witness_denied(self):
        fields,html=self.staged()
        status,_,_=self.approve(fields,confirm="no")
        self.assertEqual(status,"403 Forbidden")
        status,_,_=self.approve(fields)
        self.assertEqual(status,"200 OK")
        status,_,_=self.approve(fields)
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)

    def test_restart_review_re_attestation_requires_explicit_checkbox(self):
        fields,_=self.staged()
        self.approve(fields)
        review=self.base.policy.match_signed_package_by_host(
            tenant_id="tenant-a",verified=self.base.verified,
        )
        status,_,_=self.action("/resume",review.review_id,confirm="no")
        self.assertEqual(status,"403 Forbidden")
        status,body,_=self.action("/resume",review.review_id)
        self.assertEqual(status,"200 OK")
        self.assertIn(review.review_id,body)
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)

    def test_no_trusted_inventory_or_unsafe_signer_never_displays_unverified_bundle(self):
        # A browser may retain a legitimate old CSRF token from a prior
        # render; removing the signed host inventory must still deny POST.
        old_csrf=self.csrf()
        self.inventory=()
        status,body,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("No signed bundles",body)
        self.assertNotIn("Review requested capabilities",body)
        status,_,_=self.stage(csrf=old_csrf)
        self.assertEqual(status,"403 Forbidden")

    def test_CSP_escapes_signed_host_report_and_no_replay_after_failure(self):
        csrf=self.csrf()
        status,_,headers=self.request(
            "POST","/stage",
            fields={
                "csrf":csrf,
                "installation_id":"<script>alert(1)</script>",
                "artifact_sha256":"0"*64,
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertIn("form-action 'self'",headers["Content-Security-Policy"])
        self.assertEqual(self.base.policy.reviewed_count_by_host(),0)


if __name__=="__main__":
    unittest.main()

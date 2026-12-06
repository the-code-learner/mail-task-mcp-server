"""Real WSGI resource-owner signed WIT individual consent and revocation tests.

Browser identity is supplied exclusively by trusted host middleware, never
headers. A host-reviewed Ed25519 publisher contract and existing Core owner
ACL are required independently for every selected resource grant.
"""
from __future__ import annotations

from io import BytesIO
import re
import unittest
from urllib.parse import urlencode

from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_signed_wit_owner_consent_web_v10 import (
    AuthenticatedCoreResourceOwner,CoreSignedWitOwnerConsentWSGI,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_signed_wit_owner_grant_flow import (
    SignedResourceOwnerGrantTests,OWNER,OTHER,A,
)


ORIGIN="https://core-owner.example.test"
PATH="/owner/v10/wit"


class ResourceOwnerWsgiConsentTests(unittest.TestCase):
    def setUp(self):
        fixture=SignedResourceOwnerGrantTests(
            "test_resource_owner_not_signed_contract_admin_must_approve_individually",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        fixture.give_owner()
        self.identity=AuthenticatedCoreResourceOwner(
            OWNER,fixture.owner_session,
        )
        self.plans=(fixture.plan,)
        self.ui=CoreSignedWitOwnerConsentWSGI(
            flow=fixture.flow,
            trusted_identity=lambda env:self.identity,
            trusted_signed_plans=lambda owner:self.plans,
            allowed_origin=ORIGIN,csrf_host_key=b"U"*32,
        )

    def request(self,method="GET",suffix="",*,fields=None,raw=None,
                origin=ORIGIN,scheme="https",extra=None):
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
        body=b"".join(self.ui(env,start_response)).decode()
        self.assertEqual(len(observed),1)
        status,headers=observed[0]
        self.assertEqual(headers["Content-Length"],str(len(body.encode())))
        self.assertEqual(headers["X-Frame-Options"],"DENY")
        self.assertEqual(headers["X-Content-Type-Options"],"nosniff")
        self.assertEqual(headers["Cache-Control"],"no-store, private, max-age=0")
        self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
        self.assertIn("form-action 'self'",headers["Content-Security-Policy"])
        self.assertNotIn("Set-Cookie",headers)
        return status,body,headers

    def csrf(self):
        status,body,_=self.request()
        self.assertEqual(status,"200 OK")
        match=re.search(r'name="csrf" value="([a-f0-9]{64})"',body)
        self.assertIsNotNone(match)
        return match.group(1)

    def form(self,index,*,csrf=None,extra=None):
        plan=self.fixture.plan
        fields={
            "csrf":self.csrf() if csrf is None else csrf,
            "installation_id":plan.installation_id,
            "artifact_sha256":plan.artifact_sha256,
            "generation":str(plan.generation),
            "signed_review_digest":plan.review_digest,
            "requirement_index":str(index),
        }
        if extra:
            fields.update(extra)
        return self.request("POST","/stage",fields=fields)

    def staged(self,index):
        status,body,_=self.form(index)
        self.assertEqual(status,"200 OK")
        fields={}
        for name in ("request_id","review_digest"):
            match=re.search(
                r'name="'+name+r'" value="([a-f0-9]+)"',body,
            )
            self.assertIsNotNone(match)
            fields[name]=match.group(1)
        return fields,body

    def approve(self,fields,*,csrf=None,confirm="yes",extra=None):
        return self.request(
            "POST","/approve",fields={
                "csrf":self.csrf() if csrf is None else csrf,
                **fields,"confirm":confirm,**(extra or {}),
            },
        )

    def revoke(self,grant_id,*,digest=None,csrf=None,confirm="yes"):
        return self.request(
            "POST","/revoke",fields={
                "csrf":self.csrf() if csrf is None else csrf,
                "grant_id":str(grant_id),
                "signed_review_digest":
                    self.fixture.plan.review_digest if digest is None else digest,
                "confirm":confirm,
            },
        )

    def test_real_browser_five_individual_consent_grants_and_user_revokes_only_one(self):
        status,html,headers=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("My plugin permissions",html)
        self.assertEqual(html.count("Review this one permission"),5)
        self.assertNotIn(self.fixture.owner_session,html)
        self.assertNotIn("api.linkedin.com",html)
        self.assertNotIn("RAW_PROVIDER_TOKEN",html)
        self.assertIn("contacts.list_full",html)
        self.assertIn("provider.read_scalar",html)
        self.assertIn("network.http.request",html)
        self.assertIn("contacts.list_masked",html)
        grant_ids=[]
        for index,requirement in enumerate(self.fixture.plan.requirements):
            fields,body=self.staged(index)
            self.assertIn(requirement.capability,body)
            self.assertIn(requirement.resource_id,body)
            self.assertIn("I confirm this exact selected-resource permission action",body)
            self.assertIn("Grant ONLY this permission",body)
            self.assertNotIn(self.fixture.owner_session,body)
            status,confirmed,_=self.approve(fields)
            self.assertEqual(status,"200 OK")
            self.assertIn("One selected-resource permission granted",confirmed)
            match=re.search(r"Original scoped grant ID: (\d+)",confirmed)
            self.assertIsNotNone(match)
            grant_id=int(match.group(1))
            self.assertGreater(grant_id,0)
            grant_ids.append(grant_id)
            req=self.fixture.request(index)
            result=self.fixture.scoped.authorize(self.fixture.identity,req)
            self.assertEqual(result.grant_id,grant_id)
        self.assertEqual(len(set(grant_ids)),5)
        status,html,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Previously approved grants",html)
        self.assertEqual(html.count("Review this one permission"),0)
        self.assertEqual(html.count("Revoke my permission"),5)
        status,body,_=self.revoke(grant_ids[3])
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource permission revoked",body)
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,self.fixture.request(3),
            )
        for index in (0,1,2,4):
            self.assertEqual(
                self.fixture.scoped.authorize(
                    self.fixture.identity,self.fixture.request(index),
                ).grant_id,grant_ids[index],
            )
        self.assertEqual(self.fixture.base.policy.audit_status_by_host()["events"],1)
        self.assertEqual(self.fixture.flow.pending_count_by_host(),0)
        self.assertEqual(self.fixture.base.fixture.services._leases,{})

    def test_explicit_second_step_does_not_allow_automatic_grant_or_replay(self):
        fields,body=self.staged(2)
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,self.fixture.request(2),
            )
        status,_,_=self.approve(fields,confirm="no")
        self.assertEqual(status,"403 Forbidden")
        status,_,_=self.approve(fields,extra={"approved":"true"})
        self.assertEqual(status,"403 Forbidden")
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,self.fixture.request(2),
            )
        status,_,_=self.approve(fields)
        self.assertEqual(status,"200 OK")
        status,_,_=self.approve(fields)
        self.assertEqual(status,"403 Forbidden")

    def test_browser_may_not_choose_contact_provider_tenant_wildcard_or_url(self):
        csrf=self.csrf()
        for changed in (
            {"resource_id":"contact_2"},
            {"destination_id":"evil_api"},
            {"url":"https://evil.example.com"},
            {"scope":"all_authorized"},
            {"actor_id":"alice"},
            {"capability":"network.http.post"},
            {"generation":"2"},
            {"requirement_index":"-1"},
        ):
            with self.subTest(changed=changed):
                status,body,_=self.form(0,csrf=csrf,extra=changed)
                self.assertEqual(status,"403 Forbidden")
                self.assertNotIn("contact_1",body)
                self.assertNotIn("linkedin_api",body)
        self.assertEqual(self.fixture.flow.pending_count_by_host(),0)

    def test_missing_ownership_hides_private_resource_even_when_admin_plan_is_valid(self):
        self.fixture.auth.set_actor_access_by_host(
            OWNER,resource_id="linkedin_api",
            capability=self.fixture.flow.owner_capability,
            allowed=False,authorized_actor="alice",user_confirmed=True,
        )
        status,html,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertEqual(html.count("Review this one permission"),3)
        self.assertNotIn("linkedin_api",html)
        status,body,_=self.form(2)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("linkedin_api",body)
        status,body,_=self.form(3)
        self.assertEqual(status,"403 Forbidden")

    def test_original_owner_can_revoke_after_signer_block_or_owner_transfer(self):
        fields,_=self.staged(0)
        status,result,_=self.approve(fields)
        self.assertEqual(status,"200 OK")
        grant=int(re.search(r"Original scoped grant ID: (\d+)",result).group(1))
        self.fixture.auth.set_actor_access_by_host(
            OWNER,resource_id="contact_1",
            capability=self.fixture.flow.owner_capability,
            allowed=False,authorized_actor="alice",user_confirmed=True,
        )
        status,html,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Hidden: original owner authority changed",html)
        self.assertNotIn("Selected resource: <code>contact_1</code>",html)
        # Even a permanently blocked publisher does not prevent an
        # original owner from revoking their old consent.
        self.fixture.base.policy.block_publisher_key_for_tenant_by_host(
            caller=A,verified=self.fixture.base.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        # Original consent remains visible/revocable even though the
        # publisher is blocked and its original owner ACL was transferred.
        status,after_block,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Revoke my permission",after_block)
        self.assertIn('name="csrf"',after_block)
        token=re.search(
            r'name="csrf" value="([a-f0-9]{64})"',after_block,
        ).group(1)
        status,body,_=self.revoke(grant,csrf=token)
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource permission revoked",body)
        # Reuse the same previously displayed CSRF. After revocation the
        # empty UI intentionally has no further destructive action form.
        status,body,_=self.revoke(grant,csrf=token)
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.fixture.base.policy.audit_status_by_host()["events"],2)

    def test_cross_session_cross_tenant_and_fake_HTTP_admin_headers_do_not_grant(self):
        token=self.csrf()
        # A different owner session changes CSRF and original consent.
        other=AuthenticatedCoreResourceOwner(
            OTHER,self.fixture.other_session,
        )
        self.identity=other
        status,_,_=self.form(0,csrf=token)
        self.assertEqual(status,"403 Forbidden")
        status,body,_=self.request(
            extra={
                "HTTP_AUTHORIZATION":"Bearer forged",
                "HTTP_X_POSTMASTER_ADMIN":"carol",
                "HTTP_X_TENANT":"tenant-a",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertNotIn("contact_1",body)
        self.assertNotIn("linkedin_api",body)
        self.identity=AuthenticatedCoreResourceOwner(
            TrustedCaller("carol","tenant-b"),self.fixture.owner_session,
        )
        status,body,_=self.request()
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)
        self.assertNotIn("linkedin_api",body)

    def test_owner_logout_denies_GET_and_pending_original_consent(self):
        fields,_=self.staged(0)
        token=self.csrf()
        self.fixture.auth.revoke_session_by_host(
            self.fixture.owner_session,
            authorized_actor="carol",user_confirmed=True,
        )
        status,_,_=self.request()
        self.assertEqual(status,"403 Forbidden")
        status,_,_=self.approve(fields,csrf=token)
        self.assertEqual(status,"403 Forbidden")
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,self.fixture.request(0),
            )

    def test_bad_origin_TLS_duplicate_fields_and_oversized_form_denied(self):
        fields={
            "csrf":self.csrf(),
            "installation_id":self.fixture.plan.installation_id,
            "artifact_sha256":self.fixture.plan.artifact_sha256,
            "generation":"1",
            "signed_review_digest":self.fixture.plan.review_digest,
            "requirement_index":"0",
        }
        for origin,scheme in (
            ("http://core-owner.example.test","https"),
            ("https://attacker.example","https"),
            (ORIGIN,"http"),
            ("","https"),
        ):
            status,_,_=self.request(
                "POST","/stage",fields=fields,origin=origin,
                scheme=scheme,
            )
            self.assertEqual(status,"403 Forbidden")
        for raw in (
            b"csrf="+fields["csrf"].encode()+b"&csrf="+fields["csrf"].encode(),
            b"x=1&csrf="+fields["csrf"].encode(),
            b"\x00",
            b"x="+b"a"*9000,
        ):
            status,_,_=self.request("POST","/stage",raw=raw)
            self.assertEqual(status,"403 Forbidden")
        self.assertEqual(self.fixture.flow.pending_count_by_host(),0)

    def test_unverified_or_absent_host_plan_cannot_be_submitted_from_browser(self):
        csrf=self.csrf()
        self.plans=()
        status,body,_=self.request()
        self.assertEqual(status,"200 OK")
        self.assertNotIn("Review this one permission",body)
        status,body,_=self.form(0,csrf=csrf)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",body)


if __name__=="__main__":
    unittest.main()

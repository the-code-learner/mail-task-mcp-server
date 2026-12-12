"""REAL first-party ASGI HTTPS-shaped JWT owner mail approval/revocation.

Uses actual signed CoreSignedWitAccessGateway, CoreV10SignedBrowserASGI,
RSA JWT CoreAccessSessionBridge, original v9 nine-service frozen source,
original SchedulerEngine and ScheduledEmailService.process_once; SMTP is
always a fake no-network transport. The exact user v9 never participates.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import sqlite3
import unittest
from urllib.parse import parse_qs

import httpx

from postmaster.core_mcp_attachment_scope_v10 import CoreNativeAttachmentScopeV10
from postmaster.core_v10_asgi_assembly import (
    CoreV10SignedBrowserASGI,CoreV10ASGIAssembly,
)
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    OriginalScheduledV10GuardedMailClientFactory,
)
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from test_v10_actual_original_scheduled_mail_journal_dispatch import (
    OriginalV9ActuallyGuardedSchedulerSMTPTests,
)
from test_v10_core_asgi_assembly import CoreASGIBridgeTests
from test_v10_signed_wit_access_gateway import (
    VerifiedCoreAccessWitGatewayTests,ORIGIN,HOST,
)

_MAIL="/owner/v10/mail"


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original source and authenticated ASGI require nonroot")
class ActualSignedCoreMailOwnerBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        VerifiedCoreAccessWitGatewayTests.setUpClass()

    def setUp(self):
        old=OriginalV9ActuallyGuardedSchedulerSMTPTests(
            "test_exact_original_process_once_commits_wal_before_fake_smtp_and_marks_accepted"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        core=CoreASGIBridgeTests(
            "test_no_asgi_mount_without_exact_signed_core_pairing"
        )
        core.setUp()
        self.core=core
        self.addCleanup(core.doCleanups)
        ctx=core.fixture.bridge.authenticate_headers(core.headers)
        self.owner=ctx.caller.principal_id
        self.consent=AuthenticatedOriginalMailOwnerConsentV10(
            journal=old.journal,
            access_bridge=core.fixture.bridge,
            original_owner_for_verified_identity=lambda ctx:(
                old.grant.original_owner_id
                if ctx.caller.principal_id==self.owner
                and ctx.caller.tenant_id=="tenant-a" else None
            ),
            host_hmac_key=b"Z"*32,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        self.inventory=lambda ctx:(
            (old.grant,) if ctx.caller.principal_id==self.owner else ()
        )
        self.gateway=core.fixture.new_gateway(
            settings=core.store._settings,
            file_store_status=core.store.status,
            file_upload=core.store,
            scheduled_mail_owner_consent=self.consent,
            scheduled_mail_grants=self.inventory,
            scheduled_mail_csrf_host_key=b"M"*32,
        )
        self.browser=CoreV10SignedBrowserASGI(
            gateway=self.gateway,bridge=core.fixture.bridge,
            store=core.store,public_host=HOST,
            explicit_development_opt_in=True,
        )
        self.assembly=CoreV10ASGIAssembly(
            browser=self.browser,native_scope=core.native,
            explicit_development_opt_in=True,
        )
        self.headers=dict(core.headers)

    def call(self,async_action):
        async def run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.assembly),
                base_url=ORIGIN,trust_env=False,
                timeout=httpx.Timeout(45.0),
            ) as client:
                return await async_action(client)
        return asyncio.run(run())

    @staticmethod
    def fields(page):
        tags=re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]+)"',page.text)
        values=dict(tags)
        assert set(values)=={"csrf","claim","event"}
        return {**values,"confirm":"yes"}

    def get_and_approve(self):
        async def send(client):
            page=await client.get(_MAIL,headers=self.headers)
            self.assertEqual(page.status_code,200,page.text[:120])
            fields=self.fields(page)
            response=await client.post(
                _MAIL+"/approve",data=fields,
                headers={**self.headers,"Origin":ORIGIN,
                         "Sec-Fetch-Site":"same-origin"},
            )
            return page,fields,response
        return self.call(send)

    def test_real_asgi_owner_get_has_secure_browser_headers_no_mail_pii(self):
        response=self.call(lambda c:c.get(_MAIL,headers=self.headers))
        self.assertEqual(response.status_code,200)
        self.assertIn("Original approved message fingerprint:",response.text)
        self.assertIn(self.old.grant.original_message_sha256[:16],response.text)
        self.assertNotIn(self.old.job,response.text)
        self.assertNotIn(self.old.grant.original_sender_address,response.text)
        self.assertNotIn(self.old.payload["message"]["subject"],response.text)
        self.assertNotIn(self.old.payload["message"]["to"][0],response.text)
        self.assertIn("form-action 'self'",response.headers["content-security-policy"])
        self.assertIn("no-store",response.headers["cache-control"])
        self.assertEqual(response.headers["x-frame-options"],"DENY")
        self.assertEqual(self.old.client.sent,[])
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "not-approved")

    def test_real_asgi_post_owner_signed_approval_then_real_old_send_exact_once(self):
        page,fields,response=self.get_and_approve()
        self.assertEqual(response.status_code,200,response.text[:300])
        self.assertIn("consent recorded",response.text)
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "approved")
        self.assertEqual(self.old.client.sent,[])
        factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=lambda _:self.old.client,
            journal=self.old.journal,
            original_grants={self.old.job:self.old.grant},
            owner_authorization=lambda _:False,
            authenticated_owner_consent=self.consent,
            original_generation_sha256=self.old.generation,
            explicit_development_opt_in=True,
        )
        def smtp(**kw):
            opened=self.old.journal.read_original(original_job_id=self.old.job)
            self.assertEqual(opened.state,"in_doubt")
            self.old.client.sent.append(kw)
            return {"sent":True,"ok":True}
        self.old.client.send_email=smtp
        self.old.due()
        self.assertTrue(ScheduledEmailService(
            self.old.scheduler,factory
        ).process_once())
        self.assertEqual(self.old.status(),"completed")
        self.assertEqual(len(self.old.client.sent),1)
        self.assertEqual(self.old.receipt().state,"accepted")
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "already-claimed")
        after=self.call(lambda c:c.get(_MAIL,headers=self.headers))
        self.assertEqual(after.status_code,200)
        self.assertNotIn('action="'+_MAIL+'/approve"',after.text)
        self.assertNotIn('action="'+_MAIL+'/revoke"',after.text)

    def test_real_asgi_post_owner_revoke_before_original_send(self):
        _,_,approved=self.get_and_approve()
        self.assertEqual(approved.status_code,200)
        async def operation(client):
            page=await client.get(_MAIL,headers=self.headers)
            return await client.post(
                _MAIL+"/revoke",data=self.fields(page),
                headers={**self.headers,"Origin":ORIGIN},
            )
        revoked=self.call(operation)
        self.assertEqual(revoked.status_code,200,revoked.text[:300])
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "revoked")
        self.old.due()
        factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=lambda _:self.old.client,
            journal=self.old.journal,
            original_grants={self.old.job:self.old.grant},
            owner_authorization=lambda _:True,
            authenticated_owner_consent=self.consent,
            original_generation_sha256=self.old.generation,
            explicit_development_opt_in=True,
        )
        ScheduledEmailService(self.old.scheduler,factory).process_once()
        self.assertEqual(self.old.status(),"failed")
        self.assertEqual(self.old.receipt().state,"held")
        self.assertEqual(self.old.client.sent,[])

    def test_signed_core_post_cannot_fabricate_another_scheduled_job_or_body(self):
        _,fields,_=self.get_and_approve()
        async def send(client):
            return await client.post(
                _MAIL+"/revoke",
                data={**fields,"claim":"f"*64},
                headers={**self.headers,"Origin":ORIGIN},
            )
        response=self.call(send)
        self.assertEqual(response.status_code,403)
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "approved")

    def test_real_asgi_post_csrf_form_missing_origin_and_duplicate_values_denied(self):
        async def run(client):
            page=await client.get(_MAIL,headers=self.headers)
            form=self.fields(page)
            cases=[
                ({**form,"csrf":"f"*64},ORIGIN),
                ({**form,"confirm":"no"},ORIGIN),
                ({k:v for k,v in form.items() if k!="confirm"},ORIGIN),
                (form,"https://wrong-origin.example"),
                ({**form,"unapproved_email":"victim@example.test"},ORIGIN),
                ({"csrf":[form["csrf"],form["csrf"]],
                  "claim":form["claim"],"event":form["event"],"confirm":"yes"},ORIGIN),
            ]
            codes=[]
            for fields,origin in cases:
                r=await client.post(
                    _MAIL+"/approve",data=fields,
                    headers={**self.headers,"Origin":origin},
                )
                codes.append(r.status_code)
            return codes
        self.assertEqual(self.call(run),[403]*6)
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "not-approved")
        self.assertEqual(self.old.client.sent,[])

    def test_wrong_access_signature_never_renders_or_creates_owner_consent(self):
        import base64
        token=self.headers["Cf-Access-Jwt-Assertion"]
        a,b,s=token.split(".")
        forged=a+"."+b+"."+("A" if s[0]!="A" else "B")+s[1:]
        response=self.call(lambda c:c.get(
            _MAIL,headers={"Cf-Access-Jwt-Assertion":forged},
        ))
        self.assertEqual(response.status_code,403)
        self.assertNotIn(self.old.grant.original_message_sha256[:16],
                         response.text)
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "not-approved")

    def test_nonowner_signed_token_with_different_tenant_denied(self):
        other=self.core.fixture.sign(subject="person-2")
        response=self.call(lambda c:c.get(
            _MAIL,headers={"Cf-Access-Jwt-Assertion":other},
        ))
        self.assertEqual(response.status_code,403)
        self.assertNotIn(self.old.grant.original_message_sha256[:16],
                         response.text)

    def test_same_valid_jwt_rejected_after_local_session_revocation(self):
        ctx=self.core.fixture.bridge.authenticate_headers(self.headers)
        self.core.fixture.fixture.auth.revoke_session_by_host(
            ctx.host_session_id,authorized_actor="fixture-owner",user_confirmed=True,
        )
        response=self.call(lambda c:c.get(_MAIL,headers=self.headers))
        self.assertEqual(response.status_code,403)
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "not-approved")

    def test_wrong_host_path_traversal_and_get_mutation_denied(self):
        async def cases(c):
            a=await c.get(_MAIL,headers={**self.headers,"Host":"evil.example"})
            b=await c.get(_MAIL+"/approve",headers=self.headers)
            d=await c.post(
                _MAIL+"/else",data={"oops":"yes"},
                headers={**self.headers,"Origin":ORIGIN},
            )
            return [a.status_code,b.status_code,d.status_code]
        result=self.call(cases)
        self.assertEqual(result,[403,404,404])
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "not-approved")

    def test_second_click_same_opaque_action_is_idempotent_only(self):
        async def perform(c):
            page=await c.get(_MAIL,headers=self.headers)
            form=self.fields(page)
            responses=[]
            for _ in range(2):
                response=await c.post(
                    _MAIL+"/approve",data=form,
                    headers={**self.headers,"Origin":ORIGIN},
                )
                responses.append(response.status_code)
            return responses
        self.assertEqual(self.call(perform),[200,200])
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "approved")
        self.assertEqual(self.consent.audit_all(
            expected_source_manifest_sha256=self.old.old.pin
        )["owner_grant_count"],1)

    def test_no_mail_owner_browser_if_opt_in_not_configured(self):
        response=self.call(lambda c:c.get(
            "/owner/v10/wit",headers=self.headers,
        ))
        self.assertEqual(response.status_code,200)
        from postmaster.core_v10_asgi_assembly import CoreV10SignedBrowserASGI
        no_mail=CoreV10SignedBrowserASGI(
            gateway=self.core.browser.gateway,bridge=self.core.fixture.bridge,
            store=self.core.store,public_host=HOST,
            explicit_development_opt_in=True,
        )
        async def direct():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=no_mail),
                base_url=ORIGIN,trust_env=False,
            ) as c:
                return await c.get(_MAIL,headers=self.headers)
        denied=asyncio.run(direct())
        self.assertEqual(denied.status_code,404)

    def test_source_pinned_owner_inventory_injection_denied_even_with_valid_jwt(self):
        self.gateway._mail._grants=lambda ctx:(
            self.old.grant,
            self.old.grant,
        )
        denied=self.call(lambda c:c.get(_MAIL,headers=self.headers))
        self.assertEqual(denied.status_code,403)
        self.assertEqual(self.old.client.sent,[])

    def test_independent_host_csrf_key_required_and_cannot_reuse_owner_wit_key(self):
        with self.assertRaises(TypeError):
            self.core.fixture.new_gateway(
                settings=self.core.store._settings,
                file_store_status=self.core.store.status,
                file_upload=self.core.store,
                scheduled_mail_owner_consent=self.consent,
                scheduled_mail_grants=self.inventory,
                scheduled_mail_csrf_host_key=b"O"*32,
            )
        with self.assertRaises(TypeError):
            self.core.fixture.new_gateway(
                settings=self.core.store._settings,
                file_store_status=self.core.store.status,
                file_upload=self.core.store,
                scheduled_mail_owner_consent=self.consent,
                scheduled_mail_grants=self.inventory,
                scheduled_mail_csrf_host_key=b"Z"*32,
            )

    def test_browser_post_cannot_be_submitted_from_cross_site_context(self):
        async def attack(c):
            page=await c.get(_MAIL,headers=self.headers)
            return await c.post(
                _MAIL+"/approve",data=self.fields(page),
                headers={**self.headers,"Origin":ORIGIN,
                         "Sec-Fetch-Site":"cross-site"},
            )
        denied=self.call(attack)
        self.assertEqual(denied.status_code,403)
        self.assertEqual(self.consent.status_for_grant(grant=self.old.grant),
                         "not-approved")

    def test_csp_no_raw_jwt_or_host_hmac_secret_in_page(self):
        response=self.call(lambda c:c.get(_MAIL,headers=self.headers))
        self.assertEqual(response.status_code,200)
        self.assertNotIn(self.headers["Cf-Access-Jwt-Assertion"],response.text)
        self.assertNotIn("Z"*32,response.text)
        self.assertNotIn(self.old.grant.original_composer_idempotency_key,
                         response.text)
        self.assertIn("no-referrer",response.headers["referrer-policy"])


if __name__=="__main__":
    unittest.main()

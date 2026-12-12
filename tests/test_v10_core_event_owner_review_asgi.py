"""15 REAL ephemeral RS256 JWT -> Core session -> original HMAC WSGI tests.

No fake JWT acceptance: 2048-bit RSA signed in memory. All source
events, SQLite Core sessions, scoped plugin installations and HMAC
one-use event handoffs are real synthetic original Core objects.
ASGI scope simulation is NOT on-wire TLS verification, and no server
or provider is started. Missing auth is a failure, never a skip.
"""
from __future__ import annotations

import base64
from html.parser import HTMLParser
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from urllib.parse import urlencode
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding,rsa

from postmaster.plugin_access_jwt_v10 import (
    CloudflareAccessVerifier,CoreAccessSessionBridge,
)
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_disabled_event_owner_review_v10 import (
    OriginalCoreDisabledEventOwnerReviewV10,
)
from postmaster.plugin_core_event_handoff_v10 import CoreGenericEventHandoffV10
from postmaster.plugin_core_event_owner_review_asgi_v10 import (
    OriginalCoreEventReviewJWTASGIV10,
)
from postmaster.plugin_core_event_owner_review_web_v10 import (
    OriginalCoreEventOwnerReviewWSGI,AuthenticatedCoreEventReviewOwner,
)
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_extension_surfaces_v10 import (
    SurfaceRegistry,Surface,Contribution,
)
from postmaster.plugin_permissions_v10 import PermissionBroker
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact,TrustedCaller

_ISSUER="https://synthetic-team.cloudflareaccess.com"
_AUDIENCE="b"*64
_KID="original-event-key-1"
_ORIGIN="https://127.0.0.1:8443"
_PATH="/v10/core-event-review"
_EVENT="crm.event"
_DIGEST="a"*64


def _b64(raw:bytes)->str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class _Inputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields={}
    def handle_starttag(self,tag,attrs):
        if tag=="input":
            info=dict(attrs)
            if info.get("type")=="hidden":
                self.fields[info["name"]]=info["value"]


class RealRS256ToOriginalOwnerEventASGITests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer=rsa.generate_private_key(
            public_exponent=65537,key_size=2048,
        )
        pub=cls.signer.public_key().public_numbers()
        cls.jwks={"keys":[{
            "kid":_KID,"kty":"RSA","alg":"RS256","use":"sig",
            "n":_b64(pub.n.to_bytes((pub.n.bit_length()+7)//8,"big")),
            "e":_b64(pub.e.to_bytes((pub.e.bit_length()+7)//8,"big")),
        }]}

    def sign(self,*,claims=None,header=None,key=None):
        now=int(time.time())
        payload={
            "iss":_ISSUER,"aud":[_AUDIENCE],"type":"app",
            "sub":"synthetic-original-owner-1",
            "iat":now-20,"nbf":now-20,"exp":now+1800,
        }
        payload.update(claims or {})
        jwt_header={"alg":"RS256","kid":_KID,"typ":"JWT"}
        jwt_header.update(header or {})
        a=_b64(json.dumps(jwt_header,separators=(",",":")).encode())
        b=_b64(json.dumps(payload,separators=(",",":")).encode())
        signature=(key or self.signer).sign(
            (a+"."+b).encode("ascii"),
            padding.PKCS1v15(),hashes.SHA256(),
        )
        return a+"."+b+"."+_b64(signature)

    async def asyncSetUp(self):
        tmp=tempfile.TemporaryDirectory(
            prefix="v10-real-jwt-event-web-",
        )
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        os.chmod(self.root,0o700)
        env=patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        env.start()
        self.addCleanup(env.stop)
        self.broker=PermissionBroker(self.root/"permissions.sqlite")
        self.authority=CoreAuthorityLedger(self.broker)
        self.verifier=CloudflareAccessVerifier(
            issuer=_ISSUER,audience=_AUDIENCE,jwks=self.jwks,
        )
        self.access=CoreAccessSessionBridge(
            verifier=self.verifier,authority=self.authority,
            tenant_for_subject=lambda verified:
                "tenant-a" if verified.provider_subject==
                "synthetic-original-owner-1" else None,
        )
        self.token=self.sign()
        self.identity=self.access.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self.token,
        })
        self.caller=self.identity.caller
        self.assertTrue(self.caller.principal_id.startswith("cf_"))
        self.artifact=VerifiedArtifact(
            "example.crm","inst_12345678","a"*64,
        )
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=1,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        self.registry=SurfaceRegistry(
            [Surface(
                _EVENT,"event",1,"after_commit",_DIGEST,
                "contacts.events.read",
            )],
            can_publish=lambda art,point:art==self.artifact,
            can_view=lambda caller,point:isinstance(caller,TrustedCaller)
                and caller==self.caller,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=entry.tenant_id,generation=1,
                ),
            multi_tenant=True,
            can_publish_tenant=lambda tenant,art,point:tenant=="tenant-a",
        )
        self.registry.install(
            self.artifact,[Contribution("on_event",_EVENT,1)],
            tenant_id="tenant-a",
        )
        self.entry=self.registry.discover(self.caller,_EVENT)[0]
        domain=self.root/"domain"
        domain.mkdir(mode=0o700)
        self.source=CoreGenericTransactionalEventOutboxV10(
            root=domain,host_hmac_key=b"A"*32,
            surfaces=self.registry,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        import hashlib
        with self.source._connect() as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            receipt=self.source.append_under_domain_transaction(
                db=db,core_caller=self.caller,
                operation_id="op_original11111111",event_name=_EVENT,
                resource_handle="res_contact12345678",
                payload_sha256=hashlib.sha256(
                    b"synthetic original owner event no guest data",
                ).hexdigest(),
            )
        self.event=receipt.event_id
        self.handoff=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=b"B"*32,
            original_installation_active=lambda caller,entry,generation:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,
                    generation=generation,
                ),
            owner_scoped_event_access=lambda caller,entry,point:
                caller==self.caller and point.name==_EVENT,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        prepared=self.handoff.prepare_once_by_host(
            caller=self.caller,contribution=self.entry,generation=1,
            event_id=self.event,explicit_owner_approval=True,
        )
        self.claim=prepared.claim_hash
        self.handoff.arm_before_any_guest_ipc_by_host(
            caller=self.caller,contribution=self.entry,generation=1,
            event_id=self.event,claim_hash=self.claim,
            explicit_core_dispatch=True,
        )
        self.review=OriginalCoreDisabledEventOwnerReviewV10(
            handoff=self.handoff,authority=self.authority,
            independent_owner_review_key=b"C"*32,
            explicit_development_opt_in=True,
        )
        self.wsgi=OriginalCoreEventOwnerReviewWSGI(
            review=self.review,
            trusted_owner_identity=lambda env:env.get(
                "postmaster.authenticated_original_owner",
            ),
            allowed_local_https_origin=_ORIGIN,
            independent_csrf_host_key=b"D"*32,
            explicit_development_opt_in=True,
        )
        self.app=OriginalCoreEventReviewJWTASGIV10(
            wsgi=self.wsgi,access=self.access,
            explicit_development_opt_in=True,
        )

    def disable(self):
        self.authority.disable_installation_by_host(
            self.artifact,tenant_id="tenant-a",
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )

    async def request(self,method="GET",path=_PATH,*,fields=None,
                      extra_headers=(),omit_jwt=False,token=None,
                      overrides=None):
        headers=[
            (b"host",b"127.0.0.1:8443"),
            (b"sec-fetch-site",b"same-origin"),
        ]
        if not omit_jwt:
            headers.append((
                b"cf-access-jwt-assertion",
                (self.token if token is None else token).encode(),
            ))
        raw=b""
        if method=="POST":
            raw=urlencode(fields or {}).encode("utf-8")
            headers.extend([
                (b"origin",_ORIGIN.encode()),
                (b"content-type",b"application/x-www-form-urlencoded"),
                (b"content-length",str(len(raw)).encode()),
            ])
        headers.extend(extra_headers)
        scope={
            "type":"http","method":method,
            "path":path,"raw_path":path.encode("ascii"),
            "scheme":"https","http_version":"1.1",
            "root_path":"","query_string":b"",
            "headers":headers,
        }
        if overrides:
            scope.update(overrides)
        response=[]
        delivered=False
        async def receive():
            nonlocal delivered
            if delivered:
                raise AssertionError("ASGI read the same request body twice")
            delivered=True
            return {"type":"http.request","body":raw,"more_body":False}
        async def send(message):
            response.append(message)
        await self.app(scope,receive,send)
        self.assertEqual(len(response),2)
        self.assertEqual(response[0]["type"],"http.response.start")
        self.assertEqual(response[1]["type"],"http.response.body")
        self.assertFalse(response[1]["more_body"])
        return {
            "status":response[0]["status"],
            "headers":dict(response[0]["headers"]),
            "body":response[1]["body"].decode("utf-8"),
        }

    def csrf(self):
        return self.wsgi._csrf(AuthenticatedCoreEventReviewOwner(
            self.caller,self.identity.host_session_id,
        ))

    async def stage(self):
        return await self.request(
            "POST",_PATH+"/stage",
            fields={
                "csrf":self.csrf(),"event_id":self.event,
                "claim_hash":self.claim,"confirm":"stage",
            },
        )

    async def confirmation_fields(self):
        response=await self.stage()
        self.assertEqual(response["status"],200,response)
        parser=_Inputs()
        parser.feed(response["body"])
        self.assertEqual(set(parser.fields),{
            "csrf","event_id","claim_hash","session_sha256",
            "nonce","expires_epoch","review_mac",
        })
        return parser.fields

    async def confirm(self,fields):
        return await self.request(
            "POST",_PATH+"/confirm",
            fields={**fields,"confirm":"quarantine"},
        )

    async def test_real_rs256_original_owner_get_only_owned_uncertain_events(self):
        self.disable()
        response=await self.request()
        self.assertEqual(response["status"],200)
        self.assertIn(self.event,response["body"])
        self.assertIn("Uncertain original events",response["body"])
        self.assertIn(b"no-store",response["headers"][b"cache-control"])
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_real_signed_jwt_two_https_posts_quarantine_disabled_plugin(self):
        self.disable()
        fields=await self.confirmation_fields()
        result=await self.confirm(fields)
        self.assertEqual(result["status"],200,result)
        self.assertIn("Event quarantined",result["body"])
        self.assertEqual(self.handoff.audit_all()["operator_review"],1)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.source.audit_all()["event_count"],1)

    async def test_missing_or_plaintext_jwt_and_email_spoof_are_denied(self):
        self.disable()
        for settings in (
            {"omit_jwt":True},
            {"token":"bad.jwt.token"},
            {"omit_jwt":True,"extra_headers":(
                (b"cf-access-authenticated-user-email",b"owner@example.invalid"),
                (b"x-user",self.caller.principal_id.encode()),
            )},
        ):
            with self.subTest(settings=settings):
                result=await self.request(**settings)
                self.assertEqual(result["status"],403)
                self.assertNotIn(self.event,result["body"])
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_signature_forgery_hs256_and_wrong_kid_never_enter_owner_ui(self):
        bad_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        for token in (
            self.sign(key=bad_key),
            self.sign(header={"alg":"HS256"}),
            self.sign(header={"kid":"wrong-key"}),
        ):
            with self.subTest(token_type=token.split(".")[0]):
                result=await self.request(token=token)
                self.assertEqual(result["status"],403)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_wrong_issuer_audience_and_tenant_subject_denied(self):
        for changed in (
            {"iss":"https://evil.cloudflareaccess.com"},
            {"aud":["wrong-audience"]},
            {"sub":"another-tenant-subject"},
        ):
            with self.subTest(changed=changed):
                result=await self.request(token=self.sign(claims=changed))
                self.assertEqual(result["status"],403)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_duplicate_access_header_and_proxy_header_refused_before_jwt(self):
        for name,value in (
            (b"cf-access-jwt-assertion",self.token.encode()),
            (b"forwarded",b"proto=https"),
            (b"x-forwarded-host",b"127.0.0.1:8443"),
            (b"connection",b"keep-alive"),
        ):
            with self.subTest(name=name):
                response=await self.request(extra_headers=((name,value),))
                self.assertEqual(response["status"],403)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_asgi_http_scheme_wrong_host_and_encoded_path_denied(self):
        for change in (
            {"scheme":"http"},
            {"raw_path":b"/v10/%63ore-event-review"},
            {"query_string":b"retry=yes"},
            {"root_path":"/unsafe"},
        ):
            with self.subTest(change=change):
                response=await self.request(overrides=change)
                self.assertEqual(response["status"],403)
        response=await self.request(
            extra_headers=((b"host",b"evil.example.invalid"),),
        )
        self.assertEqual(response["status"],403)

    async def test_cross_origin_post_and_cross_site_fetch_metadata_denied(self):
        for extra in (
            ((b"origin",b"https://evil.example.invalid"),),
            ((b"sec-fetch-site",b"cross-site"),),
        ):
            with self.subTest(extra=extra):
                response=await self.request("POST",_PATH+"/stage",fields={
                    "csrf":self.csrf(),"event_id":self.event,
                    "claim_hash":self.claim,"confirm":"stage",
                },extra_headers=extra)
                self.assertEqual(response["status"],403)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_wrong_csrf_and_tampered_review_mac_never_commit(self):
        response=await self.request("POST",_PATH+"/stage",fields={
            "csrf":"f"*64,"event_id":self.event,
            "claim_hash":self.claim,"confirm":"stage",
        })
        self.assertEqual(response["status"],403)
        fields=await self.confirmation_fields()
        fields["review_mac"]="f"*64
        response=await self.confirm(fields)
        self.assertEqual(response["status"],403)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_session_revocation_between_two_post_actions_refuses_signed_jwt(self):
        fields=await self.confirmation_fields()
        self.authority.revoke_session_by_host(
            self.identity.host_session_id,
            authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )
        response=await self.confirm(fields)
        self.assertEqual(response["status"],403)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)

    async def test_no_automatic_replay_after_terminal_owner_confirmation(self):
        fields=await self.confirmation_fields()
        self.assertEqual((await self.confirm(fields))["status"],200)
        self.assertEqual((await self.confirm(fields))["status"],403)
        self.assertEqual(self.handoff.audit_all()["operator_review"],1)
        self.assertEqual(self.handoff.audit_all()["attempts_replayable_after_crash"],0)

    async def test_client_cannot_inject_internal_typed_core_identity_header(self):
        response=await self.request(extra_headers=((
            b"postmaster-authenticated-original-owner",b"mallory",
        ),))
        self.assertEqual(response["status"],200)
        self.assertIn(self.event,response["body"])
        # The injected HTTP text does not overwrite the typed, independently
        # RSA-verifier-issued Core request principal.
        with self.broker._connect() as db:
            sessions=db.execute("SELECT COUNT(*) FROM v10_core_sessions").fetchone()[0]
        self.assertEqual(sessions,1)

    async def test_unrecognized_routes_and_http_methods_never_expose_owners(self):
        for method,path in (
            ("GET","/mcp"),("GET","/admin"),
            ("GET","/v10/mail/send"),("POST",_PATH),
            ("DELETE",_PATH),("GET",_PATH+"/confirm"),
        ):
            with self.subTest(method=method,path=path):
                response=await self.request(method,path)
                self.assertEqual(response["status"],404)
                self.assertNotIn(self.event,response["body"])

    async def test_body_length_without_post_or_oversized_content_denied(self):
        response=await self.request(extra_headers=((
            b"content-length",b"3",
        ),))
        self.assertEqual(response["status"],403)
        response=await self.request("POST",_PATH+"/stage",fields={
            "csrf":self.csrf(),"event_id":self.event,
            "claim_hash":self.claim,"confirm":"stage",
        },extra_headers=((b"transfer-encoding",b"chunked"),))
        self.assertEqual(response["status"],403)

    async def test_existing_original_session_remains_same_under_two_https_calls(self):
        self.assertEqual((await self.request())["status"],200)
        self.assertEqual((await self.request())["status"],200)
        with self.broker._connect() as db:
            sessions=db.execute(
                "SELECT COUNT(*) FROM v10_core_sessions"
            ).fetchone()[0]
            bindings=db.execute(
                "SELECT COUNT(*) FROM v10_external_access_sessions"
            ).fetchone()[0]
        self.assertEqual(sessions,1)
        self.assertEqual(bindings,1)


if __name__=="__main__":
    unittest.main()

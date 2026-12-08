"""Real RS256 Cloudflare Access JWT -> BOTH signed WIT browser endpoints.

The existing CoreAccessSessionBridge verifies signature, issuer, audience,
expiry and trusted host subject/tenant map, then binds a revocable Core
session. No proxy identity/role header is trusted; no user-selected contacts.
"""
from __future__ import annotations

import hashlib
from io import BytesIO
import json
import re
import time
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding,rsa

from postmaster.plugin_access_jwt_v10 import (
    CloudflareAccessVerifier,CoreAccessSessionBridge,
)
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from postmaster.plugin_signed_wit_admin_console_v10 import (
    HostSelectedWitResourcePlan,
)
from postmaster.plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from postmaster.plugin_permissions_v10 import PermissionRequest,PluginPermissionDenied
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.file_store import FileStore
from postmaster.system_settings_v10 import SystemSettingsV10
from test_v10_access_jwt_auth import (
    ISSUER,AUDIENCE,KID,encode,
)
from test_v10_signed_wit_owner_grant_flow import (
    SignedResourceOwnerGrantTests,OWNER,
)

ORIGIN="https://core-v10.example.test"
HOST="core-v10.example.test"
ADMIN="/admin/v10/wit"
OWNER_PATH="/owner/v10/wit"
SETTINGS_PATH="/admin/v10/settings"


class VerifiedCoreAccessWitGatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(
            public_exponent=65537,key_size=2048,
        )
        numbers=cls.key.public_key().public_numbers()
        cls.jwks={"keys":[{
            "kid":KID,"kty":"RSA","alg":"RS256","use":"sig",
            "n":encode(numbers.n.to_bytes(
                (numbers.n.bit_length()+7)//8,"big",
            )),
            "e":encode(numbers.e.to_bytes(
                (numbers.e.bit_length()+7)//8,"big",
            )),
        }]}

    def sign(self,*,subject="person-1",payload=None,header=None,key=None):
        now=int(time.time())
        claims={
            "iss":ISSUER,"aud":[AUDIENCE],"type":"app",
            "sub":subject,"iat":now-60,
            "exp":now+3600,"nbf":now-60,
        }
        claims.update(payload or {})
        jwt_header={"alg":"RS256","kid":KID,"typ":"JWT"}
        jwt_header.update(header or {})
        first=encode(json.dumps(jwt_header,separators=(",",":")).encode())
        second=encode(json.dumps(claims,separators=(",",":")).encode())
        signed=(first+"."+second).encode("ascii")
        signature=(key or self.key).sign(
            signed,padding.PKCS1v15(),hashes.SHA256(),
        )
        return first+"."+second+"."+encode(signature)

    def setUp(self):
        fixture=SignedResourceOwnerGrantTests(
            "test_resource_owner_not_signed_contract_admin_must_approve_individually",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.token=self.sign()
        self.verifier=CloudflareAccessVerifier(
            issuer=ISSUER,audience=AUDIENCE,jwks=self.jwks,
        )
        self.admin_principal=self.verifier.verify(self.token).principal_id
        self.caller=TrustedCaller(self.admin_principal,"tenant-a")
        self.bridge=CoreAccessSessionBridge(
            verifier=self.verifier,
            authority=fixture.auth,
            tenant_for_subject=lambda verified:{
                "person-1":"tenant-a","person-2":"tenant-b",
            }.get(verified.provider_subject),
        )
        self.admin_flow=CoreSignedWitAdminReviewFlow(
            authority=fixture.auth,policy=fixture.base.policy,
            allowed_admin_principals=frozenset({
                ("tenant-a",self.admin_principal),
            }),
        )
        for resource in ("contact_1","linkedin_api"):
            fixture.auth.set_actor_access_by_host(
                self.caller,resource_id=resource,
                capability=fixture.flow.owner_capability,
                allowed=True,authorized_actor="alice",
                user_confirmed=True,
            )
        self.gateway=self.new_gateway()

    def new_gateway(self,*,enabled=True,admin_key=b"C"*32,
                    owner_key=b"O"*32,settings=None,settings_key=b"S"*32,
                    file_store_status=None):
        return CoreSignedWitAccessGateway(
            bridge=self.bridge,admin_flow=self.admin_flow,
            reviewed_policy=self.fixture.base.policy,
            owner_flow=self.fixture.flow,
            verified_inventory=lambda:(self.fixture.base.verified,),
            trusted_signed_plans=lambda owner:(self.fixture.plan,),
            permission_reviewer=self.fixture.flow._reviewer,
            trusted_resource_selection=lambda actor,verified:
                HostSelectedWitResourcePlan(
                    generation=1,
                    selected_resources=(
                        "contact_1","contact_1",
                        "linkedin_api","contact_1",
                    ),
                ),
            allowed_origin=ORIGIN,
            admin_csrf_host_key=admin_key,
            owner_csrf_host_key=owner_key,
            system_settings=settings,
            settings_csrf_host_key=settings_key if settings is not None else None,
            file_store_status=file_store_status,
            explicit_development_opt_in=enabled,
        )

    def request(self,path=OWNER_PATH,method="GET",*,fields=None,token=None,
                origin=ORIGIN,host=HOST,scheme="https",
                headers=None,extra=None):
        wire=urlencode(fields).encode() if fields is not None else b""
        environ={
            "REQUEST_METHOD":method,
            "PATH_INFO":path,
            "QUERY_STRING":"",
            "wsgi.url_scheme":scheme,
            "HTTP_HOST":host,
            "HTTP_ORIGIN":origin,
            "HTTP_CF_ACCESS_JWT_ASSERTION":
                self.token if token is None else token,
            "CONTENT_TYPE":"application/x-www-form-urlencoded",
            "CONTENT_LENGTH":str(len(wire)),
            "wsgi.input":BytesIO(wire),
        }
        if headers:
            environ.update(headers)
        if extra:
            environ.update(extra)
        observed=[]
        def start_response(status,headers):
            observed.append((status,dict(headers)))
        body=b"".join(self.gateway(environ,start_response)).decode()
        self.assertEqual(len(observed),1)
        status,hdr=observed[0]
        self.assertEqual(hdr["Content-Length"],str(len(body.encode())))
        self.assertEqual(hdr["Cache-Control"],"no-store, private, max-age=0")
        self.assertEqual(hdr["X-Frame-Options"],"DENY")
        self.assertNotIn("Set-Cookie",hdr)
        self.assertNotIn(self.token,body)
        self.assertNotIn("RAW_PROVIDER_TOKEN",body)
        return status,body,hdr

    def csrf(self,path=OWNER_PATH):
        status,body,_=self.request(path)
        self.assertEqual(status,"200 OK")
        match=re.search(r'name="csrf" value="([a-f0-9]{64})"',body)
        self.assertIsNotNone(match)
        return match.group(1)

    def stage_owner(self,index:int):
        plan=self.fixture.plan
        status,html,_=self.request(
            OWNER_PATH+"/stage","POST",
            fields={
                "csrf":self.csrf(),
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
                r'name="'+name+r'" value="([a-f0-9]+)"',html,
            )
            self.assertIsNotNone(match)
            values[name]=match.group(1)
        return values

    def approve_owner(self,staged,*,csrf=None,confirm="yes"):
        return self.request(
            OWNER_PATH+"/approve","POST",
            fields={
                "csrf":self.csrf() if csrf is None else csrf,
                **staged,"confirm":confirm,
            },
        )

    def test_signed_access_router_shows_both_real_pages_from_one_auth_session(self):
        status,admin,_=self.request(ADMIN)
        self.assertEqual(status,"200 OK")
        self.assertIn("Signed WIT plugins",admin)
        self.assertNotIn("contact_1",admin)
        status,owner,_=self.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertEqual(owner.count("Review this one permission"),5)
        self.assertIn("contact_1",owner)
        self.assertIn("linkedin_api",owner)
        self.assertNotIn(self.admin_principal,admin.split("signed")[0])
        self.assertNotIn("api.linkedin.com",owner)
        with self.fixture.broker._connect() as db:
            bindings=db.execute(
                "SELECT principal_id,tenant_id,session_id,token_fingerprint "
                "FROM v10_external_access_sessions"
            ).fetchall()
            self.assertEqual(len(bindings),1)
            self.assertEqual(bindings[0]["principal_id"],self.admin_principal)
            self.assertEqual(bindings[0]["tenant_id"],"tenant-a")
            self.assertEqual(
                bindings[0]["token_fingerprint"],
                hashlib.sha256(self.token.encode()).hexdigest(),
            )
            self.assertNotEqual(bindings[0]["session_id"],self.token)

    def test_owner_browser_real_signed_WIT_grant_and_revoke_with_CF_login(self):
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        grant_form=self.stage_owner(0)
        status,_,_=self.approve_owner(grant_form,confirm="no")
        self.assertEqual(status,"403 Forbidden")
        status,result,_=self.approve_owner(grant_form)
        self.assertEqual(status,"200 OK")
        match=re.search(r"Original scoped grant ID: (\d+)",result)
        self.assertIsNotNone(match)
        grant_id=int(match.group(1))
        self.assertEqual(
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            ).grant_id,grant_id,
        )
        status,owner,_=self.request(OWNER_PATH)
        self.assertIn("Revoke my permission",owner)
        self.assertEqual(owner.count("Review this one permission"),4)
        status,result,_=self.request(
            OWNER_PATH+"/revoke","POST",
            fields={
                "csrf":self.csrf(),
                "grant_id":str(grant_id),
                "signed_review_digest":self.fixture.plan.review_digest,
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource permission revoked",result)
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )
        self.assertEqual(
            self.fixture.base.policy.audit_status_by_host()["events"],1,
        )

    def test_wrong_JWT_signature_scope_expiry_algorithm_and_missing_header_denied(self):
        forged_key=rsa.generate_private_key(
            public_exponent=65537,key_size=2048,
        )
        for token in (
            "",
            "forged",
            self.sign(key=forged_key),
            self.sign(payload={"aud":["wrong-audience"]}),
            self.sign(payload={"iss":"https://other.cloudflareaccess.com"}),
            self.sign(payload={"exp":int(time.time())-200}),
            self.sign(header={"alg":"none"}),
            self.sign(payload={"type":"service"}),
        ):
            with self.subTest(token=token[:24]):
                status,body,_=self.request(
                    OWNER_PATH,token=token,
                )
                self.assertEqual(status,"403 Forbidden")
                self.assertNotIn("contact_1",body)
        with self.fixture.broker._connect() as db:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM v10_external_access_sessions"
                ).fetchone()[0],0,
            )

    def test_untrusted_login_headers_cannot_select_an_actor_or_tenant(self):
        for headers in (
            {"HTTP_AUTHORIZATION":"Bearer forged"},
            {"REMOTE_USER":"alice","HTTP_X_POSTMASTER_ADMIN":"yes"},
            {"HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL":"alice@example.test"},
            {"HTTP_X_TENANT":"tenant-b","HTTP_X_ACTOR":"alice"},
        ):
            with self.subTest(headers=list(headers)):
                status,html,_=self.request(
                    OWNER_PATH,token="forged",headers=headers,
                )
                self.assertEqual(status,"403 Forbidden")
                self.assertNotIn("contact_1",html)
        status,html,_=self.request(
            OWNER_PATH,headers={
                "http_cf_access_jwt_assertion":self.token,
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("contact_1",html)

    def test_verified_second_tenant_cannot_use_admin_or_owner_A_resources(self):
        # Both tenants really obtain separately bound original Core sessions;
        # only tenant-a has the reviewed signed WIT and selected resources.
        self.assertEqual(self.request(ADMIN)[0],"200 OK")
        second=self.sign(subject="person-2")
        for path in (ADMIN,OWNER_PATH):
            status,html,_=self.request(path,token=second)
            # This host inventory was deliberately scoped to tenant-a;
            # even a VALID Access JWT for tenant-b cannot list its plans.
            self.assertEqual(status,"403 Forbidden")
            self.assertNotIn("contact_1",html)
            self.assertNotIn("linkedin_api",html)
        # Second tenant may authenticate, but must never share actor consent
        # or re-use original tenant-a's reviewed signing contract.
        with self.fixture.broker._connect() as db:
            rows=db.execute(
                "SELECT DISTINCT tenant_id FROM v10_external_access_sessions"
            ).fetchall()
            self.assertEqual({row[0] for row in rows},{"tenant-a","tenant-b"})

    def test_original_verified_JWT_logout_denies_both_browser_paths(self):
        self.request()
        with self.fixture.broker._connect() as db:
            session=db.execute(
                "SELECT session_id FROM v10_external_access_sessions "
                "WHERE principal_id=?",(self.admin_principal,),
            ).fetchone()[0]
        self.fixture.auth.revoke_session_by_host(
            session,authorized_actor=self.admin_principal,
            user_confirmed=True,
        )
        for path in (ADMIN,OWNER_PATH):
            status,html,_=self.request(path)
            self.assertEqual(status,"403 Forbidden")
            self.assertNotIn("contact_1",html)
            self.assertNotIn(self.admin_principal,html)
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_1"),
            )

    def test_wrong_TLS_host_origin_and_unsafe_paths_refuse_without_grants(self):
        for path,host,scheme in (
            (ADMIN,"evil.example.test","https"),
            (OWNER_PATH,HOST,"http"),
            (ADMIN+"/../wit",HOST,"https"),
            (OWNER_PATH+"//stage",HOST,"https"),
            (OWNER_PATH+"%2fstage",HOST,"https"),
            (ADMIN+"suffix",HOST,"https"),
        ):
            with self.subTest(path=path):
                status,html,_=self.request(
                    path,host=host,scheme=scheme,
                )
                self.assertIn(status,("403 Forbidden","404 Not Found"))
                self.assertNotIn("contact_1",html)
        self.assertEqual(
            self.fixture.flow.pending_count_by_host(),0,
        )

    def test_admin_can_revoke_publisher_and_owner_can_reduce_grants_afterward(self):
        staged=self.stage_owner(0)
        status,response,_=self.approve_owner(staged)
        self.assertEqual(status,"200 OK")
        grant=int(re.search(
            r"Original scoped grant ID: (\d+)",response,
        ).group(1))
        original=self.fixture.base.verified
        status,html,_=self.request(ADMIN)
        csrf=re.search(
            r'name="csrf" value="([a-f0-9]{64})"',html,
        ).group(1)
        status,body,_=self.request(
            ADMIN+"/block-publisher","POST",
            fields={
                "csrf":csrf,
                "installation_id":original.artifact.installation_id,
                "artifact_sha256":original.artifact.artifact_sha256,
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Publisher key permanently blocked",body)
        status,owner_html,_=self.request(OWNER_PATH)
        self.assertEqual(status,"200 OK")
        self.assertIn("Revoke my permission",owner_html)
        # An already blocked publisher may not renew its contract, but
        # the original owner may revoke exactly their historic grant.
        status,body,_=self.request(
            OWNER_PATH+"/revoke","POST",
            fields={
                "csrf":self.csrf(),
                "grant_id":str(grant),
                "signed_review_digest":self.fixture.plan.review_digest,
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource permission revoked",body)

    def test_signed_core_admin_system_settings_full_browser_lifecycle(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        env={
            "FILE_STORE_MAX_BYTES":"8388608",
            "FILE_STORE_MAX_TOTAL_BYTES":"94371840",
            "MAIL_PASSWORD":"NEVER_EXPOSE_THE_MAIL_PASSWORD",
        }
        registry=SystemSettingsV10(str(root/"settings.db"),environment=env)
        files=FileStore(db_path=str(root/"files.db"),
                        root=str(root/"files"),settings=registry)
        self.gateway=self.new_gateway(
            settings=registry,file_store_status=files.status,
        )
        status,html,_=self.request(SETTINGS_PATH)
        self.assertEqual(status,"200 OK")
        self.assertIn("System Settings",html)
        self.assertIn("File Store capacity",html)
        self.assertIn("FILE_STORE_MAX_BYTES",html)
        self.assertIn("MAIL_PASSWORD",html)
        self.assertNotIn("NEVER_EXPOSE_THE_MAIL_PASSWORD",html)
        self.assertEqual(files.status()["max_bytes_per_file"],8*1024*1024)
        self.assertIn("System Settings",self.request(ADMIN)[1])
        csrf=self.csrf(SETTINGS_PATH)
        status,html,_=self.request(
            SETTINGS_PATH,"POST",fields={
                "csrf":csrf,"action":"save",
                "key":"FILE_STORE_MAX_BYTES",
                "value":"50","unit":"MiB","revision":"0",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Saved FILE_STORE_MAX_BYTES",html)
        self.assertEqual(files.status()["max_bytes_per_file"],50*1024*1024)
        self.assertEqual(registry.audit()[0]["actor"],self.admin_principal)
        self.assertEqual(registry.revision(),1)
        status,html,_=self.request(
            SETTINGS_PATH,"POST",fields={
                "csrf":self.csrf(SETTINGS_PATH),"action":"reset",
                "key":"FILE_STORE_MAX_BYTES","revision":"1",
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Restored inherited configuration",html)
        self.assertEqual(files.status()["max_bytes_per_file"],8*1024*1024)
        self.assertEqual(registry.revision(),2)

    def test_system_settings_signed_identity_csrf_role_and_invalid_forms(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        registry=SystemSettingsV10(
            str(Path(temp.name)/"settings.db"),
            environment={"FILE_STORE_MAX_BYTES":"8388608"},
        )
        self.assertEqual(self.request(SETTINGS_PATH)[0],"404 Not Found")
        self.gateway=self.new_gateway(settings=registry)
        good=self.csrf(SETTINGS_PATH)
        change={
            "csrf":good,"action":"save",
            "key":"FILE_STORE_MAX_BYTES",
            "value":"50","unit":"MiB","revision":"0",
        }
        for scenario,kwargs in (
            ("invalid token",{"token":"forged"}),
            ("wrong HTTPS host",{"host":"untrusted.example.test"}),
            ("wrong origin",{"origin":"https://untrusted.example.test"}),
            ("another tenant",{"token":self.sign(subject="person-2")}),
            ("missing csrf",{"fields":dict(change,csrf="invalid")}),
            ("unknown key",{"fields":dict(change,key="MCP_PORT")}),
        ):
            with self.subTest(scenario=scenario):
                request_fields=kwargs.pop("fields",change)
                status,body,_=self.request(
                    SETTINGS_PATH,"POST",fields=request_fields,**kwargs,
                )
                if scenario=="unknown key":
                    # Denied by typed settings API and no mutation.
                    self.assertIn("Settings not changed",body)
                else:
                    self.assertEqual(status,"403 Forbidden")
                self.assertEqual(registry.revision(),0)
        # Actual Core session revocation closes both settings and plugin UI.
        self.request(SETTINGS_PATH)
        with self.fixture.broker._connect() as db:
            session=db.execute(
                "SELECT session_id FROM v10_external_access_sessions "
                "WHERE principal_id=?",(self.admin_principal,),
            ).fetchone()[0]
        self.fixture.auth.revoke_session_by_host(
            session,authorized_actor=self.admin_principal,
            user_confirmed=True,
        )
        status,body,_=self.request(SETTINGS_PATH)
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("FILE_STORE_MAX_BYTES",body)

    def test_system_settings_requires_separate_csrf_key_and_trusted_store(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        registry=SystemSettingsV10(str(Path(temp.name)/"settings.db"))
        for kwargs in (
            {"settings":registry,"settings_key":b"C"*32},
            {"settings":registry,"settings_key":b"O"*32},
            {"settings":registry,"settings_key":b"short"},
        ):
            with self.subTest(kwargs=str(kwargs)[:80]),self.assertRaises(TypeError):
                self.new_gateway(**kwargs)

    def test_requires_explicit_opt_in_and_separate_host_csrf_secrets(self):
        for kw in (
            {"enabled":False},
            {"admin_key":b"O"*32,"owner_key":b"O"*32},
            {"owner_key":b"short"},
        ):
            with self.subTest(kw=kw),self.assertRaises(TypeError):
                self.new_gateway(**kw)


if __name__=="__main__":
    unittest.main()

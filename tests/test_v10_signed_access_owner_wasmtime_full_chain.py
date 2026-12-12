"""Real signed JWT WebUI owner ACL -> five grants -> Rust/Wasmtime WIT.

This is the actual nonroot Linux Wasmtime Component Model guest (four signed
WIT imports), genuine Ed25519 publisher review, original SQLite Core
installation and actor ACL, signed RS256 Cloudflare Access sessions for
two DIFFERENT Core humans, two-step persisted resource selection, two-step
admin owner ACL, FIVE independent owner browser consents, and the Core-only
pinned HTTPS provider transport test stub.

No real external APIs or production v9 MCP/Portainer deployment. The
Cloudflare JWKS and publisher private keys are fresh ephemeral CI test keys.
"""
from __future__ import annotations

import base64
from io import BytesIO
import json
import re
import time
import unittest
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding,rsa

from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CloudflareAccessVerifier,
)
from postmaster.plugin_core_egress_policy_v10 import EgressDenied
from postmaster.plugin_core_wit_resource_resolver_v10 import CoreWitHostResourceResolver
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_signed_wit_access_gateway_v10 import (
    CoreSignedWitAccessGateway,
)
from postmaster.plugin_signed_wit_admin_console_v10 import (
    HostSelectedWitResourcePlan,
)
from postmaster.plugin_signed_wit_admin_flow_v10 import (
    CoreSignedWitAdminReviewFlow,
)
from postmaster.plugin_signed_wit_host_resource_inventory_v10 import (
    CoreSignedWitHostResourceInventory, CoreHostWitInventoryDenied,
)
from postmaster.plugin_signed_wit_owner_assignment_v10 import (
    CoreSignedWitOwnerAssignmentFlow,
)
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,CatalogDenied
from test_v10_access_jwt_auth import ISSUER,AUDIENCE,KID,encode
from test_v10_core_pinned_https import FakeConnection
from test_v10_signed_external_wasm_installer import REAL_RUNNER
from test_v10_signed_owner_wasmtime_e2e import (
    RealSignedOwnerWitEndToEndTests,OWNER,SELECTED,
)
from test_v10_wit_typed_multiservice import A


ORIGIN="https://core-owner-wit.test"
HOST="core-owner-wit.test"
ADMIN="/admin/v10/wit"
USER="/owner/v10/wit"


@unittest.skipUnless(
    REAL_RUNNER,
    "nonroot Linux Rust/Wasmtime runner required for real signed WIT imports",
)
class SignedJwtOwnerRealWasmtimeFullChainTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        older=RealSignedOwnerWitEndToEndTests(
            "test_real_guest_runs_only_after_five_individual_browser_approved_grants",
        )
        await older.asyncSetUp()
        self.older=older
        self.addAsyncCleanup(older.asyncTearDown)
        self.addCleanup(older.doCleanups)
        base=older.base
        self.base=base
        self.key=rsa.generate_private_key(
            public_exponent=65537,key_size=2048,
        )
        public=self.key.public_key().public_numbers()
        jwks={"keys":[{
            "kty":"RSA","use":"sig","alg":"RS256","kid":KID,
            "n":encode(public.n.to_bytes(
                (public.n.bit_length()+7)//8,"big",
            )),
            "e":encode(public.e.to_bytes(
                (public.e.bit_length()+7)//8,"big",
            )),
        }]}
        self.verifier=CloudflareAccessVerifier(
            issuer=ISSUER,audience=AUDIENCE,jwks=jwks,
        )
        self.admin_jwt=self.sign("selected-admin")
        self.owner_jwt=self.sign("selected-owner")
        self.admin_principal=self.verifier.verify(self.admin_jwt).principal_id
        self.owner_principal=self.verifier.verify(self.owner_jwt).principal_id
        self.admin=TrustedCaller(self.admin_principal,"tenant-a")
        self.owner=TrustedCaller(self.owner_principal,"tenant-a")
        self.assertNotEqual(self.admin,self.owner)
        self.bridge=CoreAccessSessionBridge(
            verifier=self.verifier,authority=base.authority,
            tenant_for_subject=lambda verified:
                "tenant-a" if verified.provider_subject
                in ("selected-admin","selected-owner") else None,
        )
        self.admin_flow=CoreSignedWitAdminReviewFlow(
            authority=base.authority,policy=base.policy,
            allowed_admin_principals=frozenset({
                ("tenant-a",self.admin_principal),
            }),
        )
        self.verified_inventory=lambda:(base.verified,)
        self.selection=lambda caller,verified:(
            HostSelectedWitResourcePlan(1,SELECTED)
            if caller==self.admin and verified is base.verified
            else None
        )
        # Bind selected resources to the SAME Core CRM contact database
        # and approved HTTPS registry actually used by the Wasmtime imports.
        # No string allowlist or second synthetic test contact database.
        self.contacts=base.contacts
        self.contacts.seed_by_host(
            tenant_id="tenant-b",contact_id="contact_2",
            engagement_level=1,priority=1,
        )
        self.resolver=CoreWitHostResourceResolver(
            contacts=self.contacts,egress=base.planner,broker=base.broker,
        )
        self.source_exists=self.resolver.may_select_by_host
        self.inventory=CoreSignedWitHostResourceInventory(
            authority=base.authority,scoped=base.scoped,
            admin_flow=self.admin_flow,reviewer=older.reviewer,
            trusted_verified_inventory=self.verified_inventory,
            trusted_resource_selection=self.selection,
            resource_may_be_selected=self.source_exists,
            host_seal_key=b"I"*32,
        )
        self.owner_flow=CoreSignedWitOwnerGrantFlow(
            authority=base.authority,scoped=base.scoped,
            reviewer=older.reviewer,
            review_key=b"O"*32,ttl_seconds=180,
            grant_ttl_seconds=900,selected_inventory=self.inventory,
        )
        self.owner_admin=CoreSignedWitOwnerAssignmentFlow(
            authority=base.authority,admin_flow=self.admin_flow,
            selected_inventory=self.inventory,
            verified_owners_for_tenant=lambda tenant:(
                (self.owner,) if tenant=="tenant-a" else ()
            ),
            confirmation_key=b"M"*32,
        )
        self.gateway=CoreSignedWitAccessGateway(
            bridge=self.bridge,admin_flow=self.admin_flow,
            reviewed_policy=base.policy,
            owner_flow=self.owner_flow,
            verified_inventory=self.verified_inventory,
            trusted_signed_plans=self.inventory.plans_for_owner_by_host,
            permission_reviewer=older.reviewer,
            trusted_resource_selection=self.selection,
            allowed_origin=ORIGIN,admin_csrf_host_key=b"C"*32,
            owner_csrf_host_key=b"U"*32,
            explicit_development_opt_in=True,
            selected_inventory=self.inventory,
            owner_assignment_flow=self.owner_admin,
        )
        # The older test used a manually bootstrapped owner ACL. Remove
        # this entirely: only our independently verified JWT owner is
        # eligible, and the REAL admin WSGI must assign each resource.
        for resource in ("contact_1","linkedin_api"):
            base.authority.set_actor_access_by_host(
                OWNER,resource_id=resource,
                capability="resources.approve_plugin_access",
                allowed=False,authorized_actor="fixture-reset",
                user_confirmed=True,
            )
        self.admin_identity=self.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self.admin_jwt,
        })
        self.owner_identity=self.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self.owner_jwt,
        })
        self.assertEqual(self.admin_identity.caller,self.admin)
        self.assertEqual(self.owner_identity.caller,self.owner)
        self.assertNotEqual(
            self.admin_identity.host_session_id,
            self.owner_identity.host_session_id,
        )
        self.identity=older.identity
        self.assertEqual(FakeConnection.events,[])

    def sign(self,subject):
        now=int(time.time())
        first=encode(json.dumps({
            "alg":"RS256","kid":KID,"typ":"JWT",
        },separators=(",",":")).encode())
        second=encode(json.dumps({
            "iss":ISSUER,"aud":[AUDIENCE],"type":"app",
            "sub":subject,"iat":now-60,"nbf":now-60,
            "exp":now+3600,
        },separators=(",",":")).encode())
        signed=(first+"."+second).encode("ascii")
        signature=self.key.sign(
            signed,padding.PKCS1v15(),hashes.SHA256(),
        )
        return first+"."+second+"."+encode(signature)

    def request(self,path,*,token=None,method="GET",fields=None):
        data=urlencode(fields).encode() if fields is not None else b""
        environ={
            "REQUEST_METHOD":method,
            "PATH_INFO":path,
            "QUERY_STRING":"",
            "wsgi.url_scheme":"https",
            "HTTP_HOST":HOST,
            "HTTP_ORIGIN":ORIGIN,
            "HTTP_CF_ACCESS_JWT_ASSERTION":
                self.admin_jwt if token is None else token,
            "CONTENT_TYPE":"application/x-www-form-urlencoded",
            "CONTENT_LENGTH":str(len(data)),
            "wsgi.input":BytesIO(data),
        }
        seen=[]
        def start_response(status,headers):
            seen.append((status,dict(headers)))
        body=b"".join(self.gateway(environ,start_response)).decode()
        self.assertEqual(len(seen),1)
        self.assertEqual(
            seen[0][1]["Content-Length"],str(len(body.encode())),
        )
        self.assertEqual(
            seen[0][1]["Cache-Control"],
            "no-store, private, max-age=0",
        )
        self.assertNotIn(self.admin_jwt,body)
        self.assertNotIn(self.owner_jwt,body)
        self.assertNotIn("RAW_PROVIDER_TOKEN",body)
        self.assertNotIn("api.linkedin.com",body)
        return seen[0][0],body

    def csrf(self,path,*,token=None):
        status,body=self.request(path,token=token)
        self.assertEqual(status,"200 OK")
        match=re.search(
            r'name="csrf" value="([a-f0-9]{64})"',body,
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def admin_post(self,suffix,fields):
        return self.request(
            ADMIN+suffix,method="POST",
            fields={"csrf":self.csrf(ADMIN),**fields},
        )

    def owner_post(self,suffix,fields):
        return self.request(
            USER+suffix,token=self.owner_jwt,method="POST",
            fields={"csrf":self.csrf(USER,token=self.owner_jwt),**fields},
        )

    @staticmethod
    def hidden(page,name):
        match=re.search(
            r'name="'+re.escape(name)+r'" value="([a-f0-9]+)"',
            page,
        )
        if match is None:
            raise AssertionError("missing bounded confirmation field "+name)
        return match.group(1)

    def save_admin_selection(self):
        art=self.base.artifact
        status,page=self.admin_post("/select-resources",{
            "installation_id":art.installation_id,
            "artifact_sha256":art.artifact_sha256,
        })
        self.assertEqual(status,"200 OK")
        self.assertIn("Confirm host-selected resources",page)
        review=self.hidden(page,"review_digest")
        status,page=self.admin_post("/save-resources",{
            "installation_id":art.installation_id,
            "artifact_sha256":art.artifact_sha256,
            "review_digest":review,"confirm":"yes",
        })
        self.assertEqual(status,"200 OK")
        self.assertIn("No user permissions have been issued",page)
        return review

    def admin_owner_stage(self,resource_index):
        art=self.base.artifact
        status,page=self.admin_post("/owner-grant",{
            "installation_id":art.installation_id,
            "artifact_sha256":art.artifact_sha256,
            "owner_principal_id":self.owner_principal,
            "requirement_index":str(resource_index),
        })
        self.assertEqual(status,"200 OK")
        self.assertIn("Confirm original resource-owner ACL",page)
        return {
            "request_id":self.hidden(page,"request_id"),
            "review_digest":self.hidden(page,"review_digest"),
        }

    def confirm_admin_owner(self,staged):
        status,page=self.admin_post("/owner-confirm",{
            **staged,"confirm":"yes",
        })
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource owner ACL updated",page)
        return page

    def grant_owner_management(self):
        self.save_admin_selection()
        self.confirm_admin_owner(self.admin_owner_stage(0))
        self.confirm_admin_owner(self.admin_owner_stage(2))
        self.assertEqual(
            self.owner_admin.audit_status_by_host(
                caller=self.admin,
                session_id=self.admin_identity.host_session_id,
            )["ownership_changes"],2,
        )

    def selected_owner_grant(self,index):
        signed=self.inventory.plans_for_tenant_by_host("tenant-a")[0]
        status,page=self.owner_post("/stage",{
            "installation_id":signed.installation_id,
            "artifact_sha256":signed.artifact_sha256,
            "generation":str(signed.generation),
            "signed_review_digest":signed.review_digest,
            "requirement_index":str(index),
        })
        self.assertEqual(status,"200 OK")
        self.assertIn("Review",page)
        status,result=self.owner_post("/approve",{
            "request_id":self.hidden(page,"request_id"),
            "review_digest":self.hidden(page,"review_digest"),
            "confirm":"yes",
        })
        self.assertEqual(status,"200 OK")
        match=re.search(r"Original scoped grant ID: (\d+)",result)
        self.assertIsNotNone(match)
        return int(match.group(1))

    def grant_all_five(self):
        return {index:self.selected_owner_grant(index) for index in range(5)}

    def revoke_original_owner(self,resource):
        status,page=self.admin_post("/owner-revoke",{
            "owner_principal_id":self.owner_principal,
            "resource_id":resource,
        })
        self.assertEqual(status,"200 OK")
        self.assertIn("Revoking this resource owner also revokes",page)
        return self.confirm_admin_owner({
            "request_id":self.hidden(page,"request_id"),
            "review_digest":self.hidden(page,"review_digest"),
        })

    async def test_real_four_import_Rust_guest_denied_until_both_owner_ACLs_and_all_five_consents(self):
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.older.fixture.evaluate()
        self.assertEqual(FakeConnection.events,[])
        signed=self.save_admin_selection()
        self.assertEqual(len(signed),64)
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.older.fixture.evaluate()
        # A reviewed signed WIT plus selected host resources alone gives
        # the owner ZERO rights; admin must confirm per-resource ownership.
        status,page=self.request(USER,token=self.owner_jwt)
        self.assertEqual(status,"200 OK")
        self.assertNotIn("Review this one permission",page)
        self.confirm_admin_owner(self.admin_owner_stage(0))
        status,page=self.request(USER,token=self.owner_jwt)
        self.assertEqual(page.count("Review this one permission"),3)
        self.confirm_admin_owner(self.admin_owner_stage(2))
        status,page=self.request(USER,token=self.owner_jwt)
        self.assertEqual(page.count("Review this one permission"),5)
        grants={i:self.selected_owner_grant(i) for i in (0,1,2,4)}
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.older.fixture.evaluate()
        self.assertEqual(FakeConnection.events,[])
        grants[3]=self.selected_owner_grant(3)
        self.assertEqual(len(set(grants.values())),5)
        for index,requirement in enumerate(
            self.inventory.plans_for_tenant_by_host("tenant-a")[0].requirements
        ):
            service,_,op=requirement.capability.rpartition(".")
            self.assertEqual(
                self.base.scoped.authorize(
                    self.identity,
                    PermissionRequest(service,op,requirement.resource_id),
                ).grant_id,grants[index],
            )
        result=await self.older.fixture.evaluate()
        self.assertEqual(
            (result.contact_revision,result.slot_count,result.proposed_scalar),
            (1,4,2297),
        )
        self.assertEqual(
            len([v for v in FakeConnection.events if v[0]=="send"]),1,
        )
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        with self.base.broker._connect() as db:
            rows=db.execute(
                "SELECT c.owner_principal_id,c.resource_id,g.granted_by,"
                "c.owner_acl_revision FROM v10_scoped_owner_consent AS c "
                "JOIN v10_scoped_plugin_grants AS g ON g.id=c.grant_id",
            ).fetchall()
            self.assertEqual(len(rows),5)
            self.assertTrue(all(
                row["owner_principal_id"]==self.owner_principal
                and row["granted_by"]==self.owner_principal
                and row["owner_acl_revision"]>=1
                for row in rows
            ))
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(result))

    async def test_admin_revoke_after_actual_four_guest_imports_before_finalization_fails_closed(self):
        self.grant_owner_management()
        grants=self.grant_all_five()
        original=self.base.adapter._runner.invoke_signed
        def web_revoke_after_real_wasm_guest(*args,**kwargs):
            result=original(*args,**kwargs)
            # All FOUR actual Rust WIT guest callbacks, including the
            # Core-owned pinned HTTPS GET, have already completed.
            # NOW an authenticated admin WebUI revokes the original
            # owner ACL before Core accepts the service receipts.
            page=self.revoke_original_owner("contact_1")
            self.assertIn("Previous consent grants revoked: 3",page)
            return result
        self.base.adapter._runner.invoke_signed=web_revoke_after_real_wasm_guest
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.older.fixture.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        for index in (0,1,4):
            request=self.inventory.plans_for_tenant_by_host(
                "tenant-a",
            )[0].requirements[index]
            svc,_,op=request.capability.rpartition(".")
            with self.assertRaises(PluginPermissionDenied):
                self.base.scoped.authorize(
                    self.identity,
                    PermissionRequest(svc,op,request.resource_id),
                )
        for index in (2,3):
            request=self.inventory.plans_for_tenant_by_host(
                "tenant-a",
            )[0].requirements[index]
            svc,_,op=request.capability.rpartition(".")
            self.assertEqual(
                self.base.scoped.authorize(
                    self.identity,
                    PermissionRequest(svc,op,request.resource_id),
                ).grant_id,grants[index],
            )
        # No second provider access on a failed original contact grant;
        # restore guest callback first to prevent another admin revoke
        # attempt from hiding the original broker denial.
        self.base.adapter._runner.invoke_signed=original
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.older.fixture.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

    async def test_real_MCP_cached_descriptor_cannot_bypass_owner_revocation(self):
        self.grant_owner_management()
        self.grant_all_five()
        catalog,tool_id=self.older.fixture.attach_progressive()
        metadata=catalog.catalog.describe(A,tool_id)
        self.assertEqual(len(metadata["required_capabilities"]),5)
        self.assertNotIn("contact_1",str(metadata))
        response=await catalog.catalog.invoke(
            A,tool_id,{"contact_id":"contact_1"},
            metadata["schema_digest"],
        )
        self.assertEqual(response["score"],2297)
        self.assertEqual(
            len([v for v in FakeConnection.events if v[0]=="send"]),1,
        )
        # Admin browser revocation changes original owner ACL and
        # invalidates all three contact scoped grant receipts.
        page=self.revoke_original_owner("contact_1")
        self.assertIn("Previous consent grants revoked: 3",page)
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,CatalogDenied,
        )):
            await catalog.catalog.invoke(
                A,tool_id,{"contact_id":"contact_1"},
                metadata["schema_digest"],
            )
        self.assertEqual(
            len([v for v in FakeConnection.events if v[0]=="send"]),1,
        )
        self.assertEqual(self.base.services._leases,{})

    async def test_real_rust_guest_rejects_all_CF_user_approvals_after_signer_block(self):
        self.grant_owner_management()
        self.grant_all_five()
        self.base.policy.block_publisher_key_for_tenant_by_host(
            caller=A,verified=self.base.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.older.fixture.evaluate()
        self.assertEqual(FakeConnection.events,[])
        status,admin=self.request(ADMIN)
        self.assertEqual(status,"200 OK")
        self.assertIn("Review revoking this resource owner",admin)
        self.assertNotIn("Review assigning this resource owner",admin)
        output=self.revoke_original_owner("contact_1")
        self.assertIn("Previous consent grants revoked: 3",output)
        self.assertEqual(self.base.services._leases,{})


    def remove_real_core_contact(self):
        # Independent Core data change; the WASM callbacks use this store.
        with self.contacts._lock,self.contacts._db() as db:
            changed=db.execute(
                "DELETE FROM crm_fixture_contacts "
                "WHERE tenant_id=? AND contact_id=?",
                ("tenant-a","contact_1"),
            ).rowcount
        self.assertEqual(changed,1)
        self.assertFalse(self.source_exists(
            "tenant-a","contacts.list_full","contact_1",
        ))

    def test_selected_contact_and_provider_are_real_Core_tenant_resources(self):
        self.assertIs(self.resolver._contacts,self.base.contacts)
        self.assertIs(self.resolver._egress,self.base.planner)
        self.assertIs(self.resolver._broker,self.base.broker)
        for capability in (
            "contacts.list_full","contacts.priority_view",
            "contacts.list_masked",
        ):
            self.assertTrue(self.source_exists(
                "tenant-a",capability,"contact_1",
            ))
            self.assertFalse(self.source_exists(
                "tenant-b",capability,"contact_1",
            ))
            self.assertFalse(self.source_exists(
                "tenant-a",capability,"contact_2",
            ))
            self.assertTrue(self.source_exists(
                "tenant-b",capability,"contact_2",
            ))
        self.assertTrue(self.source_exists(
            "tenant-a","provider.read_scalar","linkedin_api",
        ))
        for tenant,capability,resource in (
            ("tenant-b","provider.read_scalar","linkedin_api"),
            ("tenant-a","network.http.request","linkedin_api"),
            ("tenant-a","contacts.list_full","missing_contact"),
            ("tenant-a","contacts.edit","contact_1"),
            ("tenant-a","provider.read_scalar","contact_1"),
            ("tenant-a","contacts.list_full","*"),
            ("tenant-a","contacts.list_full","https://evil.example/"),
            ("tenant-a","host.filesystem.read","contact_1"),
        ):
            with self.subTest(tenant=tenant,capability=capability,
                              resource=resource):
                self.assertFalse(self.source_exists(
                    tenant,capability,resource,
                ))
        self.assertEqual(FakeConnection.events,[])

    def test_deleted_Core_contact_blocks_signed_admin_resource_selection(self):
        csrf=self.csrf(ADMIN)
        self.remove_real_core_contact()
        art=self.base.artifact
        status,page=self.request(
            ADMIN+"/select-resources",method="POST",
            fields={
                "csrf":csrf,"installation_id":art.installation_id,
                "artifact_sha256":art.artifact_sha256,
            },
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("RAW_PROVIDER_TOKEN",page)
        self.assertEqual(
            self.inventory.plans_for_tenant_by_host("tenant-a"),(),
        )
        self.assertEqual(FakeConnection.events,[])

    def test_deleted_Core_contact_fences_staged_owner_browser_consent(self):
        self.grant_owner_management()
        signed=self.inventory.plans_for_tenant_by_host("tenant-a")[0]
        status,page=self.owner_post("/stage",{
            "installation_id":signed.installation_id,
            "artifact_sha256":signed.artifact_sha256,
            "generation":str(signed.generation),
            "signed_review_digest":signed.review_digest,
            "requirement_index":"0",
        })
        self.assertEqual(status,"200 OK")
        pending={
            "request_id":self.hidden(page,"request_id"),
            "review_digest":self.hidden(page,"review_digest"),
            "confirm":"yes",
        }
        csrf=self.csrf(USER,token=self.owner_jwt)
        self.remove_real_core_contact()
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.inventory.plans_for_tenant_by_host("tenant-a")
        status,page=self.request(
            USER+"/approve",token=self.owner_jwt,method="POST",
            fields={"csrf":csrf,**pending},
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertNotIn("RAW_PROVIDER_TOKEN",page)
        with self.base.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_owner_consent",
            ).fetchone()[0],0)
        self.assertEqual(FakeConnection.events,[])

    async def test_real_Core_contact_deleted_after_grants_blocks_new_Rust_guest(self):
        self.grant_owner_management()
        self.grant_all_five()
        first=await self.older.fixture.evaluate()
        self.assertEqual(first.proposed_scalar,2297)
        send_count=lambda:len([
            e for e in FakeConnection.events if e[0]=="send"
        ])
        self.assertEqual(send_count(),1)
        self.remove_real_core_contact()
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,
        )):
            await self.older.fixture.evaluate()
        self.assertEqual(send_count(),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)

    async def test_retired_real_provider_destination_blocks_new_Rust_network(self):
        self.grant_owner_management()
        self.grant_all_five()
        first=await self.older.fixture.evaluate()
        self.assertEqual(first.proposed_scalar,2297)
        send_count=lambda:len([
            e for e in FakeConnection.events if e[0]=="send"
        ])
        self.assertEqual(send_count(),1)
        self.assertTrue(self.base.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        ))
        self.assertFalse(self.source_exists(
            "tenant-a","provider.read_scalar","linkedin_api",
        ))
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,
        )):
            await self.older.fixture.evaluate()
        self.assertEqual(send_count(),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)


    async def test_real_Core_contact_deleted_after_Rust_guest_before_final_receipt_is_denied(self):
        self.grant_owner_management()
        self.grant_all_five()
        original=self.base.adapter._runner.invoke_signed
        def delete_after_four_real_guest_imports(*args,**kwargs):
            result=original(*args,**kwargs)
            # All four real WIT callbacks, including the provider GET,
            # finished, but no Core final service receipt was accepted.
            self.remove_real_core_contact()
            return result
        self.base.adapter._runner.invoke_signed=delete_after_four_real_guest_imports
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,
        )):
            await self.older.fixture.evaluate()
        self.base.adapter._runner.invoke_signed=original
        self.assertEqual(len([
            e for e in FakeConnection.events if e[0]=="send"
        ]),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        # Now even a new attempt has no available Core contact.
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,
        )):
            await self.older.fixture.evaluate()
        self.assertEqual(len([
            e for e in FakeConnection.events if e[0]=="send"
        ]),1)

    async def test_real_provider_retired_after_Rust_guest_before_final_receipt_is_denied(self):
        self.grant_owner_management()
        self.grant_all_five()
        original=self.base.adapter._runner.invoke_signed
        def retire_after_four_real_guest_imports(*args,**kwargs):
            result=original(*args,**kwargs)
            self.assertTrue(self.base.planner.retire_by_host(
                tenant_id="tenant-a",destination_id="linkedin_api",
                authorized_actor="alice",user_confirmed=True,
            ))
            return result
        self.base.adapter._runner.invoke_signed=retire_after_four_real_guest_imports
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,
        )):
            await self.older.fixture.evaluate()
        self.base.adapter._runner.invoke_signed=original
        self.assertFalse(self.source_exists(
            "tenant-a","provider.read_scalar","linkedin_api",
        ))
        self.assertEqual(len([
            e for e in FakeConnection.events if e[0]=="send"
        ]),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,
        )):
            await self.older.fixture.evaluate()
        self.assertEqual(len([
            e for e in FakeConnection.events if e[0]=="send"
        ]),1)


if __name__=="__main__":
    unittest.main()

"""Actual Ed25519-signed Rust/Wasmtime four-slot WIT via owner browser grants.

Real nonroot Linux Wasmtime Component Model, four genuine signed WIT guest
imports, original HMAC SQLite reviewed publisher contract, five resource-owner
clicks through HTTPS-like WSGI, owner ACL+scoped grant receipts, and actual
Core HTTPS GET through the test-only pinned TLS transport stub.

No real external APIs, no production MCP/WebGUI/Portainer modifications.
"""
from __future__ import annotations

from io import BytesIO
import re
import unittest
from urllib.parse import urlencode

from postmaster.plugin_core_egress_policy_v10 import EgressDenied
from postmaster.plugin_extension_surfaces_v10 import Contribution,SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_signed_wit_owner_consent_web_v10 import (
    CoreSignedWitOwnerConsentWSGI,AuthenticatedCoreResourceOwner,
)
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,CatalogDenied
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from test_v10_core_pinned_https import FakeConnection
from test_v10_signed_wit_durable_e2e import (
    DurableSignedWitEndToEndTests,
)
from test_v10_signed_external_wasm_installer import REAL_RUNNER
from test_v10_wit_typed_multiservice import A


OWNER=TrustedCaller("carol","tenant-a")
ORIGIN="https://core-owner.example.test"
PATH="/owner/v10/wit"
SELECTED=("contact_1","contact_1","linkedin_api","contact_1")


@unittest.skipUnless(
    REAL_RUNNER,
    "nonroot Linux with actual Rust/Wasmtime Runner and signed component required",
)
class RealSignedOwnerWitEndToEndTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        fixture=DurableSignedWitEndToEndTests(
            "test_real_signed_Wasm_four_callbacks_shared_review_and_protected_tool",
        )
        await fixture.asyncSetUp()
        self.fixture=fixture
        self.addAsyncCleanup(fixture.asyncTearDown)
        self.addCleanup(fixture.doCleanups)
        base=fixture.base
        self.base=base

        # The ORIGINAL host-reviewed signed four-import Rust Component
        # Model is installed/activated. Unlike old tests, issue ZERO
        # scoped grants here: a separate resource owner must approve all.
        base.installed=base.installer.install_by_host(
            package=base.package,tenant_id="tenant-a",
            installation_id=base.artifact.installation_id,
            actor="alice",user_confirmed=True,connections=4,
        )
        base.adapter._runner=base.installed.runner.flex_client()
        base.registry.install(
            base.artifact,
            [Contribution("on_service","contacts.service.lookup",1)],
            tenant_id="tenant-a",
        )
        self.assertTrue(base.authority.is_active_installation(
            base.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(base.policy.reviewed_count_by_host(),1)

        # Runtime actor's independent Core contact/provider ACL: owner
        # consent does NOT create this or let the owner read contacts.
        for resource,capability in (
            ("contact_1","contacts.list_full"),
            ("contact_1","contacts.priority_view"),
            ("contact_1","contacts.list_masked"),
            ("linkedin_api","provider.read_scalar"),
            ("linkedin_api","network.http.request"),
        ):
            base.authority.set_actor_access_by_host(
                A,resource_id=resource,capability=capability,
                allowed=True,authorized_actor="alice",user_confirmed=True,
            )

        self.owner_session=base.authority.start_session_by_host(
            OWNER,ttl_seconds=1800,
            authenticated_actor="carol",verified_login=True,
        )
        for resource in ("contact_1","linkedin_api"):
            base.authority.set_actor_access_by_host(
                OWNER,resource_id=resource,
                capability="resources.approve_plugin_access",
                allowed=True,authorized_actor="alice",user_confirmed=True,
            )

        self.reviewer=CoreSignedWitPermissionReviewer(
            verifier=base.verifier,catalog=base.catalog,
            egress=base.planner,reviewed_policy=base.policy,
        )
        self.plan=self.reviewer.preview_by_host(
            caller=A,tenant_id="tenant-a",
            verified=base.verified,generation=1,
            selected_resources=SELECTED,
            host_authenticated=True,host_is_administrator=True,
        )
        self.assertEqual(len(self.plan.requirements),5)
        self.owner_flow=CoreSignedWitOwnerGrantFlow(
            authority=base.authority,scoped=base.scoped,
            reviewer=self.reviewer,review_key=b"O"*32,
            ttl_seconds=180,grant_ttl_seconds=900,
        )
        self.ui=CoreSignedWitOwnerConsentWSGI(
            flow=self.owner_flow,
            trusted_identity=lambda env:AuthenticatedCoreResourceOwner(
                OWNER,self.owner_session,
            ),
            trusted_signed_plans=lambda owner:(self.plan,),
            allowed_origin=ORIGIN,csrf_host_key=b"U"*32,
        )
        self.identity=ScopedInstallation.from_host(
            "tenant-a",base.artifact,1,
        )

    def request(self,method="GET",suffix="",*,fields=None):
        data=urlencode(fields).encode() if fields is not None else b""
        environ={
            "REQUEST_METHOD":method,
            "PATH_INFO":PATH+suffix,
            "QUERY_STRING":"",
            "wsgi.url_scheme":"https",
            "HTTP_ORIGIN":ORIGIN,
            "CONTENT_TYPE":"application/x-www-form-urlencoded",
            "CONTENT_LENGTH":str(len(data)),
            "wsgi.input":BytesIO(data),
        }
        seen=[]
        def start_response(status,headers):
            seen.append((status,dict(headers)))
        body=b"".join(self.ui(environ,start_response)).decode()
        self.assertEqual(len(seen),1)
        return seen[0][0],body,seen[0][1]

    def csrf(self):
        status,body,_=self.request()
        self.assertEqual(status,"200 OK")
        match=re.search(r'name="csrf" value="([a-f0-9]{64})"',body)
        self.assertIsNotNone(match)
        return match.group(1)

    def grant_by_browser(self,index:int):
        selected=self.plan.requirements[index]
        status,html,_=self.request(
            "POST","/stage",fields={
                "csrf":self.csrf(),
                "installation_id":self.plan.installation_id,
                "artifact_sha256":self.plan.artifact_sha256,
                "generation":str(self.plan.generation),
                "signed_review_digest":self.plan.review_digest,
                "requirement_index":str(index),
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn(selected.capability,html)
        self.assertIn(selected.resource_id,html)
        fields={}
        for name in ("request_id","review_digest"):
            match=re.search(
                r'name="'+name+r'" value="([a-f0-9]+)"',html,
            )
            self.assertIsNotNone(match)
            fields[name]=match.group(1)
        status,result,_=self.request(
            "POST","/approve",fields={
                "csrf":self.csrf(),
                **fields,"confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertNotIn("RAW_PROVIDER_TOKEN",result)
        match=re.search(r"Original scoped grant ID: (\d+)",result)
        self.assertIsNotNone(match)
        return int(match.group(1))

    def revoke_by_browser(self,grant_id:int):
        status,body,_=self.request(
            "POST","/revoke",fields={
                "csrf":self.csrf(),
                "grant_id":str(grant_id),
                "signed_review_digest":self.plan.review_digest,
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Original resource permission revoked",body)

    def request_for(self,index:int):
        req=self.plan.requirements[index]
        service,_,operation=req.capability.rpartition(".")
        return PermissionRequest(service,operation,req.resource_id)

    async def test_real_guest_runs_only_after_five_individual_browser_approved_grants(self):
        self.assertEqual(self.base.scoped._broker._path,self.base.authority._broker._path)
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.fixture.evaluate()
        self.assertEqual(FakeConnection.events,[])
        grants={}
        for index in (0,1,2,4):
            grants[index]=self.grant_by_browser(index)
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.fixture.evaluate()
        # Missing only original network.http.request -> no outbound TCP.
        self.assertEqual(FakeConnection.events,[])
        grants[3]=self.grant_by_browser(3)
        self.assertEqual(len(set(grants.values())),5)
        for index in range(5):
            self.assertEqual(
                self.base.scoped.authorize(
                    self.identity,self.request_for(index),
                ).grant_id,grants[index],
            )
        signed=await self.fixture.evaluate()
        self.assertEqual(
            (signed.contact_revision,signed.slot_count,signed.proposed_scalar),
            (1,4,2297),
        )
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        self.assertNotIn("RAW_PROVIDER_TOKEN",repr(signed))
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)
        with self.base.broker._connect() as db:
            rows=db.execute(
                "SELECT g.service,g.operation,g.granted_by,"
                "c.owner_principal_id,c.owner_acl_revision "
                "FROM v10_scoped_plugin_grants AS g "
                "JOIN v10_scoped_owner_consent AS c ON c.grant_id=g.id "
                "ORDER BY g.id"
            ).fetchall()
            self.assertEqual(len(rows),5)
            self.assertTrue(all(
                row["granted_by"]=="carol"
                and row["owner_principal_id"]=="carol"
                and row["owner_acl_revision"]>=1
                for row in rows
            ))
        self.revoke_by_browser(grants[3])
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.fixture.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})

    async def test_original_owner_revokes_during_real_guest_after_four_WIT_imports(self):
        grants={i:self.grant_by_browser(i) for i in range(5)}
        original=self.base.adapter._runner.invoke_signed
        def transfer_owner_after_original_four_callbacks(*args,**kwargs):
            result=original(*args,**kwargs)
            # Wasmtime has executed all FOUR guest imports, including
            # Core-owned provider GET. Transfer resource-owner authority
            # before Core accepts all original grant receipts.
            self.base.authority.set_actor_access_by_host(
                OWNER,resource_id="contact_1",
                capability=self.owner_flow.owner_capability,
                allowed=False,authorized_actor="alice",user_confirmed=True,
            )
            return result
        self.base.adapter._runner.invoke_signed=transfer_owner_after_original_four_callbacks
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.fixture.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        for index in (0,1,4):
            with self.assertRaises(PluginPermissionDenied):
                self.base.scoped.authorize(
                    self.identity,self.request_for(index),
                )
        # Independent provider+network owner authority remains valid.
        for index in (2,3):
            self.assertEqual(
                self.base.scoped.authorize(
                    self.identity,self.request_for(index),
                ).grant_id,grants[index],
            )

    async def test_live_MCP_catalog_rechecks_revoked_original_owner_consent(self):
        grants={i:self.grant_by_browser(i) for i in range(5)}
        progressive,tool_id=self.fixture.attach_progressive()
        desc=progressive.catalog.describe(A,tool_id)
        self.assertEqual(len(desc["required_capabilities"]),5)
        initial=await progressive.catalog.invoke(
            A,tool_id,{"contact_id":"contact_1"},
            desc["schema_digest"],
        )
        self.assertEqual(initial["score"],2297)
        self.assertNotIn("linkedin_api",str(desc))
        self.revoke_by_browser(grants[4])
        # Publisher review and tool metadata may remain discoverable,
        # but actual invocation MUST deny the missing original selected
        # masked-contact grant. Cached schema is never an authority.
        with self.assertRaises((
            SurfaceDenied,PluginPermissionDenied,EgressDenied,CatalogDenied,
        )):
            await progressive.catalog.invoke(
                A,tool_id,{"contact_id":"contact_1"},
                desc["schema_digest"],
            )
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})

    async def test_publisher_shared_key_block_stops_guest_and_owner_can_revoke_existing_consent(self):
        grants={i:self.grant_by_browser(i) for i in range(5)}
        self.base.policy.block_publisher_key_for_tenant_by_host(
            caller=A,verified=self.base.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        with self.assertRaises((SurfaceDenied,PluginPermissionDenied,EgressDenied)):
            await self.fixture.evaluate()
        self.assertEqual(FakeConnection.events,[])
        # Old grant still has its original owner consent; the owner can
        # revoke it without reapproving the permanently blocked publisher.
        self.revoke_by_browser(grants[3])
        with self.base.broker._connect() as db:
            self.assertIsNotNone(db.execute(
                "SELECT revoked_at FROM v10_scoped_plugin_grants WHERE id=?",
                (grants[3],),
            ).fetchone()["revoked_at"])
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],2)


if __name__=="__main__":
    unittest.main()

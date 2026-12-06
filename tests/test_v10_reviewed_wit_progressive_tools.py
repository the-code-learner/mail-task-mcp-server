"""Opt-in MCP three-tool discovery of signed four-slot host-reviewed WIT.

An agent only sees three stable, authenticated host tools. Search/describe
reveal the signer-reviewed schema and capability names but no contact IDs,
provider destinations or credentials. Invoke delegates all real data/HTTP
authority to the existing signed Core/Wasmtime WIT adapter.
"""
from __future__ import annotations

import unittest

from postmaster.plugin_core_reviewed_wit_dispatch_v10 import (
    ReviewedWitNumericProposal,
)
from postmaster.plugin_core_reviewed_wit_policy_v10 import (
    CoreReviewedSignedWitPolicy,
)
from postmaster.plugin_reviewed_wit_progressive_tools_v10 import (
    CoreReviewedWitProgressiveTools,
)
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied,CatalogError,TrustedCaller,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from test_v10_core_pinned_https import FakeConnection
from test_v10_core_reviewed_wit_dispatch import (
    SyntheticFourSlotWitTests,grant_four_plus_network,
)
from test_v10_wit_typed_multiservice import A,B


class _FakeMcp:
    def __init__(self):
        self.tools={}

    def add_tool(self,func,*,name):
        if name in self.tools:
            raise AssertionError("MCP registered the same host tool twice")
        self.tools[name]=func


class ReviewedWitProgressiveMcpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        fixture=SyntheticFourSlotWitTests(
            "test_real_Core_domain_four_slot_proposal_and_five_grants",
        )
        await fixture.asyncSetUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        self.discovery_enabled=True
        self.execution_enabled=True
        self.progressive=CoreReviewedWitProgressiveTools(
            wit_catalog=fixture.catalog,
            surfaces=fixture.registry,
            may_discover=lambda actor,art:
                self.discovery_enabled and actor==A and art==fixture.artifact,
            may_invoke=lambda actor,art:
                self.execution_enabled and actor==A and art==fixture.artifact,
        )
        self.toolid=self.progressive.bind_signed_by_host(
            tenant_id="tenant-a",
            identity=fixture.artifact,generation=5,
            adapter=fixture.adapter,
            authorized_actor="alice",user_confirmed=True,
        )
        self.fake_mcp=_FakeMcp()
        self.progressive.bind_to_mcp_by_host(
            self.fake_mcp,trusted_caller_provider=lambda:A,
        )

    def search(self,*,caller=A,query="contact"):
        return self.progressive.catalog.search(caller,query=query)

    def describe(self,*,caller=A):
        return self.progressive.catalog.describe(caller,self.toolid)

    async def invoke(self,*,caller=A,args=None,digest=None):
        d=self.describe(caller=caller)
        return await self.progressive.catalog.invoke(
            caller,self.toolid,
            {"contact_id":"contact_1"} if args is None else args,
            d["schema_digest"] if digest is None else digest,
        )

    async def test_only_three_stable_MCP_host_tools_not_per_plugin_import(self):
        self.assertEqual(
            set(self.fake_mcp.tools),
            {"postmaster_tool_search","postmaster_tool_describe",
             "postmaster_tool_invoke"},
        )
        result=self.fake_mcp.tools["postmaster_tool_search"](
            query="contact",limit=8,
        )
        self.assertEqual(len(result["results"]),1)
        self.assertEqual(result["results"][0]["tool_id"],self.toolid)
        self.assertNotIn("contact_1",str(result))
        self.assertNotIn("linkedin_api",str(result))
        self.assertNotIn("api.linkedin.com",str(result))
        self.assertEqual(self.progressive.catalog.multi_tenant,True)
        self.assertEqual(self.progressive.catalog.revision,1)

    async def test_describe_is_digested_and_shows_all_signed_capability_dependencies(self):
        desc=self.describe()
        self.assertEqual(
            set(desc["required_capabilities"]),
            {"contacts.list_full","contacts.priority_view",
             "contacts.list_masked","provider.read_scalar",
             "network.http.request"},
        )
        self.assertRegex(desc["schema_digest"],r"^[0-9a-f]{64}$")
        self.assertEqual(
            desc["input_schema"]["required"],["contact_id"],
        )
        self.assertNotIn("contact_1",str(desc))
        self.assertNotIn("linkedin_api",str(desc))
        self.assertNotIn("api.linkedin.com",str(desc))
        self.assertEqual(desc["risk"],"external")
        self.assertIn("not approval",desc["note"])

    async def test_progressive_search_discovery_does_not_issue_grants(self):
        for _ in range(3):
            self.search()
            self.describe()
        self.assertEqual(self.fixture.services._leases,{})
        self.assertEqual(FakeConnection.events,[])
        with self.assertRaises(SurfaceDenied):
            await self.invoke()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.fixture.services._leases,{})

    async def test_actual_signed_Core_service_execution_after_five_explicit_grants(self):
        grant_four_plus_network(self.fixture)
        output=await self.invoke()
        self.assertEqual(
            (output["score"],output["contact_revision"],
             output["plugin_generation"]),
            (2297,1,5),
        )
        self.assertEqual(output["contact_id"],"contact_1")
        self.assertEqual(
            output["signed_contract_sha256"],self.fixture.verified.wit_contract.digest,
        )
        self.assertEqual(
            len([x for x in FakeConnection.events if x[0]=="send"]),1,
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",str(output))
        self.assertNotIn("api.linkedin.com",str(output))
        self.assertEqual(self.fixture.services._leases,{})
        self.assertEqual(self.fixture.quota.status_by_host().in_flight,0)

    async def test_user_discovery_acl_is_distinct_from_invocation_acl(self):
        self.execution_enabled=False
        self.assertEqual(len(self.search()["results"]),1)
        self.assertIsNotNone(self.describe())
        grant_four_plus_network(self.fixture)
        with self.assertRaises(CatalogDenied):
            await self.invoke()
        self.assertEqual(FakeConnection.events,[])
        self.discovery_enabled=False
        self.assertEqual(self.search()["results"],[])
        with self.assertRaises(CatalogDenied):
            self.describe()
        self.assertEqual(self.progressive.catalog.search(B)["results"],[])

    async def test_input_schema_rejects_unexpected_or_wrong_arguments_before_Core_IO(self):
        grant_four_plus_network(self.fixture)
        for args in (
            {},{"contact_id":7},{"contact_id":""},
            {"contact_id":"contact_1","url":"https://evil.example.com"},
            {"contact_id":"a"*81},
        ):
            with self.subTest(args=args),self.assertRaises(CatalogError):
                await self.invoke(args=args)
        self.assertEqual(FakeConnection.events,[])
        with self.assertRaises(CatalogError):
            await self.invoke(digest="0"*64)

    async def test_cross_tenant_agent_cannot_describe_or_invoke(self):
        self.assertEqual(self.search(caller=B)["results"],[])
        with self.assertRaises(CatalogDenied):
            self.describe(caller=B)
        self.assertEqual(FakeConnection.events,[])

    async def test_publisher_host_review_retirement_hides_tool_and_denies_cached_invocation(self):
        grant_four_plus_network(self.fixture)
        cached=self.describe()["schema_digest"]
        self.fixture.policy.retire_by_host(
            self.fixture.reviewed,caller=A,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        self.assertEqual(self.search()["results"],[])
        with self.assertRaises(CatalogDenied):
            await self.progressive.catalog.invoke(
                A,self.toolid,{"contact_id":"contact_1"},cached,
            )
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.fixture.services._leases,{})

    async def test_tool_uninstall_hides_cached_schema_even_with_unchanged_wit_digest(self):
        grant_four_plus_network(self.fixture)
        cached=self.describe()["schema_digest"]
        self.assertTrue(self.progressive.retire_by_host(
            tenant_id="tenant-a",identity=self.fixture.artifact,
            authorized_actor="alice",user_confirmed=True,
        ))
        self.assertEqual(self.search()["results"],[])
        with self.assertRaises(CatalogDenied):
            await self.progressive.catalog.invoke(
                A,self.toolid,{"contact_id":"contact_1"},cached,
            )
        self.assertEqual(FakeConnection.events,[])
        with self.assertRaises(CatalogDenied):
            self.progressive.bind_signed_by_host(
                tenant_id="tenant-a",identity=self.fixture.artifact,
                generation=5,adapter=self.fixture.adapter,
                authorized_actor="plugin:forged",user_confirmed=True,
            )

    async def test_tool_registration_is_explicit_host_action_not_signed_manifest(self):
        with self.assertRaises(CatalogDenied):
            self.progressive.bind_signed_by_host(
                tenant_id="tenant-a",identity=self.fixture.artifact,
                generation=5,adapter=self.fixture.adapter,
                authorized_actor="alice",user_confirmed=True,
            )
        self.assertEqual(self.progressive.catalog.revision,1)
        with self.assertRaises(CatalogDenied):
            self.progressive.retire_by_host(
                tenant_id="tenant-a",identity=self.fixture.artifact,
                authorized_actor="plugin:forged",user_confirmed=True,
            )


if __name__=="__main__":
    unittest.main()

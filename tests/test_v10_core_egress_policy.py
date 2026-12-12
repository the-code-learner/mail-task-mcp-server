"""Core-only HTTPS policy planner: zero transport or DNS in this dev slice."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination, CoreEgressPolicyPlanner, EgressDenied,
)
from postmaster.plugin_permissions_v10 import PermissionBroker,PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

A=TrustedCaller("alice","tenant-a")
B=TrustedCaller("bob","tenant-b")
ART=VerifiedArtifact("com.postmaster.egress","inst_egressdemo1","b"*64)
CAP="network.http.request"


class HttpsDestinationPolicyTests(unittest.TestCase):
    def test_denies_non_https_localhost_ip_and_ambiguous_origins(self):
        bad=[
            "http://api.linkedin.com", "https://localhost",
            "https://localhost.local", "https://service.internal",
            "https://api.example", "https://api.test",
            "https://127.0.0.1", "https://[::1]",
            "https://10.0.0.1", "https://169.254.169.254",
            "https://api.linkedin.com.evil.local",
            "https://user:pass@api.linkedin.com",
            "https://api.linkedin.com:8443",
            "https://api.linkedin.com:443",
            "https://api.linkedin.com/v2",
            "https://api.linkedin.com?redirect=localhost",
            "https://api.linkedin.com#fragment",
            "https://API.LINKEDIN.COM",
            "https://api.linkedin.com.",
            "https://api..linkedin.com",
            "https://api_linkedin.com",
            "https://xn--bad.com",
            "https://api.linkedin.com\\@evil.com",
            "https://api.linkedin.com%2e.evil.com",
        ]
        for origin in bad:
            with self.subTest(origin=origin),self.assertRaises(ValueError):
                CoreHttpsDestination("linkedin_api",origin,"/v2/me")

    def test_rejects_rewrites_encoded_paths_and_unbounded_request(self):
        for path in ("","//evil/path","/../secrets","/v2/./me",
                     "/v2/%2f/secrets","/v2/name?key=1",
                     "/v2/name#fragment","/v2/hello world"):
            with self.subTest(path=path),self.assertRaises(ValueError):
                CoreHttpsDestination("linkedin_api","https://api.linkedin.com",path)
        with self.assertRaises(ValueError):
            CoreHttpsDestination("linkedin_api","https://api.linkedin.com",
                                 "/v2/me",method="DELETE")
        with self.assertRaises(ValueError):
            CoreHttpsDestination("linkedin_api","https://api.linkedin.com",
                                 "/v2/me",max_body_bytes=10**9)
        self.assertEqual(CoreHttpsDestination(
            "linkedin_api","https://api.linkedin.com","/v2/me",
        ).url,"https://api.linkedin.com/v2/me")


class CoreEgressPlannerTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.broker=PermissionBroker(Path(temp.name)/"broker.sqlite")
        self.scoped=ScopedPermissionBroker(self.broker)
        self.authority=CoreAuthorityLedger(self.broker)
        self.authority.activate_installation_by_host(
            ART,tenant_id="tenant-a",generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        self.session=self.authority.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,ttl_seconds=3600,
        )
        self.planner=CoreEgressPolicyPlanner(
            authority=self.authority,scoped=self.scoped,
        )
        self.get=CoreHttpsDestination(
            "linkedin_api","https://api.linkedin.com","/v2/me",
        )
        self.post=CoreHttpsDestination(
            "whatsapp_api","https://graph.facebook.com",
            "/v22.0/messages",method="POST",
        )
        self.planner.register_by_host(
            self.get,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.planner.register_by_host(
            self.post,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.grants={}

    def allow(self, resource_id, *,visibility="none"):
        self.authority.set_actor_access_by_host(
            A,resource_id=resource_id,capability=CAP,
            allowed=True,authorized_actor="alice",user_confirmed=True,
        )
        grant=self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            PermissionRequest("network.http","request"),
            scope="selected",visibility=visibility,
            allowed_resources=(resource_id,),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
        self.grants[resource_id]=grant

    def prepare(self,destination_id="linkedin_api",**kwargs):
        return self.planner.prepare_by_host(
            caller=A,artifact=ART,runner_generation=4,
            host_session_id=self.session,destination_id=destination_id,
            **kwargs,
        )

    def test_registration_mints_no_network_or_actor_permissions(self):
        with self.assertRaises(EgressDenied):
            self.prepare()
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.allow("linkedin_api")
        token=self.prepare()
        result=self.planner.finalize_by_host(token)
        self.assertEqual((result.destination_id,result.tenant_id,result.method,result.url),
                         ("linkedin_api","tenant-a","GET","https://api.linkedin.com/v2/me"))
        self.assertEqual(result.body_json,b"")
        self.assertEqual(self.planner.pending_count_by_host(),0)
        with self.assertRaises(EgressDenied):
            self.planner.finalize_by_host(token)

    def test_registered_destination_is_tenant_install_and_generation_scoped(self):
        self.allow("linkedin_api")
        with self.assertRaises(EgressDenied):
            self.prepare("whatsapp_api")
        with self.assertRaises(EgressDenied):
            self.planner.prepare_by_host(
                caller=B,artifact=ART,runner_generation=4,
                host_session_id=self.session,destination_id="linkedin_api",
            )
        with self.assertRaises(EgressDenied):
            self.planner.prepare_by_host(
                caller=A,artifact=ART,runner_generation=3,
                host_session_id=self.session,destination_id="linkedin_api",
            )
        with self.assertRaises(EgressDenied):
            self.planner.prepare_by_host(
                caller=A,artifact=VerifiedArtifact(
                    ART.plugin_id,ART.installation_id,"f"*64),
                runner_generation=4,host_session_id=self.session,
                destination_id="linkedin_api",
            )

    def test_revoked_actor_acl_after_plan_is_caught_under_broker_sql_fence(self):
        self.allow("linkedin_api")
        token=self.prepare()
        self.authority.set_actor_access_by_host(
            A,resource_id="linkedin_api",capability=CAP,
            allowed=False,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.planner.finalize_by_host(token)
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_revoked_exact_grant_after_plan_cannot_finalize(self):
        self.allow("linkedin_api")
        token=self.prepare()
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            self.grants["linkedin_api"],
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.planner.finalize_by_host(token)

    def test_disabled_plugin_cannot_finalize_stale_external_plan(self):
        self.allow("linkedin_api")
        token=self.prepare()
        self.authority.disable_installation_by_host(
            ART,tenant_id="tenant-a",authorized_actor="alice",
            user_confirmed=True,expected_generation=4,
        )
        with self.assertRaises(EgressDenied):
            self.planner.finalize_by_host(token)

    def test_endpoint_retirement_rejects_prepared_plan(self):
        self.allow("linkedin_api")
        token=self.prepare()
        self.assertTrue(self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        ))
        with self.assertRaises(EgressDenied):
            self.planner.finalize_by_host(token)
        with self.assertRaises(EgressDenied):
            self.prepare()
        with self.assertRaises(EgressDenied):
            self.planner.register_by_host(
                self.get,tenant_id="tenant-a",
                authorized_actor="plugin:attacker",user_confirmed=True,
            )

    def test_method_and_size_are_fixed_and_no_secret_headers(self):
        self.allow("whatsapp_api")
        token=self.prepare("whatsapp_api",payload={
            "recipient":"demo", "message":{"text":"Hello"},
        })
        result=self.planner.finalize_by_host(token)
        self.assertEqual(result.method,"POST")
        self.assertEqual(result.url,"https://graph.facebook.com/v22.0/messages")
        self.assertEqual(result.body_json,b'{"message":{"text":"Hello"},"recipient":"demo"}')
        with self.assertRaises(EgressDenied):
            self.prepare("linkedin_api",payload={"x":1})
        with self.assertRaises(TypeError):
            self.planner.prepare_by_host(
                caller=A,artifact=ART,runner_generation=4,
                host_session_id=self.session,destination_id="linkedin_api",
                url="http://169.254.169.254",
            )
        with self.assertRaises(EgressDenied):
            self.prepare("whatsapp_api",payload={"message":"x"*15000})
        with self.assertRaises(EgressDenied):
            self.prepare("whatsapp_api",payload={"number":float("nan")})
        with self.assertRaises(EgressDenied):
            self.prepare("whatsapp_api",payload={"nested":set([1])})

    def test_cannot_invoke_without_selected_resource_and_none_visibility(self):
        # Even with actor ACL the grant must be exact selected + no identity
        # visibility; a broad or mismatched permission cannot open a plan.
        self.allow("linkedin_api",visibility="full")
        with self.assertRaises(EgressDenied):
            self.prepare()

    def test_concurrent_finalize_is_single_use(self):
        self.allow("linkedin_api")
        token=self.prepare()
        def finalize():
            try:
                return self.planner.finalize_by_host(token)
            except EgressDenied:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes=list(pool.map(lambda _:finalize(),range(20)))
        self.assertEqual(sum(x is not None for x in outcomes),1)
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_host_can_abort_plan_without_grant_or_network_side_effect(self):
        self.allow("linkedin_api")
        token=self.prepare()
        self.assertTrue(self.planner.abort_by_host(token))
        self.assertFalse(self.planner.abort_by_host(token))
        with self.assertRaises(EgressDenied):
            self.planner.finalize_by_host(token)
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_endpoint_retirement_purges_all_its_pending_plans(self):
        self.allow("linkedin_api")
        self.allow("whatsapp_api")
        a=self.prepare()
        b=self.prepare()
        c=self.prepare("whatsapp_api",payload={"recipient":"demo"})
        self.assertEqual(self.planner.pending_count_by_host(),3)
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        self.assertEqual(self.planner.pending_count_by_host(),1)
        for lease in (a,b):
            with self.assertRaises(EgressDenied):
                self.planner.finalize_by_host(lease)
        self.assertEqual(self.planner.finalize_by_host(c).destination_id,
                         "whatsapp_api")

    def test_retired_generation_cancels_only_its_exact_pending_plans(self):
        self.allow("linkedin_api")
        a=self.prepare()
        b=self.prepare()
        self.assertEqual(self.planner.retire_installation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=3,
        ),0)
        self.assertEqual(self.planner.pending_count_by_host(),2)
        self.assertEqual(self.planner.retire_installation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
        ),2)
        for lease in (a,b):
            with self.assertRaises(EgressDenied):
                self.planner.finalize_by_host(lease)

    def test_module_cannot_issue_http_requests(self):
        src=(Path(__file__).parents[1]/
             "src/postmaster/plugin_core_egress_policy_v10.py").read_text()
        self.assertNotIn("import requests",src)
        self.assertNotIn("import socket",src)
        self.assertNotIn("urllib.request",src)


if __name__=="__main__":
    unittest.main()

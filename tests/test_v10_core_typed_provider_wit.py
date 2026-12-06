"""Core registry -> typed outbound GET -> fixed WIT scalar, all host-only.

The guest receives ONLY the original bounded 0..7 WIT scalar, never a URL,
method, raw response JSON, Bearer header, Core user session or grant receipt.
All network peers are mocked; existing real local TLS acceptance tests are
rerun separately in the dedicated CI.
"""
from __future__ import annotations

from pathlib import Path
import unittest
from unittest import mock

from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination, EgressDenied,
)
from postmaster.plugin_core_egress_quota_v10 import (
    CoreEgressQuotaGate, CoreEgressQuotaPolicy,
)
from postmaster.plugin_core_pinned_https_v10 import CorePinnedHttpsTransport
from postmaster.plugin_core_service_registry_v10 import (
    CoreInvocationServiceRegistry, CoreServiceDefinition,
)
from postmaster.plugin_core_typed_provider_v10 import (
    CoreJsonScalarProjection,CoreTypedProviderDefinition,
    CoreTypedProviderWitBridge,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from test_v10_core_pinned_https import (
    A,ART,CorePinnedHttpsTests,FakeConnection,FakeResponse,dns,
)

OUTER="provider.read_scalar"


class TypedProviderWitBridgeTests(unittest.TestCase):
    def setUp(self):
        CorePinnedHttpsTests.setUp(self)
        self.registry=CoreInvocationServiceRegistry(
            authority=self.auth,scoped=self.scoped,
        )
        self.quota=CoreEgressQuotaGate(
            policy=CoreEgressQuotaPolicy(
                max_attempts=8,window_seconds=60,max_inflight=1,
            ),
        )
        self.transport=CorePinnedHttpsTransport(
            timeout_seconds=2,max_response_bytes=1024,
            total_deadline_seconds=2,
        )
        self.bridge=CoreTypedProviderWitBridge(
            registry=self.registry,planner=self.planner,
            transport=self.transport,quota_gate=self.quota,
        )
        self.definition=CoreTypedProviderDefinition(
            CoreServiceDefinition("provider","read_scalar",OUTER,0,7),
            "linkedin_api",
            CoreJsonScalarProjection(("ok",),"boolean"),
        )
        self.bridge.register_by_host(
            self.definition,authorized_actor="alice",
            user_confirmed=True,
        )
        FakeConnection.response=FakeResponse(
            headers=[("Content-Type","application/json")],
            data=b'{"ok":true,"secret":"NEVER_TO_GUEST"}',
        )
        self.isolated=mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8")],
        )
        self.subprocess_dns=self.isolated.start()
        self.addCleanup(self.isolated.stop)
        self.net_grant=None
        self.outer_grant=None

    def grant_network(self):
        self.net_grant=CorePinnedHttpsTests.grant(self)

    def grant_wit(self):
        self.auth.set_actor_access_by_host(
            A,resource_id="linkedin_api",capability=OUTER,
            allowed=True,authorized_actor="alice",user_confirmed=True,
        )
        self.outer_grant=self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            PermissionRequest("provider","read_scalar"),
            scope="selected",visibility="full",
            allowed_resources=("linkedin_api",),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )

    def ctx(self):
        return self.registry.open_by_host(
            caller=A,artifact=ART,runner_generation=4,
            resource_id="linkedin_api",capability=OUTER,
            host_session_id=self.session,service="provider",
            operation="read_scalar",
        )

    def invoke(self,context=None):
        context=context or self.ctx()
        return self.registry.call_from_runner(
            context,invocation_id=context.invocation_id,
            service="provider",operation="read_scalar",
        )

    def finish(self,context,value):
        return self.registry.finish_by_host(
            context,proposed_scalar=48+value,
        )

    def test_double_selected_grant_is_required_for_one_trusted_scalar(self):
        with self.assertRaises(SurfaceDenied):
            self.ctx()
        self.grant_wit()
        context=self.ctx()
        with self.assertRaises(SurfaceDenied):
            self.invoke(context)
        self.assertEqual(FakeConnection.events,[])
        self.subprocess_dns.assert_not_called()
        self.registry.close_by_host(context)

        self.grant_network()
        context=self.ctx()
        result=self.invoke(context)
        self.assertEqual(result,1)
        self.assertIn(("send",None),FakeConnection.events)
        self.assertEqual(self.quota.status_by_host().in_flight,0)
        read=self.finish(context,result)
        self.assertEqual(read.scalar,1)
        self.assertEqual(type(read.scalar),int)
        self.assertNotIn("NEVER_TO_GUEST",repr(read))
        self.assertNotIn("api.linkedin.com",repr(read))
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_WIT_service_grant_cannot_be_substituted_by_network_grant(self):
        self.grant_network()
        with self.assertRaises(SurfaceDenied):
            self.ctx()
        self.subprocess_dns.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_original_network_grant_revocation_after_read_denies_WIT_finish(self):
        self.grant_wit()
        self.grant_network()
        context=self.ctx()
        value=self.invoke(context)
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            self.net_grant,
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.finish(context,value)
        self.registry.close_by_host(context)

    def test_original_WIT_grant_revocation_after_read_denies_finalization(self):
        self.grant_wit()
        self.grant_network()
        context=self.ctx()
        value=self.invoke(context)
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            self.outer_grant,
            authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.finish(context,value)
        self.registry.close_by_host(context)

    def test_provider_actor_session_revoked_after_network_read(self):
        self.grant_wit()
        self.grant_network()
        context=self.ctx()
        value=self.invoke(context)
        self.auth.revoke_session_by_host(
            self.session,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.finish(context,value)

    def test_retired_destination_rejects_finishing_original_read(self):
        self.grant_wit()
        self.grant_network()
        context=self.ctx()
        value=self.invoke(context)
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.finish(context,value)

    def test_no_POST_or_guest_supplied_URL_body_or_headers(self):
        self.grant_wit()
        self.grant_network()
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        self.planner.register_by_host(
            CoreHttpsDestination(
                "linkedin_api","https://api.linkedin.com","/v2/me",
                method="POST",
            ),
            tenant_id="tenant-a",authorized_actor="alice",
            user_confirmed=True,
        )
        context=self.ctx()
        with self.assertRaises(SurfaceDenied):
            self.invoke(context)
        self.subprocess_dns.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_guest_replay_of_same_provider_import_refused(self):
        self.grant_wit()
        self.grant_network()
        context=self.ctx()
        value=self.invoke(context)
        with self.assertRaises(SurfaceDenied):
            self.invoke(context)
        self.assertEqual(self.finish(context,value).scalar,1)
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

    def test_strict_projection_rejects_wrong_json_type_without_raw_leak(self):
        self.grant_wit()
        self.grant_network()
        FakeConnection.response=FakeResponse(
            headers=[("Content-Type","application/json")],
            data=b'{"ok":"token-stealing-input","secret":"12345"}',
        )
        context=self.ctx()
        with self.assertRaises(SurfaceDenied) as err:
            self.invoke(context)
        self.assertNotIn("token-stealing-input",str(err.exception))
        self.assertNotIn("12345",str(err.exception))
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.registry.close_by_host(context)

    def test_enum_and_integer_are_bounded_no_provider_text_pass_through(self):
        enum=CoreJsonScalarProjection(("meta","state"),"enum",
                                      ("idle","active","stopped"))
        self.assertEqual(enum.project_from_core_only(
            {"meta":{"state":"active"},"credentials":{"secret":"opaque"}},
        ),1)
        for malformed in ({"meta":{"state":"unknown"}}, {"meta":{"state":7}},
                          {"meta":{"state":True}}, {}):
            with self.assertRaises(SurfaceDenied):
                enum.project_from_core_only(malformed)
        ints=CoreJsonScalarProjection(("score",),"integer")
        self.assertEqual(ints.project_from_core_only({"score":7}),7)
        for value in (True,8,-1,1.1,"2"):
            with self.assertRaises(SurfaceDenied):
                ints.project_from_core_only({"score":value})

    def test_strict_registration_never_allows_broad_typed_host_proxy(self):
        with self.assertRaises(ValueError):
            CoreJsonScalarProjection(("ok",),"enum",("good","good"))
        with self.assertRaises(ValueError):
            CoreJsonScalarProjection(("ok","__private"),"boolean")
        with self.assertRaises(ValueError):
            CoreTypedProviderDefinition(
                CoreServiceDefinition("provider","read_scalar",OUTER,0,7),
                "https://api.linkedin.com",
                CoreJsonScalarProjection(("ok",),"boolean"),
            )
        with self.assertRaises(SurfaceDenied):
            self.bridge.register_by_host(
                CoreTypedProviderDefinition(
                    CoreServiceDefinition("provider","other","provider.other",0,7),
                    "linkedin_api",CoreJsonScalarProjection(("ok",),"boolean"),
                ),
                authorized_actor="plugin:attacker",user_confirmed=True,
            )
        with self.assertRaises(TypeError):
            CoreTypedProviderWitBridge(
                registry=self.registry,planner=self.planner,
                transport=CorePinnedHttpsTransport(),
                quota_gate=self.quota,
            )
        with self.assertRaises(TypeError):
            CoreTypedProviderWitBridge(
                registry=self.registry,planner=self.planner,
                transport=self.transport,quota_gate=None,
            )

    def test_bridge_has_no_production_web_or_MCP_exposure(self):
        base=Path(__file__).parents[1]
        source=(base/"src/postmaster/plugin_core_typed_provider_v10.py").read_text()
        self.assertNotIn("import requests",source)
        self.assertNotIn("socket.create_connection",source)
        self.assertNotIn("endheaders(",source)
        for production in ("src/postmaster/server.py","src/postmaster/runtime.py"):
            self.assertNotIn(
                "plugin_core_typed_provider_v10",
                (base/production).read_text(),
            )


if __name__=="__main__":
    unittest.main()

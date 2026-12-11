"""Host-only Core media binary HTTPS broker, offline SQL grant and SSRF proofs.

No real network, data service, user credentials or plugin execution in tests.
All fake HTTP connections assert TLS SNI and exact pinned public IP.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import socket
import ssl
import time
import unittest
from unittest import mock

from test_v10_core_egress_policy import (
    CoreEgressPlannerTests,A,ART,B,
)
from test_v10_core_pinned_https import (
    FakeConnection,FakeResponse,dns,
)
from postmaster.plugin_core_media_egress_v10 import (
    CoreMediaDestinationPolicy,CoreMediaEgressPlanner,
    CorePinnedMediaHttpsTransport,CoreMediaEgressDenied,
)
from postmaster.plugin_core_pinned_https_v10 import CoreHttpsTransportDenied
from postmaster.plugin_core_dns_deadline_v10 import (
    CoreHttpDeadlineExceeded,CoreIsolatedDnsDenied,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_core_egress_policy_v10 import EgressDenied

BODY=b"controlled-offline-whatsapp-encrypted-media"*2
HASH=hashlib.sha256(BODY).digest()
URL="https://mmg.whatsapp.net/v/t62.7118-24/opaque-file?auth=opaque"


class CoreSourcePinnedMediaHttpsTests(unittest.TestCase):
    def setUp(self):
        env=mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        env.start()
        self.addCleanup(env.stop)
        fixture=CoreEgressPlannerTests(
            "test_registration_mints_no_network_or_actor_permissions"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.planner=CoreMediaEgressPlanner(
            authority=fixture.authority,scoped=fixture.scoped,
            explicit_development_opt_in=True,
        )
        self.policy=CoreMediaDestinationPolicy(
            "whatsapp_media",max_ciphertext_bytes=1024*1024,
        )
        self.planner.register_by_host(
            self.policy,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.transport=CorePinnedMediaHttpsTransport(
            timeout_seconds=2,explicit_development_opt_in=True,
        )
        self.dns_mock=mock.patch(
            "postmaster.plugin_core_media_egress_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8")],
        )
        self.lookup=self.dns_mock.start()
        self.addCleanup(self.dns_mock.stop)
        self.connection_mock=mock.patch(
            "postmaster.plugin_core_media_egress_v10._PinnedHttpsConnection",
            FakeConnection,
        )
        self.connection_mock.start()
        self.addCleanup(self.connection_mock.stop)
        FakeConnection.events=[]
        FakeConnection.response=FakeResponse(
            status=200,headers=[
                ("Content-Type","application/octet-stream"),
                ("Content-Length",str(len(BODY))),
            ],data=BODY,
        )
        FakeConnection.on_connect=None
        self.addCleanup(setattr,FakeConnection,"on_connect",None)

    def grant(self):
        return self.fixture.allow("whatsapp_media")

    def lease(self,url=URL,*,cipher=HASH,length=100,**kwargs):
        return self.planner.prepare_by_host(
            caller=A,artifact=ART,runner_generation=4,
            host_session_id=self.fixture.session,resource_id="whatsapp_media",
            source_media_url=url,
            expected_encrypted_sha256=cipher,
            expected_plaintext_length=length,
            **kwargs,
        )

    def send(self,lease=None):
        return self.transport.execute_by_host(
            planner=self.planner,
            lease=self.lease() if lease is None else lease,
        )

    def test_selected_owner_lease_pins_public_ip_sni_and_returns_encrypted_bytes(self):
        with self.assertRaises(EgressDenied):
            self.lease()
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])
        self.grant()
        result=self.send()
        self.assertEqual(result.status,200)
        self.assertEqual(result.tenant_id,"tenant-a")
        self.assertEqual(result.resource_id,"whatsapp_media")
        self.assertEqual(result.encrypted_content,BODY)
        self.assertEqual(result.encrypted_sha256,hashlib.sha256(BODY).hexdigest())
        self.assertNotIn("opaque-file",repr(result))
        self.lookup.assert_called_once()
        self.assertEqual(self.lookup.call_args.args[0],"mmg.whatsapp.net")
        self.assertGreater(self.lookup.call_args.args[1],0)
        self.assertIn(("new","mmg.whatsapp.net","8.8.8.8"),FakeConnection.events)
        self.assertIn((
            "request","GET","/v/t62.7118-24/opaque-file?auth=opaque",
            {"skip_host":True,"skip_accept_encoding":True},
        ),FakeConnection.events)
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

    def test_lease_is_single_use_and_replay_never_reaches_network(self):
        self.grant()
        lease=self.lease()
        self.send(lease)
        self.lookup.reset_mock()
        with self.assertRaises(CoreMediaEgressDenied):
            self.send(lease)
        self.lookup.assert_not_called()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

    def test_insecure_urls_denied_before_dns_and_host_grant_does_not_whitelist_anywhere(self):
        self.grant()
        for url in (
            "http://mmg.whatsapp.net/file",
            "https://127.0.0.1/file",
            "https://[::1]/file",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/file",
            "https://mmg.whatsapp.net.evil.example/file",
            "https://user@mmg.whatsapp.net/file",
            "https://mmg.whatsapp.net:443/file",
            "https://mmg.whatsapp.net:8443/file",
            "https://-bad.whatsapp.net/file",
            "https://mmg.whatsapp.net#frag",
            "https://mmg.whatsapp.net//evil",
            "https://mmg.whatsapp.net/../evil",
            "https://mmg.whatsapp.net\\@127.0.0.1/file",
            "https://mmg.whatsapp.net/\nprivate",
        ):
            with self.subTest(url=url),self.assertRaises(CoreMediaEgressDenied):
                self.lease(url=url)
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_dns_private_or_mixed_results_refuse_tcp_before_any_media_headers(self):
        self.grant()
        for ip in ("127.0.0.1","169.254.169.254","10.0.0.1",
                   "192.168.0.9","::1","fc00::1"):
            with self.subTest(ip=ip):
                self.lookup.return_value=[dns(ip)]
                with self.assertRaises((CoreHttpsTransportDenied,CoreMediaEgressDenied)):
                    self.send()
                self.assertEqual(FakeConnection.events,[])
        self.lookup.return_value=[dns("8.8.8.8"),dns("169.254.169.254")]
        with self.assertRaises((CoreHttpsTransportDenied,CoreMediaEgressDenied)):
            self.send()
        self.assertEqual(FakeConnection.events,[])

    def test_actor_revocation_after_prepare_prevents_dns(self):
        self.grant()
        lease=self.lease()
        self.fixture.authority.set_actor_access_by_host(
            A,resource_id="whatsapp_media",capability="network.http.request",
            allowed=False,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(CoreMediaEgressDenied):
            self.send(lease)
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_actor_revocation_after_dns_prevents_tls_connect(self):
        self.grant()
        def rebind_then_revoke(*args,**kwargs):
            self.fixture.authority.set_actor_access_by_host(
                A,resource_id="whatsapp_media",capability="network.http.request",
                allowed=False,authorized_actor="alice",user_confirmed=True,
            )
            return [dns("8.8.8.8")]
        self.lookup.side_effect=rebind_then_revoke
        with self.assertRaises(CoreMediaEgressDenied):
            self.send()
        self.assertEqual(FakeConnection.events,[])

    def test_actor_revocation_after_tls_prevents_any_request_headers(self):
        self.grant()
        FakeConnection.on_connect=lambda:self.fixture.authority.set_actor_access_by_host(
            A,resource_id="whatsapp_media",capability="network.http.request",
            allowed=False,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(CoreMediaEgressDenied):
            self.send()
        self.assertTrue(any(x[0]=="connect" for x in FakeConnection.events))
        self.assertFalse(any(x[0] in ("request","header","send")
                             for x in FakeConnection.events))

    def test_untrusted_sender_generation_tenant_or_artifact_cannot_prepare(self):
        self.grant()
        for override in (
            {"caller":B},
            {"artifact":VerifiedArtifact(
                ART.plugin_id,ART.installation_id,"f"*64,
            )},
            {"runner_generation":3},
            {"host_session_id":"forged-session"},
        ):
            with self.subTest(changed=override),self.assertRaises(EgressDenied):
                kwargs={
                    "caller":A,"artifact":ART,"runner_generation":4,
                    "host_session_id":self.fixture.session,
                    "resource_id":"whatsapp_media",
                    "source_media_url":URL,
                    "expected_encrypted_sha256":HASH,
                    "expected_plaintext_length":100,
                    **override,
                }
                self.planner.prepare_by_host(**kwargs)
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_retired_resource_invalidates_existing_lease_without_dns(self):
        self.grant()
        lease=self.lease()
        self.assertEqual(self.planner.retire_by_host(
            tenant_id="tenant-a",resource_id="whatsapp_media",
            authorized_actor="alice",user_confirmed=True,
        ),1)
        with self.assertRaises(CoreMediaEgressDenied):
            self.send(lease)
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_redirect_compression_html_duplicate_headers_and_wrong_http_status_denied(self):
        self.grant()
        headers=[
            ("Content-Type","application/octet-stream"),
            ("Content-Length",str(len(BODY))),
        ]
        for response in (
            FakeResponse(301,headers+[("Location","http://127.0.0.1/")],BODY),
            FakeResponse(206,headers,BODY),
            FakeResponse(500,headers,BODY),
            FakeResponse(200,headers+[("Content-Encoding","gzip")],BODY),
            FakeResponse(200,headers+[("Content-Length","1")],BODY),
            FakeResponse(200,[("Content-Type","text/html")],BODY),
            FakeResponse(200,[("Content-Type","application/octet-stream"),
                              ("Content-Length","99999999")],BODY),
        ):
            FakeConnection.response=response
            with self.subTest(status=response.status,headers=response.headers):
                with self.assertRaises(CoreMediaEgressDenied):
                    self.send()
        self.assertEqual(len([x for x in FakeConnection.events if x[0]=="send"]),7)
        self.assertFalse(any(x[0]=="header" and x[1] in ("Cookie","Authorization")
                             for x in FakeConnection.events))

    def test_digest_mismatch_and_unbounded_response_never_return_media(self):
        self.grant()
        with self.assertRaises(CoreMediaEgressDenied):
            self.send(self.lease(cipher=b"x"*32))
        FakeConnection.response=FakeResponse(200,[
            ("Content-Type","application/octet-stream"),
        ],b"x"*4096)
        with self.assertRaises(CoreMediaEgressDenied):
            self.send()
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_oversized_source_metadata_never_allocates_network_plan(self):
        self.grant()
        for cipher,length in ((b"x",5),(b"x"*32,-1),(b"x"*32,64*1024*1024),
                              (b"x"*32,True)):
            with self.subTest(length=length),self.assertRaises(CoreMediaEgressDenied):
                self.lease(cipher=cipher,length=length)
        with self.assertRaises(ValueError):
            CoreMediaDestinationPolicy("whatsapp_media",max_ciphertext_bytes=10**9)
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.lookup.assert_not_called()

    def test_no_anonymous_registration_or_guest_policy_override(self):
        with self.assertRaises(CoreMediaEgressDenied):
            self.planner.register_by_host(
                CoreMediaDestinationPolicy("extra_whatsapp"),tenant_id="tenant-a",
                authorized_actor="plugin:com.whatsapp",user_confirmed=True,
            )
        with self.assertRaises(CoreMediaEgressDenied):
            self.planner.register_by_host(
                CoreMediaDestinationPolicy("extra_whatsapp"),tenant_id="tenant-a",
                authorized_actor="alice",user_confirmed=False,
            )
        with self.assertRaises(CoreMediaEgressDenied):
            CorePinnedMediaHttpsTransport()
        self.assertEqual(FakeConnection.events,[])

    def test_concurrent_one_winner_lease_race(self):
        self.grant()
        lease=self.lease()
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(self.send,lease) for _ in range(2)]
            outcomes=[p.result() if p.exception() is None else p.exception()
                      for p in jobs]
        self.assertEqual(sum(not isinstance(x,Exception) for x in outcomes),1)
        self.assertEqual(sum(isinstance(x,CoreMediaEgressDenied) for x in outcomes),1)
        self.assertEqual(len([x for x in FakeConnection.events if x[0]=="send"]),1)

    def test_isolated_dns_subprocess_timeout_fails_closed_before_tcp(self):
        self.grant()
        self.lookup.side_effect=CoreHttpDeadlineExceeded(
            "offline simulated resolver subprocess timed out",
        )
        with self.assertRaises(CoreMediaEgressDenied):
            self.send()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_invalid_isolated_dns_output_is_denied_before_tls_connect(self):
        self.grant()
        self.lookup.side_effect=CoreIsolatedDnsDenied(
            "offline simulated malformed isolated DNS response",
        )
        with self.assertRaises(CoreMediaEgressDenied):
            self.send()
        self.assertEqual(FakeConnection.events,[])

    def test_trickling_media_body_exhausts_total_deadline_without_result(self):
        self.grant()
        self.transport=CorePinnedMediaHttpsTransport(
            timeout_seconds=2,total_deadline_seconds=0.1,
            explicit_development_opt_in=True,
        )
        original_read=FakeResponse.read
        def delayed_read(obj,limit):
            time.sleep(0.25)
            return original_read(obj,limit)
        with mock.patch.object(FakeResponse,"read",delayed_read):
            with self.assertRaises(CoreMediaEgressDenied):
                self.send()
        self.assertEqual(self.planner.pending_count_by_host(),0)
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

    def test_deadline_parameters_are_bounded_and_not_guest_controlled(self):
        for timeout,deadline in (
            (2,0),(2,31),(2,float("inf")),(2,float("nan")),
            (0,10),(16,10),("2",10),(2,True),
        ):
            with self.subTest(timeout=timeout,deadline=deadline):
                with self.assertRaises(CoreMediaEgressDenied):
                    CorePinnedMediaHttpsTransport(
                        timeout_seconds=timeout,total_deadline_seconds=deadline,
                        explicit_development_opt_in=True,
                    )
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_module_not_exposed_in_original_v9_production_runtime(self):
        for path in ("src/postmaster/server.py","src/postmaster/runtime.py",
                     "postmaster-mcp.yml"):
            self.assertNotIn(
                "plugin_core_media_egress_v10",
                (Path(__file__).resolve().parents[1]/path).read_text(),
            )


if __name__=="__main__":
    unittest.main()

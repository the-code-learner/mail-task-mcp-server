"""Pinned DNS/TLS HTTPS Core execution tests, fully mocked transport.

No test makes a real network request. A future host-only integration suite
must independently validate certificate, SNI and socket behavior on a
controlled external endpoint before production wiring.
"""
from __future__ import annotations

import json
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest import mock

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination,CoreEgressPolicyPlanner,EgressDenied,
)
from postmaster.plugin_core_pinned_https_v10 import (
    CorePinnedHttpsTransport,CoreHttpsTransportDenied,
    _public_ip,_resolve_pinned,_PinnedHttpsConnection,
)
from postmaster.plugin_permissions_v10 import PermissionBroker,PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

A=TrustedCaller("alice","tenant-a")
ART=VerifiedArtifact("com.postmaster.egress","inst_egressdemo1","b"*64)
CAP="network.http.request"


def dns(ip="8.8.8.8"):
    if ":" in ip:
        return (socket.AF_INET6,socket.SOCK_STREAM,
                socket.IPPROTO_TCP,"",(ip,443,0,0))
    return (socket.AF_INET,socket.SOCK_STREAM,
            socket.IPPROTO_TCP,"",(ip,443))


class FakeResponse:
    status=200
    headers=[("Content-Type","application/json"),("Content-Length","9")]
    data=b'{"ok":1}'

    def __init__(self,status=200,headers=None,data=None):
        self.status=status
        self.headers=list(headers) if headers is not None else list(type(self).headers)
        self.data=data if data is not None else type(self).data

    def getheaders(self):
        return list(self.headers)

    def read(self,limit):
        return self.data[:limit]


class FakeConnection:
    events=[]
    response=FakeResponse()
    on_connect=None

    def __init__(self,*,hostname,pinned_ip,timeout,context):
        self.hostname=hostname
        self.pinned_ip=pinned_ip
        self.timeout=timeout
        self.context=context
        self.events.append(("new",hostname,pinned_ip))
        if not context.check_hostname or context.verify_mode!=ssl.CERT_REQUIRED:
            raise AssertionError("certificate validation must remain enabled")
        if context.minimum_version<ssl.TLSVersion.TLSv1_2:
            raise AssertionError("weak TLS not allowed")

    def connect(self):
        self.events.append(("connect",self.pinned_ip))
        if type(self).on_connect:
            type(self).on_connect()

    def putrequest(self,method,path,**options):
        self.events.append(("request",method,path,options))

    def putheader(self,name,value):
        self.events.append(("header",name,value))

    def endheaders(self,body=None):
        self.events.append(("send",body))

    def getresponse(self):
        self.events.append(("response",))
        return self.response

    def close(self):
        self.events.append(("close",))


class CorePinnedHttpsTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.broker=PermissionBroker(Path(temp.name)/"broker.sqlite")
        self.scoped=ScopedPermissionBroker(self.broker)
        self.auth=CoreAuthorityLedger(self.broker)
        self.auth.activate_installation_by_host(
            ART,tenant_id="tenant-a",generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        self.session=self.auth.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,ttl_seconds=3600,
        )
        self.planner=CoreEgressPolicyPlanner(authority=self.auth,scoped=self.scoped)
        self.dest=CoreHttpsDestination(
            "linkedin_api","https://api.linkedin.com","/v2/me",
        )
        self.planner.register_by_host(
            self.dest,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.transport=CorePinnedHttpsTransport(
            timeout_seconds=2,max_response_bytes=1024,
        )
        FakeConnection.events=[]
        FakeConnection.response=FakeResponse()
        FakeConnection.on_connect=None
        self.registered=False
        self.dns_patch=mock.patch(
            "postmaster.plugin_core_pinned_https_v10.socket.getaddrinfo",
            return_value=[dns()],
        )
        self.connection_patch=mock.patch(
            "postmaster.plugin_core_pinned_https_v10._PinnedHttpsConnection",
            FakeConnection,
        )
        self.lookup=self.dns_patch.start()
        self.connection_patch.start()
        self.addCleanup(self.dns_patch.stop)
        self.addCleanup(self.connection_patch.stop)

    def grant(self):
        self.auth.set_actor_access_by_host(
            A,resource_id="linkedin_api",capability=CAP,
            allowed=True,authorized_actor="alice",user_confirmed=True,
        )
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            PermissionRequest("network.http","request"),
            scope="selected",visibility="none",
            allowed_resources=("linkedin_api",),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )

    def lease(self):
        return self.planner.prepare_by_host(
            caller=A,artifact=ART,runner_generation=4,
            host_session_id=self.session,destination_id="linkedin_api",
        )

    def execute(self,lease=None):
        return self.transport.execute_by_host(
            planner=self.planner,lease=self.lease() if lease is None else lease,
        )

    def test_requires_existing_exact_session_acl_and_grant_before_dns(self):
        with self.assertRaises(EgressDenied):
            self.lease()
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])
        self.grant()
        result=self.execute()
        self.assertEqual((result.destination_id,result.tenant_id,result.status),
                         ("linkedin_api","tenant-a",200))
        self.assertEqual(result.json_value,{"ok":1})
        self.lookup.assert_called_once_with(
            "api.linkedin.com",443,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP,
        )
        self.assertIn(("new","api.linkedin.com","8.8.8.8"),FakeConnection.events)
        self.assertIn(("request","GET","/v2/me",{
            "skip_host":True,"skip_accept_encoding":True,
        }),FakeConnection.events)
        self.assertIn(("header","Host","api.linkedin.com"),FakeConnection.events)
        self.assertNotIn(("header","Authorization","secret"),FakeConnection.events)
        self.assertIn(("send",None),FakeConnection.events)
        self.assertEqual(FakeConnection.events[-1],("close",))

    def test_one_lease_can_trigger_at_most_one_external_request(self):
        self.grant()
        lease=self.lease()
        self.execute(lease)
        self.lookup.reset_mock()
        with self.assertRaises(EgressDenied):
            self.execute(lease)
        self.lookup.assert_not_called()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

    def test_revocation_before_transport_redeem_does_not_resolve(self):
        grant=self.grant()
        lease=self.lease()
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            grant,authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.execute(lease)
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_dns_rebind_to_private_after_host_approval_never_connects(self):
        self.grant()
        for ip in ("127.0.0.1","10.0.0.5","169.254.169.254",
                   "192.168.10.2","100.64.0.1","192.0.2.1",
                   "255.255.255.255","224.0.0.1","::1","fc00::1"):
            with self.subTest(ip=ip):
                self.lookup.return_value=[dns(ip)]
                with self.assertRaises(CoreHttpsTransportDenied):
                    self.execute()
                self.assertEqual(FakeConnection.events,[])
        self.lookup.return_value=[dns("8.8.8.8"),dns("169.254.169.254")]
        with self.assertRaises(CoreHttpsTransportDenied):
            self.execute()
        self.assertEqual(FakeConnection.events,[])

    def test_dns_unexpected_sockaddrs_are_rejected_without_dial(self):
        self.grant()
        for bad in (
            [],
            [dns()]*17,
            [(socket.AF_INET,socket.SOCK_DGRAM,
              socket.IPPROTO_UDP,"",("8.8.8.8",443))],
            [(socket.AF_INET,socket.SOCK_STREAM,
              socket.IPPROTO_TCP,"",("8.8.8.8",80))],
            [(socket.AF_INET6,socket.SOCK_STREAM,
              socket.IPPROTO_TCP,"",("2606:4700:4700::1111",443,0,2))],
            [(socket.AF_INET,socket.SOCK_STREAM,
              socket.IPPROTO_TCP,"",("::1",443))],
        ):
            with self.subTest(bad=bad):
                self.lookup.return_value=bad
                with self.assertRaises(CoreHttpsTransportDenied):
                    self.execute()
                self.assertEqual(FakeConnection.events,[])
        self.lookup.side_effect=socket.gaierror("test failure")
        with self.assertRaises(CoreHttpsTransportDenied):
            self.execute()

    def test_dns_cannot_rebind_after_resolution_before_tcp(self):
        self.grant()
        self.lookup.return_value=[dns("8.8.8.8"),dns("1.1.1.1")]
        self.execute()
        self.lookup.assert_called_once()
        self.assertIn(("connect","8.8.8.8"),FakeConnection.events)

    def test_revoke_after_dns_before_tls_blocks_any_connect(self):
        self.grant()
        real_resolver=self.lookup.side_effect
        def withdraw(*a,**k):
            self.auth.set_actor_access_by_host(
                A,resource_id="linkedin_api",capability=CAP,
                allowed=False,authorized_actor="alice",user_confirmed=True,
            )
            return [dns()]
        self.lookup.side_effect=withdraw
        with self.assertRaises(EgressDenied):
            self.execute()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_revoke_after_tls_before_send_drops_without_headers(self):
        self.grant()
        def withdraw():
            self.auth.set_actor_access_by_host(
                A,resource_id="linkedin_api",capability=CAP,
                allowed=False,authorized_actor="alice",user_confirmed=True,
            )
        FakeConnection.on_connect=withdraw
        with self.assertRaises(EgressDenied):
            self.execute()
        self.assertFalse(any(ev[0]=="send" for ev in FakeConnection.events))
        self.assertEqual(FakeConnection.events[-1],("close",))

    def test_redirects_errors_compressed_html_large_or_duplicate_header_denied(self):
        self.grant()
        cases=[
            FakeResponse(status=302,headers=[("Location","https://127.0.0.1")]),
            FakeResponse(status=401),
            FakeResponse(headers=[("Content-Type","text/html")]),
            FakeResponse(headers=[
                ("Content-Type","application/json"),("Content-Encoding","gzip"),
            ]),
            FakeResponse(headers=[
                ("Content-Type","application/json"),
                ("Content-Type","application/json"),
            ]),
            FakeResponse(headers=[
                ("Content-Type","application/json"),("Content-Length","999999"),
            ]),
            FakeResponse(data=b'{"x":"' + b"x"*2048 + b'"}'),
            FakeResponse(data=b'{"x": NaN}'),
            FakeResponse(data=b'{"x": 1,"x": 2}'),
            FakeResponse(data=b'{"x": 1e309}'),
            FakeResponse(data=b'["wrong", {"x":' + b"["*10+b"1"+b"]"*10+b"}]"),
        ]
        for reply in cases:
            with self.subTest(reply=reply.status,body=reply.data[:20]):
                FakeConnection.response=reply
                FakeConnection.events=[]
                with self.assertRaises(CoreHttpsTransportDenied):
                    self.execute()
                self.assertIn(("close",),FakeConnection.events)
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_transport_constructor_is_bounded_and_no_plugin_constructed_plan(self):
        for kwargs in (
            {"timeout_seconds":0},
            {"timeout_seconds":100},
            {"timeout_seconds":float("inf")},
            {"max_response_bytes":5},
            {"max_response_bytes":10**6},
        ):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                CorePinnedHttpsTransport(**kwargs)
        with self.assertRaises(EgressDenied):
            self.execute(lease={"url":"https://127.0.0.1"})
        self.lookup.assert_not_called()

    def test_pinned_connection_uses_approved_SNI_not_raw_ip(self):
        raw=mock.Mock()
        wrapped=mock.Mock()
        ctx=mock.Mock()
        ctx.wrap_socket.return_value=wrapped
        self.connection_patch.stop()
        try:
            with mock.patch(
                "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
                return_value=raw,
            ) as dial:
                conn=_PinnedHttpsConnection(
                    hostname="api.linkedin.com",pinned_ip="8.8.8.8",
                    timeout=2,context=ctx,
                )
                conn.connect()
                dial.assert_called_once_with(("8.8.8.8",443),2)
                ctx.wrap_socket.assert_called_once_with(
                    raw,server_hostname="api.linkedin.com",
                )
        finally:
            self.connection_patch.start()

    def test_source_has_no_integration_into_prod_runtime(self):
        path=Path(__file__).parents[1]
        transport=(path/"src/postmaster/plugin_core_pinned_https_v10.py").read_text()
        self.assertIn("socket.create_connection((self._pinned_ip,443)",transport)
        self.assertNotIn("urllib.request",transport)
        self.assertNotIn("requests.request",transport)


if __name__=="__main__":
    unittest.main()

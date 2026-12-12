"""Real Linux isolated DNS timeout and Core monotonic TLS/HTTP deadline.

No internet calls: the actual resolver subprocess only resolves localhost,
which MUST be rejected by the normal public-IP gate. A synthetic public-IP
answer is injected solely for TLS tests that dial an ephemeral loopback peer.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

import postmaster.plugin_core_dns_deadline_v10 as dns_deadline
from postmaster.plugin_core_dns_deadline_v10 import (
    CoreHttpDeadlineExceeded,CoreIsolatedDnsDenied,
    CoreMonotonicHttpDeadline,resolve_records_in_subprocess,
)
from postmaster.plugin_core_pinned_https_v10 import (
    CorePinnedHttpsTransport,CoreHttpsTransportDenied,
    _validate_and_pin_dns_records,
)
from test_v10_core_pinned_https import (
    CorePinnedHttpsTests,FakeConnection,dns,
)
from test_v10_core_real_tls_loopback import RealCoreTlsLoopbackTests

READY=(sys.platform=="linux" and os.name=="posix")


@unittest.skipUnless(READY,"only Linux has isolated Core DNS subprocess")
class BoundedDnsSubprocessTests(unittest.TestCase):
    def test_real_isolated_dns_worker_resolves_only_localhost_and_ssrf_denies(self):
        records=resolve_records_in_subprocess("localhost",3)
        self.assertGreaterEqual(len(records),1)
        self.assertLessEqual(len(records),16)
        with self.assertRaises(CoreHttpsTransportDenied):
            _validate_and_pin_dns_records(records)

    def test_os_resolver_child_is_actually_killed_on_total_budget(self):
        launched=[]
        original=subprocess.Popen
        def intercept(*args,**kwargs):
            self.assertEqual(args[0][1:3],["-I","-S"])
            self.assertEqual(kwargs["env"],{
                "LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
            })
            self.assertEqual(kwargs["cwd"],"/")
            self.assertTrue(kwargs["close_fds"])
            self.assertTrue(kwargs["start_new_session"])
            proc=original(*args,**kwargs)
            launched.append(proc)
            return proc
        # The program is changed ONLY in this test, inside the fixed child
        # source; no WASM, MCP input, or provider URL can set source code.
        before=time.monotonic()
        with mock.patch.object(dns_deadline,"_DNS_PROGRAM",
                               "import time; time.sleep(10)"):
            with mock.patch.object(dns_deadline.subprocess,"Popen",
                                   side_effect=intercept):
                with self.assertRaises(CoreHttpDeadlineExceeded):
                    resolve_records_in_subprocess("localhost",0.15)
        self.assertLess(time.monotonic()-before,2)
        self.assertEqual(len(launched),1)
        self.assertIsNotNone(launched[0].poll())
        self.assertNotEqual(launched[0].returncode,0)

    def test_invalid_hostname_or_deadline_never_spawns_resolver(self):
        with mock.patch.object(dns_deadline.subprocess,"Popen") as spawn:
            for host in ("", "evil\nhost", "bad host", "bad/host", "é.com"):
                with self.subTest(host=host),self.assertRaises(CoreIsolatedDnsDenied):
                    resolve_records_in_subprocess(host,1)
            for duration in (0,-1,float("inf"),31,"2"):
                with self.subTest(duration=duration),self.assertRaises(CoreHttpDeadlineExceeded):
                    resolve_records_in_subprocess("localhost",duration)
            spawn.assert_not_called()

    def test_worker_malformed_output_denied_without_fallback(self):
        with mock.patch.object(dns_deadline,"_DNS_PROGRAM",
                               "import sys; sys.stdout.write('{not-json')"):
            with self.assertRaises(CoreIsolatedDnsDenied):
                resolve_records_in_subprocess("localhost",2)

    def test_watchdog_is_single_use_and_rejects_expired_context(self):
        with CoreMonotonicHttpDeadline(0.12) as guard:
            self.assertGreater(guard.remaining(),0)
            time.sleep(0.15)
            with self.assertRaises(CoreHttpDeadlineExceeded):
                guard.check()
        with self.assertRaises(CoreHttpDeadlineExceeded):
            guard.remaining()
        with self.assertRaises(RuntimeError):
            guard.__enter__()


@unittest.skipUnless(READY,"strict Linux Core HTTPS deadlines")
class CoreDeadlineTransportTests(unittest.TestCase):
    def setUp(self):
        CorePinnedHttpsTests.setUp(self)
        self.transport=CorePinnedHttpsTransport(
            timeout_seconds=2,max_response_bytes=1024,
            total_deadline_seconds=0.25,
        )
        CorePinnedHttpsTests.grant(self)

    def lease(self):
        return CorePinnedHttpsTests.lease(self)

    def run_effect(self):
        return self.transport.execute_by_host(
            planner=self.planner,lease=self.lease(),
        )

    def test_successful_strict_mode_retains_fixed_ip_and_WIT_grants(self):
        with mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8")],
        ) as isolated:
            result=self.run_effect()
        self.assertEqual(result.status,200)
        self.assertEqual(result.json_value,{"ok":1})
        self.assertIn(("new","api.linkedin.com","8.8.8.8"),FakeConnection.events)
        isolated.assert_called_once()
        self.lookup.assert_not_called()

    def test_slow_dns_refuses_before_socket_even_if_result_is_public(self):
        def slow(_host,_timeout):
            time.sleep(0.3)
            return [dns("8.8.8.8")]
        with mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            side_effect=slow,
        ):
            with self.assertRaises(CoreHttpDeadlineExceeded):
                self.run_effect()
        self.assertEqual(FakeConnection.events,[])
        self.lookup.assert_not_called()

    def test_mixed_private_and_public_dns_records_remain_fail_closed(self):
        with mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8"),dns("169.254.169.254")],
        ):
            with self.assertRaises(CoreHttpsTransportDenied):
                self.run_effect()
        self.assertEqual(FakeConnection.events,[])

    def test_invalid_total_network_deadline_cannot_be_chosen_by_plugin(self):
        for value in (0,0.09,31,float("nan"),float("inf"),"1",True):
            with self.subTest(value=value),self.assertRaises(ValueError):
                CorePinnedHttpsTransport(total_deadline_seconds=value)


@unittest.skipUnless(READY,"real TLS loopback requires Linux")
class RealSlowTlsDeadlineTests(unittest.TestCase):
    def setUp(self):
        RealCoreTlsLoopbackTests.setUp(self)
        self.transport=CorePinnedHttpsTransport(
            timeout_seconds=2,max_response_bytes=1024,
            total_deadline_seconds=0.4,
        )
        RealCoreTlsLoopbackTests.endpoint(self)

    def test_real_tls_server_holds_response_and_watchdog_aborts(self):
        release=threading.Event()
        peer=RealCoreTlsLoopbackTests.server(
            self,release_response=release,
        )
        RealCoreTlsLoopbackTests.patch_real_tls(self,peer)
        start=time.monotonic()
        with mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8")],
        ):
            with self.assertRaises(CoreHttpDeadlineExceeded):
                self.transport.execute_by_host(
                    planner=self.planner,
                    lease=RealCoreTlsLoopbackTests.lease(self),
                    quota_gate=self.quota,
                )
        elapsed=time.monotonic()-start
        self.assertTrue(peer.sent.wait(timeout=2))
        self.assertLess(elapsed,2)
        self.assertEqual(len(peer.requests),1)
        self.assertEqual(peer.sni,["api.linkedin.com"])
        self.assertEqual(self.quota.status_by_host().in_flight,0)
        release.set()

    def test_real_tls_success_under_strict_total_network_budget(self):
        peer=RealCoreTlsLoopbackTests.server(self)
        RealCoreTlsLoopbackTests.patch_real_tls(self,peer)
        with mock.patch(
            "postmaster.plugin_core_pinned_https_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8")],
        ):
            result=self.transport.execute_by_host(
                planner=self.planner,
                lease=RealCoreTlsLoopbackTests.lease(self),
                quota_gate=self.quota,
            )
        self.assertEqual(result.json_value,{"ok":1})
        self.assertEqual(peer.sni,["api.linkedin.com"])
        self.assertEqual(self.quota.status_by_host().in_flight,0)


if __name__=="__main__":
    unittest.main()

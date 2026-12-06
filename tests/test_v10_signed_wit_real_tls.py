"""End-to-end real TLS and real Ed25519-signed Wasmtime/Core WIT service.

NO internet/provider API calls: verified public-IP dial is redirected by
this test ONLY to an ephemeral localhost TLS peer with a private test CA.
The Rust Runner is a real signed subprocess using Unix SO_PEERCRED IPC.
The Core performs actual Python ssl socket handshake and HTTP header/body.
"""
from __future__ import annotations

import asyncio
import os
import socket
import ssl
import threading
import unittest
from unittest import mock

from postmaster.plugin_extension_surfaces_v10 import (
    Contribution,SurfaceDenied,
)
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from test_v10_signed_mixed_provider_wit import (
    RealSignedMixedProviderRunnerTest, grant_host_permissions,
)
from test_v10_signed_external_wasm_installer import REAL_RUNNER
from test_v10_core_real_tls_loopback import (
    LocalTlsPeer, issue_ca_and_leaf,
)
from test_v10_core_pinned_https import dns


@unittest.skipUnless(
    REAL_RUNNER,"nonroot Linux and real compiled Rust/Wasmtime Runner required",
)
class RealSignedWitLoopbackTlsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Construct the exact signed fixture and trusted Core from the
        # separate Ed25519 signed manifest test, not a bypassing guest.
        owner=RealSignedMixedProviderRunnerTest(
            "test_real_ed25519_signed_component_calls_core_contact_and_provider",
        )
        await owner.asyncSetUp()
        self.owner=owner
        self.base=owner.base
        base=self.base
        self.addAsyncCleanup(base.asyncTearDown)
        self.addCleanup(base.doCleanups)
        # Separate exact private CA/leaf key material, never committed.
        self.ca,self.cert,self.key=issue_ca_and_leaf(base.folder)
        # Stop ONLY the Core's fake HTTPS connector, keep the test-only
        # synthetic public DNS answer so the existing SSRF gate still
        # performs all-address validation before real socket creation.
        base.tls_patch.stop()
        self.peer=None
        self.orig_dial=socket.create_connection
        self.orig_context=ssl.create_default_context
        self.dials=[]
        self.patches=[]
        self.installed=False
        self.grants={}

    def start_peer(self,*,cert=None,key=None,**kwargs):
        peer=LocalTlsPeer(
            cert or self.cert,key or self.key,**kwargs,
        )
        self.peer=peer
        self.addCleanup(peer.close)
        return peer

    def redirect_validated_public_pin_to_local_tls(self,peer,*,ca=None):
        def dial(address,timeout=None,*args,**kwargs):
            self.dials.append(address)
            if address!=("8.8.8.8",443):
                raise AssertionError("unapproved outbound numeric IP or port")
            return self.orig_dial(
                ("127.0.0.1",peer.port),timeout,*args,**kwargs,
            )
        def secure_default(*args,**kwargs):
            return self.orig_context(
                *args,cafile=str(ca or self.ca),**kwargs,
            )
        self.patches=[
            mock.patch(
                "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
                side_effect=dial,
            ),
            mock.patch(
                "postmaster.plugin_core_pinned_https_v10.ssl.create_default_context",
                side_effect=secure_default,
            ),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def install_actual_signed_runner(self):
        base=self.base
        installed=base.installer.install_by_host(
            package=base.package,tenant_id="tenant-a",
            installation_id=base.artifact.installation_id,
            actor="alice",user_confirmed=True,connections=4,
        )
        base.installed=installed
        base.adapter._runner=installed.runner.client()
        base.registry.install(
            base.artifact,
            [Contribution("on_service","contacts.service.lookup",1)],
            tenant_id="tenant-a",
        )
        from test_v10_signed_external_wasm_installer import A
        base.session=base.authority.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,
            ttl_seconds=3600,
        )
        self.grants=grant_host_permissions(base)
        self.entry=base.registry.discover(A,"contacts.service.lookup")[0]
        self.installed=True

    async def evaluate(self):
        from test_v10_signed_external_wasm_installer import A
        return await self.base.adapter.evaluate(
            A,self.entry,contact_id="contact_1",
        )

    async def test_real_signed_guest_uses_verified_TLS_SNI_and_core_boolean(self):
        peer=self.start_peer(
            body=b'{"ok":true,"secret":"RAW_SECRET_NEVER_THROUGH_WIT"}',
        )
        self.redirect_validated_public_pin_to_local_tls(peer)
        self.install_actual_signed_runner()
        proposal=await self.evaluate()
        self.assertEqual(
            (proposal.contact_revision,proposal.provider_scalar,
             proposal.proposed_scalar),
            (1,1,133),
        )
        self.assertEqual(peer.sni,["api.linkedin.com"])
        self.assertEqual(self.dials,[("8.8.8.8",443)])
        self.assertEqual(len(peer.requests),1)
        self.assertIn(b"GET /v2/me HTTP/1.1",peer.requests[0])
        self.assertIn(b"Host: api.linkedin.com\r\n",peer.requests[0])
        self.assertNotIn(b"Authorization:",peer.requests[0])
        self.assertNotIn("RAW_SECRET",repr(proposal))
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        self.assertEqual(self.base.services._leases,{})

    async def test_wrong_TLS_hostname_traps_signed_guest_before_HTTP(self):
        _,bad_cert,bad_key=issue_ca_and_leaf(
            self.base.folder,leaf_hostname="evil.example.net",
        )
        peer=self.start_peer(cert=bad_cert,key=bad_key)
        self.redirect_validated_public_pin_to_local_tls(peer)
        self.install_actual_signed_runner()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(peer.requests,[])
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)

    async def test_untrusted_root_CA_traps_signed_guest_before_HTTP(self):
        # A second private root certificate not present in the Core SSL
        # context must not be accepted despite matching SNI and hostname.
        import tempfile
        from pathlib import Path
        other=tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        _,bad_cert,bad_key=issue_ca_and_leaf(Path(other.name))
        peer=self.start_peer(cert=bad_cert,key=bad_key)
        self.redirect_validated_public_pin_to_local_tls(peer)
        self.install_actual_signed_runner()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(peer.requests,[])
        self.assertEqual(self.base.services._leases,{})

    async def test_real_remote_redirect_never_followed_by_signed_guest(self):
        peer=self.start_peer(
            response_status=302,headers={
                "Content-Type":"application/json",
                "Location":"https://127.0.0.1/private",
            },
        )
        self.redirect_validated_public_pin_to_local_tls(peer)
        self.install_actual_signed_runner()
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(len(peer.requests),1)
        self.assertEqual(self.dials,[("8.8.8.8",443)])
        self.assertEqual(self.base.services._leases,{})

    async def test_revocation_while_actual_TLS_response_is_held_blocks_guest_result(self):
        release=threading.Event()
        peer=self.start_peer(
            body=b'{"ok":true,"secret":"PRIVATE_RESPONSE"}',
            release_response=release,
        )
        self.redirect_validated_public_pin_to_local_tls(peer)
        self.install_actual_signed_runner()
        task=asyncio.create_task(self.evaluate())
        try:
            self.assertTrue(await asyncio.to_thread(peer.sent.wait,1.8))
            from test_v10_signed_external_wasm_installer import A
            # The signed guest is blocked waiting for provider HTTP, but
            # the actor has already revoked this exact original WIT grant.
            self.base.scoped.revoke_by_host(
                ScopedInstallation.from_host(
                    "tenant-a",self.base.artifact,1,
                ),
                self.grants["provider"],
                authorized_actor="alice",approver=A,
                user_confirmed=True,
            )
        finally:
            release.set()
        with self.assertRaises(SurfaceDenied):
            await task
        self.assertEqual(len(peer.requests),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)


if __name__=="__main__":
    unittest.main()

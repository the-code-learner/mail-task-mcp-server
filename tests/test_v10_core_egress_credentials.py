"""Host-only Bearer credential binding, expiry and atomic injection tests.

All request paths are synthetic: no real DNS lookup, TCP socket or HTTP
request. The full signed WASM Runner cannot import this Python Core vault.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import time
import unittest
from unittest import mock

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_credentials_v10 import (
    CoreBearerCredentialVault,EgressCredentialDenied,
)
from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination,EgressDenied,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from test_v10_core_pinned_https import (
    CorePinnedHttpsTests, FakeConnection, dns, A, ART,
)

TOKEN_A="A"*36
TOKEN_B="B"*36


class CoreBearerCredentialTests(unittest.TestCase):
    def setUp(self):
        CorePinnedHttpsTests.setUp(self)
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        self.dest=CoreHttpsDestination(
            "linkedin_api","https://api.linkedin.com","/v2/me",
            auth_mode="bearer",
        )
        self.planner.register_by_host(
            self.dest,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.vault=CoreBearerCredentialVault(authority=self.auth)

    def grant(self):
        return CorePinnedHttpsTests.grant(self)

    def lease(self):
        return CorePinnedHttpsTests.lease(self)

    def bind(self,token=TOKEN_A,expiry=None):
        return self.vault.bind_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",bearer_token=token,
            expires_at=int(time.time())+3600 if expiry is None else expiry,
            authorized_actor="alice",user_confirmed=True,
        )

    def rotate(self,expected_revision,token=TOKEN_B):
        return self.vault.rotate_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",expected_revision=expected_revision,
            bearer_token=token,expires_at=int(time.time())+3600,
            authorized_actor="alice",user_confirmed=True,
        )

    def revoke(self,revision):
        self.vault.revoke_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",expected_revision=revision,
            authorized_actor="alice",user_confirmed=True,
        )

    def execute(self,lease=None):
        return self.transport.execute_by_host(
            planner=self.planner,
            lease=self.lease() if lease is None else lease,
            credential_vault=self.vault,
        )

    def test_requires_exact_host_bearer_binding_before_dns(self):
        self.grant()
        with self.assertRaises(EgressCredentialDenied):
            self.execute()
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])
        revision=self.bind()
        self.assertGreater(revision,0)
        answer=self.execute()
        self.assertEqual(answer.status,200)
        self.assertEqual(answer.json_value,{"ok":1})
        self.assertIn(("header","Authorization","Bearer "+TOKEN_A),FakeConnection.events)
        self.assertNotIn(TOKEN_A,repr(answer))
        self.assertNotIn(TOKEN_A,repr(self.vault))
        self.assertEqual(self.vault.bindings_count_by_host(),1)
        audit=self.vault.audit_metadata_by_host()
        self.assertEqual([x.event for x in audit],["bound","used"])
        self.assertNotIn(TOKEN_A,repr(audit))
        self.assertNotIn(TOKEN_A,repr(self.vault._slots))

    def test_no_vault_for_bearer_endpoint_fails_before_network(self):
        self.grant()
        self.bind()
        lease=self.lease()
        with self.assertRaises(EgressCredentialDenied):
            self.transport.execute_by_host(planner=self.planner,lease=lease)
        self.lookup.assert_not_called()
        self.assertEqual(self.planner.pending_count_by_host(),0)

    def test_vault_cannot_inject_secret_into_anonymous_endpoint(self):
        self.grant()
        self.bind()
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        self.planner.register_by_host(
            replace(self.dest,auth_mode="none"),
            tenant_id="tenant-a",authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.execute()
        self.lookup.assert_not_called()

    def test_stale_rotation_fails_and_old_material_is_zeroed(self):
        self.grant()
        first=self.bind()
        key=next(iter(self.vault._slots))
        old=self.vault._slots[key]
        second=self.rotate(first)
        self.assertGreater(second,first)
        self.assertTrue(all(b==0 for b in old.token))
        with self.assertRaises(EgressCredentialDenied):
            self.rotate(first,token="C"*36)
        self.execute()
        self.assertIn(("header","Authorization","Bearer "+TOKEN_B),FakeConnection.events)
        self.assertFalse(any(
            ev[0]=="header" and ev[1]=="Authorization" and ev[2]=="Bearer "+TOKEN_A
            for ev in FakeConnection.events
        ))

    def test_revocation_between_dns_and_tls_never_connects(self):
        self.grant()
        rev=self.bind()
        def DNS_then_revoke(*args,**kwargs):
            self.revoke(rev)
            return [dns()]
        self.lookup.side_effect=DNS_then_revoke
        with self.assertRaises(EgressCredentialDenied):
            self.execute()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.vault.bindings_count_by_host(),0)
        self.assertEqual(self.vault.audit_metadata_by_host()[-1].event,"revoked")

    def test_revocation_after_tls_before_bearer_header_never_sends(self):
        self.grant()
        rev=self.bind()
        FakeConnection.on_connect=lambda:self.revoke(rev)
        with self.assertRaises(EgressCredentialDenied):
            self.execute()
        self.assertIn(("connect","8.8.8.8"),FakeConnection.events)
        self.assertFalse(any(e[0] in ("request","header","send") for e in FakeConnection.events))
        self.assertEqual(FakeConnection.events[-1],("close",))

    def test_rotation_after_dns_prevents_reuse_of_preflight_revision(self):
        self.grant()
        rev=self.bind()
        self.lookup.side_effect=lambda *a,**k: (
            self.rotate(rev),[dns()]
        )[1]
        with self.assertRaises(EgressCredentialDenied):
            self.execute()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.vault.audit_metadata_by_host()[-1].event,"rotated")

    def test_expired_credential_is_wiped_and_refuses_new_connection(self):
        self.grant()
        expiry=int(time.time())+10
        self.bind(expiry=expiry)
        old=next(iter(self.vault._slots.values()))
        with mock.patch(
            "postmaster.plugin_core_egress_credentials_v10.time.time",
            return_value=expiry+1,
        ):
            with self.assertRaises(EgressCredentialDenied):
                self.execute()
        self.assertEqual(self.vault.bindings_count_by_host(),0)
        self.assertTrue(all(b==0 for b in old.token))
        self.lookup.assert_not_called()

    def test_wrong_tenant_or_generation_never_receives_token(self):
        self.grant()
        self.bind()
        for bad in (
            dict(tenant_id="tenant-b",generation=4),
            dict(tenant_id="tenant-a",generation=3),
        ):
            with self.subTest(bad=bad),self.assertRaises(EgressCredentialDenied):
                self.vault.bind_by_host(
                    artifact=ART,destination_id="linkedin_api",
                    bearer_token=TOKEN_B,expires_at=int(time.time())+60,
                    authorized_actor="alice",user_confirmed=True,**bad,
                )
        with self.assertRaises(EgressCredentialDenied):
            self.vault.bind_by_host(
                tenant_id="tenant-a",artifact=VerifiedArtifact(
                    ART.plugin_id,ART.installation_id,"f"*64),
                generation=4,destination_id="linkedin_api",
                bearer_token=TOKEN_B,expires_at=int(time.time())+60,
                authorized_actor="alice",user_confirmed=True,
            )
        self.assertEqual(self.vault.bindings_count_by_host(),1)

    def test_retire_generation_does_not_touch_other_or_unrelated_scope(self):
        self.grant()
        self.bind()
        self.assertEqual(self.vault.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=3,
        ),0)
        self.assertEqual(self.vault.bindings_count_by_host(),1)
        slot=next(iter(self.vault._slots.values()))
        self.assertEqual(self.vault.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
        ),1)
        self.assertTrue(all(b==0 for b in slot.token))
        with self.assertRaises(EgressCredentialDenied):
            self.execute()
        self.lookup.assert_not_called()

    def test_token_header_injection_unapproved_actors_and_bad_expiry_denied(self):
        for token in ("short","A"*25+"\r\nAuthorization:evil",
                      "A"*24+" ","A"*2049,"é"*36):
            with self.subTest(token=token),self.assertRaises(EgressCredentialDenied):
                self.bind(token=token)
        with self.assertRaises(EgressCredentialDenied):
            self.bind(expiry=int(time.time())+365*86400)
        with self.assertRaises(EgressCredentialDenied):
            self.vault.bind_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="linkedin_api",
                bearer_token=TOKEN_A,expires_at=int(time.time())+3600,
                authorized_actor="plugin:attacker",user_confirmed=True,
            )
        with self.assertRaises(EgressCredentialDenied):
            self.vault.bind_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="linkedin_api",
                bearer_token=TOKEN_A,expires_at=int(time.time())+3600,
                authorized_actor="alice",user_confirmed=False,
            )
        self.assertEqual(self.vault.bindings_count_by_host(),0)

    def test_grant_revoke_before_tls_never_sends_bearer(self):
        grant=self.grant()
        self.bind()
        lease=self.lease()
        self.scoped.revoke_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            grant,authorized_actor="alice",approver=A,user_confirmed=True,
        )
        with self.assertRaises(EgressDenied):
            self.execute(lease)
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])


if __name__=="__main__":
    unittest.main()

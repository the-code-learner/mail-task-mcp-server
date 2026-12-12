"""Actual trusted Core HTTPS path with AES-GCM sealed SQLite Bearer provider.

All HTTP peers are synthetic in this suite; true TLS loopback is separately
validated in test_v10_core_real_tls_loopback.py. DB encryption/decryption,
SQLite transactions, tamper detection and exact tenant/generation scope are
REAL operations against an owner-only file.
"""
from __future__ import annotations

from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest

from postmaster.plugin_core_egress_credentials_v10 import (
    EgressCredentialDenied,
)
from postmaster.plugin_core_egress_policy_v10 import (
    CoreHttpsDestination,EgressDenied,
)
from postmaster.plugin_core_sealed_credentials_v10 import (
    CoreAeadSealedCredentialStore,SealedCredentialDenied,
)
from test_v10_core_pinned_https import (
    CorePinnedHttpsTests, FakeConnection, dns, ART,
)

TOKEN="SealedCoreHttpIntegrationTest"+"W"*40
ROTATED="SealedCoreHttpRotatedTest"+"Y"*40


class CoreAeadSealedTransportTests(unittest.TestCase):
    def setUp(self):
        CorePinnedHttpsTests.setUp(self)
        self.planner.retire_by_host(
            tenant_id="tenant-a",destination_id="linkedin_api",
            authorized_actor="alice",user_confirmed=True,
        )
        self.planner.register_by_host(
            CoreHttpsDestination(
                "linkedin_api","https://api.linkedin.com","/v2/me",
                auth_mode="bearer",
            ),
            tenant_id="tenant-a",authorized_actor="alice",user_confirmed=True,
        )
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"secrets.sqlite"
        self.key=secrets.token_bytes(32)
        self.store=CoreAeadSealedCredentialStore(
            db_path=self.path,host_key=self.key,authority=self.auth,
        )

    def approve(self):
        return CorePinnedHttpsTests.grant(self)

    def bind(self,value=TOKEN):
        return self.store.bind_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",bearer_token=value,
            expires_at=int(time.time())+3600,
            authorized_actor="alice",user_confirmed=True,
        )

    def rotate(self,expected_revision=1):
        return self.store.rotate_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",expected_revision=expected_revision,
            bearer_token=ROTATED,expires_at=int(time.time())+3600,
            authorized_actor="alice",user_confirmed=True,
        )

    def revoke(self,expected_revision=1):
        self.store.revoke_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",expected_revision=expected_revision,
            authorized_actor="alice",user_confirmed=True,
        )

    def lease(self):
        return CorePinnedHttpsTests.lease(self)

    def run_effect(self,store=None):
        return self.transport.execute_by_host(
            planner=self.planner,lease=self.lease(),
            credential_vault=store or self.store,
        )

    def test_sealed_SQLite_decrypts_only_at_real_host_http_header_send(self):
        self.approve()
        self.bind()
        result=self.run_effect()
        self.assertEqual(result.status,200)
        self.assertEqual(result.json_value,{"ok":1})
        self.assertIn(("header","Authorization","Bearer "+TOKEN),FakeConnection.events)
        self.assertNotIn(TOKEN,self.path.read_bytes().decode("latin1"))
        self.assertNotIn(TOKEN,repr(result))
        self.assertEqual(self.store.metadata_by_host()[0].revision,1)
        with sqlite3.connect(self.path) as db:
            events=db.execute(
                "SELECT event FROM v10_core_sealed_audit ORDER BY id"
            ).fetchall()
        self.assertEqual(events,[("bound",),("used",)])

    def test_host_key_survives_restart_without_plaintext_cache(self):
        self.approve()
        self.bind()
        restart=CoreAeadSealedCredentialStore(
            db_path=self.path,host_key=self.key,authority=self.auth,
        )
        result=self.run_effect(store=restart)
        self.assertEqual(result.status,200)
        self.assertIn(("header","Authorization","Bearer "+TOKEN),FakeConnection.events)
        self.assertNotIn(TOKEN,repr(restart))

    def test_db_revocation_during_dns_denies_before_any_tcp(self):
        self.approve()
        self.bind()
        def dns_revokes(*args,**kwargs):
            self.revoke()
            return [dns()]
        self.lookup.side_effect=dns_revokes
        with self.assertRaises(SealedCredentialDenied):
            self.run_effect()
        self.assertEqual(FakeConnection.events,[])
        self.assertEqual(self.store.metadata_by_host(),())

    def test_db_revocation_after_tls_before_HTTP_header_denies(self):
        self.approve()
        self.bind()
        FakeConnection.on_connect=lambda:self.revoke()
        with self.assertRaises(SealedCredentialDenied):
            self.run_effect()
        self.assertIn(("connect","8.8.8.8"),FakeConnection.events)
        self.assertFalse(any(ev[0]=="header" for ev in FakeConnection.events))
        self.assertFalse(any(ev[0]=="send" for ev in FakeConnection.events))
        self.assertEqual(FakeConnection.events[-1],("close",))

    def test_CAS_rotation_during_dns_prevents_replay_of_old_key(self):
        self.approve()
        self.bind()
        def dns_rotates(*args,**kwargs):
            self.rotate()
            return [dns()]
        self.lookup.side_effect=dns_rotates
        with self.assertRaises(SealedCredentialDenied):
            self.run_effect()
        self.assertEqual(FakeConnection.events,[])
        self.lookup.side_effect=None
        self.run_effect()
        self.assertIn(("header","Authorization","Bearer "+ROTATED),FakeConnection.events)

    def test_aead_tag_failure_before_dns_is_terminal_and_consumes_lease(self):
        self.approve()
        self.bind()
        with sqlite3.connect(self.path) as db:
            row=db.execute(
                "SELECT ciphertext FROM v10_core_sealed_bearer"
            ).fetchone()
            raw=row[0]
            bad=bytes([raw[0]^0xff])+raw[1:]
            db.execute(
                "UPDATE v10_core_sealed_bearer SET ciphertext=?",(bad,),
            )
        with self.assertRaises(SealedCredentialDenied):
            self.run_effect()
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])

    def test_original_cross_tenant_permission_cannot_be_bypassed_by_seal(self):
        self.bind()
        with self.assertRaises(EgressDenied):
            self.run_effect()
        self.lookup.assert_not_called()
        self.assertEqual(FakeConnection.events,[])


if __name__=="__main__":
    unittest.main()

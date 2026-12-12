"""Real AEAD sealing and restart tests: encrypted SQLite, zero test provider keys.

Tests run only as unprivileged POSIX Core. The 256-bit test host key is
generated in memory and never written in the repository or to database.
"""
from __future__ import annotations

import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_policy_v10 import CoreHttpsDestination,_Pending
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_core_sealed_credentials_v10 import (
    CoreAeadSealedCredentialStore, SealedCredentialDenied,
)
from postmaster.plugin_permissions_v10 import PermissionBroker
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact

READY=(os.name=="posix" and hasattr(os,"getuid") and os.getuid()!=0)
ART=VerifiedArtifact("com.postmaster.egress","inst_egressdemo1","b"*64)
OTHER=VerifiedArtifact("com.postmaster.egress","inst_otherdemo1","c"*64)
SECRET="TestSealedCredentialOnly"+"A"*38
ROTATED="RotatedTestCredentialOnly"+"B"*38


@unittest.skipUnless(READY,"only nonroot POSIX Core may own sealed credentials")
class CoreAeadSealedCredentialTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.db=self.root/"secrets.sqlite"
        self.key=secrets.token_bytes(32)
        broker=PermissionBroker(self.root/"permissions.sqlite")
        self.auth=CoreAuthorityLedger(broker)
        self.auth.activate_installation_by_host(
            ART,tenant_id="tenant-a",generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        self.sealed=CoreAeadSealedCredentialStore(
            db_path=self.db,host_key=self.key,authority=self.auth,
        )

    def bind(self,token=SECRET,destination="linkedin_api",expiry=None):
        return self.sealed.bind_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id=destination,bearer_token=token,
            expires_at=int(time.time())+3600 if expiry is None else expiry,
            authorized_actor="alice",user_confirmed=True,
        )

    def restore(self,store=None,*,destination="linkedin_api",artifact=ART,
                tenant="tenant-a",generation=4):
        # A synthetic host-only _Pending verifies AEAD scope independently
        # of the HTTP planner. Actual trusted planner + HTTPS integration is
        # checked separately in test_v10_core_sealed_transport.py.
        pending=_Pending(
            caller=TrustedCaller("alice",tenant),artifact=artifact,
            generation=generation,
            endpoint=CoreHttpsDestination(
                destination,"https://api.linkedin.com","/v2/me",auth_mode="bearer",
            ),ticket=None,decision=None,body_json=b"",
        )
        target=store or self.sealed
        revision=target._preflight_by_host(pending)
        headers=[]
        target._send_with_current_by_host(pending,revision,headers.append)
        return revision,headers[0]

    def test_persists_encrypted_and_reopens_sealed_scope_after_restart(self):
        self.assertEqual(self.bind(),1)
        self.assertEqual(self.db.stat().st_mode & 0o777,0o600)
        # Neither the original value nor its Base64-ish contents may appear
        # on disk; the only Bearer material stored is random-nonce AES-GCM.
        disk=self.db.read_bytes()
        self.assertNotIn(SECRET.encode("ascii"),disk)
        self.assertNotIn(b"Bearer ",disk)
        with sqlite3.connect(self.db) as db:
            row=db.execute("""
                SELECT nonce,ciphertext,revision,expires_at
                FROM v10_core_sealed_bearer
            """).fetchone()
        self.assertEqual(len(row[0]),12)
        self.assertEqual(len(row[1]),len(SECRET)+16)
        self.assertEqual(row[2],1)
        reopened=CoreAeadSealedCredentialStore(
            db_path=self.db,host_key=self.key,authority=self.auth,
        )
        count,header=self.restore(reopened)
        self.assertEqual(count,1)
        self.assertEqual(header,"Bearer "+SECRET)
        self.assertNotIn(SECRET,repr(reopened.metadata_by_host()))
        self.assertNotIn(SECRET,self.db.read_bytes().decode("latin1"))
        with sqlite3.connect(self.db) as db:
            audit=db.execute(
                "SELECT event FROM v10_core_sealed_audit ORDER BY id"
            ).fetchall()
        self.assertEqual(audit,[("bound",),("used",)])

    def test_wrong_host_key_refuses_decrypt_no_plaintext_return(self):
        self.bind()
        # The authenticated key guard rejects wrong host keys immediately,
        # before any credential can be decrypted or even queried.
        with self.assertRaises(SealedCredentialDenied):
            CoreAeadSealedCredentialStore(
                db_path=self.db,host_key=secrets.token_bytes(32),
                authority=self.auth,
            )
        self.assertNotIn(SECRET,repr(self.sealed.metadata_by_host()))

    def test_tampering_ciphertext_or_nonce_or_expiry_fails_aead_tag(self):
        for column in ("ciphertext","nonce","expires_at","revision"):
            with self.subTest(column=column):
                if not self.sealed.metadata_by_host():
                    self.bind()
                with sqlite3.connect(self.db) as db:
                    old=db.execute(
                        f"SELECT {column} FROM v10_core_sealed_bearer"
                    ).fetchone()[0]
                    if column in ("ciphertext","nonce"):
                        mutated=bytes([old[0]^0xff])+old[1:]
                    else:
                        mutated=old+1
                    db.execute(
                        f"UPDATE v10_core_sealed_bearer SET {column}=?",
                        (mutated,),
                    )
                with self.assertRaises(SealedCredentialDenied):
                    self.restore()
                with sqlite3.connect(self.db) as db:
                    db.execute(
                        f"UPDATE v10_core_sealed_bearer SET {column}=?",
                        (old,),
                    )

    def test_moving_a_ciphertext_to_another_destination_fails_aad(self):
        self.bind()
        with sqlite3.connect(self.db) as db:
            db.execute("""
                UPDATE v10_core_sealed_bearer
                SET destination_id='whatsapp_api'
                WHERE destination_id='linkedin_api'
            """)
        with self.assertRaises(SealedCredentialDenied):
            self.restore(destination="whatsapp_api")
        with self.assertRaises(SealedCredentialDenied):
            self.restore(destination="linkedin_api")

    def test_exact_generation_tenant_installation_and_artifact_fences(self):
        self.bind()
        for context in (
            dict(tenant="tenant-b",generation=4,artifact=ART),
            dict(tenant="tenant-a",generation=3,artifact=ART),
            dict(tenant="tenant-a",generation=4,artifact=OTHER),
        ):
            with self.subTest(context=context),self.assertRaises(SealedCredentialDenied):
                self.restore(**context)
        self.assertEqual(len(self.sealed.metadata_by_host()),1)

    def test_compare_and_swap_rotation_across_two_core_objects(self):
        self.bind()
        other=CoreAeadSealedCredentialStore(
            db_path=self.db,host_key=self.key,authority=self.auth,
        )
        rev=other.rotate_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",expected_revision=1,
            bearer_token=ROTATED,expires_at=int(time.time())+3600,
            authorized_actor="alice",user_confirmed=True,
        )
        self.assertEqual(rev,2)
        with self.assertRaises(SealedCredentialDenied):
            self.sealed.rotate_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="linkedin_api",expected_revision=1,
                bearer_token=SECRET,expires_at=int(time.time())+3600,
                authorized_actor="alice",user_confirmed=True,
            )
        _,header=self.restore()
        self.assertEqual(header,"Bearer "+ROTATED)
        self.assertNotIn(ROTATED,self.db.read_bytes().decode("latin1"))

    def test_revoke_or_retire_generation_does_not_restore_token(self):
        self.bind()
        with self.assertRaises(SealedCredentialDenied):
            self.sealed.revoke_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="linkedin_api",expected_revision=2,
                authorized_actor="alice",user_confirmed=True,
            )
        self.sealed.revoke_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",expected_revision=1,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SealedCredentialDenied):
            self.restore()
        self.bind(destination="whatsapp_api")
        self.bind(destination="linkedin_api")
        self.assertEqual(self.sealed.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=3,
            authorized_actor="alice",user_confirmed=True,
        ),0)
        self.assertEqual(len(self.sealed.metadata_by_host()),2)
        self.assertEqual(self.sealed.retire_generation_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            authorized_actor="alice",user_confirmed=True,
        ),2)
        self.assertEqual(self.sealed.metadata_by_host(),())

    def test_disabled_signed_generation_refuses_decrypt_and_binding(self):
        self.bind()
        self.auth.disable_installation_by_host(
            ART,tenant_id="tenant-a",authorized_actor="alice",
            user_confirmed=True,expected_generation=4,
        )
        with self.assertRaises(SealedCredentialDenied):
            self.restore()
        with self.assertRaises(SealedCredentialDenied):
            self.bind(destination="new_api")

    def test_foreign_or_public_files_never_accepted(self):
        self.bind()
        # Opening a hardlinked credential DB is refused even when owner-only:
        linked=self.root/"linked.sqlite"
        os.link(self.db,linked)
        try:
            with self.assertRaises(SealedCredentialDenied):
                CoreAeadSealedCredentialStore(
                    db_path=self.db,host_key=self.key,authority=self.auth,
                )
        finally:
            linked.unlink()
        self.db.chmod(0o644)
        with self.assertRaises(SealedCredentialDenied):
            CoreAeadSealedCredentialStore(
                db_path=self.db,host_key=self.key,authority=self.auth,
            )
        self.db.chmod(0o600)
        link=self.root/"link.sqlite"
        link.symlink_to(self.db)
        with self.assertRaises(SealedCredentialDenied):
            CoreAeadSealedCredentialStore(
                db_path=link,host_key=self.key,authority=self.auth,
            )
        self.root.chmod(0o755)
        with self.assertRaises(SealedCredentialDenied):
            CoreAeadSealedCredentialStore(
                db_path=self.db,host_key=self.key,authority=self.auth,
            )
        self.root.chmod(0o700)

    def test_no_key_in_db_and_bad_key_or_rootless_host_rejected(self):
        with self.assertRaises(SealedCredentialDenied):
            CoreAeadSealedCredentialStore(
                db_path=self.root/"bad.sqlite",
                host_key=b"x"*16,authority=self.auth,
            )
        with self.assertRaises(SealedCredentialDenied):
            CoreAeadSealedCredentialStore(
                db_path=Path("relative.sqlite"),
                host_key=self.key,authority=self.auth,
            )
        with self.assertRaises(SealedCredentialDenied):
            self.sealed.bind_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="new_api",bearer_token=SECRET,
                expires_at=int(time.time())+3600,
                authorized_actor="plugin:attacker",user_confirmed=True,
            )
        self.assertNotIn(self.key,self.db.read_bytes())


if __name__=="__main__":
    unittest.main()

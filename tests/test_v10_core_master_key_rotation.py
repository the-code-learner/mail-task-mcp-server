"""Host-key epoch checks and atomic AES256-GCM multi-credential rewrap.

All keys are random ephemeral test material and are not written to the
repository, SQLite database, process environment, or logs. Tests use the
same real SQLite and AES-GCM code as the trusted Core.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_policy_v10 import CoreHttpsDestination,_Pending
from postmaster.plugin_core_sealed_credentials_v10 import (
    CoreAeadSealedCredentialStore,SealedCredentialDenied,
)
from postmaster.plugin_permissions_v10 import PermissionBroker
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

READY=(os.name=="posix" and hasattr(os,"getuid") and os.getuid()!=0)
A=TrustedCaller("alice","tenant-a")
ART=VerifiedArtifact("com.postmaster.egress","inst_egressdemo1","b"*64)
OTHER=VerifiedArtifact("com.postmaster.egress.secondary","inst_otherdemo1","c"*64)
TOKEN_A="CoreMasterRotationA"+"A"*48
TOKEN_B="CoreMasterRotationB"+"B"*48


@unittest.skipUnless(READY,"only unprivileged POSIX Core may own encrypted credentials")
class CoreMasterKeyRotationTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder=Path(temp.name)
        self.db=self.folder/"sealed.sqlite"
        self.key1=secrets.token_bytes(32)
        self.key2=secrets.token_bytes(32)
        self.key3=secrets.token_bytes(32)
        self.broker=PermissionBroker(self.folder/"permissions.sqlite")
        self.authority=CoreAuthorityLedger(self.broker)
        for artifact in (ART,OTHER):
            self.authority.activate_installation_by_host(
                artifact,tenant_id="tenant-a",generation=4,
                authorized_actor="alice",user_confirmed=True,
            )
        self.store=self.open_key(self.key1)

    def open_key(self,key):
        return CoreAeadSealedCredentialStore(
            db_path=self.db,host_key=key,authority=self.authority,
        )

    def bind(self,destination,token,artifact=ART):
        self.store.bind_by_host(
            tenant_id="tenant-a",artifact=artifact,generation=4,
            destination_id=destination,bearer_token=token,
            expires_at=int(time.time())+3600,
            authorized_actor="alice",user_confirmed=True,
        )

    def pending(self,destination,artifact=ART):
        return _Pending(
            caller=A,artifact=artifact,generation=4,
            endpoint=CoreHttpsDestination(
                destination,"https://api.linkedin.com","/v2/me",
                auth_mode="bearer",
            ),
            ticket=None,decision=None,body_json=b"",
        )

    def read_exact_through_host_send(self,store,destination,artifact=ART):
        pending=self.pending(destination,artifact)
        revision=store._preflight_by_host(pending)
        values=[]
        store._send_with_current_by_host(pending,revision,values.append)
        self.assertEqual(len(values),1)
        return values[0]

    def _rotate(self,new_key=None,epoch=1):
        return self.store.rotate_master_key_by_host(
            new_host_key=new_key or self.key2,
            expected_epoch=epoch,authorized_actor="alice",
            user_confirmed=True,
        )

    def test_empty_new_db_is_guarded_immediately_no_wrong_key_startup(self):
        self.assertEqual(self.store.key_epoch_by_host(),1)
        with sqlite3.connect(self.db) as db:
            count=db.execute(
                "SELECT COUNT(*) FROM v10_core_sealed_key_guard"
            ).fetchone()[0]
            key_data=db.execute(
                "SELECT ciphertext FROM v10_core_sealed_key_guard"
            ).fetchone()[0]
        self.assertEqual(count,1)
        self.assertNotIn(self.key1,self.db.read_bytes())
        self.assertNotIn(self.key2,self.db.read_bytes())
        self.assertEqual(len(key_data),len(b"PMCORE-V10-AEAD-KEY-GUARD-V1")+16)
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key2)
        self.assertEqual(self.store.key_epoch_by_host(),1)

    def test_atomic_rotation_of_two_exact_scopes_preserves_metadata_and_tokens(self):
        self.bind("linkedin_api",TOKEN_A)
        self.bind("whatsapp_api",TOKEN_B,artifact=OTHER)
        old=self.open_key(self.key1)
        with sqlite3.connect(self.db) as db:
            before=db.execute("""
                SELECT tenant_id,plugin_id,installation_id,
                       artifact_sha256,generation,destination_id,revision,
                       expires_at,ciphertext
                FROM v10_core_sealed_bearer ORDER BY destination_id
            """).fetchall()
        self.assertEqual(self._rotate(),(2,2))
        self.assertEqual(self.store.key_epoch_by_host(),2)
        with self.assertRaises(SealedCredentialDenied):
            old.key_epoch_by_host()
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key1)
        renewed=self.open_key(self.key2)
        self.assertEqual(renewed.key_epoch_by_host(),2)
        self.assertEqual(
            self.read_exact_through_host_send(renewed,"linkedin_api"),
            "Bearer "+TOKEN_A,
        )
        self.assertEqual(
            self.read_exact_through_host_send(renewed,"whatsapp_api",OTHER),
            "Bearer "+TOKEN_B,
        )
        with sqlite3.connect(self.db) as db:
            after=db.execute("""
                SELECT tenant_id,plugin_id,installation_id,
                       artifact_sha256,generation,destination_id,revision,
                       expires_at,ciphertext
                FROM v10_core_sealed_bearer ORDER BY destination_id
            """).fetchall()
            audit=db.execute("""
                SELECT epoch,rewrapped_count,actor
                FROM v10_core_sealed_key_rotation_audit
            """).fetchall()
        self.assertEqual([x[:-1] for x in before],[x[:-1] for x in after])
        self.assertNotEqual([x[-1] for x in before],[x[-1] for x in after])
        self.assertEqual(audit,[(2,2,"alice")])
        self.assertNotIn(TOKEN_A,self.db.read_bytes().decode("latin1"))
        self.assertNotIn(TOKEN_B,self.db.read_bytes().decode("latin1"))
        self.assertEqual(len(renewed.metadata_by_host()),2)

    def test_wrong_epoch_wrong_key_same_key_and_guest_actor_fail_closed(self):
        self.bind("linkedin_api",TOKEN_A)
        for args in (
            dict(new_host_key=self.key1,expected_epoch=1,
                 authorized_actor="alice",user_confirmed=True),
            dict(new_host_key=self.key2,expected_epoch=2,
                 authorized_actor="alice",user_confirmed=True),
            dict(new_host_key=self.key2,expected_epoch=1,
                 authorized_actor="plugin:attacker",user_confirmed=True),
            dict(new_host_key=self.key2,expected_epoch=1,
                 authorized_actor="alice",user_confirmed=False),
            dict(new_host_key=b"x"*16,expected_epoch=1,
                 authorized_actor="alice",user_confirmed=True),
        ):
            with self.subTest(args={k:v for k,v in args.items() if k!="new_host_key"}):
                with self.assertRaises(SealedCredentialDenied):
                    self.store.rotate_master_key_by_host(**args)
        self.assertEqual(self.store.key_epoch_by_host(),1)
        self.assertEqual(
            self.read_exact_through_host_send(self.store,"linkedin_api"),
            "Bearer "+TOKEN_A,
        )

    def test_injected_failure_in_second_rewrap_rolls_back_every_row_and_guard(self):
        self.bind("linkedin_api",TOKEN_A)
        self.bind("whatsapp_api",TOKEN_B)
        before=self.db.read_bytes()
        original=self.store._rewrap_one
        seen=[]
        def one(**kwargs):
            seen.append(kwargs["metadata"].destination_id)
            if len(seen)==2:
                raise ValueError("synthetic-key-rotation-transaction-fault")
            return original(**kwargs)
        with mock.patch.object(self.store,"_rewrap_one",side_effect=one):
            with self.assertRaises(SealedCredentialDenied):
                self._rotate()
        self.assertEqual(len(seen),2)
        self.assertEqual(self.store.key_epoch_by_host(),1)
        self.assertEqual(
            self.read_exact_through_host_send(self.store,"linkedin_api"),
            "Bearer "+TOKEN_A,
        )
        self.assertEqual(
            self.read_exact_through_host_send(self.store,"whatsapp_api"),
            "Bearer "+TOKEN_B,
        )
        with sqlite3.connect(self.db) as db:
            audits=db.execute(
                "SELECT COUNT(*) FROM v10_core_sealed_key_rotation_audit"
            ).fetchone()[0]
        self.assertEqual(audits,0)
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key2)

    def test_corrupted_epoch_guard_must_fail_before_any_new_secret_operations(self):
        self.bind("linkedin_api",TOKEN_A)
        with sqlite3.connect(self.db) as db:
            db.execute("""
                UPDATE v10_core_sealed_key_guard SET key_epoch=key_epoch+1
            """)
        with self.assertRaises(SealedCredentialDenied):
            self.store.key_epoch_by_host()
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key1)
        with self.assertRaises(SealedCredentialDenied):
            self.bind("whatsapp_api",TOKEN_B)

    def test_old_core_object_cannot_revoke_or_bind_after_another_core_rotates(self):
        self.bind("linkedin_api",TOKEN_A)
        old=self.open_key(self.key1)
        updated=self.open_key(self.key1)
        self.assertEqual(updated.rotate_master_key_by_host(
            new_host_key=self.key2,expected_epoch=1,
            authorized_actor="alice",user_confirmed=True,
        ),(2,1))
        with self.assertRaises(SealedCredentialDenied):
            old.revoke_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="linkedin_api",expected_revision=1,
                authorized_actor="alice",user_confirmed=True,
            )
        with self.assertRaises(SealedCredentialDenied):
            old.bind_by_host(
                tenant_id="tenant-a",artifact=ART,generation=4,
                destination_id="whatsapp_api",bearer_token=TOKEN_B,
                expires_at=int(time.time())+3600,
                authorized_actor="alice",user_confirmed=True,
            )
        new=self.open_key(self.key2)
        self.assertEqual(
            self.read_exact_through_host_send(new,"linkedin_api"),
            "Bearer "+TOKEN_A,
        )

    def test_concurrent_rotators_only_one_may_commit(self):
        self.bind("linkedin_api",TOKEN_A)
        one=self.open_key(self.key1)
        two=self.open_key(self.key1)
        barrier=threading.Barrier(2)
        def rotate(store,key):
            barrier.wait(timeout=5)
            try:
                return store.rotate_master_key_by_host(
                    new_host_key=key,expected_epoch=1,
                    authorized_actor="alice",user_confirmed=True,
                )
            except SealedCredentialDenied:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(
                lambda pair:rotate(*pair),
                [(one,self.key2),(two,self.key3)],
            ))
        self.assertEqual(sum(v is not None for v in outcomes),1)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("""
                SELECT COUNT(*) FROM v10_core_sealed_key_rotation_audit
            """).fetchone()[0],1)
        successful_key=self.key2 if outcomes[0] is not None else self.key3
        self.assertEqual(
            self.read_exact_through_host_send(
                self.open_key(successful_key),"linkedin_api",
            ),"Bearer "+TOKEN_A,
        )

    def test_empty_rotation_and_repeat_epochs_preserve_empty_key_guard(self):
        self.assertEqual(self._rotate(),(2,0))
        self.assertEqual(self.store.key_epoch_by_host(),2)
        self.assertEqual(self._rotate(new_key=self.key3,epoch=2),(3,0))
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key1)
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key2)
        self.assertEqual(self.open_key(self.key3).key_epoch_by_host(),3)

    def test_legacy_unguarded_db_with_data_does_not_silently_adopt_wrong_key(self):
        self.bind("linkedin_api",TOKEN_A)
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM v10_core_sealed_key_guard")
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key1)
        with self.assertRaises(SealedCredentialDenied):
            self.open_key(self.key2)
        with self.assertRaises(SealedCredentialDenied):
            self.store.metadata_by_host()


if __name__=="__main__":
    unittest.main()

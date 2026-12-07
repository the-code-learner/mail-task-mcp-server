"""Independent pinned signed provider source HEAD, real original-v9 source.

A full valid rollback of BOTH encrypted source chain and its recipient
proofs passes internal HMAC integrity: this witness, retained OUTSIDE
the Core source/backup and independently SHA-256 pinned by the owner,
must be able to detect it in the Core and in offline backup recovery.

No SMTP, provider API requests, WIT plugin or network.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
import test_v10_native_signed_provider_feed as signed_fx
from postmaster.v10_core_signed_provider_witness import (
    _host_verify,NativeV10SignedProviderHeadDenied,
)
from postmaster.v10_core_signed_provider_ledger import NativeV10SignedProviderLedgerDenied
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,verify_private_snapshot,
    restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "owner-private independent original-v9 checkpoint requires nonroot")
class NativeV10ExternalHeadCheckpointTests(unittest.TestCase):
    def setUp(self):
        fixture=signed_fx.NativeV10PinnedSignedProviderFeedTests(
            "test_signed_batch_is_atomic_with_three_denials_and_stales_review"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.old=fixture
        self.path1=fixture.old.source/"signed-provider-head-0001.json"
        self.path2=fixture.old.source/"signed-provider-head-0002.json"

    def first(self):
        first=self.old.cli()
        self.assertEqual(first.returncode,0,msg=first.stderr)
        receipt=self.old.checkpoint_cli(path=self.path1)
        self.assertEqual(receipt.returncode,0,msg=receipt.stderr)
        self.old.assert_no_secrets(receipt.stdout+receipt.stderr)
        payload=json.loads(receipt.stdout)
        self.assertEqual(payload["signed_feed_heads"],1)
        self.assertTrue(payload["independent_pin_must_be_retained_outside_core_and_backup"])
        self.assertFalse(payload["smtp_send_possible"])
        self.assertFalse(payload["live_cutover_authorized"])
        sha=payload["external_head_sha256"]
        self.assertEqual(hashlib.sha256(self.path1.read_bytes()).hexdigest(),sha)
        self.assertEqual(self.path1.stat().st_mode&0o077,0)
        return sha

    def flags(self,path,sha):
        return (
            "--provider-head-checkpoint-file",str(path),
            "--pinned-provider-head-sha256",sha,
        )

    def second(self,sha):
        self.old.payload.update({
            "sequence":2,
            "previous_source_sha256":self.old.source_sha,
            "cursor_before":"cursor-000001",
            "cursor_after":"cursor-000002",
            "events":[{
                "event_id":"independent-provider-witness-0004",
                "recipient":"more@safe.example",
                "kind":"spam_complaint",
                "event_at":"2026-12-08T10:00:00Z",
            }],
        })
        self.old.write()
        result=self.old.cli(
            expected_sequence=1,local_generation=1,
            extra=self.flags(self.path1,sha),
        )
        self.assertEqual(result.returncode,0,msg=result.stderr)
        self.assertTrue(json.loads(result.stdout)["new_source_added"])
        return result

    def head2(self):
        result=self.old.checkpoint_cli(path=self.path2)
        self.assertEqual(result.returncode,0,msg=result.stderr)
        self.old.assert_no_secrets(result.stdout+result.stderr)
        return json.loads(result.stdout)["external_head_sha256"]

    def test_owner_pinned_checkpoint_verifies_and_never_grants_delivery(self):
        sha=self.first()
        checked=self.old.checkpoint_cli(
            mode="verify",path=self.path1,sha=sha,
        )
        self.assertEqual(checked.returncode,0,msg=checked.stderr)
        payload=json.loads(checked.stdout)
        self.assertTrue(payload["external_sha_pin_verified"])
        self.assertTrue(payload["checkpoint_equals_current_head"])
        self.assertEqual(payload["signed_heads_in_checkpoint"],1)
        self.assertFalse(payload["external_provider_optouts_reconciled"])
        self.assertFalse(payload["smtp_send_possible"])
        self.old.assert_no_secrets(checked.stdout+checked.stderr)
        # One-time filename: no overwrite or replacement of earlier
        # independently pinned history.
        rejected=self.old.checkpoint_cli(path=self.path1)
        self.assertEqual(rejected.returncode,2)
        self.assertEqual(hashlib.sha256(self.path1.read_bytes()).hexdigest(),sha)
        self.assertTrue(verify_backup(self.old.old.f.original.backup)["ok"])
        self.assertFalse(self.old.old.core().status()["mail_send_enabled"])

    def test_second_import_requires_exact_prior_pinned_head(self):
        sha=self.first()
        self.old.payload.update({
            "sequence":2,
            "previous_source_sha256":self.old.source_sha,
            "cursor_before":"cursor-000001",
            "cursor_after":"cursor-000002",
            "events":[{
                "event_id":"independent-provider-witness-0004",
                "recipient":"more@safe.example",
                "kind":"spam_complaint",
                "event_at":"2026-12-08T10:00:00Z",
            }],
        })
        self.old.write()
        denied=self.old.cli(expected_sequence=1,local_generation=1)
        self.assertEqual(denied.returncode,2)
        self.old.assert_no_secrets(denied.stdout+denied.stderr)
        with sqlite3.connect(self.old.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0],1)
            self.assertEqual(db.execute(
                "SELECT generation FROM v10_core_local_optouts"
            ).fetchone()[0],1)
        wrong=self.old.cli(
            expected_sequence=1,local_generation=1,
            extra=self.flags(self.path1,"0"*64),
        )
        self.assertEqual(wrong.returncode,2)
        success=self.old.cli(
            expected_sequence=1,local_generation=1,
            extra=self.flags(self.path1,sha),
        )
        self.assertEqual(success.returncode,0,msg=success.stderr)
        self.assertEqual(json.loads(success.stdout)["signed_feed_sequence"],2)
        result=self.old.checkpoint_cli(
            mode="verify",path=self.path1,sha=sha,
        )
        self.assertEqual(result.returncode,0,msg=result.stderr)
        self.assertTrue(json.loads(result.stdout)["checkpoint_lags_current_head"])
        # Before the next import, the operator must export a new witness.
        newer=self.head2()
        verified=self.old.checkpoint_cli(
            mode="verify",path=self.path2,sha=newer,
        )
        self.assertEqual(verified.returncode,0,msg=verified.stderr)
        self.assertTrue(json.loads(verified.stdout)["checkpoint_equals_current_head"])
        self.assertFalse(self.old.old.core().status()["mail_send_enabled"])

    def test_older_valid_backup_accepted_by_old_pin_but_denied_by_newer_pin(self):
        first_pin=self.first()
        old_snapshot=self.old.old.f.original.root/"older-valid-native-snapshot"
        old_restored=self.old.old.f.original.root/"older-native-restore"
        old_manifest=create_private_snapshot(
            source_core=self.old.old.private,destination=old_snapshot,
            stopped_confirmed=True,provider_head_file=self.path1,
            provider_head_sha256=first_pin,
        )["manifest_sha256"]
        self.assertTrue(verify_private_snapshot(
            old_snapshot,pinned_manifest_sha256=old_manifest,
            provider_head_file=self.path1,provider_head_sha256=first_pin,
        )["external_signed_provider_head_verified"])
        self.second(first_pin)
        second_pin=self.head2()
        # The old image has authentic Fernet, valid signature,
        # valid internal HMAC and full consistency of all its signed
        # source and opt-out proof records. Only the EXTERNAL newer
        # head can tell that 1 signed batch was silently rolled back.
        old_internal=verify_private_snapshot(
            old_snapshot,pinned_manifest_sha256=old_manifest,
        )
        self.assertTrue(old_internal["ok"])
        with self.assertRaises(NativeV10PrivateBackupDenied):
            verify_private_snapshot(
                old_snapshot,pinned_manifest_sha256=old_manifest,
                provider_head_file=self.path2,
                provider_head_sha256=second_pin,
            )
        with self.assertRaises(NativeV10PrivateBackupDenied):
            restore_private_core_copy(
                snapshot=old_snapshot,pinned_manifest_sha256=old_manifest,
                destination=old_restored,provider_head_file=self.path2,
                provider_head_sha256=second_pin,
            )
        self.assertFalse(old_restored.exists())
        # Newer image can still authenticate *both* independent
        # checkpoints, but a stale checkpoint cannot authorize a
        # THIRD writer/import until exported again.
        new_snapshot=self.old.old.f.original.root/"current-private-native-snapshot"
        new_restored=self.old.old.f.original.root/"current-private-native-restored"
        new_manifest=create_private_snapshot(
            source_core=self.old.old.private,destination=new_snapshot,
            stopped_confirmed=True,
            provider_head_file=self.path2,provider_head_sha256=second_pin,
        )["manifest_sha256"]
        result=restore_private_core_copy(
            snapshot=new_snapshot,pinned_manifest_sha256=new_manifest,
            destination=new_restored,
            provider_head_file=self.path2,provider_head_sha256=second_pin,
        )
        self.assertTrue(result["external_signed_provider_head_verified"])
        restored=self.old.old.core(private=new_restored)
        self.assertFalse(restored.status()["mail_send_enabled"])
        self.assertTrue(_host_verify(
            restored.signed_provider_ledger,file=self.path2,
            pinned_sha256=second_pin,expected_uid=os.geteuid(),
        )["checkpoint_equals_current_head"])
        self.assertTrue(verify_backup(self.old.old.f.original.backup)["ok"])

    def test_complete_replacement_by_old_valid_database_denied_by_external_head(self):
        first_pin=self.first()
        old_snapshot=self.old.old.f.original.root/"old-core-before-signed-step2"
        old_manifest=create_private_snapshot(
            source_core=self.old.old.private,destination=old_snapshot,
            stopped_confirmed=True,provider_head_file=self.path1,
            provider_head_sha256=first_pin,
        )["manifest_sha256"]
        self.second(first_pin)
        second_pin=self.head2()
        reverted=self.old.old.f.original.root/"old-complete-core-recovered"
        self.assertTrue(restore_private_core_copy(
            snapshot=old_snapshot,pinned_manifest_sha256=old_manifest,
            destination=reverted,
        )["ok"])
        # INTERNAL validation passes and old actor/account signatures
        # all authenticate. The newer independently pinned witness,
        # passed explicitly, forbids use of this rolled-back state.
        rolled=self.old.old.core(private=reverted)
        self.assertEqual(
            rolled.signed_provider_ledger._verify_all_in_tx(
                rolled.broker._connect(),
            )["source_count"],1,
        )
        with self.assertRaises(NativeV10SignedProviderHeadDenied):
            _host_verify(
                rolled.signed_provider_ledger,file=self.path2,
                pinned_sha256=second_pin,expected_uid=os.geteuid(),
            )
        # Old fork with an already used sequence/cursor cannot append
        # against externally pinned current history.
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=reverted,
                destination=self.old.old.f.original.root/"forbidden-old-core-snapshot",
                stopped_confirmed=True,
                provider_head_file=self.path2,provider_head_sha256=second_pin,
            )

    def test_tampering_with_witness_or_relaxing_private_path_denied(self):
        sha=self.first()
        content=self.path1.read_bytes()
        doc=json.loads(content.decode("utf-8"))
        doc["heads"][0]["sequence"]=2
        tampered=self.old.old.source/"fake-head.json"
        tampered.write_bytes(signed_fx.canonical(doc)+b"\n")
        tampered.chmod(0o600)
        # Changing a checkpoint and making up a NEW SHA is still
        # denied by the HMAC derived from the exact original Core key.
        changed_pin=hashlib.sha256(tampered.read_bytes()).hexdigest()
        self.assertEqual(self.old.checkpoint_cli(
            mode="verify",path=tampered,sha=changed_pin,
        ).returncode,2)
        self.assertEqual(self.old.checkpoint_cli(
            mode="verify",path=self.path1,sha="f"*64,
        ).returncode,2)
        self.path1.chmod(0o644)
        self.assertEqual(self.old.checkpoint_cli(
            mode="verify",path=self.path1,sha=sha,
        ).returncode,2)
        self.path1.chmod(0o600)
        symlink=self.old.old.source/"alias-to-unchanged-head.json"
        symlink.symlink_to(self.path1)
        self.assertEqual(self.old.checkpoint_cli(
            mode="verify",path=symlink,sha=sha,
        ).returncode,2)
        self.assertEqual(self.old.checkpoint_cli(
            mode="verify",path=self.path1,sha=sha,
        ).returncode,0)
        self.assertFalse(self.old.old.core().status()["mail_send_enabled"])

    def test_owner_does_not_import_third_batch_without_latest_external_head(self):
        old_pin=self.first()
        self.second(old_pin)
        second_pin=self.head2()
        self.old.payload.update({
            "sequence":3,
            "previous_source_sha256":hashlib.sha256(
                signed_fx.canonical({
                    **self.old.payload,"sequence":2,
                }),
            ).hexdigest(),
            "cursor_before":"cursor-000002",
            "cursor_after":"cursor-000003",
        })
        # A stale previously pinned HEAD must be rejected even if the
        # operator explicitly supplies otherwise correct sequence/CAS.
        self.old.write()
        rejected=self.old.cli(
            expected_sequence=2,local_generation=2,
            extra=self.flags(self.path1,old_pin),
        )
        self.assertEqual(rejected.returncode,2)
        verified=self.old.checkpoint_cli(
            mode="verify",path=self.path2,sha=second_pin,
        )
        self.assertEqual(verified.returncode,0)
        with sqlite3.connect(self.old.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0],2)


if __name__=="__main__":
    unittest.main()

"""Ed25519 owner-PINNED signed adapter source, full old-v9 source recovery.

Actual old v9 MailAccountStore, verified full data+code backup+rollback;
no real API, SMTP, IMAP, plugin grant or network request.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from postmaster.v10_core_signed_provider_ledger import NativeV10SignedProviderLedgerDenied
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_native_host_optout_import import NativeV10HostOptOutCLIImportTests
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,NativeV10PrivateBackupDenied,
)

DOMAIN=b"postmaster-v10-owner-pinned-provider-feed-v1\x00"


def canonical(value):
    return json.dumps(
        value,sort_keys=True,ensure_ascii=False,separators=(",",":"),
    ).encode("utf-8")


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 signed provider source requires nonroot")
class NativeV10PinnedSignedProviderFeedTests(unittest.TestCase):
    def setUp(self):
        fixture=NativeV10HostOptOutCLIImportTests(
            "test_exact_duplicate_replay_and_new_provenance_saved_losslessly"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.old=fixture
        self.signer=Ed25519PrivateKey.generate()
        self.file=fixture.source/"exact-ed25519-signed-feed.json"
        self.key_file=fixture.source/"operator-pinned-ed25519-public.key"
        self.write_key()
        self.payload={
            "format":1,
            "actor_id":"original-owner",
            "project_id":"original-project",
            "account_id":"migration-mail-account",
            "provider_id":"synthetic-provider",
            "feed_id":"synthetic-immutable-feed-01",
            "sequence":1,
            "previous_source_sha256":"",
            "cursor_before":"",
            "cursor_after":"cursor-000001",
            "events":[
                {
                    "event_id":"signed-unsubscribe-0001",
                    "recipient":"to@safe.example",
                    "kind":"unsubscribe",
                    "event_at":"2026-09-01T10:00:00Z",
                },
                {
                    "event_id":"signed-spam-complaint-0002",
                    "recipient":"copy@safe.example",
                    "kind":"spam_complaint",
                    "event_at":"2026-10-02T11:00:00+00:00",
                },
                {
                    "event_id":"signed-hard-bounce-0003",
                    "recipient":"hidden@safe.example",
                    "kind":"hard_bounce",
                    "event_at":"2026-11-03T11:00:00+01:00",
                },
            ],
        }
        self.source_sha=self.write()

    def write_key(self):
        self.key_file.write_bytes(
            base64.b64encode(self.signer.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ))+b"\n"
        )
        self.key_file.chmod(0o600)

    def write(self,*,signer=None,signature=None,payload=None):
        body=self.payload if payload is None else payload
        if signature is None:
            signature=(signer or self.signer).sign(
                DOMAIN+canonical(body),
            ).hex()
        self.file.write_bytes(json.dumps({
            "payload":body,"signature_hex":signature,
        },sort_keys=True).encode("utf-8"))
        self.file.chmod(0o600)
        return hashlib.sha256(canonical(body)).hexdigest()

    def cli(self,*,expected_sequence=0,local_generation=0,
            confirmed=True,operator=True,batch=None,key=None,
            mode="--host-import-signed-provider-batch",extra=()):
        f=self.old.f
        command=[
            sys.executable,"-m","postmaster.v10_core_standalone",
            "--upgrade","--stage",str(f.stage),
            "--candidate-env",str(f.new_env),
            "--broker-db",str(self.old.private/"authority.sqlite"),
            "--runtime-uid",str(os.geteuid()),
            "--tenant","original-project","--principal","original-owner",
            "--backup",str(f.original.backup),
            "--manifest-sha256",f.original.pin,
            "--old-private-env",str(f.old_env),
            "--rollback-rehearsal",str(f.rollback),
        ]
        if operator:
            command.append("--operator-mail-metadata")
        command.extend([
            mode,
            "--private-signed-provider-batch-file",str(batch or self.file),
            "--private-provider-signer-key-file",str(key or self.key_file),
            "--expected-signed-feed-sequence",str(expected_sequence),
            "--expected-suppression-generation",str(local_generation),
        ])
        if confirmed:
            command.append("--operator-confirmed")
        command.extend(extra)
        return subprocess.run(
            command,capture_output=True,text=True,check=False,timeout=120,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def checkpoint_cli(self,*,mode="export",path=None,sha=None,
                       operator=True,confirmed=None):
        """External file is independent of BOTH original and Core backups."""
        f=self.old.f
        command=[
            sys.executable,"-m","postmaster.v10_core_standalone",
            "--upgrade","--stage",str(f.stage),
            "--candidate-env",str(f.new_env),
            "--broker-db",str(self.old.private/"authority.sqlite"),
            "--runtime-uid",str(os.geteuid()),
            "--tenant","original-project","--principal","original-owner",
            "--backup",str(f.original.backup),
            "--manifest-sha256",f.original.pin,
            "--old-private-env",str(f.old_env),
            "--rollback-rehearsal",str(f.rollback),
        ]
        if operator:
            command.append("--operator-mail-metadata")
        command.extend([
            "--host-export-signed-provider-head" if mode=="export"
            else "--host-verify-signed-provider-head",
            "--provider-head-checkpoint-file",
            str(path or self.old.source/"signed-provider-head-0001.json"),
        ])
        if sha is not None:
            command.extend(["--pinned-provider-head-sha256",sha])
        if confirmed is None:
            confirmed=(mode=="export")
        if confirmed:
            command.append("--operator-confirmed")
        return subprocess.run(
            command,capture_output=True,text=True,check=False,timeout=120,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def assert_no_secrets(self,output):
        for hidden in (
            "to@safe.example","copy@safe.example","hidden@safe.example",
            "synthetic-provider","synthetic-immutable-feed",
            "signed-unsubscribe","signed-spam-complaint",
            "cursor-000001","original-owner","migration-mail-account",
            "private-fixture-smtp-SECRET","private-fixture-imap-SECRET",
        ):
            self.assertNotIn(hidden,output)

    def test_signed_batch_is_atomic_with_three_denials_and_stales_review(self):
        core=self.old.core()
        draft=self.old.draft(core)
        before=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="signed-adapter-before-human-review-0001",
        )
        self.assertFalse(before["approved_to_send"])
        response=self.cli()
        self.assertEqual(response.returncode,0,msg=response.stderr)
        actual=json.loads(response.stdout)
        self.assertTrue(actual["new_source_added"])
        self.assertEqual(actual["signed_feed_sequence"],1)
        self.assertEqual(actual["suppression_generation"],1)
        self.assertEqual(actual["added_independent_proofs"],3)
        self.assertEqual(actual["source_sha256"],self.source_sha)
        self.assertFalse(actual["external_provider_optouts_reconciled"])
        self.assertFalse(actual["smtp_send_possible"])
        self.assert_no_secrets(response.stdout+response.stderr)
        after=self.old.core()
        decision=after.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(decision["locally_blocked_recipient_count"],3)
        self.assertEqual(decision["owner_pinned_signed_provider_feed_count"],1)
        self.assertFalse(decision["local_suppression_clear"])
        self.assertFalse(decision["authoritative_optout_ingestion_complete"])
        stale=after.mail_send_review.list()["requests"][0]
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            after.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="signed-adapter-before-human-review-0001",
            )
        with after.broker._lock,after.broker._connect() as db:
            signed=db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0]
            local=after.suppression_registry._validated_row(
                after.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                ),
            )["items"]
        self.assertEqual(signed,1)
        self.assertEqual(len(local),3)
        self.assertTrue(all(x["evidence_ref"].startswith(
            "provider-signed-v1-"
        ) for x in local))
        raw=(self.old.private/"authority.sqlite").read_bytes()
        for hidden in (
            b"to@safe.example",b"copy@safe.example",
            b"hidden@safe.example",b"signed-unsubscribe-0001",
        ):
            self.assertNotIn(hidden,raw)
        self.assertFalse(after.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])

    def test_contiguous_two_batch_chain_replay_and_immutable_signer_pin(self):
        first=self.cli()
        self.assertEqual(first.returncode,0,msg=first.stderr)
        repeated=self.cli(expected_sequence=1,local_generation=1)
        self.assertEqual(repeated.returncode,0,msg=repeated.stderr)
        self.assertFalse(json.loads(repeated.stdout)["new_source_added"])
        self.assertEqual(json.loads(repeated.stdout)["added_independent_proofs"],0)
        checkpoint=self.checkpoint_cli()
        self.assertEqual(checkpoint.returncode,0,msg=checkpoint.stderr)
        first_pin=json.loads(checkpoint.stdout)["external_head_sha256"]
        first_flags=(
            "--provider-head-checkpoint-file",
            str(self.old.source/"signed-provider-head-0001.json"),
            "--pinned-provider-head-sha256",first_pin,
        )
        second_event={
            "event_id":"signed-second-batch-0004",
            "recipient":"different@safe.example",
            "kind":"unsubscribe",
            "event_at":"2026-12-08T10:00:00Z",
        }
        self.payload.update({
            "sequence":2,
            "previous_source_sha256":self.source_sha,
            "cursor_before":"cursor-000001",
            "cursor_after":"cursor-000002",
            "events":[second_event],
        })
        second_sha=self.write()
        bad=self.cli(
            expected_sequence=0,local_generation=1,extra=first_flags,
        )
        self.assertEqual(bad.returncode,2)
        accepted=self.cli(
            expected_sequence=1,local_generation=1,extra=first_flags,
        )
        self.assertEqual(accepted.returncode,0,msg=accepted.stderr)
        self.assertEqual(json.loads(accepted.stdout)["signed_feed_sequence"],2)
        self.assertEqual(json.loads(accepted.stdout)["source_sha256"],second_sha)
        self.assertEqual(json.loads(accepted.stdout)["suppression_generation"],2)
        self.assertEqual(self.cli(expected_sequence=1,local_generation=2).returncode,2)
        self.assertEqual(self.cli(expected_sequence=2,local_generation=2).returncode,0)
        restored=self.old.core()
        with restored.broker._lock,restored.broker._connect() as db:
            evidence=restored.suppression_registry._validated_row(
                restored.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                )
            )["items"]
        self.assertEqual(len(evidence),4)
        self.assertEqual(len({x["evidence_ref"] for x in evidence}),4)
        self.assertEqual(restored.signed_provider_ledger._evaluate_for_sender_in_tx(
            restored.broker._connect(),account_id="migration-mail-account",
        )["signed_provider_feed_count"],1)
        attacker=Ed25519PrivateKey.generate()
        self.signer=attacker
        self.write_key()
        head2_file=self.old.source/"signed-provider-head-0002.json"
        second_checkpoint=self.checkpoint_cli(path=head2_file)
        self.assertEqual(second_checkpoint.returncode,0,msg=second_checkpoint.stderr)
        second_pin=json.loads(second_checkpoint.stdout)["external_head_sha256"]
        head2_flags=(
            "--provider-head-checkpoint-file",str(head2_file),
            "--pinned-provider-head-sha256",second_pin,
        )
        self.payload.update({
            "sequence":3,
            "previous_source_sha256":second_sha,
            "cursor_before":"cursor-000002",
            "cursor_after":"cursor-000003",
        })
        self.write()
        rejected=self.cli(
            expected_sequence=2,local_generation=2,extra=head2_flags,
        )
        self.assertEqual(rejected.returncode,2)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0],2)
        self.assert_no_secrets(rejected.stdout+rejected.stderr)
        self.assertFalse(restored.status()["mail_send_enabled"])

    def test_second_feed_id_fork_and_gap_are_forbidden(self):
        self.assertEqual(self.cli().returncode,0)
        checkpoint=self.checkpoint_cli()
        self.assertEqual(checkpoint.returncode,0,msg=checkpoint.stderr)
        pin=json.loads(checkpoint.stdout)["external_head_sha256"]
        flags=(
            "--provider-head-checkpoint-file",
            str(self.old.source/"signed-provider-head-0001.json"),
            "--pinned-provider-head-sha256",pin,
        )
        self.payload.update({
            "sequence":2,
            "previous_source_sha256":self.source_sha,
            "cursor_before":"cursor-000001",
            "cursor_after":"cursor-000002",
        })
        self.write()
        self.assertEqual(self.cli(
            expected_sequence=2,local_generation=1,extra=flags,
        ).returncode,2)
        self.payload.update({
            "sequence":1,"previous_source_sha256":"",
            "cursor_before":"","cursor_after":"reset-cursor-0001",
            "feed_id":"forked-provider-feed-02",
        })
        self.write()
        self.assertEqual(self.cli(
            expected_sequence=0,local_generation=1,extra=flags,
        ).returncode,2)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0],1)

    def test_independent_offline_private_recovery_and_orphan_detection(self):
        self.assertEqual(self.cli().returncode,0)
        snapshot=self.old.f.original.root/"signed-provider-private-backup"
        recovered=self.old.f.original.root/"signed-provider-private-restored"
        pin=create_private_snapshot(
            source_core=self.old.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,
            destination=recovered,
        )["ok"])
        core=self.old.core(private=recovered)
        self.assertEqual(core.signed_provider_ledger._evaluate_for_sender_in_tx(
            core.broker._connect(),account_id="migration-mail-account",
        )["signed_provider_feed_count"],1)
        self.assertFalse(core.status()["mail_send_enabled"])
        # If signed receipts disappear while old blocked entries survive,
        # BOTH independent offline backup and normal Core startup deny.
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            db.execute("DELETE FROM v10_core_signed_provider_batches")
        with self.assertRaises(NativeV10SignedProviderLedgerDenied):
            self.old.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.old.private,
                destination=self.old.f.original.root/"tampered-signed-source-backup",
                stopped_confirmed=True,
            )

    def test_source_signature_tamper_and_untrusted_host_input_fail_before_ddl(self):
        for option in (
            {"operator":False},{"confirmed":False},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
            {"extra":("--private-optouts-file",str(self.old.file))},
        ):
            with self.subTest(option=option):
                failed=self.cli(**option)
                self.assertEqual(failed.returncode,2)
                self.assertFalse((self.old.private/"authority.sqlite").exists())
        self.write(signature="0"*128)
        self.assertEqual(self.cli().returncode,2)
        self.assertFalse((self.old.private/"authority.sqlite").exists())
        self.write()
        self.file.chmod(0o644)
        self.assertEqual(self.cli().returncode,2)
        self.file.chmod(0o600)
        self.key_file.chmod(0o644)
        self.assertEqual(self.cli().returncode,2)
        self.key_file.chmod(0o600)
        alias=self.old.source/"linked-signer.key"
        alias.symlink_to(self.key_file)
        self.assertEqual(self.cli(key=alias).returncode,2)
        self.assertFalse((self.old.private/"authority.sqlite").exists())
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])

    def test_invalid_claims_are_not_consented_or_created_in_core(self):
        base=json.loads(json.dumps(self.payload))
        broken=(
            {"actor_id":"another-owner"},
            {"project_id":"other-project"},
            # A syntactically valid but nonexistent original sender is
            # resolved by the original READ-ONLY mail account index only
            # AFTER Core boot; it has a separate zero-proof test below.
            {"events":[{**base["events"][0],"kind":"resubscribe"}]},
            {"events":[{**base["events"][0],"kind":"open"}]},
            {"events":[base["events"][0],base["events"][0]]},
            {"events":[{**base["events"][0],"recipient":"evil@example.test\r\nBcc: other@example.test"}]},
            {"events":[{**base["events"][0],"event_at":"not-an-instant"}]},
            {"sequence":0},
            {"previous_source_sha256":"a"*64},
            {"cursor_after":""},
            {"cursor_after":"cursor-000001"},
            {"new_consent_grant":True},
        )
        for patch in broken:
            with self.subTest(patch=patch):
                document={**base,**patch}
                if patch=={"cursor_after":"cursor-000001"}:
                    document["cursor_before"]="cursor-000001"
                self.write(payload=document)
                failed=self.cli()
                self.assertEqual(failed.returncode,2)
                self.assert_no_secrets(failed.stdout+failed.stderr)
                self.assertFalse((self.old.private/"authority.sqlite").exists())
        self.write(payload=base)

    def test_unknown_original_sender_rejected_with_zero_signed_or_optout_writes(self):
        # The signed file is structurally valid and cryptographically
        # authenticated: source account existence must be proved from
        # the pinned original v9 MailAccountStore, which occurs only
        # after creating a private new Core Broker. It must still be
        # impossible to write any batch or recipient evidence.
        self.payload["account_id"]="arbitrary-third-party-account"
        self.write()
        refused=self.cli()
        self.assertEqual(refused.returncode,2)
        self.assert_no_secrets(refused.stdout+refused.stderr)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.assertFalse(self.old.core().status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])

    def test_full_registry_refuses_partial_signed_batch_without_losing_old_proofs(self):
        core=self.old.core()
        for n in range(20):
            addresses=[
                "filled%04d@safe.example"%i
                for i in range(n*100,(n+1)*100)
            ]
            receipt=core.suppression_registry.append_by_host(
                account_id="migration-mail-account",
                blocked_emails=addresses,
                source_kind="manual_do_not_contact",
                evidence_ref="manual-proof-bounded-%02d-original"%n,
                expected_generation=n,
                authorized_operator="original-owner",operator_confirmed=True,
            )
            self.assertEqual(receipt["suppression_generation"],n+1)
        rejected=self.cli(local_generation=20)
        self.assertEqual(rejected.returncode,2)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT generation FROM v10_core_local_optouts"
            ).fetchone()[0],20)
        unchanged=self.old.core()
        with unchanged.broker._lock,unchanged.broker._connect() as db:
            data=unchanged.suppression_registry._validated_row(
                unchanged.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                )
            )
        self.assertEqual(len(data["items"]),2000)
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])
        self.assertFalse(unchanged.status()["mail_send_enabled"])


if __name__=="__main__":
    unittest.main()

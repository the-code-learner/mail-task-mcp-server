"""Host-only provider export deny evidence; REAL original encrypted v9 sender.

No fake send, no external provider fetch, no SMTP, no plugin mutator.
Private export is an OPERATOR claim only and never completes consent.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"scripts"),str(ROOT/"tests")]
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_native_host_optout_import import NativeV10HostOptOutCLIImportTests
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import create_private_snapshot,restore_private_core_copy


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "private original-v9 sender provider export requires nonroot")
class NativeV10OwnerProviderOptOutImportTests(unittest.TestCase):
    def setUp(self):
        old=NativeV10HostOptOutCLIImportTests(
            "test_exact_duplicate_replay_and_new_provenance_saved_losslessly"
        )
        old.setUp()
        self.addCleanup(old.doCleanups)
        self.old=old
        self.file=old.source/"provider-original-export.json"
        self.payload={
            "format":1,
            "actor_id":"original-owner",
            "project_id":"original-project",
            "account_id":"migration-mail-account",
            "provider_id":"example-provider",
            "export_id":"test-export-20261207",
            "events":[
                {
                    "event_id":"external-event-00001",
                    "recipient":"to@safe.example",
                    "kind":"unsubscribe",
                    "event_at":"2026-09-01T10:00:00Z",
                },
                {
                    "event_id":"external-event-00002",
                    "recipient":"copy@safe.example",
                    "kind":"spam_complaint",
                    "event_at":"2026-10-02T11:00:00+00:00",
                },
                {
                    "event_id":"external-event-00003",
                    "recipient":"hidden@safe.example",
                    "kind":"hard_bounce",
                    "event_at":"2026-11-03T11:00:00+01:00",
                },
            ],
        }
        self.write()

    def write(self,raw=None):
        self.file.write_bytes(
            json.dumps(self.payload,sort_keys=True).encode("utf-8")
            if raw is None else raw
        )
        self.file.chmod(0o600)

    def cli(self,*,generation=0,operator=True,confirmed=True,
            export_file=None,mode="--host-import-provider-optouts",
            extra=()):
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
            mode,"--private-provider-export-file",
            str(export_file or self.file),
            "--expected-suppression-generation",str(generation),
        ])
        if confirmed:
            command.append("--operator-confirmed")
        command.extend(extra)
        return subprocess.run(
            command,capture_output=True,text=True,check=False,timeout=60,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def assert_private(self,response):
        for hidden in (
            "to@safe.example","copy@safe.example","hidden@safe.example",
            "external-event-00001","example-provider",
            "private-fixture-smtp-SECRET","private-fixture-imap-SECRET",
        ):
            self.assertNotIn(hidden,response.stdout+response.stderr)

    def test_three_distinct_provider_sources_block_to_cc_bcc_with_no_live_auth(self):
        core=self.old.core()
        draft=self.old.draft(core)
        before=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="native-provider-human-review-before-1",
        )
        self.assertFalse(before["approved_to_send"])
        response=self.cli()
        self.assertEqual(response.returncode,0,msg=response.stderr)
        parsed=json.loads(response.stdout)
        self.assertEqual(parsed["added_evidence_count"],3)
        self.assertEqual(parsed["added_block_count"],3)
        self.assertEqual(parsed["suppression_generation"],1)
        self.assertTrue(parsed["provider_export_is_operator_claim_not_verified_live_sync"])
        self.assertFalse(parsed["external_provider_optouts_reconciled"])
        self.assertFalse(parsed["smtp_send_possible"])
        self.assert_private(response)
        after=self.old.core()
        decision=after.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(decision["locally_blocked_recipient_count"],3)
        self.assertFalse(decision["local_suppression_clear"])
        self.assertTrue(decision["all_roles_checked_including_bcc"])
        self.assertFalse(decision["authoritative_optout_ingestion_complete"])
        stale=after.mail_send_review.list()["requests"][0]
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            after.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="native-provider-human-review-before-1",
            )
        with after.broker._lock,after.broker._connect() as db:
            row=after.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account",
            )
            content=after.suppression_registry._validated_row(row)
        self.assertEqual(
            {x["source_kind"] for x in content["items"]},
            {
                "provider_unsubscribe",
                "provider_spam_complaint",
                "provider_hard_bounce",
            },
        )
        self.assertTrue(all(
            x["evidence_ref"].startswith("provider-v1-")
            for x in content["items"]
        ))
        raw=(self.old.private/"authority.sqlite").read_bytes()
        for hidden in (
            b"to@safe.example",b"copy@safe.example",
            b"hidden@safe.example",b"external-event-00001",
        ):
            self.assertNotIn(hidden,raw)
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])
        self.assertFalse(after.status()["mail_send_enabled"])

    def test_exact_replay_and_new_export_never_replace_old_event_proofs(self):
        first=self.cli()
        self.assertEqual(first.returncode,0,msg=first.stderr)
        previous=self.old.core()
        with previous.broker._lock,previous.broker._connect() as db:
            record=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()
            original=tuple(record)
        repeated=self.cli(generation=1)
        self.assertEqual(repeated.returncode,0,msg=repeated.stderr)
        self.assertEqual(json.loads(repeated.stdout)["added_evidence_count"],0)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(tuple(db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()),original)
        self.payload["export_id"]="new-export-20261208"
        self.payload["events"]=[{
            "event_id":"external-event-new-0004",
            "recipient":"hidden@safe.example",
            "kind":"unsubscribe",
            "event_at":"2026-12-08T10:00:00Z",
        }]
        self.write()
        updated=self.cli(generation=1)
        self.assertEqual(updated.returncode,0,msg=updated.stderr)
        self.assertEqual(json.loads(updated.stdout)["added_evidence_count"],1)
        self.assertEqual(json.loads(updated.stdout)["added_block_count"],0)
        self.assertEqual(json.loads(updated.stdout)["suppression_generation"],2)
        after=self.old.core()
        with after.broker._lock,after.broker._connect() as db:
            evidence=after.suppression_registry._validated_row(
                after.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                )
            )["items"]
        self.assertEqual(len(evidence),4)
        self.assertEqual(len({x["evidence_ref"] for x in evidence}),4)
        self.assertEqual(self.cli(generation=1).returncode,2)
        self.assertEqual(self.cli(generation=2).returncode,0)
        self.assertFalse(after.status()["mail_send_enabled"])

    def test_old_local_manual_proof_survives_provider_claim_and_offline_recovery(self):
        core=self.old.core()
        manual=core.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=["hidden@safe.example"],
            source_kind="manual_do_not_contact",
            evidence_ref="separate-manual-original-optout-proof-2026",
            expected_generation=0,
            authorized_operator="original-owner",operator_confirmed=True,
        )
        self.assertEqual(manual["added_evidence_count"],1)
        self.assertEqual(self.cli(generation=1).returncode,0)
        with sqlite3.connect(self.old.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT generation FROM v10_core_local_optouts"
            ).fetchone()[0],2)
        snap=self.old.f.original.root/"provider-private-core-stopped"
        dest=self.old.f.original.root/"provider-private-core-restored"
        pin=create_private_snapshot(
            source_core=self.old.private,destination=snap,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snap,pinned_manifest_sha256=pin,destination=dest,
        )["ok"])
        restored=self.old.core(private=dest)
        with restored.broker._lock,restored.broker._connect() as db:
            contents=restored.suppression_registry._validated_row(
                restored.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                )
            )["items"]
        self.assertEqual(len(contents),4)
        self.assertIn("manual_do_not_contact",
                      {x["source_kind"] for x in contents})
        self.assertFalse(restored.status()["live_cutover_authorized"])
        self.assertFalse(restored.status()["mail_send_enabled"])

    def test_invalid_export_fails_before_core_boot_no_partial_import(self):
        good=json.dumps(self.payload)
        invalid=(
            b'not-json',
            b'{"format":1,"format":1}',
            json.dumps({**self.payload,"actor_id":"foreign-owner"}).encode(),
            json.dumps({**self.payload,"project_id":"foreign-project"}).encode(),
            json.dumps({**self.payload,"approved_to_send":True}).encode(),
            json.dumps({**self.payload,"events":[]}).encode(),
            json.dumps({**self.payload,"events":[
                {**self.payload["events"][0],"kind":"resubscribe"},
            ]}).encode(),
            json.dumps({**self.payload,"events":[
                {**self.payload["events"][0],"kind":"open"},
            ]}).encode(),
            json.dumps({**self.payload,"events":[
                {**self.payload["events"][0],"recipient":"evil@example.test\r\nBcc: other@example.test"},
            ]}).encode(),
            json.dumps({**self.payload,"events":[
                {**self.payload["events"][0],"event_at":"not-an-instant"},
            ]}).encode(),
            json.dumps({**self.payload,"events":[
                self.payload["events"][0],self.payload["events"][0],
            ]}).encode(),
        )
        for raw in invalid:
            with self.subTest(prefix=raw[:45]):
                self.write(raw)
                refused=self.cli()
                self.assertEqual(refused.returncode,2)
                self.assert_private(refused)
                self.assertFalse((self.old.private/"authority.sqlite").exists())
        self.write(raw=good.encode("utf-8"))
        self.file.chmod(0o644)
        self.assertEqual(self.cli().returncode,2)
        self.file.chmod(0o600)
        alias=self.old.source/"linked-provider-export.json"
        alias.symlink_to(self.file)
        self.assertEqual(self.cli(export_file=alias).returncode,2)
        self.assertFalse((self.old.private/"authority.sqlite").exists())

    def test_wrong_host_or_imap_mode_never_claims_external_source(self):
        for options in (
            {"operator":False},{"confirmed":False},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
            {"extra":("--private-optouts-file",str(self.old.file))},
        ):
            with self.subTest(options=options):
                refused=self.cli(**options)
                self.assertEqual(refused.returncode,2)
                self.assert_private(refused)
                self.assertFalse((self.old.private/"authority.sqlite").exists())
        self.assertTrue(verify_backup(self.old.f.original.backup)["ok"])


if __name__=="__main__":
    unittest.main()

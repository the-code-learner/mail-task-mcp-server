"""True host CLI opt-out ingestion with original-v9 encrypted account fixture.

All import bytes are local private operator input; only sealed monotonic
Core evidence may persist. Never SMTP, IMAP, MCP write, or v9 mutation.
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
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "host-only CLI and original encrypted v9 account require nonroot")
class NativeV10HostOptOutCLIImportTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        root=f.original.root
        self.private=root/"host-optout-private-core-security"
        self.private.mkdir(mode=0o700)
        self.source=root/"separate-original-optout-operator-input"
        self.source.mkdir(mode=0o700)
        self.file=self.source/"original-optout.json"
        self.payload={
            "account_id":"migration-mail-account",
            "blocked_emails":["hidden@safe.example"],
            "source_kind":"explicit_opt_out",
            "evidence_ref":"original-human-optout-evidence-2026-1207",
        }
        self.write()

    def write(self,raw=None):
        self.file.write_bytes(
            json.dumps(self.payload,sort_keys=True).encode("utf-8")
            if raw is None else raw
        )
        self.file.chmod(0o600)

    def cli(self,*,generation=0,confirmed=True,operator=True,
            optout_file=None,mode="--host-import-local-optouts",extra=()):
        f=self.f
        command=[
            sys.executable,"-m","postmaster.v10_core_standalone",
            "--upgrade","--stage",str(f.stage),
            "--candidate-env",str(f.new_env),
            "--broker-db",str(self.private/"authority.sqlite"),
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
            "--private-optouts-file",str(optout_file or self.file),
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

    def core(self,*,private=None,principal="original-owner",
             project="original-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),
            tenant_id=project,principal_id=principal,
            operator_mail_metadata_allowed=True,
        ))

    @staticmethod
    def draft(core):
        return core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["to@safe.example"],cc=["copy@safe.example"],
            bcc=["hidden@safe.example"],subject="No network",
            text_body="NATIVE-PRIVATE-OPT-OUT-CLI-CONTENT",
            idempotency_key="native-host-optout-cli-draft-key-0001",
        )["draft_id"]

    def test_exact_host_append_is_encrypted_and_invalidates_old_review(self):
        core=self.core()
        draft=self.draft(core)
        before=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="human-review-before-host-optout-001",
        )
        self.assertFalse(before["local_suppression_check_passed"])
        result=self.cli()
        self.assertEqual(result.returncode,0,msg=result.stderr)
        receipt=json.loads(result.stdout)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["suppression_generation"],1)
        self.assertEqual(receipt["added_block_count"],1)
        self.assertFalse(receipt["approved_to_send"])
        self.assertFalse(receipt["smtp_send_possible"])
        self.assertNotIn("hidden@safe.example",result.stdout+result.stderr)
        self.assertNotIn("original-human-optout-evidence",result.stdout+result.stderr)
        after=self.core()
        decision=after.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(decision["locally_blocked_recipient_count"],1)
        self.assertFalse(decision["local_suppression_clear"])
        self.assertFalse(decision["authoritative_optout_ingestion_complete"])
        stale=after.mail_send_review.list()["requests"][0]
        self.assertEqual(stale["request_id"],before["request_id"])
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            after.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="human-review-before-host-optout-001",
            )
        db=(self.private/"authority.sqlite").read_bytes()
        for private in (b"hidden@safe.example",b"original-human-optout-evidence",
                        b"NATIVE-PRIVATE-OPT-OUT-CLI-CONTENT"):
            self.assertNotIn(private,db)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertFalse(after.status()["mail_send_enabled"])

    def test_exact_duplicate_replay_and_new_provenance_saved_losslessly(self):
        self.assertEqual(self.cli().returncode,0)
        again=self.cli(generation=1)
        self.assertEqual(again.returncode,0,msg=again.stderr)
        self.assertEqual(json.loads(again.stdout)["added_block_count"],0)
        self.assertEqual(json.loads(again.stdout)["added_evidence_count"],0)
        self.assertEqual(json.loads(again.stdout)["suppression_generation"],1)
        self.payload["evidence_ref"]="different-new-optout-evidence-2026-1208"
        self.write()
        distinct=self.cli(generation=1)
        self.assertEqual(distinct.returncode,0,msg=distinct.stderr)
        parsed=json.loads(distinct.stdout)
        self.assertEqual(parsed["suppression_generation"],2)
        self.assertEqual(parsed["added_block_count"],0)
        self.assertEqual(parsed["added_evidence_count"],1)
        self.assertNotIn(self.payload["evidence_ref"],distinct.stdout+distinct.stderr)
        core=self.core()
        with core.broker._lock,core.broker._connect() as db:
            row=core.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account",
            )
            data=core.suppression_registry._validated_row(row)
        self.assertEqual(data["format"],2)
        self.assertEqual(
            {item["evidence_ref"] for item in data["items"]},
            {
                "original-human-optout-evidence-2026-1207",
                "different-new-optout-evidence-2026-1208",
            },
        )
        self.assertEqual(self.cli(generation=1).returncode,2)
        repeat=self.cli(generation=2)
        self.assertEqual(repeat.returncode,0,msg=repeat.stderr)
        self.assertEqual(json.loads(repeat.stdout)["added_evidence_count"],0)
        self.assertEqual(json.loads(repeat.stdout)["suppression_generation"],2)

    def test_stale_generation_operator_or_imap_mixed_mode_rejected(self):
        for kwargs in (
            {"confirmed":False},
            {"operator":False},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
        ):
            with self.subTest(kwargs=kwargs):
                rejected=self.cli(**kwargs)
                self.assertEqual(rejected.returncode,2)
                self.assertNotIn("hidden@safe.example",rejected.stderr)
                # Invalid operator or mutually exclusive IMAP modes
                # must never construct the security Broker.
                self.assertFalse((self.private/"authority.sqlite").exists())
        stale=self.cli(generation=8)
        self.assertEqual(stale.returncode,2)
        # A stale compare-and-swap is necessarily checked against the
        # durable NEW Broker transaction after it opens. The DB may be
        # created, but no evidence generation or partial rows may be
        # installed. This is not a pre-boot file/permission failure.
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.assertEqual(self.cli().returncode,0)
        self.payload["blocked_emails"]=["another@safe.example"]
        self.payload["evidence_ref"]="new-independent-optout-event-2026-1208"
        self.write()
        self.assertEqual(self.cli(generation=0).returncode,2)
        self.assertEqual(self.core().suppression_registry._get_in_tx(
            self.core().broker._connect(),account_id="migration-mail-account",
        )["generation"],1)

    def test_invalid_input_never_creates_any_core_db_before_validation(self):
        invalid=(
            b'{"account_id":"migration-mail-account","blocked_emails":["hidden@safe.example"],"source_kind":"explicit_opt_out","evidence_ref":"good-source-123","evidence_ref":"duplicate-source-456"}',
            b'{"account_id":"migration-mail-account","blocked_emails":[],"source_kind":"explicit_opt_out","evidence_ref":"good-source-123"}',
            b'{"account_id":"migration-mail-account","blocked_emails":["a\r\nBcc:evil@example.test"],"source_kind":"explicit_opt_out","evidence_ref":"good-source-123"}',
            b'{"account_id":"migration-mail-account","blocked_emails":["hidden@safe.example"],"source_kind":"untrusted_tracking","evidence_ref":"good-source-123"}',
            b'{"account_id":"migration-mail-account","blocked_emails":["hidden@safe.example"],"source_kind":"explicit_opt_out","evidence_ref":"good-source-123","approved_to_send":true}',
            b'not-json',
            b' '*16385,
        )
        for data in invalid:
            with self.subTest(prefix=data[:40]):
                self.write(raw=data)
                res=self.cli()
                self.assertEqual(res.returncode,2)
                self.assertNotIn("hidden@safe.example",res.stderr)
                self.assertFalse((self.private/"authority.sqlite").exists())

    def test_bad_path_modes_symlink_and_mcp_mode_fail_before_core_start(self):
        self.file.chmod(0o644)
        self.assertEqual(self.cli().returncode,2)
        self.file.chmod(0o600)
        alias=self.source/"alias.json"
        alias.symlink_to(self.file)
        self.assertEqual(self.cli(optout_file=alias).returncode,2)
        within=self.private/"plaintext-optouts.json"
        within.write_bytes(self.file.read_bytes())
        within.chmod(0o600)
        self.assertEqual(self.cli(optout_file=within).returncode,2)
        within.unlink()
        self.assertEqual(self.cli(mode="--stdio").returncode,2)
        self.assertFalse((self.private/"authority.sqlite").exists())

    def test_copy_only_private_key_backup_restores_cli_optouts_without_v9_mutation(self):
        self.assertEqual(self.cli().returncode,0)
        core=self.core()
        draft=self.draft(core)
        review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="never-send-cli-backup-review-002",
        )
        snapshot=self.f.original.root/"original-host-optout-independent-backup"
        target=self.f.original.root/"original-host-optout-private-restore"
        pin=create_private_snapshot(
            source_core=self.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,destination=target,
        )["ok"])
        restored=self.core(private=target)
        self.assertEqual(restored.suppression_registry.check_draft(
            draft_id=draft,
        )["locally_blocked_recipient_count"],1)
        self.assertEqual(restored.mail_send_review.list()["requests"][0]["request_id"],
                         review["request_id"])
        self.assertFalse(restored.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])


if __name__=="__main__":
    unittest.main()

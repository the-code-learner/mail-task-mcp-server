"""Host-only private full recipient policy file import through actual v10 CLI.

Tests real v9 encrypted mail accounts/complete pinned data and code
migration, no SMTP, no untrusted agent MCP mutation, no leaked JSON
rule addresses into the new private Core snapshot.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from test_v10_full_real_app_upgrade_pipeline import CompleteOriginalStateToCandidateUpgrade
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import create_private_snapshot


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "local policy operator and original v9 recovery require nonroot")
class NativeV10HostPolicyFileImportTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.core_dir=f.original.root/"native-core-host-policy-security"
        self.core_dir.mkdir(mode=0o700)
        self.policy_dir=f.original.root/"original-operator-private-policy-source"
        self.policy_dir.mkdir(mode=0o700)
        self.policy_file=self.policy_dir/"new-recipient-policy.json"
        self.policy={
            "account_id":"migration-mail-account",
            "allow_emails":["alice@safe.example"],
            "allow_domains":["safe.example"],
            "deny_emails":["hidden@safe.example"],
        }
        self.write_policy()

    def write_policy(self,raw=None):
        self.policy_file.write_bytes(
            json.dumps(self.policy,sort_keys=True).encode("utf-8")
            if raw is None else raw
        )
        self.policy_file.chmod(0o600)

    def cli(self,*,generation=0,confirmed=True,operator=True,
            policy_file=None,extra=()):
        f=self.f
        command=[
            sys.executable,"-m","postmaster.v10_core_standalone",
            "--upgrade","--stage",str(f.stage),
            "--candidate-env",str(f.new_env),
            "--broker-db",str(self.core_dir/"authority.sqlite"),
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
            "--host-import-recipient-policy",
            "--private-policy-file",str(policy_file or self.policy_file),
            "--expected-policy-generation",str(generation),
        ])
        if confirmed:
            command.append("--operator-confirmed")
        command.extend(extra)
        return subprocess.run(
            command,capture_output=True,text=True,timeout=60,check=False,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def core(self):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=self.core_dir/"authority.sqlite",
            runtime_uid=os.geteuid(),tenant_id="original-project",
            principal_id="original-owner",operator_mail_metadata_allowed=True,
        ))

    def test_exact_host_import_new_generation_redacts_private_rule_data(self):
        result=self.cli()
        self.assertEqual(result.returncode,0,msg=result.stderr)
        output=json.loads(result.stdout)
        self.assertTrue(output["ok"])
        self.assertEqual(output["policy_generation"],1)
        self.assertTrue(output["trusted_local_operator_confirmed"])
        self.assertFalse(output["smtp_send_possible"])
        self.assertNotIn("alice@safe.example",result.stdout+result.stderr)
        self.assertNotIn("hidden@safe.example",result.stdout+result.stderr)
        core=self.core()
        draft=core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["alice@safe.example"],cc=["bob@safe.example"],
            bcc=["hidden@safe.example"],subject="No network",
            text_body="Only original verified host policy",
            idempotency_key="actual-host-policy-import-draft-0001",
        )
        check=core.recipient_policy.check_draft(draft_id=draft["draft_id"])
        self.assertEqual(check["policy_generation"],1)
        self.assertEqual(check["recipient_count"],3)
        self.assertEqual(check["allowlisted_recipient_count"],2)
        self.assertEqual(check["unapproved_recipient_count"],1)
        self.assertFalse(core.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_stale_host_policy_revision_refused_without_wiping_original(self):
        self.assertEqual(self.cli().returncode,0)
        again=self.cli(generation=0)
        self.assertEqual(again.returncode,2)
        self.assertNotIn("alice@safe.example",again.stderr)
        self.assertEqual(self.core().recipient_policy._get_in_tx(
            self.core().broker._connect(),account_id="migration-mail-account",
        )["generation"],1)
        self.policy["allow_domains"]=[]
        self.write_policy()
        updated=self.cli(generation=1)
        self.assertEqual(updated.returncode,0,msg=updated.stderr)
        self.assertEqual(json.loads(updated.stdout)["policy_generation"],2)

    def test_missing_host_operator_confirmation_never_imports(self):
        for changes in (dict(confirmed=False),dict(operator=False)):
            with self.subTest(changes=changes):
                res=self.cli(**changes)
                self.assertEqual(res.returncode,2)
        self.assertIsNone(self.core().recipient_policy._get_in_tx(
            self.core().broker._connect(),account_id="migration-mail-account",
        ))

    def test_owner_private_mode_and_symlink_refused(self):
        self.policy_file.chmod(0o644)
        self.assertEqual(self.cli().returncode,2)
        self.policy_file.chmod(0o600)
        alias=self.policy_dir/"fake-policy-link.json"
        alias.symlink_to(self.policy_file)
        self.assertEqual(self.cli(policy_file=alias).returncode,2)
        self.assertIsNone(self.core().recipient_policy._get_in_tx(
            self.core().broker._connect(),account_id="migration-mail-account",
        ))

    def test_invalid_or_duplicate_fields_refused_without_partial_update(self):
        invalid=[
            b'{"account_id":"a","account_id":"b","allow_emails":[],"allow_domains":[],"deny_emails":[]}',
            b'{"account_id":"migration-mail-account","allow_emails":[],"allow_domains":["*.example.test"],"deny_emails":[]}',
            b'{"account_id":"migration-mail-account","allow_emails":[],"allow_domains":[]}',
            b'not-json',
            b'{"account_id":"migration-mail-account","allow_emails":["bad\\r\\n"],"allow_domains":[],"deny_emails":[]}',
        ]
        for data in invalid:
            with self.subTest(data=data[:30]):
                self.write_policy(data)
                result=self.cli()
                self.assertEqual(result.returncode,2)
                self.assertNotIn("private-fixture-imap-SECRET",result.stderr)
        self.assertFalse((self.core_dir/"authority.sqlite").exists())

    def test_plaintext_policy_source_must_remain_outside_private_backup(self):
        inside=self.core_dir/"plaintext-operator-rules.json"
        inside.write_bytes(self.policy_file.read_bytes())
        inside.chmod(0o600)
        self.assertEqual(self.cli(policy_file=inside).returncode,2)
        # Core saved state must remain free of unencrypted policy source;
        # operator explicitly removes the wrongly placed file before
        # creating any new private Core snapshot.
        inside.unlink()
        self.assertEqual(self.cli().returncode,0)
        snapshot=self.f.original.root/"separate-core-host-policy-snapshot"
        receipt=create_private_snapshot(
            source_core=self.core_dir,
            destination=snapshot,
            stopped_confirmed=True,
        )
        self.assertTrue(receipt["ok"])
        backed=(snapshot/"private_core"/"authority.sqlite").read_bytes()
        manifest=(snapshot/"postmaster-v10-private-core-snapshot.json").read_bytes()
        for value in (b"alice@safe.example",b"hidden@safe.example"):
            self.assertNotIn(value,backed)
            self.assertNotIn(value,manifest)

    def test_imap_host_cannot_be_enabled_during_offline_policy_import(self):
        rejected=self.cli(
            extra=("--operator-imap-exact-host","imap.example.test"),
        )
        self.assertEqual(rejected.returncode,2)
        self.assertFalse((self.core_dir/"authority.sqlite").exists())


if __name__=="__main__":
    unittest.main()

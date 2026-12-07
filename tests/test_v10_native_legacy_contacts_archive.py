"""Real original-v9 global ContactBook v984 preferences archive regression.

Ignored INBOX candidates are *not* opt-outs; Saved contacts are *not*
consent. Full original names, notes, labels and timestamps are preserved
sealed without authorizing SMTP, plugin writes or a new MCP tool.
"""
from __future__ import annotations

import gc
import hashlib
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

from postmaster.contacts_v984 import ContactBook
from postmaster.v10_core_legacy_contacts_archive import (
    NativeV10LegacyContactsArchive,NativeV10LegacyContactsDenied,
)
from postmaster.v10_core_mail_drafts import NativeV10MailDraftDenied
from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import create_offline_backup,verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 private contacts require nonroot UID")
class NativeV10OriginalContactsSnapshotTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        self.private=f.original.root/"separate-core-encrypted-contacts"
        self.private.mkdir(mode=0o700)
        book=ContactBook(str(f.original.data/"contacts-v984.db"))
        book.save(
            email="saved@safe.example",name="SAVED-V9-CONTACT-SECRET",
            note="original private note\nline 2",
            source_account_id="migration-mail-account",
            owner_id="original-owner",project_id="original-project",
        )
        book.set_ignored(email="ignored@safe.example",ignored=True,
                         source_account_id="migration-mail-account")
        book.save(
            email="former-saved@safe.example",name="Previously saved",
            owner_id="other-owner",project_id="other-project",
        )
        book.set_ignored(email="former-saved@safe.example",ignored=True)
        del book
        gc.collect()
        self.resnapshot("actual-v9-contact-preferences")
        self.original_contacts_sha=hashlib.sha256(
            (f.original.data/"contacts-v984.db").read_bytes()
        ).hexdigest()
        self.staged_contacts_sha=hashlib.sha256(
            (f.stage/"data"/"contacts-v984.db").read_bytes()
        ).hexdigest()

    def resnapshot(self,tag):
        f=self.f
        f.original.backup=f.original.root/(tag+"-complete-v9-backup")
        create_offline_backup(
            {"data":f.original.data,"code":f.original.code},
            f.original.backup,stopped_confirmed=True,
        )
        f.original.pin=hashlib.sha256(
            (f.original.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        f.stage=f.original.root/(tag+"-staged-v10")
        f.rollback=f.original.root/(tag+"-v9-rollback")
        f.prepare_all()

    def core(self,*,private=None,operator=True,actor="original-owner",
             tenant="original-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",
            staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),
            principal_id=actor,tenant_id=tenant,
            operator_mail_metadata_allowed=operator,
        ))

    def cli(self,mode="--host-archive-legacy-contacts",
            *,generation=0,confirmed=True,operator=True,extra=()):
        f=self.f
        args=[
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
            args.append("--operator-mail-metadata")
        args.append(mode)
        if mode=="--host-archive-legacy-contacts":
            args.extend(["--expected-contact-generation",str(generation)])
        if confirmed:
            args.append("--operator-confirmed")
        args.extend(extra)
        return subprocess.run(
            args,capture_output=True,text=True,timeout=60,check=False,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def test_exact_v9_ignore_audit_is_counts_only_and_never_implicit_optout(self):
        core=self.core()
        audit=core.original_contacts.audit()
        self.assertEqual(audit["original_v9_contacts_source_sha256"],
                         self.staged_contacts_sha)
        self.assertEqual(audit["original_v9_global_contact_rows"],3)
        self.assertEqual(audit["original_v9_global_saved_count"],1)
        self.assertEqual(audit["original_v9_global_ignored_count"],2)
        self.assertTrue(audit["ignored_is_discovery_preference_not_unsubscribe"])
        self.assertTrue(audit["original_contact_owner_project_labels_not_acl"])
        self.assertFalse(audit["authoritative_optout_ingestion_complete"])
        self.assertFalse(audit["approved_to_send"])
        for secret in ("saved@safe.example","ignored@safe.example",
                       "original private note","SAVED-V9-CONTACT-SECRET"):
            self.assertNotIn(secret,json.dumps(audit))
        proc=self.cli("--host-audit-legacy-contacts",confirmed=False)
        self.assertEqual(proc.returncode,0,msg=proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["original_v9_global_ignored_count"],2)
        self.assertIsNone(core.suppression_registry._get_in_tx(
            core.broker._connect(),account_id="migration-mail-account",
        ))
        self.assertFalse(core.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (self.f.original.data/"contacts-v984.db").read_bytes()
        ).hexdigest(),self.original_contacts_sha)

    def test_actual_host_cli_preserves_sealed_full_fields_and_exact_original_scope(self):
        audit=self.cli("--host-audit-legacy-contacts",confirmed=False)
        self.assertEqual(audit.returncode,0,msg=audit.stderr)
        imported=self.cli()
        self.assertEqual(imported.returncode,0,msg=imported.stderr)
        receipt=json.loads(imported.stdout)
        self.assertEqual(receipt["original_contact_snapshot_generation"],1)
        self.assertTrue(receipt["new_private_snapshot_added"])
        self.assertTrue(receipt["original_v9_contacts_archived"])
        self.assertTrue(receipt["not_a_recipient_suppression_or_sender_consent"])
        self.assertFalse(receipt["smtp_send_possible"])
        self.assertFalse(receipt["approved_to_send"])
        for secret in (
            "saved@safe.example","ignored@safe.example","former-saved@safe.example",
            "SAVED-V9-CONTACT-SECRET","original private note",
            "other-owner","other-project",
        ):
            self.assertNotIn(secret,imported.stdout+imported.stderr)
            self.assertNotIn(secret.encode(),(
                self.private/"authority.sqlite"
            ).read_bytes())
        replay=self.cli(generation=1)
        self.assertEqual(replay.returncode,0,msg=replay.stderr)
        self.assertFalse(json.loads(replay.stdout)["new_private_snapshot_added"])
        self.assertEqual(json.loads(replay.stdout)[
            "original_contact_snapshot_generation"
        ],1)
        self.assertEqual(self.cli(generation=0).returncode,2)
        core=self.core()
        with core.broker._lock,core.broker._connect() as db:
            row=db.execute(
                "SELECT * FROM v10_core_original_contacts_snapshots"
            ).fetchone()
            payload=core.original_contacts._validated_row(row)
        self.assertEqual(payload["original_v9_scope"],"instance_global")
        self.assertEqual(len(payload["items"]),3)
        self.assertEqual(
            {x["email"]:x["status"] for x in payload["items"]},
            {
                "saved@safe.example":"saved",
                "ignored@safe.example":"ignored",
                "former-saved@safe.example":"ignored",
            },
        )
        self.assertIn("original private note",payload["items"][2]["note"])
        self.assertIsNone(core.suppression_registry._get_in_tx(
            core.broker._connect(),account_id="migration-mail-account",
        ))
        self.assertFalse(core.status()["live_cutover_authorized"])

    def test_independent_private_recovery_decrypts_full_original_contacts_without_smtp(self):
        self.assertEqual(self.cli().returncode,0)
        source=self.core()
        with source.broker._lock,source.broker._connect() as db:
            first=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_original_contacts_snapshots"
            ).fetchone()
        snapshot=self.f.original.root/"independent-contact-private-core-snapshot"
        destination=self.f.original.root/"independent-contact-private-restored"
        pin=create_private_snapshot(
            source_core=self.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,destination=destination,
        )["ok"])
        second=self.core(private=destination)
        with second.broker._lock,second.broker._connect() as db:
            restored=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_original_contacts_snapshots"
            ).fetchone()
            payload=second.original_contacts._validated_row(db.execute(
                "SELECT * FROM v10_core_original_contacts_snapshots"
            ).fetchone())
        self.assertEqual(first,restored)
        self.assertEqual(len(payload["items"]),3)
        self.assertFalse(second.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_missing_original_key_contact_only_never_mints_new_key(self):
        self.assertEqual(self.cli().returncode,0)
        key=self.private/"v10-mail-drafts-fernet.key"
        self.assertTrue(key.exists())
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_mail_drafts"
            ).fetchone()[0],0)
            db.execute("DELETE FROM v10_core_mail_draft_key_format")
        key.unlink()
        with self.assertRaises(NativeV10MailDraftDenied):
            self.core()
        self.assertFalse(key.exists())
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_contacts_snapshots"
            ).fetchone()[0],1)

    def test_duplicate_identity_or_corrupted_sealed_evidence_refuses_core_and_backup(self):
        self.assertEqual(self.cli().returncode,0)
        core=self.core()
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            old=db.execute(
                "SELECT entries_ciphertext FROM v10_core_original_contacts_snapshots"
            ).fetchone()[0]
            text=core.mail_drafts._cipher.decrypt(old)
            document=json.loads(text)
            document["items"].append(dict(document["items"][0]))
            from postmaster.v10_core_mail_drafts import _bytes
            modified=_bytes(document)
            bad_hmac=core.original_contacts._tag(
                owner="original-owner",tenant="original-project",
                source_sha256=self.staged_contacts_sha,
                generation=1,plaintext=modified,
            )
            db.execute(
                "UPDATE v10_core_original_contacts_snapshots "
                "SET entries_ciphertext=?,entries_hmac=?,saved_count=?",
                (
                    core.mail_drafts._cipher.encrypt(modified),
                    bad_hmac,2,
                ),
            )
        with self.assertRaises(NativeV10LegacyContactsDenied):
            self.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.private,
                destination=self.f.original.root/"invalid-corrupt-contacts-snapshot",
                stopped_confirmed=True,
            )

    def test_invalid_host_operator_or_mixed_imap_never_archives(self):
        for kwargs in (
            {"operator":False},
            {"confirmed":False},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
        ):
            with self.subTest(kwargs=kwargs):
                res=self.cli(**kwargs)
                self.assertEqual(res.returncode,2)
                self.assertNotIn("saved@safe.example",res.stderr)
        audit_with_confirmation=self.cli(
            "--host-audit-legacy-contacts",confirmed=True,
        )
        self.assertEqual(audit_with_confirmation.returncode,2)
        # Invalid operator or mutually exclusive modes fail BEFORE
        # opening a new native Core Broker. Do not construct an empty
        # SQLite file just to query a table that must not exist.
        self.assertFalse((self.private/"authority.sqlite").exists())

    def test_bad_original_v9_contact_record_fails_without_partial_archive(self):
        with sqlite3.connect(self.f.original.data/"contacts-v984.db") as db:
            db.execute(
                "UPDATE contacts_v984 SET email=? "
                "WHERE email='ignored@safe.example'",
                ("invalid\r\nBcc:leak@example.test",),
            )
        self.resnapshot("invalid-but-original-v9-signed-contacts")
        result=self.cli()
        self.assertEqual(result.returncode,2)
        self.assertNotIn("Bcc:leak",result.stderr+result.stdout)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_contacts_snapshots"
            ).fetchone()[0],0)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "old original ContactBook optional source needs nonroot")
class NativeV10OriginalContactsAbsentTests(unittest.TestCase):
    def test_missing_old_contact_store_is_not_silently_an_empty_authorized_list(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        private=f.original.root/"core-without-prior-contactbook"
        private.mkdir(mode=0o700)
        core=NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=private/"authority.sqlite",runtime_uid=os.geteuid(),
            principal_id="original-owner",tenant_id="original-project",
            operator_mail_metadata_allowed=True,
        ))
        with self.assertRaises(NativeV10LegacyContactsDenied):
            core.original_contacts.audit()
        with self.assertRaises(NativeV10LegacyContactsDenied):
            core.original_contacts.archive_by_host(
                expected_generation=0,authorized_operator="original-owner",
                operator_confirmed=True,
            )
        self.assertFalse(core.status()["live_cutover_authorized"])
        with sqlite3.connect(private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_original_contacts_snapshots"
            ).fetchone()[0],0)


if __name__=="__main__":
    unittest.main()

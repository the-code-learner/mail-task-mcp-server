"""Actual old v9 mailbox headers/bodies, saved/ignored contacts, tracking
approvals and Unsubscribe HMAC EXACT source-pinned V3 migration tests.

All original v9 constructors and public APIs operate ONLY against a
separate throwaway fixture tree. The auditors never construct these writers
or access IMAP/SMTP/HTTP, Portainer or live production volumes.
"""
from __future__ import annotations

from contextlib import closing,redirect_stdout
from io import StringIO
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import test_v10_manifest_pinned_five_store_preflight as prior_five
from postmaster.contacts_v984 import ContactBook
from postmaster.mailbox_cache_v963 import MailboxCacheStore
from postmaster.tracking_policy_v984 import TrackingApprovalStore
from postmaster.unsubscribe import UnsubscribeManager
from test_v10_core_candidate_copy_parity import _edit_frozen
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade
from v10_external_config_audit import read_private_env_values
from v10_install_preflight import preflight_upgrade,main
from v10_strict_eight_store_preflight import (
    V10StrictEightStoreDenied,audit_strict_eight_store_v10_backup,
)


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "real original POSIX backup permission tests need nonroot CI")
class ActualEightStoreMailAndContactUpgradeTests(unittest.TestCase):
    def setUp(self):
        prev=prior_five.OriginalV3ManifestFiveStoreUpgradeTests(
            "test_exact_five_original_sources_crypto_accounts_skills_and_vectors"
        )
        prev.setUp()
        self.prev=prev
        self.addCleanup(prev.doCleanups)
        self.root=prev.root
        self.data=prev.prev.data
        self.code=prev.prev.code
        self.cache=MailboxCacheStore(db_path=str(self.data/"mailbox_cache.db"))
        timestamp="2026-12-01T10:00:00+00:00"
        self.cache.replace_mailboxes(
            "fixture",
            [{"name":"INBOX","role":"received","flags":["\\HasNoChildren"]},
             {"name":"Sent","role":"sent","flags":[]}],
            synced_at=timestamp,
        )
        self.rawmail=(
            b"From: sender@example.test\r\nTo: receiver@example.test\r\n"
            b"Subject: Real original source stored bytes\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"\r\nDo not lose original raw RFC5322 bytes\x00\xff"
        )
        self.resource_body=b"\x89PNG\r\n\x1a\noriginal-binary-remote-image"
        with self.cache._lock,self.cache._connect() as db:
            db.execute(
                "INSERT INTO mailbox_cache_state"
                "(account_id,mailbox,uidvalidity,highest_uid,message_count)"
                " VALUES ('fixture','INBOX',123,41,1)"
            )
            db.execute(
                "INSERT INTO mailbox_cache_messages"
                "(account_id,mailbox,uid,uid_int,subject,from_text,"
                " header_bytes,raw_bytes,body_text,cached_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    "fixture","INBOX","41",41,"Historical message",
                    "sender@example.test",b"header\x00bytes",self.rawmail,
                    "Do not lose original message",timestamp,
                ),
            )
        self.resource=self.cache.put_resource(
            cache_key="fixture\x1fINBOX\x1f41\x1fhash-original",
            account_id="fixture",mailbox="INBOX",uid="41",
            url="https://example.test/blocked-track.png",
            url_hash="hash-original",content_type="image/png",
            body=self.resource_body,http_status=200,
            redirect_location="",classification="user-approved",
            tracking_score=0,
        )
        self.book=ContactBook(db_path=str(self.data/"contacts-v984.db"))
        self.book.save(
            email="saved.person@example.test",name="Historical saved contact",
            note="Private original v9 contact note",
            owner_id="fixture",project_id="project-a",
            source_account_id="fixture",
        )
        self.book.set_ignored(
            email="ignored.person@example.test",ignored=True,
            source_account_id="fixture",
        )
        self.approvals=TrackingApprovalStore(
            db_path=str(self.data/"tracking-approvals-v990.db")
        )
        self.intent={
            "operation":"send_email",
            "subject":"historical-original",
            "to":["receiver@example.test"],
            "tracking_disabled":True,
        }
        self.approval=self.approvals.create(
            operation="send_email",intent=self.intent,
            summary={"kind":"operator-approved-tracking-disabled"},
        )
        self.approvals.consume(
            self.approval["preview_id"],
            operation="send_email",intent=self.intent,
        )
        self.pending=self.approvals.create(
            operation="send_email",
            intent={**self.intent,"subject":"another-original"},
        )
        original_key=self.data/"unsubscribe.key"
        original_key.write_bytes(b"U"*48)
        original_key.chmod(0o600)
        self.unsubscribe=UnsubscribeManager(
            key_path=str(original_key),
            public_base_url="https://postmaster.example.test",
        )
        self.capability=self.unsubscribe.sign_delivery("dlv_historical-v9")
        self.assertEqual(self.unsubscribe.resolve(self.capability),"dlv_historical-v9")

        self.old=dict(prev.old)
        self.new=dict(prev.new)
        self.old["MAILBOX_CACHE_DB_PATH"]="/data/mailbox_cache.db"
        self.new["MAILBOX_CACHE_DB_PATH"]="/data/mailbox_cache.db"
        self.old["UNSUBSCRIBE_KEY_PATH"]="/data/unsubscribe.key"
        self.new["UNSUBSCRIBE_KEY_PATH"]="/data/unsubscribe.key"
        prev.prev._write_env(prev.old_env,self.old)
        prev.prev._write_env(prev.new_env,self.new)
        # Entire two-volume original backup V3 rebuilt AFTER adding all
        # actual historical user mail/contacts/preferences data.
        self.backup=self.root/"eight-source-pinned-v3"
        self.stage=self.root/"eight-stage-copy"
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        self.manifest=self.backup/"postmaster-v9-backup-manifest.json"
        self.pin=hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pin,
            protected=(self.data,self.code),
        )
        self.old_env=prev.old_env
        self.new_env=prev.new_env

    def audit(self,**kwargs):
        return audit_strict_eight_store_v10_backup(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin,
            old_environment=read_private_env_values(self.old_env),
            candidate_environment=read_private_env_values(self.new_env),
            **kwargs,
        )

    def unified(self,**kwargs):
        return preflight_upgrade(
            staged=self.stage,original_backup=self.backup,
            pinned_manifest_sha256=self.pin,
            old_environment=self.old_env,
            candidate_environment=self.new_env,
            runtime_uid=os.getuid(),
            **kwargs,
        )

    def test_exact_v3_source_eight_stores_preserves_all_original_mail_and_secrets(self):
        result=self.audit()
        self.assertTrue(result["strict_five_store_source_pinned"])
        self.assertTrue(result["strict_eight_store_source_pinned"])
        self.assertEqual(result["knowledge_original_items"],3)
        self.assertEqual(result["original_mail_accounts"],2)
        self.assertEqual(result["mailbox_original_messages"],1)
        self.assertEqual(result["mailbox_original_raw_bodies"],1)
        self.assertEqual(result["mailbox_original_remote_resources"],1)
        self.assertEqual(result["contacts_original_saved"],1)
        self.assertEqual(result["contacts_original_ignored"],1)
        self.assertEqual(result["tracking_original_one_use_approvals"],2)
        self.assertEqual(result["tracking_original_consumed_approvals"],1)
        self.assertTrue(result["unsubscribe_original_key_bytes_preserved"])
        self.assertGreaterEqual(result["additional_original_tables_compared"],7)
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(self.audit(),result)
        self.assertNotIn("Private original v9 contact note",repr(result))

    def test_unified_preflight_implies_original_five_and_four_store_proofs(self):
        result=self.unified(strict_eight_store=True)
        self.assertTrue(result["ok"])
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertTrue(result["strict_five_store_source_pinned"])
        self.assertTrue(result["strict_eight_store_source_pinned"])
        self.assertFalse(result["requires_strict_four_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["requires_strict_five_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["requires_strict_eight_store_or_versioned_legacy_adapter"])
        self.assertEqual(result["strict_eight_store_mailbox_messages"],1)
        self.assertEqual(result["strict_eight_store_saved_contacts"],1)
        self.assertEqual(result["strict_eight_store_ignored_contacts"],1)
        self.assertEqual(result["strict_eight_store_consumed_tracking_approvals"],1)
        self.assertTrue(result["strict_eight_store_unsubscribe_key_preserved"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_previous_five_store_result_never_claims_mail_cache_or_contacts(self):
        result=self.unified(strict_five_store=True)
        self.assertTrue(result["strict_five_store_source_pinned"])
        self.assertFalse(result["strict_eight_store_source_pinned"])
        self.assertTrue(result["requires_strict_eight_store_or_versioned_legacy_adapter"])
        self.assertEqual(result["strict_eight_store_mailbox_messages"],0)
        self.assertFalse(result["live_cutover_authorized"])

    def test_safely_reopen_original_cached_raw_mail_contacts_and_unsub_on_disposable_restore(self):
        restore=self.root/"third-independent-restore"
        restore.mkdir(mode=0o700)
        for name in ("mailbox_cache.db","contacts-v984.db","unsubscribe.key"):
            shutil.copyfile(self.stage/"data"/name,restore/name)
        (restore/"unsubscribe.key").chmod(0o600)
        cache=MailboxCacheStore(db_path=str(restore/"mailbox_cache.db"))
        book=ContactBook(db_path=str(restore/"contacts-v984.db"))
        signer=UnsubscribeManager(
            key_path=str(restore/"unsubscribe.key"),
            public_base_url="https://postmaster.example.test",
        )
        self.assertEqual(cache.raw_message("fixture","INBOX","41"),self.rawmail)
        self.assertEqual(
            cache.get_resource(self.resource["cache_key"])["body"],self.resource_body,
        )
        self.assertEqual(book.status_map()["ignored.person@example.test"],"ignored")
        saved=book.list(status="saved")["contacts"]
        self.assertEqual(saved[0]["note"],"Private original v9 contact note")
        self.assertEqual(signer.resolve(self.capability),"dlv_historical-v9")
        self.assertTrue(self.audit()["strict_eight_store_source_pinned"])

    def test_full_eight_store_cli_does_not_log_email_raw_bodies_or_private_keys(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--upgrade","--strict-eight-store",
                "--staged",str(self.stage),
                "--original-backup",str(self.backup),
                "--backup-manifest-sha256",self.pin,
                "--old-private-env",str(self.old_env),
                "--candidate-env",str(self.new_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,0,out.getvalue())
        payload=json.loads(out.getvalue())
        self.assertTrue(payload["strict_eight_store_source_pinned"])
        self.assertFalse(payload["live_cutover_authorized"])
        for secret in (
            "Private original v9 contact note","receiver@example.test",
            "saved.person@example.test","ignored.person@example.test",
            "Do not lose original","dummy-private-never-log",
            str(self.root),
        ):
            self.assertNotIn(secret,out.getvalue())

    def test_source_pinned_manifest_hash_cannot_be_forged_from_target(self):
        self.pin="0"*64
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_mailbox_message_deletion_denies_even_if_mailbox_count_unchanged(self):
        with _edit_frozen(self.stage/"data"/"mailbox_cache.db") as db:
            db.execute("DELETE FROM mailbox_cache_messages WHERE uid='41'")
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_raw_message_body_bytes_changed_denies(self):
        with _edit_frozen(self.stage/"data"/"mailbox_cache.db") as db:
            db.execute(
                "UPDATE mailbox_cache_messages SET raw_bytes=?",
                (sqlite3.Binary(b"some-other-valid-email"),),
            )
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_remote_image_resource_bytes_lost_denies(self):
        with _edit_frozen(self.stage/"data"/"mailbox_cache.db") as db:
            db.execute("UPDATE mailbox_cache_remote_resources SET body=NULL")
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_mailbox_flags_or_uidvalidity_mismatch_denies(self):
        with _edit_frozen(self.stage/"data"/"mailbox_cache.db") as db:
            db.execute("UPDATE mailbox_cache_state SET uidvalidity=456")
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_ignored_original_contact_not_silently_deleted_or_reclassified(self):
        with _edit_frozen(self.stage/"data"/"contacts-v984.db") as db:
            db.execute(
                "UPDATE contacts_v984 SET status='saved' "
                "WHERE email='ignored.person@example.test'"
            )
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_contact_private_note_and_scope_preserved(self):
        with _edit_frozen(self.stage/"data"/"contacts-v984.db") as db:
            db.execute(
                "UPDATE contacts_v984 SET note='',project_id='' "
                "WHERE email='saved.person@example.test'"
            )
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_consumed_approval_cannot_be_reusable_again_after_migration(self):
        with _edit_frozen(self.stage/"data"/"tracking-approvals-v990.db") as db:
            db.execute(
                "UPDATE tracking_disable_approvals SET consumed_at=NULL "
                "WHERE id=?",(self.approval["preview_id"],),
            )
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_unconsumed_approval_cannot_be_marked_consumed_during_migration(self):
        with _edit_frozen(self.stage/"data"/"tracking-approvals-v990.db") as db:
            db.execute(
                "UPDATE tracking_disable_approvals SET consumed_at=created_at "
                "WHERE id=?",(self.pending["preview_id"],),
            )
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_unsubscribe_capability_key_rotated_denies(self):
        key=self.stage/"data"/"unsubscribe.key"
        key.write_bytes(b"Z"*48)
        key.chmod(0o600)
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_unsubscribe_raw_key_normalization_denied_even_if_effective_key_equal(self):
        key=self.stage/"data"/"unsubscribe.key"
        original=self.backup/"data"/"unsubscribe.key"
        # Underlying original v9 runtime strips newline, but migration
        # MUST preserve literal secret bytes even when same effective key.
        original.write_bytes(b"U"*48+b"\n")
        key.write_bytes(b"U"*48)
        self.pin=self.pin  # original manifest remains independently pinned
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_source_mailbox_database_tamper_blocks_external_manifest_proof(self):
        src=self.backup/"data"/"mailbox_cache.db"
        with _edit_frozen(src) as db:
            db.execute("UPDATE mailbox_cache_messages SET seen=1")
        shutil.copyfile(src,self.stage/"data"/"mailbox_cache.db")
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_missing_original_contact_store_requires_explicit_adapter(self):
        (self.stage/"data"/"contacts-v984.db").unlink()
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_missing_tracking_approval_history_is_not_a_blank_recreation(self):
        (self.stage/"data"/"tracking-approvals-v990.db").unlink()
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_original_uncheckpointed_mailbox_wal_sidecar_denies(self):
        (self.stage/"data"/"mailbox_cache.db-wal").write_bytes(b"uncommitted")
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_v10_additive_mailbox_columns_and_tables_do_not_erase_original(self):
        with _edit_frozen(self.stage/"data"/"mailbox_cache.db") as db:
            db.execute("ALTER TABLE mailbox_cache_messages ADD COLUMN v10_optional_label TEXT")
            db.execute("CREATE TABLE v10_additive_cache_metadata(key TEXT PRIMARY KEY)")
        self.assertTrue(self.audit()["strict_eight_store_source_pinned"])

    def test_default_mailbox_db_missing_but_other_stores_untouched_denies(self):
        old=dict(self.old)
        new=dict(self.new)
        old["MAILBOX_CACHE_DB_PATH"]="/data/unknown-cache.db"
        new["MAILBOX_CACHE_DB_PATH"]="/data/unknown-cache.db"
        self.prev.prev._write_env(self.old_env,old)
        self.prev.prev._write_env(self.new_env,new)
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_unsubscribe_key_outside_recorded_volume_requires_adapter(self):
        old=dict(self.old)
        new=dict(self.new)
        old["UNSUBSCRIBE_KEY_PATH"]="/opt/postmaster/secret/unsubscribe.key"
        new["UNSUBSCRIBE_KEY_PATH"]=(
            "/data/.postmaster-v10-migration/legacy-code/secret/unsubscribe.key"
        )
        self.prev.prev._write_env(self.old_env,old)
        self.prev.prev._write_env(self.new_env,new)
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_fresh_install_refuses_historical_eight_store_flag(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--fresh","--strict-eight-store",
                "--staged",str(self.stage),
                "--candidate-env",str(self.new_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,2)
        self.assertFalse(json.loads(out.getvalue())["live_cutover_authorized"])

    def test_original_eight_store_row_budget_denies_partial_preservation(self):
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit(max_rows=4)

    def test_unsubscribe_key_world_readable_or_symlink_denied(self):
        key=self.stage/"data"/"unsubscribe.key"
        key.chmod(0o644)
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()
        key.chmod(0o600)
        outside=self.root/"unsafe-outside-unsubscribe"
        outside.write_bytes(key.read_bytes())
        key.unlink()
        key.symlink_to(outside)
        with self.assertRaises(V10StrictEightStoreDenied):
            self.audit()

    def test_old_five_store_upgrade_unproved_new_mail_state_never_authorized(self):
        result=self.unified(strict_five_store=True)
        self.assertTrue(result["ok"])
        self.assertFalse(result["strict_eight_store_source_pinned"])
        self.assertTrue(result["requires_strict_eight_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["live_cutover_authorized"])


if __name__=="__main__":
    unittest.main()

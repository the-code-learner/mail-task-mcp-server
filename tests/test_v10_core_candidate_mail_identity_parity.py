"""Four-store original-source migration proof: real v9 MailAccountStore + keys.

No SMTP, IMAP, HTTP, Docker or Portainer interactions; original Postmaster
writers are used only on isolated fixture files, and restore tests use a
separate throwaway clone. Verification itself never constructs any writer.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from postmaster.account_store import MailAccountStore
from postmaster.core_candidate_mail_identity_parity_v10 import (
    FrozenMailIdentityParityDenied,
    prove_frozen_four_store_mail_identity_parity_v10,
)
# Import the original fixture module as a namespace rather than binding
# its unittest.TestCase class here: otherwise unittest discover executes the
# older 23 tests a second time and inflates CI coverage counts.
import test_v10_core_candidate_copy_parity as legacy_parity_fixtures


class FourStoreOriginalAccountAndKeys(unittest.TestCase):
    def setUp(self):
        # Original FileStore, actual SchedulerEngine autonomous mail queue,
        # EmailAnalyticsStore and generic tracked-file fixtures already have
        # exact original SOURCE and staged copies via this canonical fixture.
        self.three=legacy_parity_fixtures.FullOriginalToTargetParity(
            "test_real_original_three_store_exact_preservation_and_dedup"
        )
        self.three.setUp()
        self.addCleanup(self.three.doCleanups)
        self.root=self.three.root
        source=self.root/"original-live-fixture"
        source_db=source/"mail_accounts.db"
        source_key=source/"mail_accounts.key"
        with patch.dict(os.environ,{"MAIL_EMAIL":"","MAIL_PASSWORD":""}):
            self.live=MailAccountStore(
                db_path=str(source_db),key_path=str(source_key),
            )
            self.live.save_account(
                account_id="fixture",label="Private synthetic sender",
                email_address="sender@example.test",
                imap_host="imap.example.test",imap_port=993,
                imap_security="ssl",imap_username="sender@example.test",
                imap_password="private-fixture-imap-STRONG-never-expose",
                smtp_host="smtp.example.test",smtp_port=465,
                smtp_security="ssl",smtp_username="sender@example.test",
                smtp_password="private-fixture-smtp-STRONG-never-expose",
                sent_mailbox="Sent",draft_mailbox="Drafts",
                inbox_mailbox="INBOX",junk_mailbox="Junk",
                enabled=True,make_default=True,tracking_default=True,
            )
            # Preserve a second, disabled historical account rather than
            # dropping it because it cannot be selected for new outgoing mail.
            self.live.save_account(
                account_id="archived",label="Historic disabled account",
                email_address="archived@example.test",
                imap_host="imap.example.test",imap_port=993,
                imap_security="ssl",imap_username="archived@example.test",
                imap_password="private-archived-imap",
                smtp_host="smtp.example.test",smtp_port=465,
                smtp_security="ssl",smtp_username="archived@example.test",
                smtp_password="private-archived-smtp",
                sent_mailbox="Sent",draft_mailbox="Drafts",
                inbox_mailbox="INBOX",junk_mailbox="Junk",
                enabled=True,make_default=False,tracking_default=False,
            )
            # Original v9 MailAccountStore.save_account calls get_account(),
            # which refuses disabled identities even after persisting them.
            # Create with its supported API first, then model a previously
            # disabled historical account in this disposable fixture DB.
            with self.live._connect() as legacy_db:
                legacy_db.execute(
                    "UPDATE mail_accounts SET enabled=0 WHERE id='archived'"
                )
        self.original={**self.three.original}
        self.staged={**self.three.staged}
        self.original["mail_accounts"]=self.three.original_dir/"mail_accounts.db"
        self.staged["mail_accounts"]=self.three.staged_dir/"mail_accounts.db"
        legacy_parity_fixtures._snapshot(source_db,self.original["mail_accounts"])
        shutil.copyfile(self.original["mail_accounts"],self.staged["mail_accounts"])
        self.original_keys={
            "mail_accounts":self.three.original_dir/"mail_accounts.key",
            "tracking":self.three.original_dir/"email_analytics.key",
        }
        self.staged_keys={
            "mail_accounts":self.three.staged_dir/"mail_accounts.key",
            "tracking":self.three.staged_dir/"email_analytics.key",
        }
        shutil.copyfile(source_key,self.original_keys["mail_accounts"])
        shutil.copyfile(source_key,self.staged_keys["mail_accounts"])
        # The real EmailAnalyticsStore has generated original random binary
        # HMAC bytes; migration must preserve those bytes WITHOUT .strip().
        source_tracking_key=source/"analytics.key"
        self.assertTrue(source_tracking_key.is_file())
        shutil.copyfile(source_tracking_key,self.original_keys["tracking"])
        shutil.copyfile(source_tracking_key,self.staged_keys["tracking"])
        for path in [*self.original_keys.values(),*self.staged_keys.values()]:
            path.chmod(0o600)
        self.pins={
            **self.three.pin,
            "mail_accounts":hashlib.sha256(
                self.original["mail_accounts"].read_bytes()
            ).hexdigest(),
        }
        self.key_pins={
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in self.original_keys.items()
        }

    def check(self,**kwargs):
        return prove_frozen_four_store_mail_identity_parity_v10(
            original=self.original,staged=self.staged,
            expected_original_database_sha256=self.pins,
            original_keys=self.original_keys,staged_keys=self.staged_keys,
            expected_original_key_sha256=self.key_pins,
            original_file_root=self.three.original_file_root,
            staged_file_root=self.three.staged_file_root,
            **kwargs,
        )

    def refresh_pin(self,name):
        self.pins[name]=hashlib.sha256(self.original[name].read_bytes()).hexdigest()

    def refresh_key_pin(self,name):
        self.key_pins[name]=hashlib.sha256(self.original_keys[name].read_bytes()).hexdigest()

    def test_exact_four_store_copy_preserves_historic_disabled_and_default(self):
        receipt=self.check()
        self.assertEqual(receipt.original_account_count,2)
        self.assertEqual(receipt.original_default_account_count,1)
        self.assertEqual(receipt.original_encrypted_secrets_decrypted,4)
        self.assertEqual(receipt.pending_scheduled_mail_accounts_reconciled,1)
        self.assertTrue(receipt.tracking_original_hmac_bytes_preserved)
        self.assertTrue(receipt.four_store_only)
        self.assertFalse(receipt.production_migration_authorized)
        self.assertFalse(receipt.smtp_or_imap_connections_attempted)
        self.assertEqual(receipt,self.check())
        self.assertGreater(receipt.original_database_rows_compared,12)
        self.assertGreater(receipt.original_database_tables_compared,14)

    def test_actual_original_mail_api_reopens_isolated_target_without_secret_reset(self):
        # The test separately copies the target into a THIRD, disposable area;
        # the auditor never instantiates a writer against actual staged data.
        restore=self.root/"app-restore-again"
        restore.mkdir(mode=0o700)
        db=restore/"mail_accounts.db"
        key=restore/"mail_accounts.key"
        shutil.copyfile(self.staged["mail_accounts"],db)
        shutil.copyfile(self.staged_keys["mail_accounts"],key)
        key.chmod(0o600)
        with patch.dict(os.environ,{"MAIL_EMAIL":"","MAIL_PASSWORD":""}):
            reopened=MailAccountStore(db_path=str(db),key_path=str(key))
            accounts=reopened.list_accounts()
            self.assertEqual({row["id"] for row in accounts},{"fixture","archived"})
            self.assertEqual(len([r for r in accounts if r["is_default"]]),1)
            active=reopened.get_account("fixture",include_secrets=True)
            self.assertEqual(active["imap_password"],
                             "private-fixture-imap-STRONG-never-expose")
            self.assertEqual(active["smtp_password"],
                             "private-fixture-smtp-STRONG-never-expose")
        self.assertTrue(self.check().four_store_only)

    def test_original_encryption_key_has_same_bytes_in_both_stages(self):
        self.assertEqual(
            self.original_keys["mail_accounts"].read_bytes(),
            self.staged_keys["mail_accounts"].read_bytes(),
        )
        self.assertTrue(self.check().four_store_only)

    def test_normalizing_original_fernet_key_newline_is_rejected(self):
        path=self.staged_keys["mail_accounts"]
        original=path.read_bytes()
        self.assertTrue(original.endswith(b"\n"))
        path.write_bytes(original.rstrip(b"\n"))
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"key bytes changed"):
            self.check()

    def test_rotated_fernet_key_refused_even_when_valid(self):
        self.staged_keys["mail_accounts"].write_bytes(Fernet.generate_key()+b"\n")
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"key bytes changed"):
            self.check()

    def test_modified_tracking_hmac_key_is_refused(self):
        self.staged_keys["tracking"].write_bytes(b"X"*32)
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"key bytes changed"):
            self.check()

    def test_binary_tracking_key_with_boundary_whitespace_requires_restart_adapter(self):
        key=b"\t"+b"Q"*30+b"\n"
        self.assertEqual(len(key),32)
        self.original_keys["tracking"].write_bytes(key)
        self.staged_keys["tracking"].write_bytes(key)
        self.refresh_key_pin("tracking")
        # Raw bytes are preserved, but the original v9 first-start
        # and later .strip() reload differ. Byte parity is NOT enough
        # to authorize migration of historical tracking HMACs.
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_original_tracking_hmac_key_truncated_requires_operator_review(self):
        self.original_keys["tracking"].write_bytes(b"too-short")
        self.staged_keys["tracking"].write_bytes(b"too-short")
        self.refresh_key_pin("tracking")
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"HMAC"):
            self.check()

    def test_original_source_mail_key_pin_cannot_be_recomputed_from_target(self):
        key=self.original_keys["mail_accounts"]
        key.write_bytes(Fernet.generate_key()+b"\n")
        shutil.copyfile(key,self.staged_keys["mail_accounts"])
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"digest pin"):
            self.check()

    def test_original_mail_database_sha_pin_blocks_source_modification(self):
        with legacy_parity_fixtures._edit_frozen(self.original["mail_accounts"]) as db:
            db.execute("UPDATE mail_accounts SET label='source rewritten'")
        shutil.copyfile(self.original["mail_accounts"],self.staged["mail_accounts"])
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_migrated_account_deleted_but_other_accounts_usable_denied(self):
        with legacy_parity_fixtures._edit_frozen(self.staged["mail_accounts"]) as db:
            db.execute("DELETE FROM mail_accounts WHERE id='archived'")
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_default_account_preference_changes_are_not_lossless(self):
        with legacy_parity_fixtures._edit_frozen(self.staged["mail_accounts"]) as db:
            db.execute("UPDATE mail_accounts SET is_default=0 WHERE id='fixture'")
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_another_valid_smtp_credential_still_counts_as_changed(self):
        # The new ciphertext would decrypt but no longer correspond to the
        # original secret; original per-column typed row parity catches it.
        old=self.original_keys["mail_accounts"].read_bytes().strip()
        injected=Fernet(old).encrypt(b"changed-other-password").decode("ascii")
        with legacy_parity_fixtures._edit_frozen(self.staged["mail_accounts"]) as db:
            db.execute("UPDATE mail_accounts SET smtp_password_enc=? WHERE id='fixture'",
                       (injected,))
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_corrupted_encrypted_imap_secret_fails_closed(self):
        with legacy_parity_fixtures._edit_frozen(self.staged["mail_accounts"]) as db:
            db.execute("UPDATE mail_accounts SET imap_password_enc='not-a-token'")
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"ciphertext"):
            self.check()

    def test_pending_scheduled_mail_requires_original_enabled_sender(self):
        # Both DBs are consistent and SHA-pinned, but the pending SMTP job
        # must not silently bind to a different or disabled original account.
        for patch_sql in (
            "UPDATE mail_accounts SET enabled=0 WHERE id='fixture'",
            "UPDATE mail_accounts SET email_address='different@example.test' WHERE id='fixture'",
        ):
            with self.subTest(patch_sql=patch_sql):
                with legacy_parity_fixtures._edit_frozen(self.original["mail_accounts"]) as db:
                    db.execute(patch_sql)
                shutil.copyfile(self.original["mail_accounts"],self.staged["mail_accounts"])
                self.refresh_pin("mail_accounts")
                with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"pending mail account"):
                    self.check()
                # Reset only the disposable source/target account snapshots
                # from the real original fixture before another variant.
                legacy_parity_fixtures._snapshot(Path(self.live.db_path),self.original["mail_accounts"])
                shutil.copyfile(self.original["mail_accounts"],self.staged["mail_accounts"])
                self.refresh_pin("mail_accounts")

    def test_pending_job_original_sender_email_mismatch_denied(self):
        # A completely valid account DB + queue can still be inconsistent.
        # This is not a byte-parity failure: both halves are pinned after
        # constructing a synthetic historical mistake.
        import json
        with legacy_parity_fixtures._edit_frozen(self.original["scheduler"]) as db:
            obj=json.loads(db.execute("SELECT payload_json FROM jobs").fetchone()[0])
            obj["sender_address"]="wrong@example.test"
            db.execute("UPDATE jobs SET payload_json=?",(json.dumps(obj),))
        shutil.copyfile(self.original["scheduler"],self.staged["scheduler"])
        self.refresh_pin("scheduler")
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"pending mail account"):
            self.check()

    def test_historical_completed_mail_does_not_require_recreating_deleted_account(self):
        with legacy_parity_fixtures._edit_frozen(self.original["scheduler"]) as db:
            db.execute("UPDATE jobs SET status='completed',next_run_utc=NULL")
        shutil.copyfile(self.original["scheduler"],self.staged["scheduler"])
        self.refresh_pin("scheduler")
        # A disabled historical account and its ciphertext must still be
        # copied, but completed mail never needs an active outgoing sender.
        with legacy_parity_fixtures._edit_frozen(self.original["mail_accounts"]) as db:
            db.execute("UPDATE mail_accounts SET enabled=0 WHERE id='fixture'")
        shutil.copyfile(self.original["mail_accounts"],self.staged["mail_accounts"])
        self.refresh_pin("mail_accounts")
        self.assertEqual(self.check().pending_scheduled_mail_accounts_reconciled,0)

    def test_original_mail_metadata_table_and_values_not_dropped(self):
        with legacy_parity_fixtures._edit_frozen(self.staged["mail_accounts"]) as db:
            db.execute("DROP TABLE mail_accounts_meta")
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_v10_can_add_optional_account_column_without_dropping_originals(self):
        with legacy_parity_fixtures._edit_frozen(self.staged["mail_accounts"]) as db:
            db.execute("ALTER TABLE mail_accounts ADD COLUMN v10_optional_profile TEXT")
        self.assertTrue(self.check().four_store_only)

    def test_missing_original_account_database_requires_explicit_adapter(self):
        self.staged["mail_accounts"].unlink()
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_symlinked_private_key_cannot_reference_outside_of_snapshot(self):
        original=self.staged_keys["mail_accounts"]
        outside=self.root/"unsafe-external-fernet.key"
        outside.write_bytes(original.read_bytes())
        outside.chmod(0o600)
        original.unlink()
        original.symlink_to(outside)
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check()

    def test_key_world_readable_and_hardlinked_rejected(self):
        key=self.staged_keys["tracking"]
        key.chmod(0o644)
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"permissions"):
            self.check()
        key.chmod(0o600)
        alias=self.root/"same-inode"
        os.link(key,alias)
        with self.assertRaisesRegex(FrozenMailIdentityParityDenied,"permissions"):
            self.check()

    def test_bounded_snapshot_cannot_claim_partial_success(self):
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check(max_db_bytes=256)
        with self.assertRaises(FrozenMailIdentityParityDenied):
            self.check(max_rows=5)

    def test_reports_never_expose_secret_key_or_recipient(self):
        report=repr(self.check())
        for forbidden in (
            "private-fixture-imap","private-fixture-smtp",
            "archived@example.test","person@example.test",
            self.original_keys["mail_accounts"].read_bytes().decode("ascii").strip(),
        ):
            self.assertNotIn(forbidden,report)


if __name__=="__main__":
    unittest.main()

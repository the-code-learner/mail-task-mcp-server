"""Sealed append-only local opt-outs with original v9/v10 full-state evidence.

The original v9 Sent/ContactBook/tracking data is NOT treated as
consent and local opt-outs do NOT make the native Core SMTP-capable.
"""
from __future__ import annotations

import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from postmaster.v10_core_suppression_registry import NativeV10SuppressionDenied
from postmaster.v10_core_mail_drafts import NativeV10MailDraftDenied
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_full_real_app_upgrade_pipeline import CompleteOriginalStateToCandidateUpgrade
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original-v9 encrypted account requires nonroot Core")
class NativeV10OptOutEvidenceTests(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare_all()
        self.f=fixture
        self.private=fixture.original.root/"append-only-local-optout-core"
        self.private.mkdir(mode=0o700)

    def core(self,*,actor="original-owner",tenant="original-project",
             private=None,operator=True):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),principal_id=actor,tenant_id=tenant,
            operator_mail_metadata_allowed=operator,
        ))

    @staticmethod
    def draft(core,*,key="local-suppression-native-draft-key-001"):
        return core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["direct@safe.example"],cc=["copy@safe.example"],
            bcc=["hidden@safe.example"],subject="Local opt-out is not consent",
            text_body="NATIVE-SEPARATE-CORE-OPT-OUT-PRIVATE-BODY",
            idempotency_key=key,
        )["draft_id"]

    @staticmethod
    def allow(core):
        return core.recipient_policy.replace_by_host(
            account_id="migration-mail-account",
            allow_emails=[],allow_domains=["safe.example"],deny_emails=[],
            expected_generation=0,
            authorized_operator=core.settings.principal_id,
            operator_confirmed=True,
        )

    @staticmethod
    def append(core,*,emails=None,generation=0,source="explicit_opt_out",
               evidence="confirmed-optout-event-2026-001",operator=None,
               confirmed=True):
        return core.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=emails if emails is not None
                           else ["hidden@safe.example"],
            source_kind=source,evidence_ref=evidence,
            expected_generation=generation,
            authorized_operator=operator or core.settings.principal_id,
            operator_confirmed=confirmed,
        )

    def test_missing_registry_denies_clearance_and_old_sent_is_not_consent(self):
        core=self.core()
        draft=self.draft(core)
        result=core.suppression_registry.check_draft(draft_id=draft)
        self.assertFalse(result["local_suppression_snapshot_configured"])
        self.assertEqual(result["locally_blocked_recipient_count"],0)
        self.assertFalse(result["local_suppression_clear"])
        self.assertFalse(result["authoritative_optout_ingestion_complete"])
        self.assertFalse(result["suppression_policy_verified"])
        self.assertTrue(result["all_roles_checked_including_bcc"])
        self.assertFalse(result["approved_to_send"])
        self.assertFalse(result["smtp_send_possible"])
        self.assertFalse(core.status()["mail_send_enabled"])
        review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="local-suppression-no-policy-review-001",
        )
        self.assertFalse(review["local_suppression_snapshot_still_current"])
        self.assertFalse(review["local_suppression_check_passed"])
        self.assertFalse(review["approved_to_send"])

    def test_bcc_block_is_sealed_no_plaintext_and_duplicate_append_is_idempotent(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        result=self.append(core)
        self.assertEqual(result["suppression_generation"],1)
        self.assertEqual(result["added_block_count"],1)
        self.assertTrue(result["append_only"])
        check=core.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(check["locally_blocked_recipient_count"],1)
        self.assertFalse(check["local_suppression_clear"])
        self.assertFalse(check["authoritative_optout_ingestion_complete"])
        self.assertTrue(core.recipient_policy.check_draft(
            draft_id=draft,
        )["all_recipients_match_current_allowlist"])
        self.assertFalse(core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="bcc-block-no-send-review-002",
        )["local_suppression_check_passed"])
        second=self.append(core,generation=1)
        self.assertEqual(second["suppression_generation"],1)
        self.assertEqual(second["added_block_count"],0)
        distinct=self.append(
            core,generation=1,
            evidence="distinct-second-optout-evidence-2026-002",
        )
        self.assertEqual(distinct["suppression_generation"],2)
        self.assertEqual(distinct["added_block_count"],0)
        self.assertEqual(distinct["added_evidence_count"],1)
        repeated=self.append(
            core,generation=2,
            evidence="distinct-second-optout-evidence-2026-002",
        )
        self.assertEqual(repeated["suppression_generation"],2)
        self.assertEqual(repeated["added_evidence_count"],0)
        # Multiple independently verified proofs are persisted without
        # ever unblocking the original hidden Bcc address.
        self.assertEqual(core.suppression_registry.check_draft(
            draft_id=draft,
        )["suppression_generation"],2)
        self.assertFalse(core.mail_send_review.list()["requests"][0][
            "local_suppression_snapshot_still_current"
        ])
        raw=(self.private/"authority.sqlite").read_bytes()
        for private in (b"hidden@safe.example",b"confirmed-optout-event-2026-001",
                        b"NATIVE-SEPARATE-CORE-OPT-OUT-PRIVATE-BODY"):
            self.assertNotIn(private,raw)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_monotonic_new_block_invalidates_exact_existing_review(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        earlier=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="local-optout-before-revision-review-003",
        )
        self.assertEqual(earlier["local_suppression_generation_at_review"],0)
        self.assertFalse(earlier["local_suppression_check_passed"])
        self.append(core,emails=["direct@safe.example"])
        stale=core.mail_send_review.list()["requests"][0]
        self.assertEqual(stale["request_id"],earlier["request_id"])
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="local-optout-before-revision-review-003",
            )
        # New opt-out cannot be removed by a later append; new draft
        # revision is necessary before a separate immutable review.
        self.append(core,emails=["hidden@safe.example"],generation=1)
        check=core.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(check["locally_blocked_recipient_count"],2)
        core.mail_drafts.revise(
            draft_id=draft,expected_revision=1,
            account_id="migration-mail-account",
            to=["direct@safe.example"],cc=["copy@safe.example"],
            bcc=["hidden@safe.example"],subject="New review required",
            text_body="New private unsendable revision",
        )
        next_review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=2,
            idempotency_key="local-optout-second-review-004",
        )
        self.assertNotEqual(next_review["request_id"],earlier["request_id"])
        self.assertEqual(next_review["local_suppression_generation_at_review"],2)
        self.assertTrue(next_review["local_suppression_snapshot_still_current"])
        self.assertFalse(next_review["local_suppression_check_passed"])
        self.assertFalse(next_review["approved_to_send"])

    def test_legacy_v1_ciphertext_remains_identical_until_atomic_multi_proof_append(self):
        from postmaster.v10_core_suppression_registry import _canonical
        from postmaster.v10_core_mail_drafts import _bytes
        core=self.core()
        draft=self.draft(core)
        self.allow(core)
        # Reconstruct an exact earlier development-v10 native state,
        # encrypted with its ORIGINAL private key, original HMAC domain,
        # owner/project/account, and original CAS generation.
        legacy=_canonical([{
            "address":"hidden@safe.example",
            "source_kind":"explicit_opt_out",
            "evidence_ref":"legacy-original-proof-2026-1201",
        }],format_version=1)
        old_plaintext=_bytes(legacy)
        old_ciphertext=core.mail_drafts._cipher.encrypt(old_plaintext)
        old_tag=core.suppression_registry._tag(
            owner_id="original-owner",tenant_id="original-project",
            account_id="migration-mail-account",generation=1,
            plaintext=old_plaintext,
        )
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "INSERT INTO v10_core_local_optouts("
                "owner_id,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix"
                ") VALUES(?,?,?,?,?,?,?)",
                (
                    "original-owner","original-project",
                    "migration-mail-account",1,
                    old_ciphertext,old_tag,1700000000,
                ),
            )
        rebooted=self.core()
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            before=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()
            self.assertEqual(before,(1,old_ciphertext,old_tag))
        decision=rebooted.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(decision["locally_blocked_recipient_count"],1)
        self.assertEqual(decision["suppression_generation"],1)
        # A pinned v1 backup is separately restorable by the NEW code
        # without modifying the first v1 original ciphertext.
        v1snap=self.f.original.root/"original-sealed-v1-optout-snapshot"
        v1pin=create_private_snapshot(
            source_core=self.private,destination=v1snap,
            stopped_confirmed=True,
        )["manifest_sha256"]
        result=self.append(
            rebooted,generation=1,
            evidence="independent-new-proof-2026-1207",
        )
        self.assertEqual(result["added_block_count"],0)
        self.assertEqual(result["added_evidence_count"],1)
        self.assertEqual(result["suppression_generation"],2)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            updated=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()
        self.assertEqual(updated[0],2)
        self.assertNotEqual(updated[2],old_tag)
        current=rebooted.suppression_registry._get_in_tx(
            rebooted.broker._connect(),account_id="migration-mail-account",
        )
        document=rebooted.suppression_registry._validated_row(current)
        self.assertEqual(document["format"],2)
        self.assertEqual(len(document["items"]),2)
        self.assertEqual({
            (x["address"],x["source_kind"],x["evidence_ref"])
            for x in document["items"]
        },{
            ("hidden@safe.example","explicit_opt_out",
             "legacy-original-proof-2026-1201"),
            ("hidden@safe.example","explicit_opt_out",
             "independent-new-proof-2026-1207"),
        })
        # The NEW format-v2 private snapshot must authenticate ALL
        # independent proof events with the same original Fernet key.
        v2snap=self.f.original.root/"original-sealed-v2-optout-snapshot"
        v2pin=create_private_snapshot(
            source_core=self.private,destination=v2snap,
            stopped_confirmed=True,
        )["manifest_sha256"]
        v2restored=self.f.original.root/"restored-sealed-v2-core"
        self.assertTrue(restore_private_core_copy(
            snapshot=v2snap,pinned_manifest_sha256=v2pin,
            destination=v2restored,
        )["ok"])
        v2rebooted=self.core(private=v2restored)
        with v2rebooted.broker._lock,v2rebooted.broker._connect() as db:
            v2data=v2rebooted.suppression_registry._validated_row(
                v2rebooted.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                ),
            )
        self.assertEqual(v2data["format"],2)
        self.assertEqual(len(v2data["items"]),2)
        self.assertEqual(v2rebooted.suppression_registry.check_draft(
            draft_id=draft,
        )["suppression_generation"],2)
        v1restored=self.f.original.root/"restored-sealed-v1-core"
        self.assertTrue(restore_private_core_copy(
            snapshot=v1snap,pinned_manifest_sha256=v1pin,
            destination=v1restored,
        )["ok"])
        old=self.core(private=v1restored)
        self.assertEqual(old.suppression_registry.check_draft(
            draft_id=draft,
        )["suppression_generation"],1)
        with sqlite3.connect(v1restored/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT entries_ciphertext FROM v10_core_local_optouts"
            ).fetchone()[0],old_ciphertext)
        # Restoring earlier v10 remains fully reversible; the original
        # independent verified v9 backup also stays intact.
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_new_independent_proof_changes_review_revision_without_unblocking(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        first=self.append(core)
        review=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="multi-proof-before-second-evidence-001",
        )
        self.assertTrue(review["local_suppression_snapshot_still_current"])
        self.assertFalse(review["local_suppression_check_passed"])
        second=self.append(
            core,generation=first["suppression_generation"],
            source="manual_do_not_contact",
            evidence="separate-manual-do-not-contact-2026",
        )
        self.assertEqual(second["added_block_count"],0)
        self.assertEqual(second["added_evidence_count"],1)
        self.assertEqual(second["suppression_generation"],2)
        stale=core.mail_send_review.list()["requests"][0]
        self.assertEqual(stale["request_id"],review["request_id"])
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft,expected_draft_revision=1,
                idempotency_key="multi-proof-before-second-evidence-001",
            )
        self.assertEqual(core.suppression_registry.check_draft(
            draft_id=draft,
        )["locally_blocked_recipient_count"],1)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_duplicate_or_corrupted_v2_proof_fails_closed_at_boot_and_backup(self):
        from postmaster.v10_core_suppression_registry import _canonical
        from postmaster.v10_core_mail_drafts import _bytes
        core=self.core()
        self.append(core)
        second=self.append(
            core,generation=1,evidence="second-unique-proof-reference-2026",
        )
        self.assertEqual(second["suppression_generation"],2)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            old=db.execute("SELECT entries_ciphertext FROM v10_core_local_optouts").fetchone()[0]
            text=core.mail_drafts._cipher.decrypt(old)
            payload=json.loads(text)
            payload["items"].append(dict(payload["items"][0]))
            # Deliberately sign corruption with the original trusted
            # private key: semantic validation must still fail closed.
            plaintext=_bytes(payload)
            signed=core.suppression_registry._tag(
                owner_id="original-owner",tenant_id="original-project",
                account_id="migration-mail-account",generation=2,
                plaintext=plaintext,
            )
            db.execute(
                "UPDATE v10_core_local_optouts SET entries_ciphertext=?,"
                "entries_hmac=?",
                (core.mail_drafts._cipher.encrypt(plaintext),signed),
            )
        with self.assertRaises(NativeV10SuppressionDenied):
            self.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.private,
                destination=self.f.original.root/"bad-v2-local-proof-snapshot",
                stopped_confirmed=True,
            )

    def test_two_independent_core_writers_cas_never_lose_competing_proofs(self):
        first=self.core()
        self.allow(first)
        draft=self.draft(first)
        self.append(first)
        original=first.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="parallel-multi-proof-original-review-001",
        )
        other=self.core()
        barrier=threading.Barrier(2)
        proofs=("simultaneous-independent-proof-A-2026",
                "simultaneous-independent-proof-B-2026")

        def attempt(core,proof):
            barrier.wait(timeout=10)
            try:
                return core.suppression_registry.append_by_host(
                    account_id="migration-mail-account",
                    blocked_emails=["hidden@safe.example"],
                    source_kind="explicit_opt_out",evidence_ref=proof,
                    expected_generation=1,authorized_operator="original-owner",
                    operator_confirmed=True,
                )
            except NativeV10SuppressionDenied as exc:
                return type(exc).__name__

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[
                pool.submit(attempt,instance,proof)
                for instance,proof in ((first,proofs[0]),(other,proofs[1]))
            ]
            outcomes=[future.result(timeout=30) for future in futures]
        succeeded=[x for x in outcomes if isinstance(x,dict)]
        refused=[x for x in outcomes if isinstance(x,str)]
        self.assertEqual(len(succeeded),1)
        self.assertEqual(len(refused),1)
        self.assertEqual(succeeded[0]["suppression_generation"],2)
        self.assertEqual(succeeded[0]["added_block_count"],0)
        self.assertEqual(succeeded[0]["added_evidence_count"],1)
        with first.broker._lock,first.broker._connect() as db:
            row=first.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account",
            )
            state=first.suppression_registry._validated_row(row)
        self.assertEqual(len(state["items"]),2)
        winning={x["evidence_ref"] for x in state["items"]}&set(proofs)
        self.assertEqual(len(winning),1)
        losing=next(x for x in proofs if x not in winning)
        retry=self.append(
            first,generation=2,evidence=losing,
        )
        self.assertEqual(retry["suppression_generation"],3)
        self.assertEqual(retry["added_evidence_count"],1)
        with first.broker._lock,first.broker._connect() as db:
            verified=first.suppression_registry._validated_row(
                first.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                ),
            )
        self.assertEqual(len(verified["items"]),3)
        self.assertTrue(set(proofs).issubset({
            x["evidence_ref"] for x in verified["items"]
        }))
        self.assertFalse(first.mail_send_review.list()["requests"][0][
            "local_suppression_snapshot_still_current"
        ])
        self.assertEqual(original["local_suppression_generation_at_review"],1)
        self.assertFalse(first.status()["mail_send_enabled"])

    def test_full_multi_proof_quota_refuses_truncation_or_overwrite(self):
        from postmaster.v10_core_suppression_registry import _canonical
        from postmaster.v10_core_mail_drafts import _bytes
        core=self.core()
        draft=self.draft(core)
        canonical=_canonical([{
            "address":"hidden@safe.example",
            "source_kind":"explicit_opt_out",
            "evidence_ref":f"capacity-proof-event-2026-{index:04d}",
        } for index in range(2000)],format_version=2)
        plaintext=_bytes(canonical)
        ciphertext=core.mail_drafts._cipher.encrypt(plaintext)
        tag=core.suppression_registry._tag(
            owner_id="original-owner",tenant_id="original-project",
            account_id="migration-mail-account",generation=1,
            plaintext=plaintext,
        )
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "INSERT INTO v10_core_local_optouts("
                "owner_id,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix"
                ") VALUES(?,?,?,?,?,?,?)",
                (
                    "original-owner","original-project",
                    "migration-mail-account",1,ciphertext,tag,1700000000,
                ),
            )
        with self.assertRaises(NativeV10SuppressionDenied):
            self.append(
                core,generation=1,
                evidence="proof-over-hard-cap-2026",
            )
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            preserved=db.execute(
                "SELECT generation,entries_ciphertext,entries_hmac "
                "FROM v10_core_local_optouts"
            ).fetchone()
        self.assertEqual(preserved,(1,ciphertext,tag))
        self.assertEqual(core.suppression_registry.check_draft(
            draft_id=draft,
        )["locally_blocked_recipient_count"],1)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_scope_and_strict_host_evidence_no_plugin_mutators(self):
        core=self.core()
        draft=self.draft(core)
        attempts=(
            {"confirmed":False},
            {"operator":"another-owner"},
            {"generation":True},
            {"generation":12},
            {"source":"untrusted_history"},
            {"evidence":"short"},
            {"emails":[]},
            {"emails":["alice\r\nBcc:exfiltrate@safe.example"]},
        )
        for params in attempts:
            with self.subTest(params=params):
                with self.assertRaises(NativeV10SuppressionDenied):
                    self.append(core,**params)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.append(core)
        with self.assertRaises(NativeV10SuppressionDenied):
            self.append(core,generation=0,emails=["another@safe.example"])
        for actor,tenant in (("other-owner","original-project"),
                             ("original-owner","another-project")):
            other=self.core(actor=actor,tenant=tenant)
            self.assertFalse(other.suppression_registry.check_draft(
                draft_id=self.draft(other,key=f"scoped-{actor}-{tenant}-draft-key-2026"),
            )["local_suppression_snapshot_configured"])
            with self.assertRaises(PermissionError):
                other.suppression_registry.check_draft(draft_id=draft)
        self.assertFalse(hasattr(core.suppression_registry,"remove"))
        self.assertFalse(hasattr(core.suppression_registry,"replace"))
        self.assertIsNone(self.core(operator=False).suppression_registry)

    def test_corrupt_encrypted_evidence_fails_core_boot_and_private_snapshot(self):
        core=self.core()
        self.append(core)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "UPDATE v10_core_local_optouts SET entries_ciphertext=?",
                (b"BAD-SUPPRESSION-CIPHERTEXT",),
            )
        with self.assertRaises(NativeV10SuppressionDenied):
            self.core()
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.private,
                destination=self.f.original.root/"invalid-corrupt-local-optout-snapshot",
                stopped_confirmed=True,
            )

    def test_missing_original_fernet_key_never_recreated_with_policy_only_or_optouts(self):
        for kind in ("policy-only","optout-only"):
            with self.subTest(kind=kind):
                private=self.f.original.root/("missing-original-key-"+kind)
                private.mkdir(mode=0o700)
                original=self.core(private=private)
                if kind=="policy-only":
                    self.allow(original)
                else:
                    self.append(original)
                key=private/"v10-mail-drafts-fernet.key"
                self.assertTrue(key.is_file())
                with sqlite3.connect(private/"authority.sqlite") as db:
                    # Remove the old draft key-format marker to prove the
                    # actual sealed recipient/opt-out row independently
                    # prevents a new key even when there are ZERO drafts.
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM v10_core_mail_drafts"
                    ).fetchone()[0],0)
                    db.execute("DELETE FROM v10_core_mail_draft_key_format")
                key.unlink()
                with self.assertRaises(NativeV10MailDraftDenied):
                    self.core(private=private)
                self.assertFalse(key.exists())
                with sqlite3.connect(private/"authority.sqlite") as db:
                    table=("v10_core_recipient_policy" if kind=="policy-only"
                           else "v10_core_local_optouts")
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM "+table
                    ).fetchone()[0],1)

    def test_copying_sealed_optout_into_another_project_fails_scope_hmac(self):
        core=self.core()
        self.append(core)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            db.execute(
                "INSERT INTO v10_core_local_optouts("
                "owner_id,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix"
                ") SELECT ?,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix "
                "FROM v10_core_local_optouts WHERE owner_id=?",
                ("foreign-owner","original-owner"),
            )
        # Even with a valid original Fernet ciphertext and private tag,
        # relabeling actor/project cannot turn a foreign block into
        # an authenticated local registry.
        with self.assertRaises(NativeV10SuppressionDenied):
            self.core(actor="foreign-owner")

    def test_additive_legacy_v10_review_columns_preserve_old_receipt(self):
        core=self.core()
        draft=self.draft(core)
        prior=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="prior-development-receipt-lossless-005",
        )
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            # Simulate the real earlier unmerged v10 prototype schema,
            # before suppression_generation and suppression_hmac existed.
            db.execute(
                "ALTER TABLE v10_mail_send_review_requests "
                "DROP COLUMN suppression_generation"
            )
            db.execute(
                "ALTER TABLE v10_mail_send_review_requests "
                "DROP COLUMN suppression_hmac"
            )
        after=self.core()
        historical=after.mail_send_review.list()["requests"][0]
        self.assertEqual(historical["request_id"],prior["request_id"])
        self.assertEqual(historical["message_commitment"],prior["message_commitment"])
        self.assertEqual(historical["draft_revision"],1)
        self.assertEqual(historical["local_suppression_generation_at_review"],0)
        self.assertFalse(historical["local_suppression_check_passed"])
        self.assertFalse(historical["approved_to_send"])

    def test_independent_private_backup_recovers_optouts_and_unsendable_review(self):
        core=self.core()
        self.allow(core)
        draft=self.draft(core)
        self.append(core)
        original=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="local-optout-private-restore-review-006",
        )
        snapshot=self.f.original.root/"separate-optout-private-snapshot"
        destination=self.f.original.root/"separate-optout-private-restored"
        pin=create_private_snapshot(
            source_core=self.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        result=restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,destination=destination,
        )
        self.assertTrue(result["ok"])
        recovered=self.core(private=destination)
        state=recovered.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(state["suppression_generation"],1)
        self.assertEqual(state["locally_blocked_recipient_count"],1)
        self.assertFalse(state["local_suppression_clear"])
        review=recovered.mail_send_review.list()["requests"][0]
        self.assertEqual(review["request_id"],original["request_id"])
        self.assertTrue(review["local_suppression_snapshot_still_current"])
        self.assertFalse(review["local_suppression_check_passed"])
        self.assertFalse(review["smtp_send_possible"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])


if __name__=="__main__":
    unittest.main()

"""Actual durable pretransport SMTP WAL transactions and crash safety.

No SMTP provider, network, scheduler worker, v9 volume, operator secrets,
or deployment controller is involved. Run as real nonroot UID in offline CI.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest

from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
    SMTPHandoffTicketV10,
)

_SOURCE="1"*64
_REPLAY="2"*64
_PAYLOAD="3"*64
_GEN="4"*64
_REVIEW="5"*64


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real nonroot durable SQLite UID required")
class DurableOriginalSMTPHandoffJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-durable-smtp-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.root.chmod(0o700)
        self.journal=DurableSMTPHandoffJournalV10(self.root,explicit_create=True)

    def prepare(self,**changes):
        kwargs={
            "original_job_id":"original-fixture-mail-job",
            "composer_idempotency_key":"original-fixture-composer",
            "source_manifest_sha256":_SOURCE,
            "scheduled_replay_evidence_sha256":_REPLAY,
            "approved_payload_sha256":_PAYLOAD,
            "generation_sha256":_GEN,
        }
        kwargs.update(changes)
        return self.journal.prepare(**kwargs)

    def arm(self,**changes):
        kwargs={
            "original_job_id":"original-fixture-mail-job",
            "generation_sha256":_GEN,
            "explicit_owner_send_authorized":True,
        }
        kwargs.update(changes)
        return self.journal.arm_before_any_transport(**kwargs)

    def reopen(self):
        return DurableSMTPHandoffJournalV10(self.root)

    def test_explicit_create_only_private_real_sqlite_with_full_sync_wal(self):
        self.assertEqual(self.journal.path.stat().st_uid,os.geteuid())
        self.assertEqual(stat.S_IMODE(self.journal.path.stat().st_mode),0o600)
        with sqlite3.connect(self.journal.path) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0],"wal")
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        self.assertEqual(self.reopen().audit_all(
            expected_source_manifest_sha256=_SOURCE,
        )["operation_count"],0)

    def test_registered_original_source_preserved_after_independent_reopen(self):
        row=self.prepare()
        self.assertEqual(row.state,"held")
        self.assertEqual(row.attempt_count,0)
        self.assertEqual(row.event_count,1)
        self.assertFalse(row.auto_retry_permitted)
        reopened=self.reopen()
        row2=reopened.read_original(original_job_id="original-fixture-mail-job")
        self.assertEqual(row,row2)
        self.assertEqual(row.source_manifest_sha256,_SOURCE)
        self.assertEqual(row.scheduled_replay_evidence_sha256,_REPLAY)
        self.assertNotIn("original-fixture-mail-job",repr(row))

    def test_prepare_is_idempotent_only_with_identical_original_source(self):
        first=self.prepare()
        self.assertEqual(first,self.prepare())
        with self.assertRaises(V10SMTPHandoffDenied):
            self.prepare(approved_payload_sha256="7"*64)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.prepare(source_manifest_sha256="8"*64)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.prepare(generation_sha256="9"*64)
        self.assertEqual(self.reopen().read_original(
            original_job_id="original-fixture-mail-job"
        ),first)

    def test_same_composer_key_on_other_original_job_is_never_reused(self):
        self.prepare()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.prepare(original_job_id="different-original-job")
        self.assertEqual(self.journal.audit_all(
            expected_source_manifest_sha256=_SOURCE
        )["operation_count"],1)

    def test_pretransport_commit_then_crash_keeps_exactly_one_in_doubt(self):
        self.prepare()
        ticket=self.arm()
        self.assertEqual(len(ticket.claim_token),64)
        actual=self.reopen().read_original(
            original_job_id="original-fixture-mail-job",
        )
        self.assertEqual(actual.state,"in_doubt")
        self.assertEqual(actual.attempt_count,1)
        self.assertEqual(actual.event_count,2)
        self.assertTrue(actual.durable_pretransport_commit_verified)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.reopen().arm_before_any_transport(
                original_job_id="original-fixture-mail-job",
                generation_sha256=_GEN,explicit_owner_send_authorized=True,
            )
        self.assertEqual(self.reopen().audit_all(
            expected_source_manifest_sha256=_SOURCE
        )["in_doubt"],1)

    def test_without_explicit_owner_authorization_never_arm(self):
        self.prepare()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.arm(explicit_owner_send_authorized=False)
        self.assertEqual(self.journal.read_original(
            original_job_id="original-fixture-mail-job"
        ).state,"held")

    def test_stale_generation_cannot_take_over_prepared_operation(self):
        self.prepare()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.arm(generation_sha256="f"*64)
        self.assertEqual(self.journal.read_original(
            original_job_id="original-fixture-mail-job"
        ).state,"held")

    def test_authentic_same_process_ticket_can_mark_server_accepted_once(self):
        self.prepare()
        ticket=self.arm()
        row=self.journal.confirm_server_accepted(ticket=ticket,generation_sha256=_GEN)
        self.assertEqual(row.state,"accepted")
        self.assertEqual(row.attempt_count,1)
        self.assertEqual(row.event_count,3)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.confirm_server_accepted(ticket=ticket,generation_sha256=_GEN)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.arm()
        self.assertEqual(self.reopen().audit_all(
            expected_source_manifest_sha256=_SOURCE,
        )["accepted"],1)

    def test_forged_ephemeral_ticket_cannot_fabricate_remote_smtp_acceptance(self):
        self.prepare()
        ticket=self.arm()
        forged=SMTPHandoffTicketV10(ticket.operation_fingerprint,"a"*64)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.confirm_server_accepted(ticket=forged,
                                                 generation_sha256=_GEN)
        self.assertEqual(self.reopen().read_original(
            original_job_id="original-fixture-mail-job"
        ).state,"in_doubt")

    def test_confirm_rejects_stale_generation(self):
        self.prepare()
        ticket=self.arm()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.confirm_server_accepted(
                ticket=ticket,generation_sha256="f"*64,
            )

    def test_manual_review_only_moves_in_doubt_to_permanent_nonretriable_hold(self):
        self.prepare()
        self.arm()
        row=self.journal.hold_for_operator_review(
            original_job_id="original-fixture-mail-job",
            manual_evidence_sha256=_REVIEW,
            explicit_operator_review=True,
        )
        self.assertEqual(row.state,"operator_review")
        self.assertEqual(row.attempt_count,1)
        self.assertEqual(row.event_count,3)
        self.assertFalse(row.auto_retry_permitted)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.arm()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.hold_for_operator_review(
                original_job_id="original-fixture-mail-job",
                manual_evidence_sha256=_REVIEW,explicit_operator_review=True,
            )
        self.assertEqual(self.reopen().audit_all(
            expected_source_manifest_sha256=_SOURCE
        )["operator_review"],1)

    def test_neither_unarmed_job_nor_accepted_job_can_claim_manual_review(self):
        self.prepare()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.hold_for_operator_review(
                original_job_id="original-fixture-mail-job",
                manual_evidence_sha256=_REVIEW,explicit_operator_review=True,
            )
        ticket=self.arm()
        self.journal.confirm_server_accepted(ticket=ticket,generation_sha256=_GEN)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.hold_for_operator_review(
                original_job_id="original-fixture-mail-job",
                manual_evidence_sha256=_REVIEW,explicit_operator_review=True,
            )

    def test_manual_review_cannot_be_forged_with_missing_operator_flag(self):
        self.prepare()
        self.arm()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.hold_for_operator_review(
                original_job_id="original-fixture-mail-job",
                manual_evidence_sha256=_REVIEW,explicit_operator_review=False,
            )
        self.assertEqual(self.reopen().read_original(
            original_job_id="original-fixture-mail-job"
        ).state,"in_doubt")

    def test_unknown_job_id_and_missing_journal_do_not_create_delivery(self):
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.read_original(original_job_id="never-seen")
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.arm_before_any_transport(
                original_job_id="never-seen",generation_sha256=_GEN,
                explicit_owner_send_authorized=True,
            )
        other=self.root/"missing"
        other.mkdir(mode=0o700)
        with self.assertRaises(V10SMTPHandoffDenied):
            DurableSMTPHandoffJournalV10(other)
        self.assertEqual(list(other.iterdir()),[])

    def test_wrong_source_manifest_never_admits_existing_state(self):
        self.prepare()
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.audit_all(expected_source_manifest_sha256="f"*64)

    def test_original_meta_mutation_rejected_before_claim(self):
        with sqlite3.connect(self.journal.path) as db:
            db.execute("UPDATE journal_meta SET version='foreign schema'")
        with self.assertRaises(V10SMTPHandoffDenied):
            self.reopen()

    def test_missing_event_row_rejects_forged_held_state(self):
        self.prepare()
        with sqlite3.connect(self.journal.path) as db:
            db.execute("DELETE FROM smtp_handoff_events")
        with self.assertRaises(V10SMTPHandoffDenied):
            self.journal.audit_all(expected_source_manifest_sha256=_SOURCE)

    def test_rewritten_event_chain_rejected_in_readonly_audit(self):
        self.prepare()
        self.arm()
        with sqlite3.connect(self.journal.path) as db:
            db.execute("UPDATE smtp_handoff_events SET event_hash=? WHERE seq=1",
                       ("f"*64,))
        with self.assertRaises(V10SMTPHandoffDenied):
            self.reopen().audit_all(expected_source_manifest_sha256=_SOURCE)

    def test_illegal_file_permissions_and_symlinks_are_refused(self):
        self.journal.path.chmod(0o644)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.reopen()
        self.journal.path.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.reopen()
        self.root.chmod(0o700)
        shadow=self.root.parent/(self.root.name+"-link")
        shadow.symlink_to(self.root)
        self.addCleanup(lambda:shadow.unlink(missing_ok=True))
        with self.assertRaises(V10SMTPHandoffDenied):
            DurableSMTPHandoffJournalV10(shadow)

    def test_invalid_operation_identity_or_digests_fail_closed(self):
        for bad in ("","\nunsafe","x"*181,"   "):
            with self.subTest(id=bad):
                with self.assertRaises(V10SMTPHandoffDenied):
                    self.prepare(original_job_id=bad)
        with self.assertRaises(V10SMTPHandoffDenied):
            self.prepare(scheduled_replay_evidence_sha256="bad")
        with self.assertRaises(V10SMTPHandoffDenied):
            self.prepare(composer_idempotency_key="")
        self.assertEqual(self.journal.audit_all(
            expected_source_manifest_sha256=_SOURCE
        )["operation_count"],0)

    def test_journal_never_stores_original_job_or_composer_in_plaintext(self):
        self.prepare()
        self.arm()
        with sqlite3.connect(self.journal.path) as db:
            text=json.dumps(db.execute("SELECT * FROM smtp_handoffs").fetchall(),
                            default=str)
            raw="|".join(str(row) for row in db.execute(
                "SELECT * FROM smtp_handoffs"
            ).fetchall())
        for secret in ("original-fixture-mail-job","original-fixture-composer",
                       "alice@example.test","SECRET-EXTERNAL-TOKEN"):
            self.assertNotIn(secret,raw+text)

    def test_cross_process_two_contenders_must_not_claim_same_mail_twice(self):
        self.prepare()
        # Real distinct OS processes, SAME physical SQLite WAL. No mocks.
        code=(
            "from pathlib import Path\n"
            "from postmaster.core_v10_smtp_handoff_journal import "
            "DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied\n"
            f"j=DurableSMTPHandoffJournalV10(Path({str(self.root)!r}))\n"
            "try:\n"
            " j.arm_before_any_transport(original_job_id='original-fixture-mail-job',"
            f"generation_sha256={_GEN!r},explicit_owner_send_authorized=True)\n"
            " print('ONE-CLAIM-ONLY',flush=True)\n"
            "except V10SMTPHandoffDenied:\n"
            " print('DENIED',flush=True)\n"
        )
        children=[
            subprocess.Popen([sys.executable,"-c",code],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                             text=True)
            for _ in range(5)
        ]
        rows=[]
        for p in children:
            out,err=p.communicate(timeout=30)
            self.assertEqual(p.returncode,0,err[:300])
            rows.append(out.strip())
        self.assertEqual(rows.count("ONE-CLAIM-ONLY"),1,rows)
        self.assertEqual(rows.count("DENIED"),4,rows)
        receipt=self.reopen().read_original(original_job_id="original-fixture-mail-job")
        self.assertEqual((receipt.state,receipt.attempt_count),
                         ("in_doubt",1))

    def test_real_sigkill_after_durable_commit_requires_fresh_process_review(self):
        self.prepare()
        # Child COMMITs with FULL WAL durability, then dies from real SIGKILL.
        # Not a raised exception, mocked process exit or SIGTERM handler.
        script=(
            "import os,signal\n"
            "from pathlib import Path\n"
            "from postmaster.core_v10_smtp_handoff_journal import "
            "DurableSMTPHandoffJournalV10\n"
            f"j=DurableSMTPHandoffJournalV10(Path({str(self.root)!r}))\n"
            "j.arm_before_any_transport(original_job_id='original-fixture-mail-job',"
            f"generation_sha256={_GEN!r},explicit_owner_send_authorized=True)\n"
            "os.kill(os.getpid(),signal.SIGKILL)\n"
        )
        child=subprocess.run([sys.executable,"-c",script],
                             capture_output=True,text=True,timeout=30)
        self.assertEqual(child.returncode,-signal.SIGKILL)
        reloaded=self.reopen()
        self.assertEqual(reloaded.read_original(
            original_job_id="original-fixture-mail-job"
        ).state,"in_doubt")
        with self.assertRaises(V10SMTPHandoffDenied):
            reloaded.arm_before_any_transport(
                original_job_id="original-fixture-mail-job",
                generation_sha256=_GEN,explicit_owner_send_authorized=True,
            )
        self.assertFalse(reloaded.audit_all(
            expected_source_manifest_sha256=_SOURCE
        )["auto_retry_allowed"])


if __name__=="__main__":
    unittest.main()

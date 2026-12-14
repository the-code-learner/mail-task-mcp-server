"""17 real fsynced HMAC+O_EXCL Portainer journal recovery cases.

No external Portainer/GHCR, original v9 or Docker. This verifies durable
host evidence, NEVER a caller-supplied "completed=true" flag.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from v10_portainer_isolated_stack_rehearsal import (
    _write_once, V10OriginalPortainerIsolatedLifecycleDenied,
)
from v10_portainer_isolated_journal_recovery import (
    verify_original_v10_portainer_one_use_crash_journal,
    V10OriginalPortainerJournalRecoveryDenied,
)

_FILES=("intent.v1.json","created.v1.json","rollback-intent.v1.json","completed.v1.json")


class OriginalPortainerCrashJournalRecoveryTests(unittest.TestCase):
    def setUp(self):
        if os.name!="posix" or os.geteuid()==0:
            self.fail("real Linux nonroot owner filesystem required")
        d=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-portainer-ci-recovery-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.journal=self.root/"one-use-portainer"
        self.journal.mkdir(mode=0o700)
        self.key=bytes(range(32))
        self.digests=dict(
            v9_metadata_sha256=hashlib.sha256(b"original v9 Portainer complete env").hexdigest(),
            v9_compose_sha256=hashlib.sha256(b"original v9 Compose preserving volumes").hexdigest(),
            candidate_sha256=hashlib.sha256(b"signed original v10 source image and YAML").hexdigest(),
            operator_approval_sha256=hashlib.sha256(b"independent signed external CI operator approval").hexdigest(),
        )
        self.expected={
            "exclusive_journal_root":self.root,
            "journal_hmac_key":self.key,
            "expected_original_v9_stack_id":41,
            "expected_endpoint_id":7,
            "independently_pinned_v9_metadata_sha256":self.digests["v9_metadata_sha256"],
            "independently_pinned_v9_compose_sha256":self.digests["v9_compose_sha256"],
            "independently_pinned_signed_candidate_yaml_sha256":self.digests["candidate_sha256"],
            "independently_pinned_operator_approval_sha256":self.digests["operator_approval_sha256"],
            "independently_pinned_new_candidate_name":"postmaster-v10-ci-aabbcc1234",
            "explicit_offline_preproduction_only":True,
        }

    def sign(self,count,*,new_id=58,final_metadata=None):
        previous="0"*64
        entries=[
            {**self.digests,
             "v9_stack_id":41,"endpoint_id":7,
             "candidate_stack_name":self.expected["independently_pinned_new_candidate_name"]},
            {"stack_id":new_id},
            {"stack_id":new_id},
            {"stack_id":new_id,
             "v9_metadata_sha256":final_metadata or self.digests["v9_metadata_sha256"],
             "v9_compose_sha256":self.digests["v9_compose_sha256"]},
        ]
        for n,body in zip(_FILES[:count],entries[:count]):
            previous=_write_once(
                self.journal,n,body,self.key,previous,
            )
        return previous

    def audit(self,**changes):
        kwargs=dict(self.expected)
        kwargs.update(changes)
        with patch.dict(os.environ,{
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
            "POSTMASTER_V10_OPERATOR_CI_ONLY":"1",
        }):
            return verify_original_v10_portainer_one_use_crash_journal(**kwargs)

    def rejected(self,**changes):
        with self.assertRaises(V10OriginalPortainerJournalRecoveryDenied):
            self.audit(**changes)

    def test_INTENT_only_crash_before_or_after_POST_is_ambiguous_never_retry(self):
        self.sign(1)
        got=self.audit()
        self.assertEqual(got["previous_process_journal_stage"],
                         "create_outcome_unknown_manual_only")
        self.assertFalse(got["candidate_id_known_from_durable_host_receipt"])
        self.assertTrue(got["candidate_creation_might_have_occurred"])
        self.assertFalse(got["resume_create_or_delete_automatically_authorized"])
        self.assertTrue(got["manual_operator_review_required"])
        self.assertFalse(got["live_cutover_authorized"])

    def test_CREATED_id_known_but_not_rollback_verified_and_never_delete_automatically(self):
        self.sign(2)
        got=self.audit()
        self.assertEqual(got["previous_process_journal_stage"],
                         "created_candidate_known_manual_only")
        self.assertTrue(got["candidate_id_known_from_durable_host_receipt"])
        self.assertFalse(got["candidate_delete_might_have_occurred"])
        self.assertFalse(got["new_portainer_mutating_request_executed_by_this_readback"])

    def test_DELETE_intent_exists_but_DELETE_result_unknown_manual_review(self):
        self.sign(3)
        got=self.audit()
        self.assertEqual(got["previous_process_journal_stage"],
                         "candidate_delete_outcome_unknown_manual_only")
        self.assertTrue(got["candidate_delete_might_have_occurred"])
        self.assertTrue(got["manual_operator_review_required"])
        self.assertFalse(got["original_v9_live_state_reverified_now"])

    def test_COMPLETED_original_sha_bound_all_four_HMAC_receipts_checked(self):
        self.sign(4)
        one=self.audit()
        two=self.audit()
        self.assertEqual(one,two)
        self.assertTrue(one["hmac_chained_one_use_journal_physically_verified"])
        self.assertEqual(one["last_journal_record_count"],4)
        self.assertEqual(one["previous_process_journal_stage"],
                         "disposable_cleanup_complete_in_previous_process_not_reverified_now")
        self.assertFalse(one["manual_operator_review_required"])
        self.assertFalse(one["new_candidate_live_absence_reverified_now"])
        self.assertFalse(one["production_ready"])

    def test_BAD_original_HMAC_key_denied(self):
        self.sign(4)
        self.rejected(journal_hmac_key=b"X"*32)

    def test_MUTATED_original_metadata_even_with_valid_different_HMAC_denied(self):
        self.sign(4,final_metadata="c"*64)
        self.rejected()

    def test_DIFFERENT_external_operator_consent_digest_denied_even_with_valid_journal_HMAC(self):
        self.sign(1)
        self.rejected(independently_pinned_operator_approval_sha256="b"*64)

    def test_DIFFERENT_expected_candidate_signed_compose_denied(self):
        self.sign(1)
        self.rejected(independently_pinned_signed_candidate_yaml_sha256="b"*64)

    def test_DIFFERENT_original_v9_stack_or_endpoint_denied(self):
        self.sign(1)
        self.rejected(expected_original_v9_stack_id=99)
        self.rejected(expected_endpoint_id=99)

    def test_REORDERED_or_missing_journal_step_refused(self):
        self.sign(4)
        (self.journal/_FILES[1]).unlink()
        self.rejected()

    def test_EXTRA_unapproved_file_or_directory_refused(self):
        self.sign(1)
        (self.journal/"untrusted-token.txt").write_text("stray")
        self.rejected()

    def test_SYMLINK_journal_record_is_not_followed(self):
        self.sign(1)
        original=self.journal/_FILES[0]
        moved=self.root/"shadow"
        original.rename(moved)
        original.symlink_to(moved)
        self.rejected()

    def test_INSECURE_private_mode_refused(self):
        self.sign(1)
        (self.journal/_FILES[0]).chmod(0o644)
        self.rejected()

    def test_HMAC_silent_bitflip_and_malformed_json_refused(self):
        self.sign(1)
        target=self.journal/_FILES[0]
        original=target.read_bytes()
        target.write_bytes(original.replace(b"postmaster-v10-ci-",b"postmaster-v10-zz-"))
        self.rejected()
        target.write_bytes(original[:-1])
        self.rejected()

    def test_UNKNOWN_last_created_id_held_in_final_receipt_refused(self):
        self.sign(4,new_id=41) # original v9 stack cannot be a newly created candidate
        self.rejected()

    def test_EXCLUSIVE_writer_never_overwrites_original_intent_or_replays(self):
        self.sign(1)
        original=(self.journal/_FILES[0]).read_bytes()
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            _write_once(self.journal,_FILES[0],{"anything":"bad"},
                        self.key,"0"*64)
        self.assertEqual((self.journal/_FILES[0]).read_bytes(),original)
        self.assertEqual(self.audit()["last_journal_record_count"],1)

    def test_READER_makes_zero_external_connection_even_if_journal_completed(self):
        self.sign(4)
        with patch(
            "v10_portainer_isolated_stack_rehearsal.http.client.HTTPSConnection",
            side_effect=AssertionError("journal readback must never use network"),
        ):
            self.assertTrue(self.audit()["hmac_chained_one_use_journal_physically_verified"])


if __name__=="__main__":
    unittest.main()

"""No-network Linux nonroot outside ORIGINAL signed HEAD HMAC/lease tests.

Original source-migrated Core integration is independently mandatory in the
full source-compiled OCI test; this fast suite covers host-only journal
serialization, locking, tamper, source binding and fsync-safe append refusal.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from v10_original_external_head_anchor import (
    OriginalOutsideHostHead,V10OutsideOriginalHeadDenied,
)


class OriginalOutsideHeadJournalTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot UID65532 host-only Linux anchor required")
        d=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-original-independent-head-ci-",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.stage=self.root/"candidate-original-source"/"unique-job"
        self.stage.parent.mkdir(mode=0o700)
        self.stage.mkdir(mode=0o700)
        self.anchor=self.root/"v10-outside-original-head-ci"
        self.anchor.mkdir(mode=0o700)
        self.key=b"O"*32
        self.sha_a="a"*64
        self.sha_b="b"*64

    def open(self,*,key=None,source=None,archive=None,anchor=None,stage=None):
        value=OriginalOutsideHostHead(
            anchor_root=self.anchor if anchor is None else anchor,
            private_core_root=self.stage if stage is None else stage,
            expected_source_commit="a"*40 if source is None else source,
            expected_archive_sha256=self.sha_a if archive is None else archive,
            host_key=self.key if key is None else key,
        )
        self.addCleanup(value.close)
        return value

    def first(self):
        host=self.open()
        self.assertIsNone(host.prior())
        result=host.publish(
            generation=1,head_sha256=self.sha_a,
            expected_previous_head_sha256=None,
        )
        self.assertTrue(result["external_host_append_only_head_published"])
        self.assertEqual(host.prior(),(1,self.sha_a))
        host.close()
        return result

    def test_exact_two_generations_reopen_and_monotonic_published_head(self):
        self.first()
        second=self.open()
        result=second.publish(
            generation=2,head_sha256=self.sha_b,
            expected_previous_head_sha256=self.sha_a,
        )
        self.assertEqual(result["trusted_host_anchor_generation"],2)
        self.assertEqual(second.prior(),(2,self.sha_b))
        second.close()
        self.assertEqual(self.open().prior(),(2,self.sha_b))

    def test_flock_refuses_two_hosts_even_under_same_linux_uid(self):
        one=self.open()
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open()
        one.close()
        self.assertIsNone(self.open().prior())

    def test_wrong_expected_predecessor_cannot_commit_other_head(self):
        self.first()
        second=self.open()
        for generation,previous in ((1,None),(2,None),(2,self.sha_b),(4,self.sha_a)):
            with self.assertRaises(V10OutsideOriginalHeadDenied):
                second.publish(
                    generation=generation,head_sha256=self.sha_b,
                    expected_previous_head_sha256=previous,
                )
        self.assertEqual(second.prior(),(1,self.sha_a))

    def test_new_signer_or_source_and_archive_mismatch_denied(self):
        self.first()
        for kwargs in (
            {"key":b"X"*32},
            {"source":"b"*40},
            {"archive":self.sha_b},
            {"stage":self.root/"some-other-job"},
        ):
            with self.assertRaises(V10OutsideOriginalHeadDenied):
                self.open(**kwargs)
        self.assertEqual(self.open().prior(),(1,self.sha_a))

    def test_head_file_tamper_and_extra_entry_fail_closed(self):
        self.first()
        path=self.anchor/"host-head-00000001.json"
        raw=path.read_bytes()
        path.write_bytes(raw.replace(b"aaaaaaaa",b"bbbbbbbb"))
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open()
        path.write_bytes(raw)
        extra=self.anchor/"unapproved-state.txt"
        extra.write_text("guest cannot add a file")
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open()

    def test_insecure_file_mode_or_extra_hardlink_rejected(self):
        self.first()
        path=self.anchor/"host-head-00000001.json"
        path.chmod(0o644)
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open()
        path.chmod(0o600)
        second_hardlink=self.root/"untrusted-head-hardlink.json"
        os.link(path,second_hardlink)
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open()

    def test_symlink_or_same_stage_root_refused(self):
        alias=self.root/"v10-outside-original-head-link"
        alias.symlink_to(self.anchor,target_is_directory=True)
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open(anchor=alias)
        inside=self.stage/"v10-outside-original-head-wrong"
        inside.mkdir(mode=0o700)
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open(anchor=inside)

    def test_original_real_workspace_and_anchor_are_disjoint_tmp_siblings(self):
        # The actual original signed installer pins the private Core at
        # /tmp/<verified-ci-workspace> and the independent HEAD at a
        # DIFFERENT /tmp subtree. A common /tmp parent is not containment.
        sibling=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-original-private-workspace-ci-",
        )
        self.addCleanup(sibling.cleanup)
        private=Path(sibling.name)
        os.chmod(private,0o700)
        legitimate=self.open(stage=private)
        self.assertIsNone(legitimate.prior())
        legitimate.close()
        # Real nested directory is still forbidden as an outside journal.
        inside=private/"v10-outside-original-head-forbidden"
        inside.mkdir(mode=0o700)
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.open(stage=private,anchor=inside)

    def test_missing_stage_or_invalid_empty_key_refuses_before_mutation(self):
        for kwargs in (
            {"key":b""},
            {"key":b"Z"*12},
            {"stage":Path("/nonexistent-original-stage/test")},
        ):
            with self.assertRaises(V10OutsideOriginalHeadDenied):
                self.open(**kwargs)
        self.assertEqual(list(self.anchor.iterdir()),[])


if __name__=="__main__":
    unittest.main()

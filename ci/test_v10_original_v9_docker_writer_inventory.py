"""Adversarial Docker source mount/restart inventory; no Docker required."""
from __future__ import annotations

import tempfile
from pathlib import Path
import unittest
from v10_original_v9_docker_writer_inventory import (
    OriginalWriterInventoryDenied,audit_container_records,
)

ROOTS=("/temporary/original/data","/temporary/original/code")
A="a"*64
B="b"*64
C="c"*64


def mount(source="/temporary/original/data",rw=True,kind="bind"):
    return {"Type":kind,"Source":source,"RW":rw}


def record(
    cid=A,*,running=True,restarting=False,restart="no",mounts=None,
):
    return {
        "id":cid,"running":running,"restarting":restarting,
        "restart":restart,"mounts":[mount()] if mounts is None else mounts,
    }


class OriginalWriterDockerInventoryTests(unittest.TestCase):
    def allow(self,records,allowed=frozenset()):
        return audit_container_records(ROOTS,records,allowed_live=allowed)

    def deny(self,records,allowed=frozenset()):
        with self.assertRaises(OriginalWriterInventoryDenied):
            self.allow(records,allowed)

    def test_empty_inventory_allowed_after_quiescence(self):
        self.assertEqual(self.allow([]),0)

    def test_unrelated_running_writable_container_allowed(self):
        self.assertEqual(self.allow([record(mounts=[mount("/unrelated/volume")])]),0)

    def test_known_one_writer_needs_explicit_allowlist(self):
        self.assertEqual(self.allow([record()],frozenset((A,))),1)

    def test_known_two_writers_require_both_identities(self):
        self.assertEqual(self.allow(
            [record(A),record(B,mounts=[mount("/temporary/original/code")])],
            frozenset((A,B)),
        ),2)

    def test_running_writer_denied_when_admission_requested(self):
        self.deny([record()])

    def test_unknown_third_writable_alias_denied(self):
        self.deny([record(A),record(B)],frozenset((A,)))

    def test_stopped_container_with_writable_mount_denied(self):
        self.deny([record(running=False)])

    def test_restart_always_denied_even_with_known_pid(self):
        self.deny([record(restart="always")],frozenset((A,)))

    def test_on_failure_restart_policy_denied(self):
        self.deny([record(restart="on-failure")],frozenset((A,)))

    def test_restarting_container_denied(self):
        self.deny([record(restarting=True)],frozenset((A,)))

    def test_expected_writer_disappeared_mid_inventory_denied(self):
        self.deny([],frozenset((A,)))

    def test_duplicate_container_id_denied(self):
        self.deny([record(),record()])

    def test_unknown_container_field_denied(self):
        bad=record()
        bad["dangerous"]="untrusted"
        self.deny([bad])

    def test_prefix_similar_path_not_overlap(self):
        self.assertEqual(self.allow([
            record(mounts=[mount("/temporary/original/data-other")])
        ]),0)

    def test_parent_bind_alias_denied(self):
        self.deny([record(mounts=[mount("/temporary/original")])])

    def test_child_bind_alias_denied(self):
        self.deny([record(mounts=[mount("/temporary/original/data/dbs")])])

    def test_readonly_original_bind_allowed(self):
        self.assertEqual(self.allow([record(mounts=[mount(rw=False)])]),0)

    def test_unknown_writable_mount_type_denied(self):
        self.deny([record(mounts=[mount(kind="volume")])])

    def test_non_boolean_rw_denied(self):
        self.deny([record(mounts=[mount(rw="false")])])

    def test_invalid_container_id_denied(self):
        self.deny([record(cid="container-name-not-an-id")])


    def test_external_symlink_writable_alias_denied(self):
        with tempfile.TemporaryDirectory(prefix="v10-alias-") as tmp:
            protected=Path(tmp)/"source-data"
            protected.mkdir()
            alias=Path(tmp)/"outside-hidden-link"
            alias.symlink_to(protected,target_is_directory=True)
            with self.assertRaises(OriginalWriterInventoryDenied):
                audit_container_records(
                    (str(protected),),
                    [record(mounts=[mount(str(alias))])],
                )

    def test_symlink_alias_known_writer_needs_exact_identity(self):
        with tempfile.TemporaryDirectory(prefix="v10-alias-") as tmp:
            protected=Path(tmp)/"source-data"
            protected.mkdir()
            alias=Path(tmp)/"outside-hidden-link"
            alias.symlink_to(protected,target_is_directory=True)
            self.assertEqual(
                audit_container_records(
                    (str(protected),),
                    [record(mounts=[mount(str(alias))])],
                    allowed_live=frozenset((A,)),
                ),1,
            )

    def test_symlink_alias_read_only_is_not_a_writable_owner(self):
        with tempfile.TemporaryDirectory(prefix="v10-alias-") as tmp:
            protected=Path(tmp)/"source-data"
            protected.mkdir()
            alias=Path(tmp)/"outside-hidden-link"
            alias.symlink_to(protected,target_is_directory=True)
            self.assertEqual(
                audit_container_records(
                    (str(protected),),
                    [record(mounts=[mount(str(alias),rw=False)])],
                ),0,
            )


if __name__=="__main__":
    unittest.main()

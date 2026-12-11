"""15 mandatory pure Docker create/start window admission unit regressions.

Separate REAL ephemeral create/start/remove writable-alias proof is run
on the private GitHub Actions host before continuous OCI migration.
No container or operator source is touched by these pure tests.
"""
from __future__ import annotations

import copy
import unittest

from v10_original_v9_docker_event_lifecycle_guard import (
    DockerLifecycleDenied,audit_container_event_records,ro_name,
)

A="a"*64
B="b"*64
T=1760000000000000000
IMAGE="postmaster-v10-original-nine-cross-oci:12345"
NAME=ro_name("12345")


def e(action,cid=A,name=NAME,image=IMAGE,when=T+1000):
    return {
        "Type":"container","Action":action,"id":cid,
        "timeNano":when,
        "Actor":{"ID":cid,"Attributes":{"name":name,"image":image}},
    }


class OriginalDockerEphemeralEventWindowTests(unittest.TestCase):
    def accept(self,events):
        return audit_container_event_records(
            events,expected_name=NAME,expected_image=IMAGE,
            started_ns=T,finished_ns=T+1_000_000_000,
        )

    def deny(self,events):
        with self.assertRaises(DockerLifecycleDenied):
            self.accept(events)

    def test_exact_single_create_then_start_allowed(self):
        self.assertEqual(self.accept([e("create"),e("start")]),A)

    def test_docker_run_id_name_is_exact_and_bounded(self):
        self.assertEqual(ro_name("12345"),NAME)

    def test_invalid_run_id_fails_closed(self):
        for runid in ("","-1","1;rm /","1"*25,"not-ci"):
            with self.assertRaises(DockerLifecycleDenied):
                ro_name(runid)

    def test_empty_event_history_denied(self):
        self.deny([])

    def test_missed_create_event_denied(self):
        self.deny([e("start")])

    def test_missed_start_event_denied(self):
        self.deny([e("create")])

    def test_reversed_lifecycle_denied(self):
        self.deny([e("start"),e("create")])

    def test_restart_event_denied_even_expected_name(self):
        self.deny([e("create"),e("start"),e("restart")])

    def test_two_creates_or_starts_denied(self):
        self.deny([e("create"),e("start"),e("start")])
        self.deny([e("create"),e("create"),e("start")])

    def test_unknown_ephemeral_rw_alias_even_if_removed_denied(self):
        self.deny([
            e("create",cid=B,name="postmaster-v10-ephemeral-rw-alias-12345"),
            e("start",cid=B,name="postmaster-v10-ephemeral-rw-alias-12345"),
            e("create"),e("start"),
        ])

    def test_forged_expected_name_with_wrong_image_denied(self):
        self.deny([e("create",image="postmaster-v10-other"),e("start")])

    def test_two_distinct_cids_with_same_trusted_name_denied(self):
        self.deny([e("create"),e("start",cid=B)])

    def test_events_outside_exact_window_denied(self):
        self.deny([e("create",when=T-1),e("start")])
        self.deny([e("create"),e("start",when=T+1_000_000_001)])

    def test_missing_actor_timestamp_or_forged_event_id_denied(self):
        for mutate in (
            lambda x:x.pop("Actor"),
            lambda x:x.pop("timeNano"),
            lambda x:x.update(id=B),
            lambda x:x["Actor"]["Attributes"].pop("image"),
        ):
            entry=e("create")
            mutate(entry)
            self.deny([entry,e("start")])

    def test_unbounded_many_events_or_wrong_type_denied(self):
        self.deny([e("create")]*49)
        self.deny([dict(e("create"),Type="network"),e("start")])


if __name__=="__main__":
    unittest.main()

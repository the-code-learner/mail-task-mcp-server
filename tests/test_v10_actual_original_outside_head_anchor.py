"""REAL original source-migrated signed Core/Rust, outside-host HEAD journal.

One exact signed original v9 DATA+CODE upgrade, both Core lifetimes and their
kernel Rust children; no live v9 source, SMTP, IMAP, Portainer or provider.
The outside HMAC chain is held under an actual Linux flock across real MCP,
first-party SQLite clean sealing and independently witnessed HEAD append.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import tempfile
import unittest

from v10_original_external_head_anchor import (
    OriginalOutsideHostHead,V10OutsideOriginalHeadDenied,
)
from v10_both_modes_original_host_boot import (
    V10BothModesOriginalHostDenied,
)
from test_v10_actual_original_whole_system_host_boot import (
    RealOriginalWholeSystemOneHostAcceptanceTests,
)


class RealOriginalExternalHeadOneHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalWholeSystemOneHostAcceptanceTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot original Linux signed host required")
        d=tempfile.TemporaryDirectory(
            prefix="v10-outside-original-head-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.key=os.urandom(32)
        outer=RealOriginalWholeSystemOneHostAcceptanceTests(
            "test_one_source_full_host_live_mcp_events_catalog_clean_head_and_real_restart"
        )
        self.addCleanup(outer.doCleanups)
        outer.external_anchor_for_original={
            "external_anchor_root":self.root,
            "external_anchor_host_key":self.key,
        }
        remote_fixture=getattr(self,"_remote_fixture",None)
        if remote_fixture is not None:
            outer.external_remote_factory_for_original=(
                lambda private_root:remote_fixture.client(
                    mode="upgrade",root=private_root,
                )
            )
        outer.setUp()
        self.outer=outer
        self.first=outer.gated_first
        self.assertIsNotNone(self.first)
        self.assertIs(self.first.host,outer.first)
        self.assertIsNotNone(outer.first._outside_head)

    def external(self,*,host_key=None):
        """New OS lease for same independently signed original source."""
        first=self.outer.first._outside_head
        return OriginalOutsideHostHead(
            anchor_root=self.root,
            private_core_root=first.private_root,
            expected_source_commit=first.source_commit,
            expected_archive_sha256=first.archive_sha256,
            host_key=self.key if host_key is None else host_key,
        )

    def test_two_original_signed_Core_Rust_generations_publish_outside_HEAD_with_real_lock(self):
        first=self.first
        self.assertIsNone(first.host._outside_head.prior())
        self.assertIs(
            first.host.supervisor._tls._outside_head,
            first.host._outside_head,
        )
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.external()
        # Real live signed JWT/TLS/first-party MCP and exact kernel Rust
        # before any outside HEAD can publish.
        async def first_live():
            task=asyncio.create_task(first.serve())
            await asyncio.wait_for(first.wait_until_ready(),timeout=30)
            self.assertIsNone(first.host._outside_head.prior())
            self.assertTrue(first.host.supervisor._runner.healthy_by_host())
            first.request_shutdown_by_host("operator")
            return await asyncio.wait_for(task,timeout=30)
        one=asyncio.run(first_live())
        self.assertTrue(one["original_full_host_composite_boot_and_clean_stop"])
        self.assertTrue(
            one["original_outside_host_HEAD_verified_and_published"]
        )
        head_one=one["trusted_independent_host_generation_head_sha256"]
        self.assertEqual(len(head_one),64)
        self.assertFalse(self.first.host.core.files.lease.active)
        self.assertTrue(self.first.host._outside_head._closed)
        trusted=self.external()
        self.assertEqual(trusted.prior(),(1,head_one))
        trusted.close()
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.external(host_key=os.urandom(32))
        self.outer.f.untouched()
        # The outside monotonic chain, NOT a prior guest or model response,
        # is re-opened and checked BEFORE constructing next mutable Core.
        proof=self.outer.base.load(1,head_one)
        with self.assertRaises(V10BothModesOriginalHostDenied):
            self.outer.base.build(
                previous_head="0"*64,
                recovered_clean_generation_by_host=proof,
            )
        self.assertFalse(proof.spent)
        second=self.outer.base.build(
            previous_head=head_one,
            recovered_clean_generation_by_host=proof,
        )
        self.addCleanup(second.core.close)
        self.assertTrue(proof.spent)
        self.assertIs(self.outer.gated_second.host,second)
        self.assertEqual(second._outside_head.prior(),(1,head_one))
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.external()
        async def second_live():
            task=asyncio.create_task(self.outer.gated_second.serve())
            await asyncio.wait_for(
                self.outer.gated_second.wait_until_ready(),timeout=30,
            )
            self.assertTrue(second.supervisor._runner.healthy_by_host())
            with self.assertRaises(V10OutsideOriginalHeadDenied):
                self.external()
            self.outer.gated_second.request_shutdown_by_host("operator")
            return await asyncio.wait_for(task,timeout=30)
        two=asyncio.run(second_live())
        self.assertEqual(two["clean_signed_original_generation"],2)
        self.assertTrue(two["original_outside_host_HEAD_verified_and_published"])
        head_two=two["trusted_independent_host_generation_head_sha256"]
        self.assertNotEqual(head_one,head_two)
        outside=self.external()
        self.assertEqual(outside.prior(),(2,head_two))
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            outside.publish(
                generation=2,head_sha256=head_two,
                expected_previous_head_sha256=head_one,
            )
        outside.close()
        newer=self.outer.base.load(2,head_two)
        self.assertEqual(newer.payload["generation"],2)
        self.assertFalse(newer.spent)
        self.outer.f.untouched()


if __name__=="__main__":
    unittest.main()

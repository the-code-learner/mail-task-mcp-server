"""Actual ORIGINAL v9→v10 signed one-host Core/Rust plus independent TLS CAS.

No mocks: genuine original nine-service immutable DATA+CODE stage, signed
Ed25519 release, eight private SQLite/StoredFile derivatives, Core/JWT/MCP,
Linux kernel-child source-built Rust/Wasmtime, two original HMAC Heads AND
an independently spawned TLS Ed25519 signer on a separate SQLite FULL WAL.

The remote trust service runs in another process but the disposable OCI's
loopback namespace, not an operator-controlled off-host production service.
"""
from __future__ import annotations

import os
import unittest

from test_v10_ci_remote_monotonic_head_authority import (
    RemoteIndependentMonotonicHeadTests,
)
from test_v10_actual_original_outside_head_anchor import (
    RealOriginalExternalHeadOneHostTests,
)
from v10_remote_monotonic_head_client import V10RemoteHeadClientDenied


class RealOriginalRemoteCASCoreRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalExternalHeadOneHostTests.setUpClass()

    def test_exact_original_source_two_signed_Core_Rust_generations_and_remote_signed_monotonic_cas(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real source-pinned offline OCI UID65532 is mandatory")
        independent=RemoteIndependentMonotonicHeadTests(
            "test_real_tls_ed25519_genesis_and_two_durable_single_writer_generations"
        )
        self.addCleanup(independent.doCleanups)
        independent.setUp()
        self.assertNotEqual(independent.process.pid,os.getpid())

        original=RealOriginalExternalHeadOneHostTests(
            "test_two_original_signed_Core_Rust_generations_publish_outside_HEAD_with_real_lock"
        )
        self.addCleanup(original.doCleanups)
        original._remote_fixture=independent
        original.setUp()
        self.assertIsNotNone(original.first.host._outside_head._remote)
        self.assertIs(
            original.first.host.supervisor._tls._outside_head,
            original.first.host._outside_head,
        )
        # Exercise the genuine original JWT/TLS/FastMCP+Rust service
        # through two clean signed original SQLite generations. The
        # factory checks remote genesis and the exact remote signed
        # predecessor BEFORE generation-two private SQL is reopened;
        # clean stop fsyncs both original HEADs before remote CAS.
        original.test_two_original_signed_Core_Rust_generations_publish_outside_HEAD_with_real_lock()

        host_head=original.outer.gated_second.host.supervisor.clean_host_witness_receipt
        self.assertIsNotNone(host_head)
        actual_head=host_head["host_witness_sha256"]
        self.assertEqual(len(actual_head),64)
        private=original.outer.base.workspace
        reader=independent.client(mode="upgrade",root=private)
        self.assertEqual(reader.read()[:2],(2,actual_head))
        self.assertEqual(
            original.outer.gated_second.host.supervisor._tls
                .clean_outside_head_receipt[
                    "independent_signed_remote_monotonic_HEAD_committed"
                ],True,
        )
        # A local recovery into old but individually HMAC-valid HEAD
        # cannot pass an independently newer signed remote generation.
        with self.assertRaises(V10RemoteHeadClientDenied):
            reader.assert_prior((1,original.first.host.supervisor
                .clean_host_witness_receipt["host_witness_sha256"]))
        original.outer.f.untouched()


if __name__=="__main__":
    unittest.main()

"""Owner policy allows exact explicit registry ports, never tag/foreign origin.

Real ephemeral Ed25519 signatures; no OCI pulls, remote credentials or v9.
"""
from __future__ import annotations

import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
    make_original_v10_canonical_manifest_for_offline_fixtures,
    V10IndependentSignedReleaseFeedDenied,
)


class ExactOwnerApprovedRegistryPortTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.key = self.signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )

    def policy(self, repo):
        return OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=repo,
            channel="beta",
            sequence_floor=1,
        )

    def valid(self, repo):
        owner = self.policy(repo)
        raw = make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2", channel="beta", source_commit="a"*40,
            sequence=2, image_repository=repo,
            oci_sha256="b"*64, archive_sha256="c"*64,
        )
        return verify_original_v10_independent_signed_release(
            manifest_bytes=raw, detached_signature=self.signer.sign(raw),
            owner_policy=owner, explicit_offline_verification=True,
        )

    def test_explicit_ci_registry_port_50417_is_signed_without_namespace_alias(self):
        out = self.valid("127.0.0.1:50417/postmaster-v10-local-ci-only")
        self.assertEqual(
            out["image_ref"],
            "127.0.0.1:50417/postmaster-v10-local-ci-only@sha256:" + "b"*64,
        )

    def test_different_port_cannot_reuse_owner_signed_reference(self):
        repo = "127.0.0.1:50417/postmaster-v10-local-ci-only"
        other = self.policy("127.0.0.1:50418/postmaster-v10-local-ci-only")
        raw = make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2", channel="beta",
            source_commit="a"*40, sequence=2, image_repository=repo,
            oci_sha256="b"*64, archive_sha256="c"*64,
        )
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            verify_original_v10_independent_signed_release(
                manifest_bytes=raw, detached_signature=self.signer.sign(raw),
                owner_policy=other, explicit_offline_verification=True,
            )

    def test_invalid_port_zero_and_out_of_range_denied(self):
        for repo in (
            "127.0.0.1:0/postmaster-v10",
            "127.0.0.1:65536/postmaster-v10",
            "127.0.0.1:99999/postmaster-v10",
            "127.0.0.1:123456/postmaster-v10",
        ):
            with self.subTest(repo=repo):
                with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
                    self.policy(repo)

    def test_ordinary_ghcr_repository_continues_to_work(self):
        out = self.valid("ghcr.io/the-code-learner/postmaster-v10")
        self.assertTrue(out["detached_ed25519_verified"])


if __name__ == "__main__":
    unittest.main()

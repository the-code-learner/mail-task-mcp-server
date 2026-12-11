"""12 no-network actual archive-byte + detached Ed25519 v10 feed cases.

No official signing key, GitHub Release publisher, OCI registry or live
machine is accessed. All keys and image blobs are disposable test fixtures.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
)
from v10_signed_oci_layout_preflight import VerifiedV10DevOCILayout
from v10_offline_independent_feed_candidate import (
    V10OfflineIndependentCandidateDenied,
    prepare_synthetic_offline_independent_v10_release,
)

_REPO="registry.example.invalid/v10-core-oss"
_COMMIT="a"*40
_OCI="b"*64


class OriginalOfflineIndependentFeedCandidateTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-offline-feed-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        os.chmod(self.root,0o700)
        self.archive=self.root/"synthetic.oci.tar"
        self.archive.write_bytes(b"synthetic inert test-only OCI archive"*32)
        self.archive.chmod(0o600)
        self.original_sha=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.signer=Ed25519PrivateKey.generate()
        self.public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="stable",
            sequence_floor=40,
        )
        self.proof=VerifiedV10DevOCILayout(
            oci_manifest_sha256=_OCI,
            original_source_commit=_COMMIT,
            signer_public_key_sha256="d"*64,
            epoch=41,
            signed_core_executable_sha256="c"*64,
            signed_launcher_executable_sha256="e"*64,
            signed_runner_executable_sha256="f"*64,
            signed_legacy_backup_identity_verified=True,
            original_fixture_file_count=1,
        )
        self.env=patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def prepare(self,**replacements):
        options={
            "archive_path":self.archive,
            "expected_archive_sha256":self.original_sha,
            "verified_synthetic_oci":self.proof,
            "independently_pinned_source_commit":_COMMIT,
            "owner_policy":self.policy,
            "private_ci_signer":self.signer,
            "version":"v10.0.0",
            "sequence":41,
            "explicit_synthetic_ci_only":True,
        }
        options.update(replacements)
        return prepare_synthetic_offline_independent_v10_release(**options)

    def deny(self,**changes):
        with self.assertRaises(V10OfflineIndependentCandidateDenied):
            self.prepare(**changes)

    def test_real_private_archive_bytes_detached_ed25519_with_second_public_verification(self):
        result=self.prepare()
        self.assertEqual(result.archive_sha256,self.original_sha)
        self.assertEqual(result.manifest_sha256,hashlib.sha256(result.manifest_bytes).hexdigest())
        self.assertEqual(result.verified_version,"v10.0.0")
        self.assertEqual(result.verified_sequence,41)
        self.assertFalse(result.published)
        self.assertFalse(result.production_ready)
        self.assertFalse(result.live_cutover_authorized)
        self.assertFalse(result.legacy_v9_release_feed_mutated)
        verifier=verify_original_v10_independent_signed_release(
            manifest_bytes=result.manifest_bytes,
            detached_signature=result.detached_ed25519_signature,
            owner_policy=self.policy,
            explicit_offline_verification=True,
        )
        self.assertTrue(verifier["detached_ed25519_verified"])
        self.assertEqual(verifier["image_ref"],_REPO+"@sha256:"+_OCI)
        self.assertEqual(verifier["archive_sha256"],self.original_sha)

    def test_live_v9_legacy_github_feed_never_a_valid_v10_candidate(self):
        self.deny(version="9.8.11")
        self.deny(version="v9.8.11")
        self.deny(version="v10.0.0",sequence=40)

    def test_beta_channel_requires_independent_beta_owner_policy(self):
        self.deny(version="v10.0.0-beta.3")
        beta=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="beta",
            sequence_floor=40,
        )
        result=self.prepare(owner_policy=beta,version="v10.0.0-beta.3")
        self.assertEqual(result.verified_version,"v10.0.0-beta.3")

    def test_tampered_original_archive_refused_before_any_signature(self):
        self.archive.write_bytes(self.archive.read_bytes()+b"changed")
        self.deny()

    def test_wrong_expected_sha_digest_fails_closed(self):
        self.deny(expected_archive_sha256="0"*64)

    def test_wrong_key_even_with_true_signature_class_denied(self):
        self.deny(private_ci_signer=Ed25519PrivateKey.generate())

    def test_source_commit_cannot_drift_from_independently_reviewed_oci(self):
        self.deny(independently_pinned_source_commit="b"*40)

    def test_missing_ci_optin_and_dev_environment_refused(self):
        self.deny(explicit_synthetic_ci_only=False)
        with patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"0"}):
            self.deny()

    def test_unverified_or_production_claiming_oci_object_is_not_signable(self):
        proof=self.proof
        from dataclasses import replace
        for change in (
            {"synthetic_only":False},
            {"external_signer_witness_verified":False},
            {"production_ready":True},
            {"live_cutover_authorized":True},
            {"smtp_or_plugin_execution_verified":True},
        ):
            with self.subTest(change=change):
                self.deny(verified_synthetic_oci=replace(proof,**change))

    def test_world_readable_or_symlink_archive_is_never_signed(self):
        self.archive.chmod(0o644)
        self.deny()
        self.archive.chmod(0o600)
        original=self.root/"real.oci.tar"
        self.archive.rename(original)
        self.archive.symlink_to(original)
        self.deny()

    def test_hardlinked_or_unprivileged_parent_directory_is_denied(self):
        aliased=self.root/"linked.oci.tar"
        os.link(self.archive,aliased)
        self.deny()
        aliased.unlink()
        self.root.chmod(0o755)
        self.deny()

    def test_version_rollback_sequence_replay_and_prior_version_denied(self):
        from dataclasses import replace
        self.deny(sequence=40)
        self.deny(sequence=39)
        self.deny(sequence=True)
        self.deny(version="v11.0.0")
        self.deny(version="v10.0.0-beta.1")
        self.deny(owner_policy=replace(self.policy,previous_version="v10.0.0"))
        self.deny(owner_policy=replace(self.policy,previous_version="v10.0.1"))
        result=self.prepare(version="v10.0.1",sequence=42,
                            owner_policy=replace(self.policy,previous_version="v10.0.0"))
        self.assertEqual(result.verified_sequence,42)


if __name__=="__main__":
    unittest.main()

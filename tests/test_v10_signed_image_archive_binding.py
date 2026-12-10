"""Actual ephemeral Ed25519 -> actual OCI TAR, not separate receipts.

Runs only inside original nonroot locked-cryptography offline OCI candidate.
Uses the original adversarial archive factory, re-verifies every byte.
"""
from __future__ import annotations

import hashlib
import json
import tarfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_v10_ci_offline_image_archive_gate import (
    RealOfflineImageArchiveAdmissibilityTests,
)
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from v10_signed_image_archive_binding import (
    V10OriginalSignedArchivePairDenied,
    verify_original_v10_signed_archive_pair,
)

_SOURCE="a"*40
_REPO="registry.example.invalid/postmaster-v10"


class RealSignedImageArchivePairTests(unittest.TestCase):
    def setUp(self):
        # Reuse the ACTUAL original source-locked TAR constructor and
        # malicious OCI negative-case infrastructure, not a mock receipt.
        self.fixture=RealOfflineImageArchiveAdmissibilityTests(
            "test_real_new_docker_oci_layout_byte_addressed_export_is_verified"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.archive=self.fixture.archive
        self.archive_sha=self.fixture._create_oci()
        with tarfile.open(self.archive,"r:") as tar:
            index=json.load(tar.extractfile("index.json"))
            self.oci_digest=index["manifests"][0]["digest"].split(":",1)[1]
        self.signer=Ed25519PrivateKey.generate()
        self.public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw
        )
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="stable",
            sequence_floor=5,
        )
        self.manifest=self.make_manifest()
        self.signature=self.signer.sign(self.manifest)

    def make_manifest(self,*,source=_SOURCE,oci=None,archive=None,
                      sequence=6,version="v10.0.0"):
        return make_original_v10_canonical_manifest_for_offline_fixtures(
            version=version,channel="stable",source_commit=source,
            sequence=sequence,image_repository=_REPO,
            oci_sha256=self.oci_digest if oci is None else oci,
            archive_sha256=self.archive_sha if archive is None else archive,
        )

    def verify(self,*,manifest=None,signature=None,policy=None,
               source=_SOURCE,optin=True):
        return verify_original_v10_signed_archive_pair(
            archive=self.archive,
            manifest_bytes=self.manifest if manifest is None else manifest,
            detached_signature=self.signature if signature is None else signature,
            owner_policy=self.policy if policy is None else policy,
            expected_original_source_sha=source,explicit_ci_only=optin,
        )

    def deny(self,**kwargs):
        with self.assertRaises(V10OriginalSignedArchivePairDenied):
            self.verify(**kwargs)

    def test_real_signed_oci_manifest_and_whole_tar_both_bound(self):
        row=self.verify()
        self.assertTrue(row["independent_host_ed25519_signature_verified"])
        self.assertTrue(row["signed_whole_archive_sha256_verified"])
        self.assertTrue(row["signed_primary_oci_manifest_digest_verified"])
        self.assertTrue(row["signed_original_source_sha_matched"])
        self.assertFalse(row["docker_load_or_network_called"])
        self.assertFalse(row["publisher_registry_provenance_verified"])
        self.assertFalse(row["live_cutover_authorized"])

    def test_no_explicit_ci_optin_denied(self):
        self.deny(optin=False)

    def test_other_ephemeral_signer_cannot_rebind_original(self):
        rogue=Ed25519PrivateKey.generate()
        self.deny(signature=rogue.sign(self.manifest))

    def test_wrong_preinstalled_host_root_denied(self):
        rogue=Ed25519PrivateKey.generate()
        other_pub=rogue.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw
        )
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=other_pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,channel="stable",sequence_floor=5
        )
        self.deny(policy=policy)

    def test_caller_independent_source_anchor_mismatch_denied(self):
        self.deny(source="b"*40)

    def test_validly_signed_different_source_sha_denied(self):
        changed=self.make_manifest(source="c"*40)
        self.deny(manifest=changed,signature=self.signer.sign(changed))

    def test_validly_signed_other_archive_sha_denied(self):
        changed=self.make_manifest(archive="d"*64)
        self.deny(manifest=changed,signature=self.signer.sign(changed))

    def test_validly_signed_wrong_oci_manifest_digest_denied(self):
        changed=self.make_manifest(oci="e"*64)
        self.deny(manifest=changed,signature=self.signer.sign(changed))

    def test_archive_byte_mutation_after_signature_denied(self):
        with self.archive.open("ab") as stream:
            stream.write(b"altered-signed-archive")
        self.deny()

    def test_manifest_byte_mutation_with_old_signature_denied(self):
        changed=self.make_manifest(sequence=7)
        self.deny(manifest=changed)

    def test_manifest_at_antirollback_sequence_floor_denied(self):
        changed=self.make_manifest(sequence=5)
        self.deny(manifest=changed,signature=self.signer.sign(changed))

    def test_validly_signed_legacy_docker_save_without_oci_leaf_denied(self):
        self.archive_sha=self.fixture._create()
        changed=self.make_manifest()
        self.deny(manifest=changed,signature=self.signer.sign(changed))

    def test_validly_signed_new_oci_digest_with_broken_blob_denied(self):
        self.archive_sha=self.fixture._create_oci(mutate_blob=True)
        changed=self.make_manifest()
        self.deny(manifest=changed,signature=self.signer.sign(changed))

    def test_validly_signed_alt_registry_repo_ref_denied(self):
        payload=json.loads(self.manifest)
        payload["image_ref"]="registry.example.invalid/other@sha256:"+self.oci_digest
        changed=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
        self.deny(manifest=changed,signature=self.signer.sign(changed))


if __name__=="__main__":
    unittest.main()

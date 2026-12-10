"""Actual ephemeral Ed25519 signature tests for independent v10 OCI feed.

Real cryptography 50.0.2 (source locked) on nonroot no-network OCI;
NO static issuer private key, real release feed, network or deployment.
"""
from __future__ import annotations

import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    V10IndependentSignedReleaseFeedDenied,
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)

_REPO="registry.example.invalid/postmaster-v10"
_SOURCE="a"*40
_OCI="b"*64
_ARCHIVE="c"*64


class RealIndependentV10SignedDistributionFeedTests(unittest.TestCase):
    def setUp(self):
        # Ephemeral test key only in-memory; never logged, stored or served.
        self.signing_key=Ed25519PrivateKey.generate()
        self.owner_key=self.signing_key.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.body=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0",channel="stable",source_commit=_SOURCE,
            sequence=7,image_repository=_REPO,
            oci_sha256=_OCI,archive_sha256=_ARCHIVE,
        )
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.owner_key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,channel="stable",sequence_floor=6,
        )

    def verify(self,*,body=None,signing_key=None,policy=None,optin=True):
        message=self.body if body is None else body
        private=self.signing_key if signing_key is None else signing_key
        return verify_original_v10_independent_signed_release(
            manifest_bytes=message,
            detached_signature=private.sign(message),
            owner_policy=self.policy if policy is None else policy,
            explicit_offline_verification=optin,
        )

    def altered(self,**changes):
        payload=json.loads(self.body)
        payload.update(changes)
        return json.dumps(
            payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        ).encode()

    def policy_with(self,**changes):
        payload={
            "public_ed25519_key":self.owner_key,
            "source_repository":"the-code-learner/mail-task-mcp-server",
            "image_repository":_REPO,
            "channel":"stable",
            "previous_version":None,
            "sequence_floor":6,
        }
        payload.update(changes)
        return OriginalV10SignedFeedOwnerPolicy(**payload)

    def deny(self,**kwargs):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            self.verify(**kwargs)

    def test_real_ephemeral_ed25519_trusted_stable_signature_admitted_without_cutover(self):
        result=self.verify()
        self.assertTrue(result["detached_ed25519_verified"])
        self.assertTrue(result["immutable_image_digest_required"])
        self.assertEqual(result["source_commit"],_SOURCE)
        self.assertEqual(result["image_ref"],_REPO+"@sha256:"+_OCI)
        self.assertFalse(result["real_v10_feed_published"])
        self.assertFalse(result["upstream_oci_publisher_attestation_verified"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_real_ephemeral_signed_beta_channel_admitted_with_separate_owner_policy(self):
        body=self.altered(version="v10.0.0-beta.2",channel="beta")
        result=self.verify(body=body,policy=self.policy_with(channel="beta"))
        self.assertEqual(result["release_version"],"v10.0.0-beta.2")

    def test_real_signed_stable_new_patch_accepts_verified_advance(self):
        body=self.altered(version="v10.0.1",sequence=8)
        result=self.verify(
            body=body,
            policy=self.policy_with(previous_version="v10.0.0",sequence_floor=7),
        )
        self.assertEqual(result["release_sequence"],8)

    def test_missing_explicit_host_optin_denied(self):
        self.deny(optin=False)

    def test_wrong_trusted_root_key_denied(self):
        rogue=Ed25519PrivateKey.generate()
        other_pub=rogue.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.deny(policy=self.policy_with(public_ed25519_key=other_pub))

    def test_other_ephemeral_signer_cannot_impersonate_trusted_root(self):
        self.deny(signing_key=Ed25519PrivateKey.generate())

    def test_one_bit_tampering_invalidates_previous_real_signature(self):
        signature=self.signing_key.sign(self.body)
        altered=self.altered(sequence=9)
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            verify_original_v10_independent_signed_release(
                manifest_bytes=altered,detached_signature=signature,
                owner_policy=self.policy,explicit_offline_verification=True,
            )

    def test_missing_detached_signature_denied(self):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            verify_original_v10_independent_signed_release(
                manifest_bytes=self.body,detached_signature=b"",
                owner_policy=self.policy,explicit_offline_verification=True,
            )

    def test_wrong_length_signature_denied(self):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            verify_original_v10_independent_signed_release(
                manifest_bytes=self.body,detached_signature=b"x"*64+b"y",
                owner_policy=self.policy,explicit_offline_verification=True,
            )

    def test_signed_legacy_v9_major_is_never_an_independent_v10_feed(self):
        self.deny(body=self.altered(version="v9.8.11"))

    def test_signed_future_v11_major_is_never_an_independent_v10_feed(self):
        self.deny(body=self.altered(version="v11.0.0"))

    def test_missing_source_repository_or_wrong_github_repo_denied(self):
        self.deny(body=self.altered(source_repository="other-owner/other-repo"))

    def test_wrong_original_source_commit_sha_denied(self):
        self.deny(body=self.altered(source_commit="not-original-git-sha"))

    def test_signed_unknown_image_repository_denied(self):
        self.deny(body=self.altered(image_ref="registry.example.invalid/evil@sha256:"+_OCI))

    def test_legacy_github_releases_feed_cannot_be_a_v10_registry(self):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            self.policy_with(image_repository="github.com/the-code-learner/mail-task-mcp-server")

    def test_legacy_latest_tag_never_an_immutable_oci_artifact(self):
        self.deny(body=self.altered(image_ref=_REPO+":latest"))

    def test_signed_image_ref_without_digest_denied(self):
        self.deny(body=self.altered(image_ref=_REPO))

    def test_signed_malformed_digest_denied(self):
        self.deny(body=self.altered(image_ref=_REPO+"@sha256:"+"b"*63))

    def test_signed_wrong_archive_digest_denied(self):
        self.deny(body=self.altered(image_archive_sha256="x"*64))

    def test_signed_byte_archive_digest_not_confused_with_oci_manifest_digest(self):
        body=self.altered(image_archive_sha256=_OCI)
        result=self.verify(body=body)
        self.assertEqual(result["archive_sha256"],_OCI)
        self.assertEqual(result["image_ref"],_REPO+"@sha256:"+_OCI)
        self.assertFalse(result["upstream_oci_publisher_attestation_verified"])

    def test_replay_at_exact_sequence_floor_denied(self):
        self.deny(body=self.altered(sequence=6))

    def test_negative_sequence_denied(self):
        self.deny(body=self.altered(sequence=-1))

    def test_bool_sequence_denied_instead_of_int(self):
        self.deny(body=self.altered(sequence=True))

    def test_sequence_greater_than_signed_64_bit_max_denied(self):
        self.deny(body=self.altered(sequence=2**63))

    def test_prior_version_equal_stable_denied(self):
        self.deny(policy=self.policy_with(previous_version="v10.0.0"))

    def test_prior_version_higher_stable_downgrade_denied(self):
        self.deny(policy=self.policy_with(previous_version="v10.0.1"))

    def test_previous_beta_to_stable_same_base_allowed(self):
        result=self.verify(policy=self.policy_with(previous_version="v10.0.0-beta.9"))
        self.assertEqual(result["release_version"],"v10.0.0")

    def test_stable_manifest_in_beta_channel_denied(self):
        self.deny(policy=self.policy_with(channel="beta"))

    def test_beta_manifest_in_stable_channel_denied(self):
        self.deny(body=self.altered(version="v10.0.0-beta.1",channel="stable"))

    def test_signed_manifest_cannot_self_promote_production_ready(self):
        self.deny(body=self.altered(production_ready=True))

    def test_signed_manifest_cannot_self_authorize_live_cutover(self):
        self.deny(body=self.altered(live_cutover_authorized=True))

    def test_signed_manifest_cannot_elide_operator_migration(self):
        self.deny(body=self.altered(operator_migration_required=False))

    def test_extra_signing_key_embedded_in_manifest_denied(self):
        self.deny(body=self.altered(publisher_public_key=self.owner_key.hex()))

    def test_missing_required_signed_feed_scope_denied(self):
        payload=json.loads(self.body)
        payload.pop("feed_id")
        body=json.dumps(payload,sort_keys=True,separators=(",",":")).encode()
        self.deny(body=body)

    def test_signed_wrong_independent_feed_identifier_denied(self):
        self.deny(body=self.altered(feed_id="postmaster-v9-shared-github-releases"))

    def test_duplicate_json_field_signed_by_valid_key_denied(self):
        body=self.body.replace(b'"sequence":7,',b'"sequence":7,"sequence":8,')
        self.assertNotEqual(body,self.body)
        self.deny(body=body)

    def test_signed_noncanonical_whitespace_denied(self):
        body=self.body.replace(b',',b', ',1)
        self.deny(body=body)

    def test_signed_unsorted_json_fields_denied(self):
        payload=json.loads(self.body)
        body=json.dumps(payload,sort_keys=False,indent=2).encode()
        self.deny(body=body)

    def test_invalid_key_type_or_wrong_key_bytes_denied_before_use(self):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            self.policy_with(public_ed25519_key=b"tiny")
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            self.policy_with(public_ed25519_key="not-bytes")

    def test_forged_source_repo_policy_is_not_host_authority(self):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            self.policy_with(source_repository="other/owner")

    def test_rollback_floor_negative_denied(self):
        with self.assertRaises(V10IndependentSignedReleaseFeedDenied):
            self.policy_with(sequence_floor=-1)


if __name__=="__main__":
    unittest.main()

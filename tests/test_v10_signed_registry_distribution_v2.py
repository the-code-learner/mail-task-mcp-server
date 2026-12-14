"""Independent v10 v1 registry-root + v2 original archive-leaf dual signatures.

Temporary ED25519 keys only, no source/customer data, registry, SMTP or
legacy v9 GitHub feed. Never treat a signing fixture as real publisher.
"""
from __future__ import annotations

import hashlib
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    V10IndependentRegistryDistributionDenied,
    make_v10_canonical_signed_registry_distribution_link_v2,
    verify_v10_independent_signed_registry_distribution_v2,
)

_SHA=lambda ch:ch*64
_REPO="registry.example.invalid/postmaster-v10"
_SOURCE="a"*40
_ROOT=_SHA("b")
_ARCHIVE=_SHA("c")
_LEAF=_SHA("d")
_STORE=_SHA("e")
_CHILD=_SHA("f")
_CONFIG=_SHA("1")
_DIFF=["sha256:"+_SHA("2"),"sha256:"+_SHA("3")]


class V10IndependentSignedRegistryDistributionV2Tests(unittest.TestCase):
    def setUp(self):
        self.signer=Ed25519PrivateKey.generate()
        self.owner=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.signer.public_key().public_bytes(
                serialization.Encoding.Raw,serialization.PublicFormat.Raw,
            ),
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="beta",
            sequence_floor=1,
            previous_version="v10.0.0-beta.1",
        )
        self.v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",
            channel="beta",source_commit=_SOURCE,sequence=2,
            image_repository=_REPO,oci_sha256=_ROOT,
            archive_sha256=_ARCHIVE,
        )
        self.v1sig=self.signer.sign(self.v1)
        self.fields=dict(
            owner_policy=self.owner,
            version="v10.0.0-beta.2",sequence=2,
            source_commit=_SOURCE,
            v1_signed_manifest_sha256=hashlib.sha256(self.v1).hexdigest(),
            original_archive_sha256=_ARCHIVE,
            original_archive_primary_oci_leaf_sha256=_LEAF,
            original_image_store_id_sha256=_STORE,
            original_rootfs_diffids=_DIFF,
            registry_top_manifest_sha256=_ROOT,
            registry_runnable_manifest_sha256=_CHILD,
            registry_config_sha256=_CONFIG,
        )
        self.pins=dict(
            independently_pinned_source_commit=_SOURCE,
            independently_pinned_archive_sha256=_ARCHIVE,
            independently_pinned_local_oci_leaf_sha256=_LEAF,
            independently_pinned_original_store_id_sha256=_STORE,
            independently_pinned_rootfs_diffids=_DIFF,
        )

    def verify(self,*,v1=None,v1sig=None,v2=None,v2sig=None,pins=None,fields=None):
        msg=(v2 if v2 is not None
             else make_v10_canonical_signed_registry_distribution_link_v2(
                 **(fields if fields is not None else self.fields),
             ))
        return verify_v10_independent_signed_registry_distribution_v2(
            link_manifest_bytes=msg,
            link_detached_signature=(
                v2sig if v2sig is not None else self.signer.sign(msg)
            ),
            v1_manifest_bytes=self.v1 if v1 is None else v1,
            v1_detached_signature=self.v1sig if v1sig is None else v1sig,
            owner_policy=self.owner,
            **(self.pins if pins is None else pins),
            explicit_offline_preproduction_only=True,
        )

    def test_two_independent_signatures_bind_REGISTRY_root_not_Docker_save_leaf(self):
        record=self.verify()
        self.assertEqual(
            record["signed_registry_top_immutable_image_ref"],
            _REPO+"@sha256:"+_ROOT,
        )
        self.assertEqual(
            record["signed_original_primary_OCI_leaf_sha256"],_LEAF,
        )
        self.assertNotEqual(_ROOT,_LEAF)
        self.assertTrue(record["both_owner_pinned_Ed25519_signatures_verified"])
        self.assertTrue(record[
            "independently_pinned_source_and_archive_and_diffids_match"
        ])
        self.assertFalse(record["actual_external_registry_bytes_verified"])
        self.assertFalse(record["actual_GHCR_publisher_identity_proven"])
        self.assertFalse(record["production_ready"])
        self.assertFalse(record["live_cutover_authorized"])

    def test_v1_detached_signature_tamper_denied(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v1sig=b"\0"*64)

    def test_v2_detached_signature_tamper_denied(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v2sig=b"\0"*64)

    def test_v1_different_unsigned_remote_digest_denied(self):
        changed=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",
            source_commit=_SOURCE,sequence=2,image_repository=_REPO,
            oci_sha256=_SHA("4"),archive_sha256=_ARCHIVE,
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v1=changed,v1sig=self.signer.sign(changed))

    def test_v1_original_release_link_must_match_v2_ROOT_not_leaf(self):
        changed=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",
            source_commit=_SOURCE,sequence=2,image_repository=_REPO,
            oci_sha256=_LEAF,archive_sha256=_ARCHIVE,
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v1=changed,v1sig=self.signer.sign(changed))

    def test_independent_source_commit_drift_denied(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(pins={**self.pins,
                              "independently_pinned_source_commit":"5"*40})

    def test_independent_physical_archive_sha_drift_denied(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(pins={**self.pins,
                              "independently_pinned_archive_sha256":_SHA("6")})

    def test_original_Docker_save_primary_leaf_mismatch_denied(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(pins={**self.pins,
                              "independently_pinned_local_oci_leaf_sha256":_SHA("7")})

    def test_independent_original_image_store_ID_mismatch_denied(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(pins={**self.pins,
                              "independently_pinned_original_store_id_sha256":_SHA("8")})

    def test_original_rootfs_layer_reorder_or_change_denied(self):
        for changed in (list(reversed(_DIFF)),
                        [_DIFF[0],"sha256:"+_SHA("9")]):
            with self.subTest(diffids=changed):
                with self.assertRaises(V10IndependentRegistryDistributionDenied):
                    self.verify(pins={**self.pins,
                                      "independently_pinned_rootfs_diffids":changed})

    def test_v2_image_ref_must_be_exact_owner_registry_top_SHA(self):
        msg=json.loads(make_v10_canonical_signed_registry_distribution_link_v2(
            **self.fields,
        ))
        msg["image_ref"]=_REPO+"@sha256:"+_LEAF
        signed=json.dumps(msg,sort_keys=True,separators=(",",":")).encode()
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v2=signed,v2sig=self.signer.sign(signed))

    def test_v2_foreign_repository_even_same_digest_denied(self):
        msg=json.loads(make_v10_canonical_signed_registry_distribution_link_v2(
            **self.fields,
        ))
        msg["image_ref"]="evil.example.invalid/postmaster@sha256:"+_ROOT
        signed=json.dumps(msg,sort_keys=True,separators=(",",":")).encode()
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v2=signed,v2sig=self.signer.sign(signed))

    def test_v2_changed_version_or_sequence_denied_even_if_resigned(self):
        for key,value in (("sequence",3),("version","v10.0.0-beta.3")):
            with self.subTest(key=key):
                fields={**self.fields,key:value}
                with self.assertRaises(V10IndependentRegistryDistributionDenied):
                    self.verify(fields=fields)

    def test_duplicate_JSON_keys_denied_even_if_signed(self):
        raw=make_v10_canonical_signed_registry_distribution_link_v2(
            **self.fields,
        )
        forged=raw.replace(
            b'"sequence":2',b'"sequence":2,"sequence":2',
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v2=forged,v2sig=self.signer.sign(forged))

    def test_noncanonical_whitespace_denied_even_if_signed(self):
        raw=make_v10_canonical_signed_registry_distribution_link_v2(
            **self.fields,
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v2=raw+b" ",v2sig=self.signer.sign(raw+b" "))

    def test_monotonic_floor_denies_v10_beta1_replay(self):
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            make_v10_canonical_signed_registry_distribution_link_v2(
                **{**self.fields,"version":"v10.0.0-beta.1","sequence":1},
            )

    def test_stable_channel_cannot_relabel_beta_as_stable(self):
        stable=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.owner.public_ed25519_key,
            source_repository=self.owner.source_repository,
            image_repository=self.owner.image_repository,
            channel="stable",sequence_floor=1,
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            make_v10_canonical_signed_registry_distribution_link_v2(
                **{**self.fields,"owner_policy":stable},
            )

    def test_signing_root_rotated_by_message_itself_denied(self):
        other=Ed25519PrivateKey.generate()
        msg=make_v10_canonical_signed_registry_distribution_link_v2(
            **self.fields,
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            self.verify(v2=msg,v2sig=other.sign(msg))

    def test_invalid_missing_optin_denied(self):
        msg=make_v10_canonical_signed_registry_distribution_link_v2(
            **self.fields,
        )
        with self.assertRaises(V10IndependentRegistryDistributionDenied):
            verify_v10_independent_signed_registry_distribution_v2(
                link_manifest_bytes=msg,
                link_detached_signature=self.signer.sign(msg),
                v1_manifest_bytes=self.v1,
                v1_detached_signature=self.v1sig,
                owner_policy=self.owner,
                **self.pins,
                explicit_offline_preproduction_only=False,
            )

    def test_never_claim_GHCR_external_provenance_by_owner_signature(self):
        record=self.verify()
        for flag in (
            "actual_external_registry_bytes_verified",
            "actual_GHCR_publisher_identity_proven",
            "production_ready","live_cutover_authorized",
        ):
            self.assertIs(record[flag],False,flag)


if __name__=="__main__":
    unittest.main()

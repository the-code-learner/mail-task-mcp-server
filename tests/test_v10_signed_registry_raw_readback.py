"""Real Ed25519 signatures + exact OCI INDEX/leaf/config in-memory readback.

No registry, container, production key, external network, mailbox or Docker.
Tests explicitly prove only the signed *supplied bytes*, not GHCR provenance.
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
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from postmaster.core_v10_registry_distribution_readback import (
    V10SignedRegistryReadbackDenied,
    verify_v10_owner_signed_registry_raw_readback,
)

REPOSITORY = "registry.example.invalid/postmaster-v10"
SOURCE = "a" * 40
ARCHIVE = "b" * 64
LOCAL_LEAF = "c" * 64
STORE_ID = "d" * 64
DIFFIDS = ["sha256:" + "1" * 64, "sha256:" + "2" * 64]
OCI_LEAF = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"


def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


class V10OwnerSignedRealRegistryBytesTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.owner = OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.signer.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=REPOSITORY,
            channel="beta",
            sequence_floor=1,
            previous_version="v10.0.0-beta.1",
        )
        self.runtime = {
            "User": "65532:65532",
            "Entrypoint": [
                "/opt/venv/bin/python",
                "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
            ],
            "WorkingDir": "/opt/postmaster",
            "Cmd": None,
            "ExposedPorts": None,
            "Volumes": None,
            "OnBuild": None,
            "Env": [
                "PYTHONDONTWRITEBYTECODE=1",
                "POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner",
            ],
            "Labels": {
                "org.opencontainers.image.revision": SOURCE,
                "com.postmaster.runtime.status": "PREPRODUCTION-NOT-DEPLOYABLE",
                "com.postmaster.runtime.distribution": "NO-AUTO-UPDATE",
                "com.postmaster.runtime.cutover": "DENIED",
            },
        }
        self.config = raw({
            "os": "linux", "architecture": "amd64",
            "rootfs": {"type": "layers", "diff_ids": DIFFIDS},
            "config": self.runtime,
        })
        self.leaf = raw({
            "schemaVersion": 2, "mediaType": OCI_LEAF,
            "config": {
                "mediaType": OCI_CONFIG, "digest": "sha256:" + sha(self.config),
                "size": len(self.config),
            },
            "layers": [
                {
                    "mediaType": OCI_LAYER,
                    "digest": "sha256:" + sha(b"layer-" + str(i).encode()),
                    "size": 6,
                }
                for i in range(2)
            ],
        })
        self.index = raw({
            "schemaVersion": 2, "mediaType": OCI_INDEX,
            "manifests": [
                {
                    "mediaType": OCI_LEAF,
                    "digest": "sha256:" + sha(self.leaf),
                    "size": len(self.leaf),
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
                {
                    "mediaType": OCI_LEAF,
                    "digest": "sha256:" + "e" * 64,
                    "size": 512,
                    "platform": {"os": "unknown", "architecture": "unknown"},
                    "annotations": {
                        "vnd.docker.reference.type": "attestation-manifest",
                        "vnd.docker.reference.digest": "sha256:" + sha(self.leaf),
                    },
                },
            ],
        })
        self.root = self.index
        self.sign_current()

    def sign_current(self):
        self.v1 = make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",
            channel="beta",
            source_commit=SOURCE,
            sequence=2,
            image_repository=REPOSITORY,
            oci_sha256=sha(self.root),
            archive_sha256=ARCHIVE,
        )
        self.v2 = make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=self.owner,
            version="v10.0.0-beta.2",
            sequence=2,
            source_commit=SOURCE,
            v1_signed_manifest_sha256=sha(self.v1),
            original_archive_sha256=ARCHIVE,
            original_archive_primary_oci_leaf_sha256=LOCAL_LEAF,
            original_image_store_id_sha256=STORE_ID,
            original_rootfs_diffids=DIFFIDS,
            registry_top_manifest_sha256=sha(self.root),
            registry_runnable_manifest_sha256=sha(self.leaf),
            registry_config_sha256=sha(self.config),
        )

    def verify(self, **changes):
        kwargs = dict(
            v1_manifest_bytes=self.v1,
            v1_detached_signature=self.signer.sign(self.v1),
            v2_link_manifest_bytes=self.v2,
            v2_detached_signature=self.signer.sign(self.v2),
            owner_policy=self.owner,
            independently_pinned_source_commit=SOURCE,
            independently_pinned_archive_sha256=ARCHIVE,
            independently_pinned_local_oci_leaf_sha256=LOCAL_LEAF,
            independently_pinned_original_store_id_sha256=STORE_ID,
            independently_pinned_rootfs_diffids=DIFFIDS,
            independently_pinned_original_runtime_config=self.runtime,
            requested_immutable_image_ref=REPOSITORY + "@sha256:" + sha(self.root),
            registry_docker_content_digest_header="sha256:" + sha(self.root),
            registry_root_manifest_bytes=self.root,
            registry_runnable_manifest_bytes=self.leaf,
            registry_config_bytes=self.config,
            explicit_offline_preproduction_only=True,
        )
        kwargs.update(changes)
        return verify_v10_owner_signed_registry_raw_readback(**kwargs)

    def resign_root(self, obj):
        self.root = raw(obj)
        self.sign_current()

    def resign_leaf(self, obj):
        self.leaf = raw(obj)
        if self.root != self.leaf:
            index = json.loads(self.root)
            index["manifests"][0]["digest"] = "sha256:" + sha(self.leaf)
            index["manifests"][0]["size"] = len(self.leaf)
            if len(index["manifests"]) > 1:
                index["manifests"][1]["annotations"]["vnd.docker.reference.digest"] = "sha256:" + sha(self.leaf)
            self.root = raw(index)
        else:
            self.root = self.leaf
        self.sign_current()

    def test_exact_owner_signed_index_child_config_accept_without_deployment(self):
        result = self.verify()
        self.assertTrue(result["supplied_registry_bytes_match_both_owner_signatures"])
        self.assertTrue(result["registry_index_selected_exactly_one_linux_amd64"])
        self.assertTrue(result["registry_attestation_descriptor_present_not_verified"])
        self.assertTrue(result["remote_config_full_runtime_and_original_rootfs_pins_match"])
        self.assertFalse(result["actual_external_registry_bytes_verified"])
        self.assertFalse(result["external_registry_transport_authenticated_by_this_module"])
        self.assertFalse(result["actual_GHCR_publisher_identity_proven"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertNotEqual(sha(self.root), LOCAL_LEAF)

    def test_exact_owner_signed_leaf_as_registry_top_accept(self):
        self.root = self.leaf
        self.sign_current()
        result = self.verify()
        self.assertFalse(result["registry_index_selected_exactly_one_linux_amd64"])

    def test_mutated_root_byte_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(registry_root_manifest_bytes=self.root + b" ")

    def test_mutated_child_byte_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(registry_runnable_manifest_bytes=self.leaf + b" ")

    def test_mutated_config_byte_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(registry_config_bytes=self.config + b" ")

    def test_registry_docker_header_points_at_wrong_digest_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(registry_docker_content_digest_header="sha256:" + "f" * 64)

    def test_registry_requested_tag_instead_of_immutable_ref_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(requested_immutable_image_ref=REPOSITORY + ":latest")

    def test_v2_signature_invalid_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(v2_detached_signature=b"\0" * 64)

    def test_v1_signature_invalid_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(v1_detached_signature=b"\0" * 64)

    def test_original_archive_pin_mismatch_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(independently_pinned_archive_sha256="0" * 64)

    def test_original_source_rootfs_pin_mismatch_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(independently_pinned_rootfs_diffids=["sha256:" + "3" * 64])

    def test_full_original_runtime_config_mismatch_denied(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(independently_pinned_original_runtime_config={**self.runtime, "Cmd": ["python3"]})

    def test_index_other_platform_denied_even_if_owner_resigns(self):
        index = json.loads(self.root)
        index["manifests"][0]["platform"] = {"os": "linux", "architecture": "arm64"}
        self.resign_root(index)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_index_duplicate_runnable_denied_even_if_owner_resigns(self):
        index = json.loads(self.root)
        index["manifests"] = [index["manifests"][0], dict(index["manifests"][0])]
        self.resign_root(index)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_index_attestation_wrong_child_reference_denied(self):
        index = json.loads(self.root)
        index["manifests"][1]["annotations"]["vnd.docker.reference.digest"] = "sha256:" + "f" * 64
        self.resign_root(index)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_validly_signed_leaf_wrong_config_descriptor_denied(self):
        leaf = json.loads(self.leaf)
        leaf["config"]["digest"] = "sha256:" + "f" * 64
        self.resign_leaf(leaf)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_validly_signed_leaf_duplicate_layer_descriptor_denied(self):
        leaf = json.loads(self.leaf)
        leaf["layers"][1] = dict(leaf["layers"][0])
        self.resign_leaf(leaf)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_signed_root_json_duplicate_key_denied(self):
        self.root = b'{"schemaVersion":2,"schemaVersion":2,"mediaType":"' + OCI_INDEX.encode() + b'"}'
        self.sign_current()
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_signed_config_wrong_source_label_denied(self):
        config = json.loads(self.config)
        config["config"]["Labels"]["org.opencontainers.image.revision"] = "0" * 40
        self.config = raw(config)
        leaf = json.loads(self.leaf)
        leaf["config"]["digest"] = "sha256:" + sha(self.config)
        leaf["config"]["size"] = len(self.config)
        self.resign_leaf(leaf)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_explicit_preproduction_gate_denied_if_absent(self):
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(explicit_offline_preproduction_only=False)

    def test_missing_original_layer_denied(self):
        leaf = json.loads(self.leaf)
        leaf["layers"] = []
        self.resign_leaf(leaf)
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify()

    def test_wrong_owner_public_key_denied(self):
        other = Ed25519PrivateKey.generate()
        wrong = OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=other.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw,
            ),
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=REPOSITORY, channel="beta", sequence_floor=1,
        )
        with self.assertRaises(V10SignedRegistryReadbackDenied):
            self.verify(owner_policy=wrong)


if __name__ == "__main__":
    unittest.main()

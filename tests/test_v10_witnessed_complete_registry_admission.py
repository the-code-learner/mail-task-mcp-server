"""Real TLS witness + real TLS OCI registry; independent keys, no Docker."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_v10_ci_remote_monotonic_head_authority as head_fixture
import test_v10_owner_signed_https_full_layer_readback as image_fixture
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient
from v10_witnessed_release_feed import expected_release_witness_stream,publish_witnessed_release
from v10_local_dual_signed_distribution_publisher import publish_v10_private_dual_signed_distribution
import v10_witnessed_complete_registry_admission as subject


class WitnessedCompleteRegistryAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        image_fixture.CompleteSourceSignedRealHTTPSLayersTests.setUpClass()
        cls.addClassCleanup(image_fixture.CompleteSourceSignedRealHTTPSLayersTests.tearDownClass)

    def setUp(self):
        self.head=head_fixture.RemoteIndependentMonotonicHeadTests()
        self.addCleanup(self.head.doCleanups)
        self.head.setUp()
        self.image=image_fixture.CompleteSourceSignedRealHTTPSLayersTests()
        self.image.setUp()
        folder=tempfile.TemporaryDirectory(prefix="postmaster-v10-private-distribution-",dir="/tmp")
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.env=patch.dict(os.environ,image_fixture._CI_ENV)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.pins=dict(independently_pinned_source_commit="a"*40,
            independently_pinned_archive_sha256="b"*64,
            independently_pinned_local_oci_leaf_sha256="c"*64,
            independently_pinned_original_store_id_sha256="d"*64,
            independently_pinned_rootfs_diffids=self.image.diffids)
        self.local=dict(private_root=self.root,owner_policy=self.image.owner,**self.pins)
        self.publish_params=dict(**self.local,
            pre_signed_v1_manifest=self.image.v1,pre_signed_v1_signature=self.image.signer.sign(self.image.v1),
            pre_signed_v2_link=self.image.v2,pre_signed_v2_signature=self.image.signer.sign(self.image.v2))

    def client(self):
        return V10TrustedRemoteHeadClient(url=f"https://localhost:{self.head.port}",
            stream=expected_release_witness_stream(owner_policy=self.image.owner),
            operator_token=self.head.token,trust_public_key=self.head.public,ca_file=self.head.ca)

    def publish(self):
        return publish_witnessed_release(remote=self.client(),explicit_preproduction_only=True,**self.publish_params)

    def verify(self,**changes):
        args=dict(**self.local,remote=self.client(),
            independently_pinned_original_runtime_config=self.image.runtime,
            ci_loopback_ca_file=self.image.cert,explicit_ci_loopback_only=True,
            explicit_preproduction_readonly_only=True)
        args.update(changes)
        return subject.verify_witnessed_complete_registry_admission(**args)

    def test_REAL_two_TLS_origins_current_signed_feed_and_every_layer(self):
        published=self.publish()
        report=self.verify()
        self.assertTrue(report["witnessed_current_release_and_complete_registry_material_verified"])
        self.assertEqual(report["trusted_release_pointer_sha256"],published["trusted_release_pointer_sha256"])
        self.assertEqual(report["layer_count"],2)
        self.assertEqual(len(self.image.server.requests),6)
        self.assertFalse(report["automatic_install_or_activation_authorized"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["live_cutover_authorized"])

    def test_REAL_local_only_signed_release_and_wrong_pins_deny_before_registry(self):
        publish_v10_private_dual_signed_distribution(
            **self.publish_params,explicit_offline_preproduction_only=True)
        with self.assertRaises(PermissionError):
            self.verify()
        self.assertEqual(self.image.server.requests,[])
        with self.assertRaises(PermissionError):
            self.verify(independently_pinned_archive_sha256="e"*64)
        self.assertEqual(self.image.server.requests,[])

    def test_REAL_tampered_registry_layer_after_witness_confirmation_denied(self):
        published=self.publish()
        path="/v2/"+image_fixture._NAMESPACE+"/blobs/"+self.image.layers[1]["digest"]
        _,body,media,headers=self.image.server.responses[path]
        self.image.server.responses[path]=(200,body+b"changed",media,headers)
        with self.assertRaises(PermissionError):
            self.verify()
        self.assertEqual(self.client().read()[:2],(1,published["trusted_release_pointer_sha256"]))

    def test_REAL_remote_HEAD_advance_during_complete_image_observation_denied(self):
        published=self.publish()
        real=subject.verify_v10_owner_signed_https_complete_image_layers
        def advance_after_stream(**kwargs):
            result=real(**kwargs)
            self.client().publish(generation=2,head_sha256="e"*64,
                expected_previous_head_sha256=published["trusted_release_pointer_sha256"])
            return result
        with patch.object(subject,"verify_v10_owner_signed_https_complete_image_layers",
                          side_effect=advance_after_stream):
            with self.assertRaises(PermissionError):
                self.verify()
        self.assertEqual(len(self.image.server.requests),6)
        self.assertEqual(self.client().read()[:2],(2,"e"*64))

    def test_REAL_changed_local_signature_after_complete_image_observation_denied(self):
        self.publish()
        real=subject.verify_v10_owner_signed_https_complete_image_layers
        def change_after_stream(**kwargs):
            result=real(**kwargs)
            path=self.root/"beta"/"release-2-v10.0.0-beta.2"/"v2-signature.ed25519"
            path.write_bytes(b"x"*64)
            return result
        with patch.object(subject,"verify_v10_owner_signed_https_complete_image_layers",
                          side_effect=change_after_stream):
            with self.assertRaises(PermissionError):
                self.verify()
        self.assertEqual(len(self.image.server.requests),6)

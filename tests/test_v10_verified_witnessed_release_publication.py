"""Real independent TLS witness and Registry bytes before release commit."""
import unittest
from unittest.mock import patch

import test_v10_witnessed_complete_registry_admission as fixture
import test_v10_owner_signed_https_full_layer_readback as image_fixture
from postmaster import core_v10_owner_signed_https_full_layer_readback as layer
from v10_witnessed_release_feed import publish_verified_witnessed_release


class VerifiedWitnessedPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.WitnessedCompleteRegistryAdmissionTests.setUpClass()
        cls.addClassCleanup(fixture.WitnessedCompleteRegistryAdmissionTests.doClassCleanups)

    def setUp(self):
        self.f=fixture.WitnessedCompleteRegistryAdmissionTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def publish(self,**changes):
        f=self.f
        args=dict(**f.publish_params,remote=f.client(),
            independently_pinned_original_runtime_config=f.image.runtime,
            ci_loopback_ca_file=f.image.cert,explicit_ci_loopback_only=True,
            explicit_preproduction_only=True)
        args.update(changes)
        return publish_verified_witnessed_release(**args)

    def assert_unpublished(self):
        self.assertFalse((self.f.root/"beta").exists())
        self.assertEqual(self.f.client().read()[:2],(0,None))

    def test_REAL_complete_registry_stream_before_local_and_remote_commit(self):
        f=self.f
        real=layer.verify_v10_owner_signed_https_complete_image_layers
        def verify(**kwargs):
            self.assert_unpublished()
            result=real(**kwargs)
            self.assert_unpublished()
            return result
        with patch.object(layer,"verify_v10_owner_signed_https_complete_image_layers",side_effect=verify):
            r=self.publish()
        self.assertTrue(r["complete_registry_material_verified_before_publication"])
        self.assertTrue(r["prior_local_pointer_and_remote_HEAD_reverified_after_stream"])
        self.assertEqual(r["trusted_release_witness_generation"],1)
        self.assertEqual(r["layer_count"],2)
        self.assertFalse(r["automatic_install_or_activation_authorized"])
        self.assertEqual(len(f.image.server.requests),6)
        self.assertEqual(f.verify()["trusted_release_pointer_sha256"],r["trusted_release_pointer_sha256"])

    def test_REAL_corrupt_registry_cannot_advance_feed(self):
        f=self.f
        path="/v2/"+image_fixture._NAMESPACE+"/blobs/"+f.image.layers[1]["digest"]
        _,body,media,headers=f.image.server.responses[path]
        f.image.server.responses[path]=(200,body+b"changed",media,headers)
        with self.assertRaises(PermissionError):
            self.publish()
        self.assert_unpublished()

    def test_REAL_bad_signature_denied_before_registry_network(self):
        with self.assertRaises(PermissionError):
            self.publish(pre_signed_v2_signature=b"x"*64)
        self.assertEqual(self.f.image.server.requests,[])
        self.assert_unpublished()

    def test_REAL_remote_HEAD_changed_during_stream_does_not_commit_local(self):
        f=self.f
        real=layer.verify_v10_owner_signed_https_complete_image_layers
        def advance(**kwargs):
            result=real(**kwargs)
            f.client().publish(generation=1,head_sha256="e"*64,
                expected_previous_head_sha256=None)
            return result
        with patch.object(layer,"verify_v10_owner_signed_https_complete_image_layers",side_effect=advance):
            with self.assertRaises(PermissionError):
                self.publish()
        self.assertEqual(len(f.image.server.requests),6)
        self.assertFalse((f.root/"beta").exists())
        self.assertEqual(f.client().read()[:2],(1,"e"*64))

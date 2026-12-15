"""One real private-network witness executable and separate real TLS registry."""
import hashlib
from pathlib import Path
import tempfile
import unittest

from private_network_head_authority_cases import PrivateNetworkAuthorityTests,_IP
import test_v10_owner_signed_https_full_layer_readback as image_fixture
from v10_release_witness_private_network_bootstrap import build_private_network_release_witness_by_host
from v10_witnessed_release_feed import (
    expected_release_witness_stream,publish_verified_witnessed_release,
)
from v10_witnessed_complete_registry_admission import verify_witnessed_complete_registry_admission


class PrivateNetworkReleasePublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        image_fixture.CompleteSourceSignedRealHTTPSLayersTests.setUpClass()
        cls.addClassCleanup(image_fixture.CompleteSourceSignedRealHTTPSLayersTests.tearDownClass)

    def setUp(self):
        self.network=PrivateNetworkAuthorityTests()
        self.addCleanup(self.network.doCleanups)
        self.network.setUp()
        self.image=image_fixture.CompleteSourceSignedRealHTTPSLayersTests()
        self.image.setUp()
        self.network.argv[self.network.argv.index("--allowed-stream")+1]=expected_release_witness_stream(
            owner_policy=self.image.owner)
        self.network.start()
        folder=tempfile.TemporaryDirectory(prefix="postmaster-v10-private-distribution-",dir="/tmp")
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.pins=dict(independently_pinned_source_commit="a"*40,
            independently_pinned_archive_sha256="b"*64,
            independently_pinned_local_oci_leaf_sha256="c"*64,
            independently_pinned_original_store_id_sha256="d"*64,
            independently_pinned_rootfs_diffids=self.image.diffids)
        self.local=dict(private_root=self.root,owner_policy=self.image.owner,**self.pins)
        self.bootstrap=dict(owner_policy=self.image.owner,
            endpoint_https_url=f"https://{_IP}:{self.network.port}",
            operator_token_file=self.network.base.token,
            pinned_public_key_file=self.network.base.pinned,
            pinned_tls_ca_file=self.network.cert,
            expected_witness_public_key_sha256=hashlib.sha256(self.network.base.pinned.read_bytes()).hexdigest(),
            expected_ca_sha256=self.network.pin,explicit_private_network_preproduction=True)

    def client(self,**changes):
        return build_private_network_release_witness_by_host(**{**self.bootstrap,**changes})

    def test_REAL_verified_publication_and_readback_using_private_witness(self):
        image=self.image
        remote=self.client()
        self.assertEqual(remote.read()[:2],(0,None))
        r=publish_verified_witnessed_release(**self.local,remote=remote,
            pre_signed_v1_manifest=image.v1,pre_signed_v1_signature=image.signer.sign(image.v1),
            pre_signed_v2_link=image.v2,pre_signed_v2_signature=image.signer.sign(image.v2),
            independently_pinned_original_runtime_config=image.runtime,
            ci_loopback_ca_file=image.cert,explicit_ci_loopback_only=True,
            explicit_preproduction_only=True)
        self.assertTrue(r["complete_registry_material_verified_before_publication"])
        self.assertEqual(r["trusted_release_witness_generation"],1)
        self.assertEqual(len(image.server.requests),6)
        self.assertEqual(self.client().read()[:2],(1,r["trusted_release_pointer_sha256"]))
        verified=verify_witnessed_complete_registry_admission(**self.local,remote=self.client(),
            independently_pinned_original_runtime_config=image.runtime,
            ci_loopback_ca_file=image.cert,explicit_ci_loopback_only=True,
            explicit_preproduction_readonly_only=True)
        self.assertEqual(verified["trusted_release_pointer_sha256"],r["trusted_release_pointer_sha256"])
        self.assertFalse(verified["automatic_install_or_activation_authorized"])
        self.assertFalse(verified["live_cutover_authorized"])

    def test_wrong_trust_pins_and_release_signer_reuse_denied_before_publication(self):
        f=self.network.base.fixture
        other=f._write_private("release-public.raw",self.image.owner.public_ed25519_key)
        for changes in ({"expected_ca_sha256":"0"*64},
                        {"expected_witness_public_key_sha256":"0"*64},
                        {"explicit_private_network_preproduction":False},
                        {"pinned_public_key_file":other,
                         "expected_witness_public_key_sha256":hashlib.sha256(other.read_bytes()).hexdigest()}):
            with self.assertRaises(PermissionError):
                self.client(**changes)
        self.assertFalse((self.root/"beta").exists())
        self.assertEqual(self.client().read()[:2],(0,None))
        self.assertEqual(self.image.server.requests,[])

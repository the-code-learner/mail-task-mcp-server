"""Real signed physical archive + witnessed registry index distinct from leaf."""
import gzip
import json
import tarfile
import unittest
from unittest.mock import patch

import test_v10_witnessed_complete_registry_admission as fixture_module
from test_v10_ci_offline_image_archive_gate import RealOfflineImageArchiveAdmissibilityTests
import test_v10_owner_signed_https_full_layer_readback as image_fixture
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import make_v10_canonical_signed_registry_distribution_link_v2
from v10_witnessed_release_feed import publish_witnessed_release
import v10_witnessed_offline_install_preflight as subject

raw=image_fixture.raw
sha=image_fixture.sha


class WitnessedOfflineInstallPreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture_module.WitnessedCompleteRegistryAdmissionTests.setUpClass()
        cls.addClassCleanup(fixture_module.WitnessedCompleteRegistryAdmissionTests.doClassCleanups)

    def setUp(self):
        f=fixture_module.WitnessedCompleteRegistryAdmissionTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f=f
        self._prepare_archive_and_release(f)

    def _prepare_archive_and_release(self,f,*,candidate_version=None):
        a=RealOfflineImageArchiveAdmissibilityTests()
        self.addCleanup(a.doCleanups)
        a.setUp()
        if candidate_version is not None:
            a.labels['org.opencontainers.image.version']=candidate_version
        self.archive=a.archive
        self.archive_sha=a._create_oci()
        self.archive.chmod(0o600)
        with tarfile.open(self.archive,"r:") as tar:
            self.leaf=json.load(tar.extractfile("index.json"))["manifests"][0]["digest"][7:]
            local=json.load(tar.extractfile("blobs/sha256/"+self.leaf))
            config=tar.extractfile("blobs/sha256/"+local["config"]["digest"][7:]).read()
            layer=tar.extractfile("blobs/sha256/"+local["layers"][0]["digest"][7:]).read()
        image=f.image
        image.config=config
        image.compressed=[gzip.compress(layer,mtime=0)]
        image.diffids=["sha256:"+sha(layer)]
        image.layers=[{"mediaType":image_fixture._OCI_GZIP,"digest":"sha256:"+sha(image.compressed[0]),
                       "size":len(image.compressed[0])}]
        image.leaf=raw({"schemaVersion":2,"mediaType":image_fixture._OCI_LEAF,
            "config":{"mediaType":image_fixture._OCI_CONFIG,"digest":"sha256:"+sha(config),"size":len(config)},
            "layers":image.layers})
        image.index=raw({"schemaVersion":2,"mediaType":image_fixture._OCI_INDEX,
            "manifests":[{"mediaType":image_fixture._OCI_LEAF,"digest":"sha256:"+sha(image.leaf),
                          "size":len(image.leaf),"platform":{"os":"linux","architecture":"amd64"}}]})
        image.responses()
        self.store="d"*64
        self.offline_policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=image.owner.public_ed25519_key,source_repository=image.owner.source_repository,
            image_repository="registry.example.invalid/postmaster-v10-offline",channel="beta",
            sequence_floor=1,previous_version="v10.0.0-beta.1")
        self.offline=self.offline_manifest()
        v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",source_commit="a"*40,sequence=2,
            image_repository=image.repo,oci_sha256=sha(image.index),archive_sha256=self.archive_sha)
        v2=make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=image.owner,version="v10.0.0-beta.2",sequence=2,source_commit="a"*40,
            v1_signed_manifest_sha256=sha(v1),original_archive_sha256=self.archive_sha,
            original_archive_primary_oci_leaf_sha256=self.leaf,original_image_store_id_sha256=self.store,
            original_rootfs_diffids=image.diffids,registry_top_manifest_sha256=sha(image.index),
            registry_runnable_manifest_sha256=sha(image.leaf),registry_config_sha256=sha(config))
        publish_witnessed_release(private_root=f.root,owner_policy=image.owner,
            remote=f.client(),explicit_preproduction_only=True,
            pre_signed_v1_manifest=v1,pre_signed_v1_signature=image.signer.sign(v1),
            pre_signed_v2_link=v2,pre_signed_v2_signature=image.signer.sign(v2),
            independently_pinned_source_commit="a"*40,independently_pinned_archive_sha256=self.archive_sha,
            independently_pinned_local_oci_leaf_sha256=self.leaf,
            independently_pinned_original_store_id_sha256=self.store,
            independently_pinned_rootfs_diffids=image.diffids)

    def offline_manifest(self,version="v10.0.0-beta.2",sequence=2):
        return make_original_v10_canonical_manifest_for_offline_fixtures(
            version=version,channel="beta",source_commit="a"*40,sequence=sequence,
            image_repository=self.offline_policy.image_repository,oci_sha256=self.leaf,
            archive_sha256=self.archive_sha)

    def verify(self,**changes):
        args=dict(archive=self.archive,offline_manifest_bytes=self.offline,
            offline_detached_signature=self.f.image.signer.sign(self.offline),
            offline_owner_policy=self.offline_policy,feed_owner_policy=self.f.image.owner,
            private_feed_root=self.f.root,remote=self.f.client(),
            independently_pinned_source_commit="a"*40,independently_pinned_archive_sha256=self.archive_sha,
            independently_pinned_original_store_id_sha256=self.store,
            ci_loopback_ca_file=self.f.image.cert,explicit_ci_loopback_only=True,
            explicit_preproduction_readonly_only=True)
        args.update(changes)
        return subject.preflight_witnessed_distribution_for_offline_install(**args)

    def test_REAL_archive_leaf_differs_from_registry_root_and_matches_current_release(self):
        result=self.verify()
        self.assertNotEqual(result["local_signed_OCI_leaf_sha256"],
                            result["remote_signed_registry_root_ref"].rsplit("@sha256:",1)[1])
        self.assertTrue(result["original_signed_offline_archive_and_current_witnessed_release_match"])
        self.assertTrue(result["archive_derived_runtime_and_ordered_diffids_match_complete_registry"])
        self.assertFalse(result["installer_invoked"])
        self.assertFalse(result["automatic_install_or_activation_authorized"])
        self.assertEqual(len(self.f.image.server.requests),5)

    def test_REAL_validly_signed_other_release_sequence_cannot_install(self):
        # Valid detached signature, but the original fixture has no version
        # label. Explicit beta preflight must refuse before network I/O.
        with self.assertRaises(PermissionError):
            self.verify(expected_candidate_version="10.0.0-beta.2")
        self.assertEqual(self.f.image.server.requests,[])
        different=self.offline_manifest(version="v10.0.0-beta.3",sequence=3)
        with self.assertRaises(PermissionError):
            self.verify(offline_manifest_bytes=different,
                offline_detached_signature=self.f.image.signer.sign(different))

    def test_REAL_archive_mutation_refused_before_registry(self):
        with self.archive.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaises(PermissionError):
            self.verify()
        self.assertEqual(self.f.image.server.requests,[])

    def test_REAL_archive_mutation_after_verified_registry_stream_refused(self):
        real=subject.verify_witnessed_complete_registry_admission
        def change(**kwargs):
            result=real(**kwargs)
            with self.archive.open("ab") as stream:
                stream.write(b"changed")
            return result
        with patch.object(subject,"verify_witnessed_complete_registry_admission",side_effect=change):
            with self.assertRaises(PermissionError):
                self.verify()
        self.assertEqual(len(self.f.image.server.requests),5)

"""Actual immutable local filesystem v10 dual-signed release publication tests.

Disposable owner 0700 root, real owner Ed25519 signatures, mode 0600,
actual fsync/rename/current pointer readback and replay/crash denial.
No containers, live DATA/CODE, provider, GitHub Release or GHCR.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from postmaster.core_v10_signed_release_feed import (
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from test_v10_signed_registry_distribution_v2 import (
    V10IndependentSignedRegistryDistributionV2Tests,
)
from v10_local_dual_signed_distribution_publisher import (
    V10PrivateDualDistributionDenied,
    publish_v10_private_dual_signed_distribution,
    verify_v10_private_dual_signed_distribution,
)


class RealPrivateDualSignedDistributionPublisherTests(unittest.TestCase):
    def setUp(self):
        fixture=V10IndependentSignedRegistryDistributionV2Tests(
            "test_two_independent_signatures_bind_REGISTRY_root_not_Docker_save_leaf",
        )
        fixture.setUp()
        self.fixture=fixture
        tmp=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-private-distribution-",dir="/tmp",
        )
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.base={
            "private_root":self.root,"owner_policy":fixture.owner,
            "explicit_offline_preproduction_only":True,
        }
        self.first=self.bundle(
            v1=fixture.v1,
            v1sig=fixture.v1sig,
            fields=fixture.fields,
            pins=fixture.pins,
        )

    def bundle(self,*,v1,v1sig,fields,pins):
        v2=make_v10_canonical_signed_registry_distribution_link_v2(**fields)
        return {
            **self.base,
            "pre_signed_v1_manifest":v1,
            "pre_signed_v1_signature":v1sig,
            "pre_signed_v2_link":v2,
            "pre_signed_v2_signature":self.fixture.signer.sign(v2),
            **pins,
        }

    def second(self):
        fields={
            **self.fixture.fields,
            "version":"v10.0.0-beta.3",
            "sequence":3,
            "source_commit":"9"*40,
            "original_archive_sha256":"8"*64,
            "original_archive_primary_oci_leaf_sha256":"7"*64,
            "original_image_store_id_sha256":"6"*64,
            "original_rootfs_diffids":["sha256:"+"5"*64],
            "registry_top_manifest_sha256":"4"*64,
            "registry_runnable_manifest_sha256":"3"*64,
            "registry_config_sha256":"2"*64,
        }
        v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version=fields["version"],channel="beta",
            source_commit=fields["source_commit"],
            sequence=fields["sequence"],
            image_repository=self.fixture.owner.image_repository,
            oci_sha256=fields["registry_top_manifest_sha256"],
            archive_sha256=fields["original_archive_sha256"],
        )
        fields["v1_signed_manifest_sha256"]=hashlib.sha256(v1).hexdigest()
        pins={
            "independently_pinned_source_commit":
                fields["source_commit"],
            "independently_pinned_archive_sha256":
                fields["original_archive_sha256"],
            "independently_pinned_local_oci_leaf_sha256":
                fields["original_archive_primary_oci_leaf_sha256"],
            "independently_pinned_original_store_id_sha256":
                fields["original_image_store_id_sha256"],
            "independently_pinned_rootfs_diffids":
                fields["original_rootfs_diffids"],
        }
        return self.bundle(
            v1=v1,v1sig=self.fixture.signer.sign(v1),
            fields=fields,pins=pins,
        )

    def publish(self,params=None):
        return publish_v10_private_dual_signed_distribution(
            **(self.first if params is None else params),
        )

    def readback(self,params=None):
        data=self.first if params is None else params
        return verify_v10_private_dual_signed_distribution(
            **{key:data[key] for key in (
                "private_root","owner_policy",
                "independently_pinned_source_commit",
                "independently_pinned_archive_sha256",
                "independently_pinned_local_oci_leaf_sha256",
                "independently_pinned_original_store_id_sha256",
                "independently_pinned_rootfs_diffids",
                "explicit_offline_preproduction_only",
            )},
        )

    def test_REAL_four_owner_private_files_written_atomically_and_signed(self):
        result=self.publish()
        self.assertTrue(result[
            "private_v10_atomic_dual_signature_bundle_committed"
        ])
        self.assertTrue(result[
            "local_monotonic_pointer_and_four_signed_files_verified"
        ])
        self.assertFalse(result["remote_image_was_published_or_pulled"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        folder=self.root/"beta"/"release-2-v10.0.0-beta.2"
        self.assertEqual(len(list(folder.iterdir())),4)
        for file in folder.iterdir():
            self.assertEqual(file.stat().st_mode & 0o777,0o600)
        self.assertEqual((self.root/"beta"/"current.v2.json").stat().st_mode & 0o777,0o600)
        self.assertEqual((self.root/"beta").stat().st_mode & 0o777,0o700)
        self.assertEqual(self.readback()["release_sequence"],2)

    def test_replay_same_release_even_with_valid_signatures_denied(self):
        self.publish()
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.publish()

    def test_REAL_next_release_changes_source_and_OCI_leaf_not_just_pointer(self):
        self.publish()
        second=self.second()
        result=self.publish(second)
        self.assertEqual(result["release_sequence"],3)
        self.assertEqual(result["source_commit"],"9"*40)
        self.assertEqual(self.readback(second)["release_sequence"],3)
        self.assertEqual(len([
            p for p in (self.root/"beta").iterdir()
            if p.is_dir()
        ]),2)

    def test_rollback_to_old_current_pointer_with_new_release_present_denied(self):
        self.publish()
        current=self.root/"beta"/"current.v2.json"
        old=current.read_bytes()
        new=self.second()
        self.publish(new)
        current.write_bytes(old)
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback(new)

    def test_missing_v2_signature_is_not_partially_accepted(self):
        self.publish()
        link=self.root/"beta"/"release-2-v10.0.0-beta.2"/"v2-signature.ed25519"
        link.unlink()
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback()

    def test_tampered_v1_manifest_detected_on_readback(self):
        self.publish()
        file=self.root/"beta"/"release-2-v10.0.0-beta.2"/"v1-manifest.json"
        file.write_bytes(file.read_bytes()+b" ")
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback()

    def test_tampered_v2_signature_detected_on_readback(self):
        self.publish()
        file=self.root/"beta"/"release-2-v10.0.0-beta.2"/"v2-signature.ed25519"
        file.write_bytes(b"\0"*64)
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback()

    def test_pending_crash_or_orphan_is_not_ignored(self):
        self.publish()
        orphan=self.root/"beta"/".pending-crashed-before-pointer"
        orphan.mkdir(mode=0o700)
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback()
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.publish(self.second())

    def test_bad_owner_signature_cannot_commit_files(self):
        changed={**self.first,
                 "pre_signed_v2_signature":b"\0"*64}
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.publish(changed)
        self.assertFalse((self.root/"beta").exists())

    def test_external_source_sha_drift_denied_before_private_write(self):
        changed={**self.first,
                 "independently_pinned_source_commit":"5"*40}
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.publish(changed)
        self.assertFalse((self.root/"beta").exists())

    def test_invalid_root_not_private_prefix_denied(self):
        other=tempfile.TemporaryDirectory(dir="/tmp",
                                          prefix="other-v10-dist-")
        self.addCleanup(other.cleanup)
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.publish({**self.first,"private_root":Path(other.name)})

    def test_no_owner_explicit_optin_is_denied(self):
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.publish({**self.first,
                          "explicit_offline_preproduction_only":False})

    def test_wrong_mode_0600_owner_file_denied(self):
        self.publish()
        file=self.root/"beta"/"release-2-v10.0.0-beta.2"/"v1-signature.ed25519"
        file.chmod(0o644)
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback()

    def test_symlink_current_pointer_denied(self):
        self.publish()
        pointer=self.root/"beta"/"current.v2.json"
        original=pointer.read_bytes()
        outside=self.root/"outside-pointer.json"
        outside.write_bytes(original)
        pointer.unlink()
        pointer.symlink_to(outside)
        with self.assertRaises(V10PrivateDualDistributionDenied):
            self.readback()


if __name__=="__main__":
    unittest.main()

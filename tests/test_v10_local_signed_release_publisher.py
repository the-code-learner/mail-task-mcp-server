"""Actual immutable local v10 Ed25519 publisher, no network/Portainer/v9."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    verify_original_v10_independent_signed_release,
)
from v10_local_signed_release_publisher import (
    V10OfflineReleasePublishDenied,
    publish_v10_local_signed_feed,
    verify_v10_local_signed_feed_for_staging,
)


class ActualIndependentV10LocalPublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-real-offline-publisher-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.feed=self.root/"independent-v10"
        self.feed.mkdir(mode=0o700)
        self.archive_parent=self.root/"source-oci"
        self.archive_parent.mkdir(mode=0o700)
        self.archive=self.archive_parent/"reviewed-source-image.oci.tar"
        self.archive.write_bytes(b"synthetic immutable original v10 OCI archive contents"*128)
        self.archive.chmod(0o600)
        self.archive_sha=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.signer=Ed25519PrivateKey.generate()
        self.pub=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.repo="registry.example.invalid/v10-oss"
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="stable",sequence_floor=0,
        )
        self.source_commit="a"*40
        self.oci_digest="b"*64

    def publish(self,*,policy=None,version="v10.0.0",sequence=1,
                optin=True,signer=None,archive=None,archive_sha=None,
                source=None,oci=None,feed=None):
        return publish_v10_local_signed_feed(
            private_release_root=self.feed if feed is None else feed,
            owner_policy=self.policy if policy is None else policy,
            offline_signer=self.signer if signer is None else signer,
            independently_pinned_source_commit=(
                self.source_commit if source is None else source
            ),version=version,sequence=sequence,
            pinned_oci_manifest_sha256=self.oci_digest if oci is None else oci,
            archive_path=self.archive if archive is None else archive,
            independently_pinned_archive_sha256=self.archive_sha if archive_sha is None else archive_sha,
            operator_offline_signing_opt_in=optin,
        )

    def deny(self,**changes):
        with self.assertRaises(V10OfflineReleasePublishDenied) as cm:
            self.publish(**changes)
        self.assertNotIn(str(self.root),str(cm.exception))
        self.assertNotIn(self.repo,str(cm.exception))

    def current(self,channel="stable"):
        return json.loads((self.feed/channel/"current.json").read_text())

    def test_real_private_release_manifest_detached_signature_published_locally(self):
        r=self.publish()
        self.assertTrue(r["local_signed_manifest_committed"])
        self.assertTrue(r["local_monotonic_feed_readback_verified"])
        self.assertFalse(r["production_ready"])
        self.assertFalse(r["live_cutover_authorized"])
        self.assertFalse(r["remote_oci_registry_published"])
        self.assertFalse(r["github_v9_release_feed_changed"])
        ptr=self.current()
        release=self.feed/"stable"/ptr["release_dir"]
        self.assertEqual(ptr["sequence"],1)
        self.assertEqual(release.stat().st_mode & 0o777,0o700)
        manifest=(release/"manifest.json").read_bytes()
        signature=(release/"manifest.ed25519").read_bytes()
        self.assertEqual((release/"manifest.json").stat().st_mode & 0o777,0o600)
        self.assertEqual(len(signature),64)
        self.assertEqual(ptr["manifest_sha256"],hashlib.sha256(manifest).hexdigest())
        check=verify_original_v10_independent_signed_release(
            manifest_bytes=manifest,detached_signature=signature,
            owner_policy=self.policy,explicit_offline_verification=True,
        )
        self.assertEqual(check["source_commit"],self.source_commit)
        self.assertEqual(check["archive_sha256"],self.archive_sha)
        self.assertEqual(check["image_ref"],self.repo+"@sha256:"+self.oci_digest)

    def test_second_release_increases_sequence_and_preserves_immutable_first(self):
        first=self.publish()
        old=self.feed/"stable"/self.current()["release_dir"]/"manifest.json"
        original=old.read_bytes()
        next=self.publish(version="v10.0.1",sequence=2)
        self.assertNotEqual(first["manifest_sha256"],next["manifest_sha256"])
        self.assertEqual(self.current()["sequence"],2)
        self.assertEqual(old.read_bytes(),original)

    def test_beta_and_stable_are_separate_root_channels(self):
        self.publish()
        beta=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="beta",
        )
        r=self.publish(policy=beta,version="v10.0.1-beta.1",sequence=1)
        self.assertEqual(r["channel"],"beta")
        self.assertEqual(self.current("beta")["sequence"],1)
        self.assertEqual(self.current("stable")["version"],"v10.0.0")

    def test_no_operator_optin_no_local_writes(self):
        self.deny(optin=False)
        self.assertEqual(list(self.feed.iterdir()),[])

    def test_nonprivate_release_root_refuses(self):
        self.feed.chmod(0o755)
        self.deny()

    def test_symlink_release_root_refuses(self):
        self.feed.rename(self.root/"real-feed")
        self.feed.symlink_to(self.root/"real-feed",target_is_directory=True)
        self.deny()

    def test_archive_root_inside_release_root_refuses(self):
        destination=self.feed/"accidental"
        destination.mkdir(mode=0o700)
        archive=destination/"archive.oci"
        archive.write_bytes(self.archive.read_bytes())
        archive.chmod(0o600)
        self.deny(archive=archive,archive_sha=hashlib.sha256(archive.read_bytes()).hexdigest())

    def test_signing_key_different_from_independently_trusted_root_refuses(self):
        self.deny(signer=Ed25519PrivateKey.generate())
        self.assertFalse((self.feed/"stable"/"current.json").exists())

    def test_archive_changed_after_external_sha_refuses(self):
        self.archive.write_bytes(b"tampered")
        self.deny()

    def test_archive_symlink_refuses(self):
        original=self.archive.with_name("actual")
        self.archive.rename(original)
        self.archive.symlink_to(original)
        self.deny()

    def test_archive_hardlink_alias_refuses(self):
        os.link(self.archive,self.archive_parent/"untrusted-alias")
        self.deny()

    def test_archive_world_readable_refuses(self):
        self.archive.chmod(0o644)
        self.deny()

    def test_archive_parent_not_private_refuses(self):
        self.archive_parent.chmod(0o755)
        self.deny()

    def test_source_commit_not_exact_hex_refuses(self):
        self.deny(source="main")

    def test_bad_oci_image_digest_or_archive_sha_refuses(self):
        self.deny(oci="latest")
        self.deny(archive_sha="c"*64)

    def test_v9_or_future_v11_release_never_signed_into_v10_feed(self):
        self.deny(version="v9.9.0")
        self.deny(version="v11.0.0")

    def test_signed_metadata_claim_can_never_be_production_ready(self):
        self.publish()
        manifest=self.feed/"stable"/self.current()["release_dir"]/"manifest.json"
        record=json.loads(manifest.read_text())
        self.assertIs(record["production_ready"],False)
        self.assertIs(record["live_cutover_authorized"],False)
        self.assertTrue(record["operator_migration_required"])

    def test_duplicate_version_sequence_cannot_be_published_twice(self):
        self.publish()
        self.deny()
        self.assertEqual(self.current()["sequence"],1)

    def test_higher_sequence_with_older_version_denied(self):
        self.publish(version="v10.2.0",sequence=11)
        self.deny(version="v10.1.9",sequence=12)
        self.assertEqual(self.current()["version"],"v10.2.0")

    def test_lower_or_equal_sequence_even_with_newer_version_denied(self):
        self.publish(version="v10.0.1",sequence=17)
        self.deny(version="v10.0.2",sequence=17)
        self.deny(version="v10.0.2",sequence=2)

    def test_operator_sequence_floor_and_prior_version_enforced(self):
        hard=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="stable",
            previous_version="v10.2.0",sequence_floor=33,
        )
        self.deny(policy=hard,version="v10.2.1",sequence=33)
        self.deny(policy=hard,version="v10.1.9",sequence=34)
        r=self.publish(policy=hard,version="v10.2.1",sequence=34)
        self.assertEqual(r["sequence"],34)

    def test_mutated_current_pointer_refuses_not_restarts(self):
        self.publish()
        pointer=self.feed/"stable"/"current.json"
        pointer.write_bytes(pointer.read_bytes().replace(b"v10.0.0",b"v10.1.0"))
        pointer.chmod(0o600)
        self.deny(version="v10.0.1",sequence=2)

    def test_mutated_previous_signature_refuses(self):
        self.publish()
        sig=self.feed/"stable"/self.current()["release_dir"]/"manifest.ed25519"
        val=sig.read_bytes()
        sig.write_bytes(bytes([val[0]^0xff])+val[1:])
        self.deny(version="v10.0.1",sequence=2)

    def test_orphan_release_after_crash_is_quarantined(self):
        self.publish()
        (self.feed/"stable"/"release-999-v10.9.9").mkdir(mode=0o700)
        self.deny(version="v10.0.1",sequence=2)

    def test_pending_marker_after_sigkill_is_not_replayed(self):
        self.publish()
        (self.feed/"stable"/".pending-crash").mkdir(mode=0o700)
        self.deny(version="v10.0.1",sequence=2)

    def test_single_winner_across_two_concurrent_same_sequence_publishers(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(self.publish) for _ in range(2)]
            good,bad=0,0
            for f in futures:
                try:
                    f.result()
                    good+=1
                except V10OfflineReleasePublishDenied:
                    bad+=1
        self.assertEqual((good,bad),(1,1))
        self.assertEqual(self.current()["sequence"],1)


    def readback(self,*,policy=None,source=None,archive=None,archive_sha=None):
        return verify_v10_local_signed_feed_for_staging(
            private_release_root=self.feed,
            owner_policy=self.policy if policy is None else policy,
            independently_pinned_source_commit=(
                self.source_commit if source is None else source
            ),
            archive_path=self.archive if archive is None else archive,
            independently_pinned_archive_sha256=(
                self.archive_sha if archive_sha is None else archive_sha
            ),
        )

    def test_independent_public_key_reader_reopens_actual_committed_release(self):
        published=self.publish()
        got=self.readback()
        self.assertTrue(got["trusted_public_ed25519_verified"])
        self.assertTrue(got["local_publisher_monotonic_pointer_verified"])
        self.assertTrue(got["current_archive_physical_bytes_verified"])
        self.assertEqual(got["immutable_image_ref"],published["immutable_image_ref"])
        self.assertEqual(got["archive_sha256"],published["archive_sha256"])
        self.assertFalse(got["production_ready"])
        self.assertFalse(got["live_cutover_authorized"])

    def test_independent_public_key_reader_requires_existing_durable_feed(self):
        with self.assertRaises(V10OfflineReleasePublishDenied):
            self.readback()
        self.assertFalse((self.feed/"stable").exists())

    def test_independent_public_key_reader_rejects_foreign_root(self):
        self.publish()
        rogue=Ed25519PrivateKey.generate()
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=rogue.public_key().public_bytes(
                serialization.Encoding.Raw,serialization.PublicFormat.Raw,
            ),
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="stable",
        )
        with self.assertRaises(V10OfflineReleasePublishDenied):
            self.readback(policy=policy)

    def test_independent_reader_denies_source_commit_disagreement(self):
        self.publish()
        with self.assertRaises(V10OfflineReleasePublishDenied):
            self.readback(source="f"*40)

    def test_independent_reader_denies_archive_byte_mutation(self):
        self.publish()
        self.archive.write_bytes(b"physical changed")
        with self.assertRaises(V10OfflineReleasePublishDenied):
            self.readback()

    def test_independent_reader_enforces_newer_operator_rollback_floor(self):
        self.publish()
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="stable",sequence_floor=1,
        )
        with self.assertRaises(V10OfflineReleasePublishDenied):
            self.readback(policy=policy)

    def test_independent_reader_refuses_current_pointer_rebinding(self):
        self.publish()
        current=self.feed/"stable"/"current.json"
        current.write_bytes(current.read_bytes().replace(b"release-1-",b"release-2-"))
        with self.assertRaises(V10OfflineReleasePublishDenied):
            self.readback()


if __name__=="__main__":
    unittest.main()

"""Real nonroot two-process TLS witness over actual local release publisher."""
from __future__ import annotations
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_v10_ci_remote_monotonic_head_authority as remote_fixture
import test_v10_local_dual_signed_distribution_publisher as feed_fixture
import v10_witnessed_release_feed as subject
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient


class WitnessedReleaseFeedTests(unittest.TestCase):
    def setUp(self):
        self.remote=remote_fixture.RemoteIndependentMonotonicHeadTests()
        self.addCleanup(self.remote.doCleanups)
        self.remote.setUp()
        self.feed=feed_fixture.RealPrivateDualSignedDistributionPublisherTests()
        self.addCleanup(self.feed.doCleanups)
        self.feed.setUp()

    def client(self,*,stream=None,trust=None):
        owner=self.feed.fixture.owner
        return V10TrustedRemoteHeadClient(url=f"https://localhost:{self.remote.port}",
            stream=stream or subject.expected_release_witness_stream(owner_policy=owner),
            operator_token=self.remote.token,trust_public_key=trust or self.remote.public,
            ca_file=self.remote.ca)

    def publish(self,params=None,remote=None):
        return subject.publish_witnessed_release(remote=remote or self.client(),
            explicit_preproduction_only=True,**(self.feed.first if params is None else params))

    def verify(self,params=None):
        data=self.feed.first if params is None else params
        return subject.verify_witnessed_release(remote=self.client(),
            explicit_preproduction_only=True,private_root=data["private_root"],
            owner_policy=data["owner_policy"],**subject._pins(data))

    def test_real_two_releases_full_local_restore_refused_after_remote_restart(self):
        one=self.publish()
        self.assertEqual(one["trusted_release_witness_generation"],1)
        self.assertEqual(one["release_sequence"],2)
        with tempfile.TemporaryDirectory(dir="/tmp") as backup:
            saved=Path(backup)/"old"
            shutil.copytree(self.feed.root,saved)
            second=self.feed.second()
            two=self.publish(second)
            self.assertEqual(two["trusted_release_witness_generation"],2)
            self.assertEqual(two["release_sequence"],3)
            self.remote.stop()
            self.remote.start()
            self.assertEqual(self.verify(second)["trusted_release_pointer_sha256"],
                             two["trusted_release_pointer_sha256"])
            shutil.rmtree(self.feed.root)
            shutil.copytree(saved,self.feed.root)
            # Old signatures and local pointer are still fully valid.
            self.assertEqual(self.feed.readback()["release_sequence"],2)
            with self.assertRaises(PermissionError):
                self.verify()
            with self.assertRaises(PermissionError):
                self.publish(second)
            self.assertEqual(self.client().read()[:2],
                             (2,two["trusted_release_pointer_sha256"]))

    def test_local_only_write_cannot_be_admitted_as_witnessed_release(self):
        self.feed.publish()
        with self.assertRaises(PermissionError):
            self.verify()
        with self.assertRaises(PermissionError):
            self.publish(self.feed.second())
        self.assertEqual(self.client().read()[:2],(0,None))

    def test_wrong_stream_and_unavailable_authority_deny_before_local_release(self):
        with self.assertRaises(PermissionError):
            self.publish(remote=self.client(stream="a"*64))
        self.assertFalse((self.feed.root/"beta").exists())
        client=self.client()
        self.remote.stop()
        with self.assertRaises(PermissionError):
            self.publish(remote=client)
        self.assertFalse((self.feed.root/"beta").exists())

    def test_local_fsync_then_authority_loss_quarantines_no_automatic_retry(self):
        real=subject.publish_v10_private_dual_signed_distribution
        def stop_after_commit(**kwargs):
            result=real(**kwargs)
            self.remote.stop()
            return result
        with patch.object(subject,"publish_v10_private_dual_signed_distribution",
                          side_effect=stop_after_commit):
            with self.assertRaises(PermissionError):
                self.publish()
        self.assertEqual(self.feed.readback()["release_sequence"],2)
        self.remote.start()
        self.assertEqual(self.client().read()[:2],(0,None))
        with self.assertRaises(PermissionError):
            self.verify()
        with self.assertRaises(PermissionError):
            self.publish(self.feed.second())

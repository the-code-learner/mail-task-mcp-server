"""Real signed original OCI bytes followed by a durable private SQLite WAL.

Original source-backed TAR fixture + actual cryptography Ed25519; no mocks.
All tests mandatory in the nonroot original networkless OCI candidate.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import sqlite3
import tarfile
import tempfile
import time
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_v10_ci_offline_image_archive_gate import (
    RealOfflineImageArchiveAdmissibilityTests,
)
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from v10_monotonic_signed_oci_ledger import (
    V10OfflineMonotonicAdmissionDenied,
    commit_original_v10_offline_signed_monotonic_floor,
)

_SOURCE="a"*40
_REPO="registry.example.invalid/postmaster-v10"


class RealOriginalV10DurableMonotonicAdmissionTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os,"fork") or os.geteuid()==0 or os.name!="posix":
            self.fail("mandatory nonroot real Linux process/SQLite test, no skip")
        self.fixture=RealOfflineImageArchiveAdmissibilityTests(
            "test_real_new_docker_oci_layout_byte_addressed_export_is_verified"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.archive=self.fixture.archive
        self.archive_sha=self.fixture._create_oci()
        with tarfile.open(self.archive,"r:") as tar:
            index=json.load(tar.extractfile("index.json"))
            self.oci_digest=index["manifests"][0]["digest"].split(":",1)[1]
        self.private=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-monotonic-ci-",
        )
        self.addCleanup(self.private.cleanup)
        self.root=Path(self.private.name)
        self.signer=Ed25519PrivateKey.generate()
        self.public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="beta",
            sequence_floor=0,
        )
        self.host_mac_key=os.urandom(32)
        self.db=self.root/"signed-original-oci-floor.sqlite3"

    def body(self,*,sequence=1,version="v10.0.0-beta.1",
             source=_SOURCE,archive=None,oci=None):
        return make_original_v10_canonical_manifest_for_offline_fixtures(
            version=version,channel="beta",source_commit=source,
            sequence=sequence,image_repository=_REPO,
            oci_sha256=self.oci_digest if oci is None else oci,
            archive_sha256=self.archive_sha if archive is None else archive,
        )

    def commit(self,*,sequence=1,version="v10.0.0-beta.1",
               init=True,body=None,source=_SOURCE,host_key=None,policy=None):
        message=self.body(sequence=sequence,version=version) if body is None else body
        return commit_original_v10_offline_signed_monotonic_floor(
            archive=self.archive,manifest_bytes=message,
            detached_signature=self.signer.sign(message),
            owner_policy=self.policy if policy is None else policy,
            expected_original_source_sha=source,
            host_seal_key=self.host_mac_key if host_key is None else host_key,
            private_ci_root=self.root,explicit_ci_only=True,
            allow_initialize_new_ledger=init,
        )

    def deny(self,**kwargs):
        with self.assertRaises(V10OfflineMonotonicAdmissionDenied):
            self.commit(**kwargs)

    def test_initial_ephemeral_signed_original_oci_wal_floor_committed(self):
        row=self.commit()
        self.assertTrue(row["real_detached_ed25519_and_oci_leaf_verified"])
        self.assertTrue(row["private_sqlite_full_wal_monotonic_commit"])
        self.assertFalse(row["previous_local_floor_existed"])
        self.assertFalse(row["external_monotonic_witness_verified"])
        self.assertFalse(row["production_ready"])
        self.assertFalse(row["live_cutover_authorized"])
        self.assertEqual(self.db.stat().st_mode & 0o777,0o600)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "PRAGMA journal_mode"
            ).fetchone(),("wal",))

    def test_initialization_must_be_explicit_if_db_missing(self):
        self.deny(init=False)
        self.assertFalse(self.db.exists())

    def test_same_signed_release_sequence_replay_denied(self):
        self.commit()
        self.deny(init=False)

    def test_signed_higher_sequence_cannot_reuse_same_version(self):
        self.commit()
        self.deny(sequence=2,version="v10.0.0-beta.1",init=False)

    def test_signed_higher_version_cannot_reuse_same_sequence(self):
        self.commit()
        self.deny(sequence=1,version="v10.0.0-beta.2",init=False)

    def test_strictly_new_signed_version_and_sequence_accepted(self):
        self.commit()
        row=self.commit(sequence=2,version="v10.0.0-beta.2",init=False)
        self.assertTrue(row["previous_local_floor_existed"])
        self.assertEqual(row["signed_release_sequence"],2)
        self.deny(sequence=1,version="v10.0.0-beta.1",init=False)

    def test_wrong_independent_host_hmac_key_denied(self):
        self.commit()
        self.deny(sequence=2,version="v10.0.0-beta.2",init=False,
                  host_key=os.urandom(32))

    def test_direct_sqlite_sequence_mutation_cannot_self_promote(self):
        self.commit()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE original_signed_release_floor SET sequence=999")
        self.deny(sequence=2,version="v10.0.0-beta.2",init=False)

    def test_signed_wrong_source_sha_does_not_create_floor(self):
        self.deny(body=self.body(source="b"*40))
        self.assertFalse(self.db.exists())

    def test_signed_wrong_archive_digest_does_not_create_floor(self):
        self.deny(body=self.body(archive="c"*64))
        self.assertFalse(self.db.exists())

    def test_signed_wrong_runnable_oci_digest_does_not_create_floor(self):
        self.deny(body=self.body(oci="d"*64))
        self.assertFalse(self.db.exists())

    def _wait(self,pid):
        deadline=time.monotonic()+35
        while True:
            result,status=os.waitpid(pid,os.WNOHANG)
            if result==pid:
                return status
            if time.monotonic()>=deadline:
                os.kill(pid,signal.SIGKILL)
                os.waitpid(pid,0)
                self.fail("original monotonic WAL process exceeded bounded time")
            time.sleep(.025)

    def test_two_real_os_processes_same_signed_sequence_one_wins(self):
        read_fd,write_fd=os.pipe()
        children=[]
        try:
            for _ in range(2):
                pid=os.fork()
                if pid==0:
                    os.close(read_fd)
                    try:
                        try:
                            self.commit(init=True)
                            os.write(write_fd,b"W")
                        except V10OfflineMonotonicAdmissionDenied:
                            os.write(write_fd,b"D")
                    except BaseException:
                        os.write(write_fd,b"E")
                    os._exit(0)
                children.append(pid)
            os.close(write_fd)
            for pid in list(children):
                status=self._wait(pid)
                children.remove(pid)
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status),0)
            outcomes=os.read(read_fd,8)
            self.assertEqual(sorted(outcomes),[ord("D"),ord("W")])
            self.assertEqual(self.commit(
                sequence=2,version="v10.0.0-beta.2",init=False
            )["signed_release_sequence"],2)
        finally:
            for fd in (read_fd,write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass
            for pid in children:
                try:
                    os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_real_child_exit_after_full_commit_is_durable_for_next_process(self):
        pid=os.fork()
        if pid==0:
            try:
                self.commit(init=True)
                os._exit(0)
            except BaseException:
                os._exit(210)
        status=self._wait(pid)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),0)
        self.assertEqual(self.commit(
            sequence=2,version="v10.0.0-beta.2",init=False
        )["signed_release_sequence"],2)

    def test_changed_sqlite_mode_refused_before_any_new_commit(self):
        self.commit()
        self.db.chmod(0o644)
        self.deny(sequence=2,version="v10.0.0-beta.2",init=False)

    def test_untrusted_second_signer_cannot_advance_valid_host_floor(self):
        self.commit()
        rogue=Ed25519PrivateKey.generate()
        other_pub=rogue.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=other_pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="beta",sequence_floor=0,
        )
        self.deny(sequence=2,version="v10.0.0-beta.2",init=False,policy=policy)

    def test_world_readable_private_ci_root_refused(self):
        self.root.chmod(0o755)
        try:
            self.deny()
            self.assertFalse(self.db.exists())
        finally:
            self.root.chmod(0o700)


if __name__=="__main__":
    unittest.main()

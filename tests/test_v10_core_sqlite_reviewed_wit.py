"""Host-key authenticated shared SQLite WIT review policy acceptance tests.

No production WIT/MCP/mail API is exercised. Each instance has its OWN
Core-reviewed-policy object; shared database is the transactional authority.
An actual forked process tests that a committed revocation fences a review
object that was loaded and validated in another Core process.
"""
from __future__ import annotations

import hashlib
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from postmaster.plugin_core_sqlite_reviewed_wit_v10 import (
    CoreSqliteReviewedWitPolicy,DurableWitReviewDenied,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_core_reviewed_wit_policy import (
    CoreReviewedWitPolicyTests,
)
from test_v10_signed_wit_permission_review import A


# Test-only fixed external host key; never committed as production config.
HOST_KEY=b"K"*32


def build_inventory(manifest):
    return {
        (item.service,item.operation):
        hashlib.sha256(
            ("trusted:core.release:test.v10:"+item.service+":"+item.operation).encode()
        ).hexdigest()
        for item in manifest.imports
    }


def _child_revoke(policy,verified,review,queue):
    """Forked child has a separate local policy object, same secure DB."""
    try:
        # A forked Core cannot use a parent's in-memory approval as a new
        # implicit grant. It explicitly re-attests original signed package.
        adopted=policy.resume_by_host(
            caller=A,tenant_id="tenant-a",verified=verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        policy.retire_by_host(
            adopted,caller=A,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )
        queue.put(("ok",policy.audit_status_by_host()["events"]))
    except Exception as exc:
        queue.put(("err",type(exc).__name__))


class SqliteReviewedWitPolicyTests(unittest.TestCase):
    def setUp(self):
        fixture=CoreReviewedWitPolicyTests(
            "test_signed_package_is_not_a_permission_or_an_install_review",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.verifier=fixture.verifier
        self.verified=fixture.verified
        self.catalog=fixture.catalog
        self.manifest=fixture.manifest
        self.builds=build_inventory(self.manifest)
        self.dir=tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.directory=Path(self.dir.name)
        os.chmod(self.directory,0o700)
        self.path=self.directory/"review.sqlite"
        self.key=HOST_KEY
        self.policy=self.new_policy()

    def new_policy(self,*,host_key=None,builds=None,db_path=None):
        return CoreSqliteReviewedWitPolicy(
            db_path=self.path if db_path is None else db_path,
            host_key=self.key if host_key is None else host_key,
            service_build_fingerprints=self.builds if builds is None else builds,
            verifier=self.verifier,catalog=self.catalog,
        )

    def approve(self,*,policy=None,caller=A):
        return (policy or self.policy).review_by_host(
            caller=caller,tenant_id="tenant-a",
            verified=self.verified,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )

    def resume(self,policy,*,caller=A):
        return policy.resume_by_host(
            caller=caller,tenant_id="tenant-a",verified=self.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )

    def retire(self,policy,review):
        return policy.retire_by_host(
            review,caller=A,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )

    def test_owner_only_directory_file_and_nonroot_host_key(self):
        self.assertEqual(self.directory.stat().st_mode&0o777,0o700)
        self.assertEqual(self.path.stat().st_mode&0o777,0o600)
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.policy.audit_status_by_host()["events"],0)
        self.assertEqual(self.policy.audit_status_by_host()["active_reviews"],0)
        with self.assertRaises(DurableWitReviewDenied):
            self.new_policy(host_key=b"x"*32)
        with self.assertRaises(DurableWitReviewDenied):
            self.new_policy(host_key=b"x")
        bad=self.directory/"unprotected.sqlite"
        bad.touch(mode=0o644)
        os.chmod(bad,0o644)
        with self.assertRaises(DurableWitReviewDenied):
            self.new_policy(db_path=bad)
        os.chmod(self.directory,0o755)
        with self.assertRaises(DurableWitReviewDenied):
            self.new_policy()
        os.chmod(self.directory,0o700)

    def test_authenticated_review_stays_persisted_but_restart_never_auto_adopts(self):
        one=self.approve()
        self.assertEqual(len(one.review_id),32)
        self.assertEqual(self.policy.audit_status_by_host()["events"],1)
        self.assertEqual(self.policy.reviewed_count_by_host(),1)
        other=self.new_policy()
        self.assertEqual(other.reviewed_count_by_host(),1)
        with self.assertRaises(SurfaceDenied):
            other.match_signed_package_by_host(
                tenant_id="tenant-a",verified=self.verified,
            )
        resumed=self.resume(other)
        self.assertIsNot(one,resumed)
        self.assertEqual(one.review_id,resumed.review_id)
        other.assert_current_by_host(
            resumed,tenant_id="tenant-a",verified=self.verified,
        )
        self.assertEqual(self.fixture.services._leases,{})

    def test_cross_worker_revoke_and_reapproval_never_revives_old_witness(self):
        original=self.approve()
        second=self.new_policy()
        adopted=self.resume(second)
        self.assertTrue(self.retire(self.policy,original))
        with self.assertRaises(SurfaceDenied):
            second.assert_current_by_host(
                adopted,tenant_id="tenant-a",verified=self.verified,
            )
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        updated=self.approve()
        self.assertNotEqual(updated.review_id,original.review_id)
        with self.assertRaises(SurfaceDenied):
            second.assert_current_by_host(
                adopted,tenant_id="tenant-a",verified=self.verified,
            )
        with self.assertRaises(DurableWitReviewDenied):
            self.resume(second)
        self.assertEqual(self.policy.audit_status_by_host()["events"],3)
        self.assertEqual(self.fixture.services._leases,{})

    def test_duplicate_cross_Core_approval_is_transactionally_refused(self):
        second=self.new_policy()
        gate=threading.Barrier(2)
        results=[]
        lock=threading.Lock()
        def run(policy):
            gate.wait(timeout=2)
            try:
                policy.review_by_host(
                    caller=A,tenant_id="tenant-a",
                    verified=self.verified,host_authenticated=True,
                    host_is_administrator=True,user_confirmed=True,
                )
            except Exception as exc:
                name=type(exc).__name__
            else:
                name="approved"
            with lock:
                results.append(name)
        threads=[
            threading.Thread(target=run,args=(self.policy,)),
            threading.Thread(target=run,args=(second,)),
        ]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=8)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(results.count("approved"),1)
        self.assertEqual(len(results),2)
        self.assertEqual(self.policy.reviewed_count_by_host(),1)
        self.assertEqual(self.policy.audit_status_by_host()["events"],1)

    def test_real_separate_Core_process_retire_is_observed_by_parent(self):
        if not hasattr(os,"fork"):
            self.skipTest("POSIX forked-process SQLite security regression")
        review=self.approve()
        # The child starts with the SAME original memory via fork, but a
        # separate policy object is constructed *before* fork to ensure it
        # must explicitly resume the persisted review.
        second=self.new_policy()
        ctx=multiprocessing.get_context("fork")
        queue=ctx.Queue()
        process=ctx.Process(
            target=_child_revoke,
            args=(second,self.verified,review,queue),
        )
        process.start()
        process.join(timeout=8)
        if process.is_alive():
            process.terminate()
            process.join(timeout=4)
            self.fail("forked Core review revocation exceeded bounded timeout")
        self.assertEqual(process.exitcode,0)
        self.assertEqual(queue.get(timeout=2)[0],"ok")
        with self.assertRaises(SurfaceDenied):
            self.policy.assert_current_by_host(
                review,tenant_id="tenant-a",verified=self.verified,
            )
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.policy.audit_status_by_host()["events"],2)

    def test_audit_head_detects_deleted_tail_and_modified_event(self):
        self.approve()
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM v10_wit_policy_audit WHERE seq=1")
        with self.assertRaises(DurableWitReviewDenied):
            self.new_policy()
        with self.assertRaises(DurableWitReviewDenied):
            self.policy.reviewed_count_by_host()

    def test_signed_review_row_modification_is_fatal(self):
        self.approve()
        with sqlite3.connect(self.path) as db:
            db.execute(
                "UPDATE v10_wit_policy_review SET active=0,revision=99"
            )
        with self.assertRaises(DurableWitReviewDenied):
            self.new_policy()
        with self.assertRaises(DurableWitReviewDenied):
            self.policy.assert_current_by_host(
                next(iter(self.policy._approved.values())),
                tenant_id="tenant-a",verified=self.verified,
            )

    def test_host_build_inventory_must_match_exact_reviewed_release(self):
        original=self.approve()
        altered=dict(self.builds)
        altered[("contacts","read_masked")]="e"*64
        second=self.new_policy(builds=altered)
        with self.assertRaises(DurableWitReviewDenied):
            self.resume(second)
        second.reviewed_count_by_host()
        self.policy.assert_current_by_host(
            original,tenant_id="tenant-a",verified=self.verified,
        )

    def test_publisher_revocation_and_service_replacement_are_still_enforced(self):
        original=self.approve()
        self.fixture.services.retire_by_host("contacts","read_masked")
        with self.assertRaises(SurfaceDenied):
            self.policy.assert_current_by_host(
                original,tenant_id="tenant-a",verified=self.verified,
            )

    def test_admin_spoof_and_cross_tenant_adoption_rejected_without_new_audit(self):
        self.approve()
        other=self.new_policy()
        for actor in (
            TrustedCaller("plugin:forged","tenant-a"),
            TrustedCaller("bob","tenant-b"),
        ):
            with self.subTest(actor=actor),self.assertRaises(DurableWitReviewDenied):
                self.resume(other,caller=actor)
        with self.assertRaises(DurableWitReviewDenied):
            other.resume_by_host(
                caller=A,tenant_id="tenant-a",verified=self.verified,
                host_authenticated=True,host_is_administrator=False,
                user_confirmed=True,
            )
        self.assertEqual(self.policy.audit_status_by_host()["events"],1)

    def test_review_is_not_scoped_permission_and_does_not_activate_installation(self):
        self.approve()
        scope=ScopedInstallation.from_host(
            "tenant-a",self.verified.artifact,1,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.fixture.scoped.authorize(
                scope,PermissionRequest("contacts","list_full","contact_1"),
            )
        self.assertFalse(self.fixture.auth.is_active_installation(
            self.verified.artifact,tenant_id="tenant-a",generation=1,
        ))

    def test_replaced_SQLite_inode_never_becomes_a_trusted_policy_store(self):
        self.approve()
        old=self.directory/"saved.sqlite"
        os.rename(self.path,old)
        self.path.touch(mode=0o600)
        with self.assertRaises(DurableWitReviewDenied):
            self.policy.reviewed_count_by_host()


if __name__=="__main__":
    unittest.main()

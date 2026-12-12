"""Four full ORIGINAL v9 DATA+CODE, signed owner HTTPS, tampered SOURCE tests.

Real nine-service original v9 backup+rollback, source-pinned SMTP WAL,
nonroot OS-exclusive Core reviewer, RS256 JWT, local TLS and no provider.
All intentional mutations affect ONLY a disposable original source
fixture; the independent original V3 backup and rollback MUST retain
byte-for-byte invariance and automatic SMTP remains unavailable.
"""
from __future__ import annotations

import asyncio
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

from v10_original_v9_sqlite_physical_freeze_gate import (
    OriginalV9SQLitePhysicalFreezeDenied,
)


class RealOriginalV9PhysicalSourceOwnerTLSTamperTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot original v9 nine-service no-network OCI")
        # Importing another unittest.TestCase class at MODULE level makes
        # defaultTestLoader accidentally execute its five tests here.
        # This adversarial suite must run exactly four independent cases.
        from test_v10_actual_original_mail_recovery_tls_supervisor import (
            RealOriginalMigratedMailTLSLockLifecycleTests,
        )
        fixture=RealOriginalMigratedMailTLSLockLifecycleTests(
            "test_real_https_listener_prevents_releasing_kernel_owner_lock"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.source=fixture.fixture.source
        self.fx=fixture.fixture
        self.data=self.source.old.data
        self.analytics=self.data/"analytics.db"
        stage=self.source.workspace/self.source.job
        self.protected=(
            self.source.backup/"data"/"analytics.db",
            self.source.backup/"data"/"scheduler.db",
            stage/"rollback-v9"/"data"/"analytics.db",
            stage/"rollback-v9"/"data"/"scheduler.db",
            self.source.backup/"postmaster-v9-backup-manifest.json",
        )
        self.assertTrue(all(path.is_file() for path in self.protected))
        self.untouched=tuple(
            hashlib.sha256(path.read_bytes()).digest()
            for path in self.protected
        )
        self.assertTrue(self.analytics.is_file())
        self.assertEqual(
            self.fx.frozen_original_source.audit_exact_original_source_without_sqlite_by_host().
                original_database_count,8,
        )
        self.assertEqual(self.fx.original_wal(),"held")

    def verify_immutable_rollback_and_no_send(self):
        self.assertEqual(
            self.untouched,
            tuple(hashlib.sha256(path.read_bytes()).digest()
                  for path in self.protected),
            "original backup, nine-service mail source or rollback mutated",
        )
        self.assertEqual(self.fx.original_wal(),"held")
        self.assertFalse(self.fx.sent)
        # Recovery MUST NOT invoke the original sender/worker at all.

    def assert_recovery_source_denied(self,supervisor):
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.fx.frozen_original_source.audit_exact_original_source_without_sqlite_by_host()
        self.assertFalse(supervisor.host_may_serve_review_only_now())

    def test_real_owner_https_get_returns_503_after_valid_original_analytics_sql_change(self):
        with self.fx.lease() as lease:
            with self.fx.supervise(lease) as supervisor:
                host=self.fixture.host(supervisor)
                async def run():
                    try:
                        await host.start()
                        initial,_=await self.fx.fixture.request_real_review_tls(
                            host,self.fixture.ca,
                        )
                        self.assertEqual(initial.status_code,200)
                        # A late original writer is never authorized by a
                        # pre-frozen source HMAC, even if its SQL is valid.
                        with closing(sqlite3.connect(self.analytics)) as db:
                            db.execute("PRAGMA user_version=84321")
                            db.commit()
                        self.assert_recovery_source_denied(supervisor)
                        denied,_=await self.fx.fixture.request_real_review_tls(
                            host,self.fixture.ca,
                        )
                        self.assertEqual(denied.status_code,503)
                        self.assertEqual(denied.content,b"")
                    finally:
                        await host.stop()
                asyncio.run(run())
        self.verify_immutable_rollback_and_no_send()

    def test_original_same_bytes_new_inode_does_not_authorize_owner_https(self):
        with self.fx.lease() as lease:
            with self.fx.supervise(lease) as supervisor:
                host=self.fixture.host(supervisor)
                async def run():
                    try:
                        await host.start()
                        original=self.analytics.stat()
                        staged=self.data/"replacement-not-a-db"
                        staged.write_bytes(self.analytics.read_bytes())
                        staged.chmod(stat.S_IMODE(original.st_mode))
                        os.replace(staged,self.analytics)
                        self.assertNotEqual(
                            self.analytics.stat().st_ino,original.st_ino,
                        )
                        self.assert_recovery_source_denied(supervisor)
                        denied,_=await self.fx.fixture.request_real_review_tls(
                            host,self.fixture.ca,
                        )
                        self.assertEqual(denied.status_code,503)
                        self.assertEqual(denied.content,b"")
                    finally:
                        await host.stop()
                asyncio.run(run())
        self.verify_immutable_rollback_and_no_send()

    def test_new_original_wal_file_is_detected_before_signed_owner_response(self):
        with self.fx.lease() as lease:
            with self.fx.supervise(lease) as supervisor:
                host=self.fixture.host(supervisor)
                async def run():
                    try:
                        await host.start()
                        # Some genuine frozen original v9 databases
                        # legitimately have WAL sidecars. Never discard one
                        # just to make this test pass: add an EXTRA WAL to a
                        # different source database with no baseline sidecar.
                        candidates=sorted(
                            p for p in self.data.rglob("*")
                            if p.is_file() and p.suffix.lower() in (
                                ".db",".sqlite",".sqlite3",
                            ) and not p.with_name(p.name+"-wal").exists()
                        )
                        self.assertTrue(candidates,"need a real original DB without WAL")
                        wal=candidates[0].with_name(candidates[0].name+"-wal")
                        wal.write_bytes(b"synthetic extra original WAL cannot be silently ignored")
                        wal.chmod(0o600)
                        self.assert_recovery_source_denied(supervisor)
                        denied,_=await self.fx.fixture.request_real_review_tls(
                            host,self.fixture.ca,
                        )
                        self.assertEqual(denied.status_code,503)
                        self.assertEqual(denied.content,b"")
                    finally:
                        await host.stop()
                asyncio.run(run())
        self.verify_immutable_rollback_and_no_send()

    def test_source_mutation_during_actual_wsgI_render_discards_signed_owner_html(self):
        with self.fx.lease() as lease:
            with self.fx.supervise(lease) as supervisor:
                host=self.fixture.host(supervisor)
                real=host.app._invoke
                was_mutated=[]
                def after_original_signed_wsgi(env):
                    output=real(env)
                    # This runs in the genuine WSGI executor thread
                    # AFTER a valid signed owner rendered the HTML,
                    # but BEFORE the ASGI's SECOND host source audit.
                    m=self.analytics.stat()
                    os.utime(
                        self.analytics,
                        ns=(m.st_atime_ns,m.st_mtime_ns+2_000_000_000),
                    )
                    was_mutated.append(True)
                    return output
                async def run():
                    try:
                        await host.start()
                        with patch.object(host.app,"_invoke",
                                          side_effect=after_original_signed_wsgi):
                            denied,_=await self.fx.fixture.request_real_review_tls(
                                host,self.fixture.ca,
                            )
                        self.assertEqual(was_mutated,[True])
                        self.assertEqual(denied.status_code,503)
                        self.assertEqual(denied.content,b"")
                        self.assert_recovery_source_denied(supervisor)
                    finally:
                        await host.stop()
                asyncio.run(run())
        self.verify_immutable_rollback_and_no_send()


if __name__=="__main__":
    unittest.main()

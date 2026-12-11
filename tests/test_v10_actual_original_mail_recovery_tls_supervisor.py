"""5 mandatory real original nine-service TLS+PID flock lifecycle cases.

Every test independently stages the genuine original V3 v9 DATA+CODE,
immutable rollback, original Core SMTP FULL-WAL, signed RS256 owner and
cloned SchedulerEngine. Actual HTTPS requests run ONLY inside a
networkless nonroot read-only ephemeral OCI, never on a user host.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

import test_v10_actual_original_migrated_mail_recovery_review_only as _full
from v10_original_migrated_mail_recovery_os_lease import (
    OriginalCoreRecoveryOSDenied,
)
from v10_original_migrated_mail_recovery_review_only_supervisor import (
    OriginalCoreRecoveryReviewOnlyDenied,
)


class RealOriginalMigratedMailTLSLockLifecycleTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot original networkless migrated V3 source required")
        self.fixture=_full.RealOriginalMigratedMailSourceUnderOSRecoveryTests(
            "test_real_original_nine_service_held_and_no_owner_consent_review_only"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        temp=tempfile.TemporaryDirectory(
            prefix="v10-real-original-supervised-owner-tls-",dir="/tmp",
        )
        self.addCleanup(temp.cleanup)
        self.tlsroot=Path(temp.name)
        from v10_container_real_loopback_tls_core import _make_ephemeral_tls
        self.ca,self.cert,self.key=_make_ephemeral_tls(self.tlsroot)
        from test_v10_signed_wit_access_gateway import HOST
        self.host_header=HOST

    def host(self,supervisor):
        return supervisor.make_original_owner_review_only_tls_host(
            original_public_host=self.host_header,
            csrf_host_key=os.urandom(32),
            tls_cert_file=self.cert,tls_key_file=self.key,
            explicit_core_host_review_only=True,
        )

    def make_uncertain(self):
        _,signed=self.fixture.fixture.browser(self.fixture.runtime,approve=True)
        self.assertEqual(signed.status_code,200)
        self.fixture.fixture.due(self.fixture.runtime)
        def kill_send(**kwargs):
            if self.fixture.original_wal()!="in_doubt":
                os._exit(96)
            os.kill(os.getpid(),signal.SIGKILL)
        self.fixture.fixture.client.send_email=kill_send
        self.fixture.fixture.killed_child(
            lambda:self.fixture.runtime.worker.process_once(),
        )
        self.assertEqual(self.fixture.original_wal(),"in_doubt")

    def test_real_https_signed_owner_quarantines_only_after_os_lock_and_sigkill(self):
        self.make_uncertain()
        with self.fixture.lease() as lease:
            with self.fixture.supervise(lease) as supervisor:
                host=self.host(supervisor)
                async def run():
                    try:
                        actual=await host.start()
                        self.assertTrue(actual["real_owner_rs256_access_required"])
                        self.assertFalse(actual["smtp_sender_or_scheduler_instantiated"])
                        page,posted=await self.fixture.fixture.request_real_review_tls(
                            host,self.ca,post_review=True,
                        )
                        self.assertEqual(page.status_code,200,page.text)
                        self.assertEqual(posted.status_code,200,posted.text)
                        self.assertEqual(self.fixture.original_wal(),"operator_review")
                        self.assertTrue(supervisor.host_may_serve_review_only_now())
                    finally:
                        await host.stop()
                asyncio.run(run())
                self.assertIsNone(host.port)
                self.assertEqual(
                    dict(supervisor.audit_readonly().classification_counts)[
                        "quarantine_operator_review"],1,
                )
        self.assertFalse(self.fixture.runtime.worker.process_once())
        self.fixture.prove_legacy_unchanged()

    def test_real_https_listener_prevents_releasing_kernel_owner_lock(self):
        with self.fixture.lease() as lease:
            with self.fixture.supervise(lease) as supervisor:
                host=self.host(supervisor)
                async def run():
                    try:
                        await host.start()
                        with self.assertRaises(
                            OriginalCoreRecoveryReviewOnlyDenied,
                        ):
                            supervisor.close()
                        lease._active()
                        with self.assertRaises(OriginalCoreRecoveryOSDenied):
                            self.fixture.lease()
                    finally:
                        await host.stop()
                asyncio.run(run())
                supervisor.close()
                self.assertFalse(supervisor.host_may_serve_review_only_now())
        with self.fixture.lease() as new:
            new._active()
        self.fixture.prove_legacy_unchanged()

    def test_no_second_tls_server_may_attach_same_original_recovery_lease(self):
        with self.fixture.lease() as lease:
            with self.fixture.supervise(lease) as supervisor:
                host=self.host(supervisor)
                with self.assertRaises(OriginalCoreRecoveryReviewOnlyDenied):
                    self.host(supervisor)
                async def run():
                    try:
                        await host.start()
                        fake,other=await self.fixture.fixture.request_real_review_tls(
                            host,self.ca,forged=True,
                        )
                        self.assertEqual(fake.status_code,403)
                        self.assertIsNone(other)
                        self.assertEqual(self.fixture.original_wal(),"held")
                    finally:
                        await host.stop()
                asyncio.run(run())
        self.fixture.prove_legacy_unchanged()

    def test_real_sigkill_of_recovery_supervisor_process_leaves_source_unchanged(self):
        reader,writer=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(reader)
            try:
                # The physical source attestation is intentionally PID
                # bound. An inherited parent witness MUST be unusable;
                # a NEW owner process creates its own raw-byte seal
                # before taking the original OS-exclusive review lock.
                from v10_original_v9_sqlite_physical_freeze_gate import (
                    OriginalV9SQLitePhysicalFreezeDenied,
                    OriginalV9SQLitePhysicalFreezeGateV10,
                )
                try:
                    self.fixture.frozen_original_source.audit_exact_original_source_without_sqlite_by_host()
                except OriginalV9SQLitePhysicalFreezeDenied:
                    pass
                else:
                    os._exit(94)
                self.fixture.frozen_original_source=OriginalV9SQLitePhysicalFreezeGateV10(
                    original_v9_data_root=self.fixture.source.old.data,
                    independent_host_hmac_key=os.urandom(32),
                    explicit_original_writers_stopped=True,
                    explicit_core_development_review_only=True,
                )
                with self.fixture.lease() as lease:
                    with self.fixture.supervise(lease) as supervisor:
                        if not supervisor.host_may_serve_review_only_now():
                            os._exit(97)
                        os.write(writer,b"READY")
                        os.kill(os.getpid(),signal.SIGKILL)
            except BaseException:
                os._exit(98)
            os._exit(99)
        os.close(writer)
        try:
            self.assertEqual(os.read(reader,5),b"READY")
        finally:
            os.close(reader)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
        with self.fixture.lease() as lease:
            with self.fixture.supervise(lease) as reopened:
                self.assertTrue(reopened.host_may_serve_review_only_now())
                self.assertFalse(reopened.audit_readonly().automatic_replay_allowed)
                self.assertEqual(self.fixture.original_wal(),"held")
        self.fixture.prove_legacy_unchanged()

    def test_original_real_tls_host_and_independent_child_process_lock_contention(self):
        def assert_original_unchanged(checkpoint):
            # Report only the bounded step name, NEVER a user row, account,
            # path, source key or historical analytics content in CI.
            try:
                self.fixture.prove_legacy_unchanged()
            except AssertionError as exc:
                raise AssertionError(
                    "original v9 source bytes changed at checkpoint: "+checkpoint
                ) from exc
        assert_original_unchanged("before_tls")
        # Never fork an active asyncio/TLS/SQLite-bearing process: a forked
        # Python child inherits original v9 SQLite handles and can cause
        # WAL checkpoint churn in the supposedly immutable source DB.
        # An independently EXEC'd nonroot Python host is more realistic
        # and inherits no open SQLite, network socket or recovery fd.
        with self.fixture.lease() as lease:
            with self.fixture.supervise(lease) as supervisor:
                host=self.host(supervisor)
                async def run():
                    try:
                        await host.start()
                        assert_original_unchanged("after_tls_start")
                        script=(
                            "import sys;from pathlib import Path;"
                            "from v10_original_migrated_mail_recovery_os_lease "
                            "import (acquire_original_core_mail_recovery_readonly_lease_v10,"
                            "OriginalCoreRecoveryOSDenied);"
                            "\ntry:\n "
                            "acquire_original_core_mail_recovery_readonly_lease_v10("
                            "lock_root=Path(sys.argv[1]),"
                            "original_workspace=Path(sys.argv[2]),"
                            "explicit_core_host_review_only=True)"
                            "\nexcept OriginalCoreRecoveryOSDenied:\n sys.exit(0)"
                            "\nelse:\n sys.exit(101)"
                        )
                        def probe():
                            return subprocess.run(
                                [sys.executable,"-c",script,
                                 str(self.fixture.lock_root),
                                 str(self.fixture.source.workspace)],
                                stdin=subprocess.DEVNULL,
                                capture_output=True,text=True,
                                timeout=12,check=False,close_fds=True,
                            )
                        contender=await asyncio.to_thread(probe)
                        self.assertEqual(
                            contender.returncode,0,
                            "Independent Core process must not acquire busy OS lock",
                        )
                        assert_original_unchanged("after_exec_contender")
                        page,_=await self.fixture.fixture.request_real_review_tls(
                            host,self.ca,
                        )
                        self.assertEqual(page.status_code,200)
                        assert_original_unchanged("after_https_get")
                        self.assertTrue(supervisor.host_may_serve_review_only_now())
                        assert_original_unchanged("after_source_reaudit")
                    finally:
                        await host.stop()
                asyncio.run(run())
                assert_original_unchanged("after_tls_stop_before_release")
        assert_original_unchanged("after_release")

if __name__=="__main__":
    unittest.main()

"""REAL original fully migrated nine-service v9 -> signed owner Core runtime.

Every case starts original full V3 v9 DATA+CODE, independent v9 rollback,
private provider config & encrypted account audit, no-send HMAC and actual
Core SMTP FULL WAL adoption via ONE verified v10 install transaction.

Original first-party RS256 JWT, owner Core ASGI, SchedulerEngine and
ScheduledEmailService.process_once are used. Fake SMTP ONLY, no worker
threads, no actual operator v9 data/provider/public host.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timedelta,timezone
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import httpx

from v10_migration_safety import _logical_sql_digest
from test_v10_actual_original_complete_offline_install import (
    RealOriginalCompleteOfflineInstallWorkflowTests,
)
from test_v10_core_asgi_assembly import CoreASGIBridgeTests
from test_v10_signed_wit_access_gateway import ORIGIN,HOST
from test_v10_actual_original_scheduled_mail_journal_dispatch import (
    _FakeOriginalMailClient,
)
from postmaster.core_v10_asgi_assembly import (
    CoreV10SignedBrowserASGI,CoreV10ASGIAssembly,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
    V10OwnerMailConsentDenied,
)
from postmaster.core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
)
from postmaster.scheduler_engine import SchedulerEngine
from v10_original_migrated_mail_owner_runtime import (
    V10MigratedMailRuntimeDenied,
    OriginalMigratedMailCoreOwnerRuntimeV10,
    assemble_original_migrated_mail_owner_runtime,
)
from v10_original_migrated_mail_restart_audit import (
    V10OriginalMailRestartDenied,
    audit_original_migrated_mail_restart,
)
from v10_original_migrated_mail_review_only_reopen import (
    OriginalMailReviewOnlyReopenV10,
    V10OriginalMailReviewReopenDenied,
    reopen_original_migrated_mail_owner_review_only,
)
from v10_original_mail_owner_review_only_https import (
    OriginalV10OwnerReviewOnlyASGI,
    OriginalV10OwnerReviewOnlyLoopbackHTTPSHost,
    V10OriginalOwnerReviewTLSHostDenied,
)
from v10_container_real_loopback_tls_core import _make_ephemeral_tls


class RealOriginalMigratedCoreOwnerMailRuntimeTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory genuine original nonroot nine-service Core")
        source=RealOriginalCompleteOfflineInstallWorkflowTests(
            "test_one_call_full_original_nine_service_upgrade_wal_restore_and_private_config"
        )
        source.setUp()
        self.source=source
        self.addCleanup(source.doCleanups)
        source.call()
        self.before=(
            hashlib.sha256((source.old.data/"scheduler.db").read_bytes()).digest(),
            hashlib.sha256((source.old.data/"analytics.db").read_bytes()).digest(),
            hashlib.sha256((source.backup/"data"/"scheduler.db").read_bytes()).digest(),
            hashlib.sha256((source.backup/"data"/"analytics.db").read_bytes()).digest(),
            hashlib.sha256((source.workspace/source.job/"rollback-v9"/"data"/"scheduler.db").read_bytes()).digest(),
        )
        CoreASGIBridgeTests.setUpClass()
        core=CoreASGIBridgeTests("test_no_asgi_mount_without_exact_signed_core_pairing")
        core.setUp()
        self.core=core
        self.addCleanup(core.doCleanups)
        self.ctx=core.fixture.bridge.authenticate_headers(core.headers)
        with sqlite3.connect(source.workspace/source.job/"candidate-v10"/"data"/"scheduler.db") as db:
            row=db.execute(
                "SELECT id,owner_id,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' AND status='scheduled'"
            ).fetchone()
        self.assertIsNotNone(row)
        self.job,self.owner=row[0],row[1]
        import json
        self.payload=json.loads(row[2])
        self.client=_FakeOriginalMailClient(self.payload["sender_address"])
        self.owner_key=os.urandom(32)
        self.runtime=None

    def unchanged(self):
        source=self.source
        now=(
            hashlib.sha256((source.old.data/"scheduler.db").read_bytes()).digest(),
            hashlib.sha256((source.old.data/"analytics.db").read_bytes()).digest(),
            hashlib.sha256((source.backup/"data"/"scheduler.db").read_bytes()).digest(),
            hashlib.sha256((source.backup/"data"/"analytics.db").read_bytes()).digest(),
            hashlib.sha256((source.workspace/source.job/"rollback-v9"/"data"/"scheduler.db").read_bytes()).digest(),
        )
        self.assertEqual(self.before,now,"actual original v9 DATA and rollback mutated")

    def build(self,*,owner_key=None,manifest=None,generation=None,
              trusted_provider=None,identity=None):
        src=self.source
        runtime=assemble_original_migrated_mail_owner_runtime(
            workspace=src.workspace,job_id=src.job,
            original_backup=src.backup,
            pinned_manifest_sha256=src.pin if manifest is None else manifest,
            old_environment=src.old_env,
            candidate_environment=src.candidate_env,
            runtime_uid=os.geteuid(),admission_host_key=src.key,
            no_send_host_key=src.no_send_key,
            adoption_host_key=src.adoption_key,
            runtime_generation_sha256=src.generation if generation is None else generation,
            owner_host_hmac_key=self.owner_key if owner_key is None else owner_key,
            access_bridge=self.core.fixture.bridge,
            original_owner_for_verified_identity=identity or (
                lambda signed:self.owner if (
                    signed.caller.principal_id==self.ctx.caller.principal_id
                    and signed.caller.tenant_id==self.ctx.caller.tenant_id
                ) else None
            ),
            trusted_provider_factory=trusted_provider or (lambda _:self.client),
            reliability_relative="analytics.db",
        )
        self.runtime=runtime
        return runtime

    def audit_restart(self,*,owner_key=None):
        src=self.source
        return audit_original_migrated_mail_restart(
            workspace=src.workspace,job_id=src.job,
            original_backup=src.backup,pinned_manifest_sha256=src.pin,
            old_environment=src.old_env,
            candidate_environment=src.candidate_env,
            runtime_uid=os.geteuid(),
            admission_host_key=src.key,
            no_send_host_key=src.no_send_key,
            adoption_host_key=src.adoption_key,
            runtime_generation_sha256=src.generation,
            owner_host_hmac_key=self.owner_key if owner_key is None else owner_key,
            access_bridge=self.core.fixture.bridge,
            original_owner_for_verified_identity=lambda ctx:self.owner,
            reliability_relative="analytics.db",
        )

    @staticmethod
    def killed_child(callback):
        pid=os.fork()
        if pid==0:
            try:
                callback()
            except BaseException:
                os._exit(88)
            os._exit(89)
        child,status=os.waitpid(pid,0)
        if child!=pid or not os.WIFSIGNALED(status):
            raise AssertionError("original mail crash test did not SIGKILL its child")
        if os.WTERMSIG(status)!=signal.SIGKILL:
            raise AssertionError("original mail child ended with wrong OS signal")

    def review_only_reopen(self,*,owner_key=None,identity=None):
        src=self.source
        return reopen_original_migrated_mail_owner_review_only(
            workspace=src.workspace,job_id=src.job,
            original_backup=src.backup,pinned_manifest_sha256=src.pin,
            old_environment=src.old_env,
            candidate_environment=src.candidate_env,
            runtime_uid=os.geteuid(),
            admission_host_key=src.key,
            no_send_host_key=src.no_send_key,
            adoption_host_key=src.adoption_key,
            runtime_generation_sha256=src.generation,
            owner_host_hmac_key=self.owner_key if owner_key is None else owner_key,
            access_bridge=self.core.fixture.bridge,
            original_owner_for_verified_identity=identity or (
                lambda ctx:self.owner
                if ctx.caller.principal_id==self.ctx.caller.principal_id
                else None
            ),
            reliability_relative="analytics.db",
        )

    def real_review_tls_host(self,review,*,revalidate=None,csrf_key=None):
        home=tempfile.TemporaryDirectory(prefix="v10-owner-review-tls-",dir="/tmp")
        self.addCleanup(home.cleanup)
        root=Path(home.name)
        ca,cert,key=_make_ephemeral_tls(root)
        app=OriginalV10OwnerReviewOnlyASGI(
            review=review,access_bridge=self.core.fixture.bridge,
            original_public_host=HOST,
            csrf_host_key=csrf_key or os.urandom(32),
            host_revalidate=revalidate or (
                lambda:self.audit_restart()[
                    "signed_original_owner_wal_integrity_verified"
                ] is True
            ),
            explicit_development_opt_in=True,
        )
        host=OriginalV10OwnerReviewOnlyLoopbackHTTPSHost(
            app=app,tls_cert_file=cert,tls_key_file=key,
            explicit_development_opt_in=True,
        )
        return host,ca,key

    async def request_real_review_tls(self,host,ca,*,post_review=False,forged=False,
                                      hostile_path=None):
        trust=ssl.create_default_context(cafile=str(ca))
        async with httpx.AsyncClient(
            base_url=f"https://127.0.0.1:{host.port}",
            verify=trust,trust_env=False,timeout=httpx.Timeout(30.0),
            http2=False,
        ) as client:
            headers={
                "Host":HOST,
                "Cf-Access-Jwt-Assertion":
                    "forged-source-token" if forged else self.core.fixture.token,
            }
            page=await client.get(
                hostile_path or "/owner/v10/mail",headers=headers,
            )
            if not post_review:
                return page,None
            form=re.search(
                r'<form method="post" action="/owner/v10/mail/review">(.*?)</form>',
                page.text,re.S,
            )
            if form is None:
                raise AssertionError("real signed TLS owner review form missing")
            values=dict(re.findall(
                r'<input type="hidden" name="([^"]+)" value="([^"]+)"',
                form.group(1),
            ))
            values["confirm"]="yes"
            posted=await client.post(
                "/owner/v10/mail/review",data=values,
                headers={**headers,"Origin":ORIGIN,
                         "Sec-Fetch-Site":"same-origin"},
            )
            return page,posted


    def signed_app(self,runtime):
        core=self.core
        gateway=core.fixture.new_gateway(
            settings=core.store._settings,
            file_store_status=core.store.status,
            file_upload=core.store,
            scheduled_mail_owner_consent=runtime.consent,
            scheduled_mail_grants=runtime.inventory,
            scheduled_mail_source_inventory=runtime.inventory,
            scheduled_mail_csrf_host_key=b"M"*32,
        )
        return CoreV10ASGIAssembly(
            browser=CoreV10SignedBrowserASGI(
                gateway=gateway,bridge=core.fixture.bridge,
                store=core.store,public_host=HOST,
                explicit_development_opt_in=True,
            ),
            native_scope=core.native,explicit_development_opt_in=True,
        )

    def browser(self,runtime,*,approve=False,revoke=False,review=False,token=None):
        app=self.signed_app(runtime)
        headers=dict(self.core.headers)
        if token is not None:
            headers["Cf-Access-Jwt-Assertion"]=token
        async def run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=ORIGIN,trust_env=False,
                timeout=httpx.Timeout(45.0),
            ) as client:
                page=await client.get("/owner/v10/mail",headers=headers)
                if not approve and not revoke and not review:
                    return page,None
                action="/review" if review else "/revoke" if revoke else "/approve"
                form=re.search(
                    r'<form method="post" action="/owner/v10/mail'+action.replace("/","\\/")
                    +r'">(.*?)</form>',page.text,re.S,
                )
                assert form is not None,page.text[:200]
                values=dict(re.findall(
                    r'<input type="hidden" name="([^"]+)" value="([^"]+)"',
                    form.group(1),
                ))
                values["confirm"]="yes"
                posted=await client.post(
                    "/owner/v10/mail"+action,data=values,
                    headers={**headers,"Origin":ORIGIN,"Sec-Fetch-Site":"same-origin"},
                )
                return page,posted
        return asyncio.run(run())

    def due(self,runtime):
        # Advance ONLY the isolated test clock beyond the original signed
        # scheduled instant. Never change next_run_utc to simulate being due:
        # that would silently alter the immutable owner-approved schedule.
        originally_due=datetime.fromisoformat(self.payload["send_at"])
        self.assertIsNotNone(originally_due.tzinfo)
        shifted=originally_due.astimezone(timezone.utc)+timedelta(days=1)
        class AfterOriginalScheduledInstant(datetime):
            @classmethod
            def now(cls,tz=None):
                return shifted if tz is None else shifted.astimezone(tz)
        clock=patch(
            "v10_original_migrated_mail_owner_runtime.datetime",
            AfterOriginalScheduledInstant,
        )
        clock.start()
        self.addCleanup(clock.stop)

    def test_exact_full_v9_install_yields_real_core_signed_owner_scheduler_and_held_wal(self):
        runtime=self.build()
        self.assertIsInstance(runtime,OriginalMigratedMailCoreOwnerRuntimeV10)
        self.assertIsInstance(runtime.journal,DurableSMTPHandoffJournalV10)
        self.assertIsInstance(runtime.consent,AuthenticatedOriginalMailOwnerConsentV10)
        self.assertIsInstance(runtime.inventory,SourcePinnedOriginalScheduledMailInventoryV10)
        self.assertIsInstance(runtime.scheduler,SchedulerEngine)
        self.assertEqual(runtime.real_original_mail_jobs_held,1)
        self.assertFalse(runtime.actual_worker_started)
        self.assertFalse(runtime.automatic_mail_delivery_allowed)
        self.assertFalse(runtime.production_ready)
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(runtime.inventory(self.ctx)[0].original_job_id,self.job)
        self.assertEqual(runtime.consent.status_for_grant(
            grant=runtime.inventory(self.ctx)[0],
        ),"not-approved")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_original_private_working_scheduler_is_independent_from_canonical_stage(self):
        runtime=self.build()
        self.assertNotEqual(runtime.migrated_working_scheduler,
                            runtime.original_scheduler_snapshot)
        self.assertNotEqual(runtime.migrated_working_scheduler,
                            self.source.workspace/self.source.job/"rollback-v9"/"data"/"scheduler.db")
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(runtime.inventory(self.ctx)[0].original_job_id,self.job)
        self.unchanged()

    def test_real_signed_rs256_owner_browser_works_over_original_adopted_mail_wal(self):
        runtime=self.build()
        page,_=self.browser(runtime)
        self.assertEqual(page.status_code,200)
        self.assertIn('action="/owner/v10/mail/preview"',page.text)
        self.assertIn('action="/owner/v10/mail/approve"',page.text)
        self.assertNotIn(self.job,page.text)
        self.assertNotIn(self.payload["message"]["subject"],page.text)
        forged,_=self.browser(runtime,token="forged-access-header")
        self.assertEqual(forged.status_code,403)
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_signed_owner_explicitly_approves_and_original_scheduler_sends_once_after_wal(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        grant=runtime.inventory(self.ctx)[0]
        self.assertEqual(runtime.consent.status_for_grant(grant=grant),"approved")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        def fake_smtp(**kwargs):
            before=runtime.journal.read_original(original_job_id=self.job)
            self.assertEqual(before.state,"in_doubt")
            self.assertEqual(before.attempt_count,1)
            self.client.sent.append(kwargs)
            return {"sent":True,"ok":True}
        self.client.send_email=fake_smtp
        self.due(runtime)
        self.assertTrue(runtime.worker.process_once())
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"completed")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"accepted")
        self.assertEqual(len(self.client.sent),1)
        self.assertEqual(self.client.sent[0]["idempotency_key"],"scheduled-"+self.job)
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(len(self.client.sent),1)
        self.unchanged()

    def test_durable_core_owner_revocation_refuses_fake_smtp_and_leaves_wal_held(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        _,revoked=self.browser(runtime,revoke=True)
        self.assertEqual(revoked.status_code,200)
        grant=runtime.inventory(self.ctx)[0]
        self.assertEqual(runtime.consent.status_for_grant(grant=grant),"revoked")
        self.due(runtime)
        runtime.worker.process_once()
        self.assertEqual(self.client.sent,[])
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.unchanged()

    def test_no_owner_approval_cannot_send_even_with_caller_development_flags(self):
        runtime=self.build()
        self.due(runtime)
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        pending=runtime.scheduler.get_job(self.job)
        self.assertEqual(pending["status"],"scheduled")
        self.assertIsNone(pending["last_error"])
        self.assertIsNone(pending["last_run_utc"])
        # Explicit owner consent AFTER the initial due check must still be
        # usable. The old v9 unconditional claim irreversibly failed this job.
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.assertTrue(runtime.worker.process_once())
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"completed")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"accepted")
        self.assertEqual(len(self.client.sent),1)
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(len(self.client.sent),1)
        self.unchanged()

    def test_active_recipient_suppression_added_after_owner_grant_blocks_smtp(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.client.blocked=list(self.payload["message"]["to"])
        self.due(runtime)
        runtime.worker.process_once()
        self.assertEqual(self.client.sent,[])
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.unchanged()

    def test_two_threads_race_for_one_use_runtime_clone_exactly_one_wins(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(self.build) for _ in range(2)]
            results=[p.result() if p.exception() is None else p.exception()
                     for p in jobs]
        self.assertEqual(sum(isinstance(x,OriginalMigratedMailCoreOwnerRuntimeV10)
                             for x in results),1)
        self.assertEqual(sum(isinstance(x,V10MigratedMailRuntimeDenied)
                             for x in results),1)
        self.unchanged()

    def test_wrong_version_generation_owner_secret_or_source_sha_denied_before_clone(self):
        root=self.source.workspace/self.source.job/"candidate-v10"/"v10-migrated-mail-owner-runtime"
        for options in (
            dict(generation="f"*64),
            dict(manifest="f"*64),
            dict(owner_key=self.source.adoption_key),
            dict(owner_key=b"too-short"),
        ):
            with self.subTest(changed=list(options)):
                with self.assertRaises(V10MigratedMailRuntimeDenied):
                    self.build(**options)
                self.assertFalse(root.exists())
        self.unchanged()

    def test_post_install_source_change_or_forged_core_wal_denied_before_clone(self):
        src=self.source.workspace/self.source.job/"candidate-v10"/"data"/"scheduler.db"
        with sqlite3.connect(src) as db:
            db.execute(
                "UPDATE jobs SET status='cancelled' WHERE "
                "action_type='scheduled_email_send'"
            )
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            self.build()
        self.assertFalse(
            (src.parents[1]/"v10-migrated-mail-owner-runtime").exists()
        )
        # The authoritative frozen original archive is untouched.
        self.assertEqual(self.client.sent,[])

    def test_runtime_directory_never_reinitialized_after_original_prepared_copy(self):
        runtime=self.build()
        working=runtime.migrated_working_scheduler
        original_inode=working.stat().st_ino
        original_rows=_logical_sql_digest(working)
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            self.build()
        # SQLite WAL checkpoint may alter physical DB page bytes even
        # on an unopened second runtime. Require BOTH inode continuity
        # (no replacement/reset) and an entire logical row-set match.
        self.assertEqual(working.stat().st_ino,original_inode)
        self.assertEqual(_logical_sql_digest(working),original_rows)
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.unchanged()

    def test_no_background_worker_or_new_source_job_can_be_started(self):
        runtime=self.build()
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            runtime.worker.start()
        self.assertFalse(runtime.worker.status()["worker_alive"])
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            runtime.worker.schedule(
                account_id=self.payload["account_id"],
                send_at=self.payload["send_at"],
                message=self.payload["message"],
            )
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            runtime.worker.cancel(self.job)
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_modified_private_working_payload_is_denied_before_due_claim(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        with runtime.scheduler._connect() as db:
            db.execute(
                "UPDATE jobs SET payload_json=? WHERE id=?",
                ('{"authorization":"explicit_schedule","tampered":true}',self.job),
            )
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            runtime.worker.process_once()
        job=runtime.scheduler.get_job(self.job)
        self.assertEqual(job["status"],"scheduled")
        self.assertIsNone(job["last_run_utc"])
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_original_scheduled_instant_cannot_be_advanced_or_delayed(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        scheduled=datetime.fromisoformat(self.payload["send_at"])
        cases=(
            ("next_run_utc",(scheduled-timedelta(hours=1)).isoformat()),
            ("next_run_utc",(scheduled+timedelta(hours=1)).isoformat()),
            ("scheduled_for_utc",(scheduled-timedelta(hours=1)).isoformat()),
        )
        for field,untrusted in cases:
            with self.subTest(field=field,shift=untrusted):
                with runtime.scheduler._connect() as db:
                    old=db.execute(
                        "SELECT "+field+" FROM jobs WHERE id=?",(self.job,),
                    ).fetchone()[0]
                    db.execute(
                        "UPDATE jobs SET "+field+"=? WHERE id=?",
                        (untrusted,self.job),
                    )
                with self.assertRaises(V10MigratedMailRuntimeDenied):
                    runtime.worker.process_once()
                self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
                self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
                self.assertEqual(self.client.sent,[])
                with runtime.scheduler._connect() as db:
                    db.execute(
                        "UPDATE jobs SET "+field+"=? WHERE id=?",
                        (old,self.job),
                    )
        self.assertTrue(runtime.worker.process_once())
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"completed")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"accepted")
        self.assertEqual(len(self.client.sent),1)
        self.unchanged()

    def test_readonly_restart_audit_clean_pending_and_signed_approved_unclaimed(self):
        runtime=self.build()
        original=runtime.scheduler.get_job(self.job)
        initial=self.audit_restart()
        self.assertEqual(initial["scheduled_no_consent"],1)
        self.assertEqual(initial["quarantined_original_mail_count"],0)
        self.assertFalse(initial["automatic_restart_or_smtp_replay_allowed"])
        self.assertFalse(initial["working_scheduler_write_performed"])
        _,approval=self.browser(runtime,approve=True)
        self.assertEqual(approval.status_code,200)
        after=self.audit_restart()
        self.assertEqual(after["scheduled_approved_unclaimed"],1)
        self.assertEqual(runtime.scheduler.get_job(self.job),original)
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_sigkill_before_scheduler_claim_retains_signed_unclaimed_without_restart(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def stop_before_claim():
            def kill_before_claim():
                if (runtime.scheduler.get_job(self.job)["status"]!="scheduled"
                    or runtime.journal.read_original(original_job_id=self.job).state!="held"):
                    os._exit(97)
                os.kill(os.getpid(),signal.SIGKILL)
            runtime.worker._claim=kill_before_claim
            runtime.worker.process_once()
        self.killed_child(stop_before_claim)
        report=self.audit_restart()
        self.assertEqual(report["scheduled_approved_unclaimed"],1)
        self.assertEqual(report["quarantined_original_mail_count"],0)
        self.assertFalse(report["automatic_restart_or_smtp_replay_allowed"])
        review=self.review_only_reopen()
        counts=review.signed_original_cross_wal_recovery_counts(headers=self.core.headers)
        self.assertEqual(counts["held_without_transport"],1)
        self.assertEqual(counts["uncertain_manual_review_only"],0)
        self.assertFalse(counts["automatic_replay_allowed"])
        # Even a definitely unclaimed job needs an explicit new
        # operation; a crashed runtime cannot be reassembled and started.
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            self.build()
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_sigkill_after_scheduler_claim_before_core_mail_wal_is_quarantined(self):
        runtime=self.build()
        _,approval=self.browser(runtime,approve=True)
        self.assertEqual(approval.status_code,200)
        self.due(runtime)
        def claim_then_die():
            claimed=runtime.worker._claim()
            if claimed is None or claimed["id"]!=self.job:
                os._exit(90)
            os.kill(os.getpid(),signal.SIGKILL)
        self.killed_child(claim_then_die)
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"sending")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        report=self.audit_restart()
        self.assertEqual(report["quarantine_claimed_before_smtp_wal"],1)
        self.assertEqual(report["quarantined_original_mail_count"],1)
        self.assertFalse(report["automatic_restart_or_smtp_replay_allowed"])
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            self.build()
        self.unchanged()

    def test_sigkill_after_durable_smtp_arm_before_provider_result_never_replays(self):
        runtime=self.build()
        _,approval=self.browser(runtime,approve=True)
        self.assertEqual(approval.status_code,200)
        self.due(runtime)
        def kill_provider(**kwargs):
            if runtime.journal.read_original(original_job_id=self.job).state!="in_doubt":
                os._exit(91)
            os.kill(os.getpid(),signal.SIGKILL)
        self.client.send_email=kill_provider
        self.killed_child(lambda:runtime.worker.process_once())
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"sending")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"in_doubt")
        report=self.audit_restart()
        self.assertEqual(report["quarantine_smtp_outcome_unknown"],1)
        self.assertEqual(report["quarantined_original_mail_count"],1)
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_sigkill_after_server_accepted_before_local_scheduler_finish_never_replays(self):
        runtime=self.build()
        _,approval=self.browser(runtime,approve=True)
        self.assertEqual(approval.status_code,200)
        self.due(runtime)
        def accepted_then_die():
            def kill_finish(*args,**kwargs):
                if runtime.journal.read_original(original_job_id=self.job).state!="accepted":
                    os._exit(92)
                os.kill(os.getpid(),signal.SIGKILL)
            runtime.worker._finish=kill_finish
            runtime.worker.process_once()
        self.killed_child(accepted_then_die)
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"sending")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"accepted")
        report=self.audit_restart()
        self.assertEqual(report["quarantine_server_accepted_before_local_finish"],1)
        self.assertEqual(report["quarantined_original_mail_count"],1)
        self.assertFalse(report["automatic_restart_or_smtp_replay_allowed"])
        self.assertFalse(runtime.worker.process_once())
        self.unchanged()

    def test_readonly_restart_rejects_witness_or_owner_key_tamper(self):
        runtime=self.build()
        self.assertEqual(self.audit_restart()["scheduled_no_consent"],1)
        with self.assertRaises(V10OriginalMailRestartDenied):
            self.audit_restart(owner_key=os.urandom(32))
        witness=self.source.workspace/self.source.job/"candidate-v10"/(
            "v10-migrated-mail-owner-runtime"
        )/"source.v1.json"
        raw=witness.read_bytes()
        witness.write_bytes(raw.replace(b"original_pending_held_jobs",
                                        b"original_pending_held_jobx"))
        with self.assertRaises(V10OriginalMailRestartDenied):
            self.audit_restart()
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_readonly_restart_rejects_extra_unapproved_scheduled_mail(self):
        runtime=self.build()
        with runtime.scheduler._connect() as db:
            cols=[row[1] for row in db.execute("PRAGMA table_info(jobs)")]
            row=db.execute("SELECT * FROM jobs WHERE id=?",(self.job,)).fetchone()
            values=[row[name] for name in cols]
            values[cols.index("id")]="job_unapproved_original_import"
            db.execute(
                "INSERT INTO jobs("+",".join(cols)+") VALUES ("+
                ",".join("?" for _ in cols)+")",values,
            )
        with self.assertRaises(V10OriginalMailRestartDenied):
            self.audit_restart()
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_signed_core_owner_can_quarantine_only_genuinely_uncertain_original_smtp(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.client.error=TimeoutError("synthetic original SMTP uncertainty")
        self.due(runtime)
        self.assertTrue(runtime.worker.process_once())
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"failed")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"in_doubt")
        page,_=self.browser(runtime)
        self.assertEqual(page.status_code,200)
        self.assertIn('action="/owner/v10/mail/review"',page.text)
        self.assertIn("may already have been delivered",page.text)
        self.assertNotIn(self.job,page.text)
        self.assertNotIn(self.payload["message"]["subject"],page.text)
        _,reviewed=self.browser(runtime,review=True)
        self.assertEqual(reviewed.status_code,200)
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,
                         "operator_review")
        post=self.audit_restart()
        self.assertEqual(post["quarantine_operator_review"],1)
        self.assertEqual(post["quarantined_original_mail_count"],1)
        self.assertFalse(post["automatic_restart_or_smtp_replay_allowed"])
        after,_=self.browser(runtime)
        self.assertEqual(after.status_code,200)
        self.assertIn("quarantined for manual review",after.text)
        self.assertNotIn('action="/owner/v10/mail/review"',after.text)
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(len(self.client.sent),1)
        self.unchanged()

    def test_signed_owner_cannot_review_held_or_already_accepted_mail(self):
        runtime=self.build()
        grant=runtime.inventory(self.ctx)[0]
        with self.assertRaises(V10OwnerMailConsentDenied):
            runtime.consent.hold_uncertain_for_signed_owner_review(
                headers=self.core.headers,grant=grant,
                verified_original_csrf=False,owner_clicked_review=True,
                trusted_ui_event_id="f"*64,
            )
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        with self.assertRaises(V10OwnerMailConsentDenied):
            runtime.consent.hold_uncertain_for_signed_owner_review(
                headers=self.core.headers,grant=grant,
                verified_original_csrf=True,owner_clicked_review=True,
                trusted_ui_event_id="f"*64,
            )
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,
                         "held")
        self.due(runtime)
        self.assertTrue(runtime.worker.process_once())
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,
                         "accepted")
        with self.assertRaises(V10OwnerMailConsentDenied):
            runtime.consent.hold_uncertain_for_signed_owner_review(
                headers=self.core.headers,grant=grant,
                verified_original_csrf=True,owner_clicked_review=True,
                trusted_ui_event_id="f"*64,
            )
        page,_=self.browser(runtime)
        self.assertEqual(page.status_code,200)
        self.assertIn("SMTP acceptance confirmed",page.text)
        self.assertNotIn('action="/owner/v10/mail/review"',page.text)
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(len(self.client.sent),1)
        self.unchanged()

    def test_reopened_original_owner_review_has_no_scheduler_mail_client_or_worker(self):
        runtime=self.build()
        review=self.review_only_reopen()
        self.assertIsInstance(review,OriginalMailReviewOnlyReopenV10)
        self.assertFalse(review.actual_worker_started)
        self.assertFalse(review.automatic_delivery_allowed)
        self.assertFalse(review.original_smtp_sender_available)
        self.assertFalse(review.production_ready)
        for forbidden in ("scheduler","worker","guarded_factory","provider","send_email"):
            self.assertFalse(hasattr(review,forbidden))
        self.assertEqual(review.verification["scheduled_no_consent"],1)
        page,_=self.browser(review)
        self.assertEqual(page.status_code,200)
        self.assertNotIn(self.job,page.text)
        self.assertEqual(self.client.sent,[])
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.unchanged()

    def test_original_sigkill_uncertainty_can_be_reviewed_from_new_core_without_send(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def die_during_send(**kwargs):
            if runtime.journal.read_original(original_job_id=self.job).state!="in_doubt":
                os._exit(91)
            os.kill(os.getpid(),signal.SIGKILL)
        self.client.send_email=die_during_send
        self.killed_child(lambda:runtime.worker.process_once())
        review=self.review_only_reopen()
        self.assertEqual(review.verification["quarantine_smtp_outcome_unknown"],1)
        page,_=self.browser(review)
        self.assertEqual(page.status_code,200)
        self.assertIn("may already have been delivered",page.text)
        _,result=self.browser(review,review=True)
        self.assertEqual(result.status_code,200)
        self.assertEqual(review.consent.journal.read_original(
            original_job_id=self.job,
        ).state,"operator_review")
        second=self.review_only_reopen()
        self.assertEqual(second.verification["quarantine_operator_review"],1)
        self.assertFalse(second.verification["automatic_restart_or_smtp_replay_allowed"])
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_original_sigkill_after_smtp_accepted_reopens_review_without_resend(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def die_after_accepted():
            def kill_finish(*args,**kwargs):
                if runtime.journal.read_original(original_job_id=self.job).state!="accepted":
                    os._exit(92)
                os.kill(os.getpid(),signal.SIGKILL)
            runtime.worker._finish=kill_finish
            runtime.worker.process_once()
        self.killed_child(die_after_accepted)
        review=self.review_only_reopen()
        self.assertEqual(review.verification["quarantine_server_accepted_before_local_finish"],1)
        page,_=self.browser(review)
        self.assertEqual(page.status_code,200)
        self.assertIn("SMTP acceptance confirmed",page.text)
        self.assertNotIn('action="/owner/v10/mail/review"',page.text)
        self.assertFalse(runtime.worker.process_once())
        self.assertFalse(hasattr(review,"worker"))
        self.unchanged()

    def test_review_only_reopen_refuses_forged_owner_and_tampered_host_secrets(self):
        runtime=self.build()
        review=self.review_only_reopen()
        forged,_=self.browser(review,token="forged-original-Access-JWT")
        self.assertEqual(forged.status_code,403)
        with self.assertRaises(V10OriginalMailReviewReopenDenied):
            self.review_only_reopen(owner_key=os.urandom(32))
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,"held")
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_https_only_signed_source_owner_review_exposes_no_other_core_routes(self):
        self.build()
        review=self.review_only_reopen()
        host,ca,_=self.real_review_tls_host(review)
        async def run():
            await host.start()
            try:
                self.assertTrue(1<=host.port<=65535)
                page,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(page.status_code,200)
                self.assertNotIn(self.job,page.text)
                self.assertNotIn('action="/owner/v10/mail/approve"',page.text)
                unsigned,_=await self.request_real_review_tls(
                    host,ca,forged=True,
                )
                self.assertEqual(unsigned.status_code,403)
                for route in ("/mcp","/admin/v10/files",
                              "/owner/v10/mail/approve","/"):
                    hidden,_=await self.request_real_review_tls(
                        host,ca,hostile_path=route,
                    )
                    self.assertEqual(hidden.status_code,404)
            finally:
                await host.stop()
        asyncio.run(run())
        self.assertIsNone(host.port)
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_https_original_sigkill_in_doubt_owner_can_only_quarantine(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def kill_provider(**kwargs):
            if runtime.journal.read_original(original_job_id=self.job).state!="in_doubt":
                os._exit(91)
            os.kill(os.getpid(),signal.SIGKILL)
        self.client.send_email=kill_provider
        self.killed_child(lambda:runtime.worker.process_once())
        review=self.review_only_reopen()
        host,ca,_=self.real_review_tls_host(review)
        async def run():
            await host.start()
            try:
                page,submitted=await self.request_real_review_tls(
                    host,ca,post_review=True,
                )
                self.assertEqual(page.status_code,200)
                self.assertIn("may already have been delivered",page.text)
                self.assertEqual(submitted.status_code,200)
                self.assertEqual(review.consent.journal.read_original(
                    original_job_id=self.job,
                ).state,"operator_review")
                after,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(after.status_code,200)
                self.assertIn("quarantined for manual review",after.text)
                self.assertNotIn('action="/owner/v10/mail/review"',after.text)
            finally:
                await host.stop()
        asyncio.run(run())
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_https_review_only_denies_owner_approval_and_untrusted_post(self):
        runtime=self.build()
        review=self.review_only_reopen()
        host,ca,_=self.real_review_tls_host(review)
        async def run():
            await host.start()
            try:
                trust=ssl.create_default_context(cafile=str(ca))
                async with httpx.AsyncClient(
                    base_url=f"https://127.0.0.1:{host.port}",verify=trust,
                    trust_env=False,timeout=httpx.Timeout(30.0),
                ) as client:
                    headers={
                        "Host":HOST,
                        "Cf-Access-Jwt-Assertion":self.core.fixture.token,
                        "Origin":ORIGIN,"Sec-Fetch-Site":"same-origin",
                    }
                    forged=await client.post(
                        "/owner/v10/mail/approve",data={"confirm":"yes"},
                        headers=headers,
                    )
                    missing=await client.post(
                        "/owner/v10/mail/review",data={"confirm":"yes"},
                        headers=headers,
                    )
                    return forged.status_code,missing.status_code
            finally:
                await host.stop()
        denied,missing=asyncio.run(run())
        self.assertEqual(denied,404)
        self.assertEqual(missing,403)
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,
                         "held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_https_owner_host_source_tamper_fails_closed_before_request(self):
        runtime=self.build()
        review=self.review_only_reopen()
        host,ca,_=self.real_review_tls_host(review)
        async def run():
            await host.start()
            try:
                page,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(page.status_code,200)
                with runtime.scheduler._connect() as db:
                    db.execute(
                        "UPDATE jobs SET status='cancelled' WHERE id=?",
                        (self.job,),
                    )
                denied,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(denied.status_code,503)
            finally:
                await host.stop()
        asyncio.run(run())
        self.assertEqual(runtime.journal.read_original(original_job_id=self.job).state,
                         "held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_signed_owner_cross_wal_reopen_queries_original_scheduler_without_new_writer(self):
        runtime=self.build()
        review=self.review_only_reopen()
        self.assertFalse(hasattr(review,"scheduler"))
        summary=review.signed_original_cross_wal_recovery_counts(
            headers=self.core.headers,
        )
        self.assertEqual(summary["held_without_transport"],1)
        self.assertEqual(summary["uncertain_manual_review_only"],0)
        self.assertEqual(summary["accepted_observation_only"],0)
        self.assertEqual(summary["source_owned_job_count"],1)
        self.assertFalse(summary["automatic_replay_allowed"])
        self.assertFalse(summary["smtp_or_mail_worker_started"])
        self.assertEqual(runtime.scheduler.get_job(self.job)["status"],"scheduled")
        self.assertEqual(runtime.journal.read_original(
            original_job_id=self.job,
        ).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_signed_owner_cross_wal_reopen_rejects_forged_session_before_private_source(self):
        self.build()
        review=self.review_only_reopen()
        with self.assertRaises(V10OriginalMailReviewReopenDenied):
            review.signed_original_cross_wal_recovery_counts(
                headers={"Cf-Access-Jwt-Assertion":"forged-jwt-source"},
            )
        good=review.signed_original_cross_wal_recovery_counts(
            headers=self.core.headers,
        )
        self.assertEqual(good["source_owned_job_count"],1)
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_https_owner_cross_wal_reopen_shows_sending_held_as_uncertain(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def claim_then_die():
            claimed=runtime.worker._claim()
            if claimed is None or claimed["id"]!=self.job:
                os._exit(94)
            os.kill(os.getpid(),signal.SIGKILL)
        self.killed_child(claim_then_die)
        review=self.review_only_reopen()
        summary=review.signed_original_cross_wal_recovery_counts(
            headers=self.core.headers,
        )
        self.assertEqual(summary["uncertain_manual_review_only"],1)
        self.assertEqual(summary["held_without_transport"],0)
        host,ca,_=self.real_review_tls_host(review)
        async def live():
            await host.start()
            try:
                page,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(page.status_code,200,page.text[:300])
                self.assertIn("Uncertain jobs for manual review: 1",page.text)
                self.assertIn("Recovery status: uncertain, manual review only",page.text)
                self.assertIn("Historical consent (not send authority): approved",page.text)
                self.assertNotIn('action="/owner/v10/mail/approve"',page.text)
                self.assertIn("Automatic delivery and replay are disabled",page.text)
                self.assertNotIn(self.job,page.text)
            finally:
                await host.stop()
        asyncio.run(live())
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_real_https_owner_cross_wal_reopen_in_doubt_then_review_never_rearms(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def kill_provider(**kwargs):
            if runtime.journal.read_original(
                original_job_id=self.job,
            ).state!="in_doubt":
                os._exit(95)
            os.kill(os.getpid(),signal.SIGKILL)
        self.client.send_email=kill_provider
        self.killed_child(lambda:runtime.worker.process_once())
        review=self.review_only_reopen()
        self.assertEqual(review.signed_original_cross_wal_recovery_counts(
            headers=self.core.headers,
        )["uncertain_manual_review_only"],1)
        host,ca,_=self.real_review_tls_host(review)
        async def live():
            await host.start()
            try:
                page,posted=await self.request_real_review_tls(
                    host,ca,post_review=True,
                )
                self.assertEqual(page.status_code,200,page.text[:300])
                self.assertIn("Uncertain jobs for manual review: 1",page.text)
                self.assertEqual(posted.status_code,200,posted.text[:300])
                after,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(after.status_code,200,after.text[:300])
                self.assertIn("Uncertain jobs for manual review: 1",after.text)
                self.assertNotIn('action="/owner/v10/mail/approve"',after.text)
            finally:
                await host.stop()
        asyncio.run(live())
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_cross_wal_server_accepted_before_local_finish_is_not_presented_as_delivered(self):
        runtime=self.build()
        _,approved=self.browser(runtime,approve=True)
        self.assertEqual(approved.status_code,200)
        self.due(runtime)
        def accepted_then_die():
            def kill_finish(*args,**kwargs):
                if runtime.journal.read_original(
                    original_job_id=self.job,
                ).state!="accepted":
                    os._exit(96)
                os.kill(os.getpid(),signal.SIGKILL)
            runtime.worker._finish=kill_finish
            runtime.worker.process_once()
        self.killed_child(accepted_then_die)
        review=self.review_only_reopen()
        counts=review.signed_original_cross_wal_recovery_counts(
            headers=self.core.headers,
        )
        self.assertEqual(counts["uncertain_manual_review_only"],1)
        self.assertEqual(counts["accepted_observation_only"],0)
        self.assertFalse(counts["automatic_replay_allowed"])
        host,ca,_=self.real_review_tls_host(review)
        async def live():
            await host.start()
            try:
                page,_=await self.request_real_review_tls(host,ca)
                self.assertEqual(page.status_code,200)
                self.assertIn("Recovery status: uncertain, manual review only",page.text)
                self.assertNotIn("SMTP acceptance confirmed",page.text)
                self.assertNotIn("Recovery status: recorded SMTP acknowledgement only",page.text)
                self.assertNotIn(self.job,page.text)
            finally:
                await host.stop()
        asyncio.run(live())
        self.assertFalse(runtime.worker.process_once())
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_signed_owner_cross_wal_reopen_rejects_changed_working_payload_without_sending(self):
        runtime=self.build()
        review=self.review_only_reopen()
        with runtime.scheduler._connect() as db:
            db.execute(
                "UPDATE jobs SET payload_json='{}' WHERE id=?",
                (self.job,),
            )
        with self.assertRaises(V10OriginalMailReviewReopenDenied):
            review.signed_original_cross_wal_recovery_counts(
                headers=self.core.headers,
            )
        self.assertEqual(runtime.journal.read_original(
            original_job_id=self.job,
        ).state,"held")
        self.assertEqual(self.client.sent,[])
        self.unchanged()

    def test_partial_original_runtime_constructor_failure_is_quarantined_without_smtp(self):
        root=self.source.workspace/self.source.job/"candidate-v10"/"v10-migrated-mail-owner-runtime"
        with patch("v10_original_migrated_mail_owner_runtime.SchedulerEngine",
                   side_effect=RuntimeError("disposable CI failure")):
            with self.assertRaises(V10MigratedMailRuntimeDenied):
                self.build()
        self.assertTrue(root.is_dir())
        with self.assertRaises(V10MigratedMailRuntimeDenied):
            self.build()
        self.assertEqual(self.client.sent,[])
        self.unchanged()


if __name__=="__main__":
    unittest.main()

"""Actual frozen original nine-service v9 -> HMAC holds -> REAL Core WAL.

No real v9, SMTP/IMAP/network or Portainer. All source fixtures produced
by first-party eight-DB/three-secret original V3 backup code in isolated OCI.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import unittest

import httpx

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from test_v10_actual_original_scheduled_mail_no_send_adapter import (
    RealOriginalV9ScheduledMailNoSendMigrationTests,
)
from test_v10_core_asgi_assembly import CoreASGIBridgeTests
from test_v10_signed_wit_access_gateway import ORIGIN,HOST
from v10_original_scheduled_mail_no_send_adapter import (
    create_original_scheduled_mail_holds,
)
from v10_original_scheduled_mail_core_wal_adoption import (
    V10OriginalMailWALAdoptionDenied,
    adopt_original_v9_mail_holds_into_core_wal,
    verify_original_v9_mail_core_wal_adoption,
)
from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,
)
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from postmaster.core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
)
from postmaster.core_v10_asgi_assembly import (
    CoreV10SignedBrowserASGI,CoreV10ASGIAssembly,
)


class RealOriginalV9HeldMailCoreWALAdoptionTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory original full nine-service nonroot OCI")
        base=RealOriginalV9ScheduledMailNoSendMigrationTests(
            "test_all_real_original_nine_services_eight_sqlite_and_keys_migrate_mail_hold"
        )
        base.setUp()
        self.base=base
        self.addCleanup(base.doCleanups)
        old,backup,stage,pin=base._real_original_nine_service()
        self.old=old
        self.backup=backup
        self.stage=stage
        self.pin=pin
        self.no_send_key=base.key
        self.adoption_key=os.urandom(32)
        self.generation=hashlib.sha256(
            b"unique-original-9-service-core-wal-generation-in-CI"
        ).hexdigest()
        self.scheduler=stage/"data"/"scheduler.db"
        self.analytics=stage/"data"/"analytics.db"
        self.original_snapshot_hash=hashlib.sha256(
            self.scheduler.read_bytes()
        ).hexdigest()
        self.source_bytes=(
            hashlib.sha256((self.backup/"data"/"scheduler.db").read_bytes()).digest(),
            hashlib.sha256((self.backup/"data"/"analytics.db").read_bytes()).digest(),
            hashlib.sha256(self.scheduler.read_bytes()).digest(),
            hashlib.sha256(self.analytics.read_bytes()).digest(),
        )
        self.no_send=create_original_scheduled_mail_holds(
            backup=backup,stage=stage,
            expected_manifest_sha256=pin,
            host_integrity_key=self.no_send_key,
            reliability_relative="analytics.db",
        )

    def assert_sources_unmodified(self):
        self.assertEqual(self.source_bytes,(
            hashlib.sha256((self.backup/"data"/"scheduler.db").read_bytes()).digest(),
            hashlib.sha256((self.backup/"data"/"analytics.db").read_bytes()).digest(),
            hashlib.sha256(self.scheduler.read_bytes()).digest(),
            hashlib.sha256(self.analytics.read_bytes()).digest(),
        ))

    def adopt(self,*,no_send_key=None,key=None,generation=None,pin=None):
        return adopt_original_v9_mail_holds_into_core_wal(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin if pin is None else pin,
            no_send_host_key=self.no_send_key if no_send_key is None else no_send_key,
            adoption_host_key=self.adoption_key if key is None else key,
            runtime_generation_sha256=self.generation if generation is None else generation,
            reliability_relative="analytics.db",
        )

    def verify(self,*,no_send_key=None,key=None,generation=None,pin=None):
        return verify_original_v9_mail_core_wal_adoption(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin if pin is None else pin,
            no_send_host_key=self.no_send_key if no_send_key is None else no_send_key,
            adoption_host_key=self.adoption_key if key is None else key,
            runtime_generation_sha256=self.generation if generation is None else generation,
            reliability_relative="analytics.db",
        )

    def core(self):
        return DurableSMTPHandoffJournalV10(
            self.stage/"v10-mail-core-wal-adoption"/"original-core-smtp"
        )

    def original_source_job(self):
        with sqlite3.connect(self.scheduler) as db:
            row=db.execute(
                "SELECT id,owner_id,payload_json FROM jobs "
                "WHERE action_type='scheduled_email_send' AND status='scheduled'"
            ).fetchone()
        self.assertIsNotNone(row)
        return row[0],row[1],json.loads(row[2])

    def test_real_nine_service_v9_source_to_existing_core_full_wal_held_only(self):
        receipt=self.adopt()
        self.assertEqual(receipt["original_scheduled_jobs_imported_to_real_core_full_wal"],1)
        self.assertEqual(receipt["core_held"],1)
        self.assertEqual(receipt["core_attempted"],0)
        self.assertEqual(receipt["core_operator_review"],0)
        self.assertEqual(receipt["core_wal_event_count"],1)
        self.assertTrue(receipt["all_original_held_wal_records_source_and_payload_bound"])
        self.assertFalse(receipt["automatic_delivery_allowed"])
        self.assertFalse(receipt["explicit_owner_consent_granted"])
        self.assertFalse(receipt["production_ready"])
        self.assertEqual(receipt,self.verify())
        self.assertEqual(self.core().audit_all(
            expected_source_manifest_sha256=self.pin,
        )["event_count"],1)
        self.assert_sources_unmodified()

    def test_real_original_job_is_bound_to_runtime_and_composer_fence_without_smtp(self):
        self.adopt()
        job,owner,payload=self.original_source_job()
        actual=self.core().read_original(original_job_id=job)
        self.assertEqual(actual.state,"held")
        self.assertEqual(actual.attempt_count,0)
        self.assertEqual(actual.event_count,1)
        self.assertEqual(actual.source_manifest_sha256,self.pin)
        self.assertEqual(self.verify()["core_attempted"],0)
        self.assert_sources_unmodified()

    def test_real_core_sqlite_contains_no_original_addresses_or_message_body(self):
        self.adopt()
        root=self.stage/"v10-mail-core-wal-adoption"
        db=(root/"original-core-smtp"/"v10-smtp-handoff-journal.sqlite3").read_bytes()
        receipt=(root/"complete.v1.json").read_bytes()
        for private in (
            b"unsubscribed.person@example.test",
            b"sender@example.test",b"receiver@example.test",
            b"Original project memory",b"Original private",
        ):
            self.assertNotIn(private,db)
            self.assertNotIn(private,receipt)
        self.assertNotIn(self.original_source_job()[0].encode("utf-8"),db)
        self.assert_sources_unmodified()

    def test_second_same_source_or_generation_adoption_never_resets_existing_wal(self):
        first=self.adopt()
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.adopt()
        self.assertEqual(self.verify(),first)
        self.assertEqual(self.core().read_original(
            original_job_id=self.original_source_job()[0],
        ).state,"held")
        self.assert_sources_unmodified()

    def test_wrong_original_source_pin_or_independent_hmac_keys_denied(self):
        self.adopt()
        for altered in (
            dict(pin="f"*64),
            dict(key=os.urandom(32)),
            dict(no_send_key=os.urandom(32)),
            dict(generation="f"*64),
            dict(key=self.no_send_key),
        ):
            with self.subTest(changed=list(altered)):
                with self.assertRaises(V10OriginalMailWALAdoptionDenied):
                    self.verify(**altered)
        self.assert_sources_unmodified()

    def test_corrupted_preexisting_no_send_ledger_cannot_prepare_original_core(self):
        file=self.stage/"v10-mail-adapter"/"original-v9-mail-holds.sqlite3"
        with sqlite3.connect(file) as db:
            db.execute(
                "UPDATE sealed_original_v9_mail "
                "SET no_send_disposition='historical_closed'"
            )
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.adopt()
        self.assertFalse((self.stage/"v10-mail-core-wal-adoption").exists())
        self.assert_sources_unmodified()

    def test_source_pinned_original_scheduler_corruption_refused_after_adoption(self):
        self.adopt()
        with sqlite3.connect(self.scheduler) as db:
            db.execute("UPDATE jobs SET status='cancelled' WHERE action_type='scheduled_email_send'")
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        self.assertEqual(self.core().audit_all(
            expected_source_manifest_sha256=self.pin,
        )["held"],1)

    def test_forced_original_core_wal_attempt_is_detected_before_any_restart(self):
        self.adopt()
        job,owner,payload=self.original_source_job()
        self.core().arm_before_any_transport(
            original_job_id=job,generation_sha256=self.generation,
            explicit_owner_send_authorized=True,
        )
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        self.assert_sources_unmodified()

    def test_forged_adoption_receipt_and_private_mode_do_not_authorize_smtp(self):
        self.adopt()
        marker=self.stage/"v10-mail-core-wal-adoption"/"complete.v1.json"
        marker.chmod(0o644)
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        marker.chmod(0o600)
        raw=json.loads(marker.read_text())
        raw["held_original_jobs"]=999
        marker.write_text(json.dumps(raw))
        marker.chmod(0o600)
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        self.assert_sources_unmodified()

    def test_unknown_extra_attacker_file_in_adoption_directory_quarantined(self):
        self.adopt()
        foreign=self.stage/"v10-mail-core-wal-adoption"/"unknown.smtp-ready"
        foreign.write_bytes(b"attacker")
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        self.assertTrue(foreign.exists())
        self.assert_sources_unmodified()

    def test_original_core_wal_row_tamper_detected_even_with_valid_adoption_receipt(self):
        self.adopt()
        file=self.stage/"v10-mail-core-wal-adoption"/"original-core-smtp"/"v10-smtp-handoff-journal.sqlite3"
        with sqlite3.connect(file) as db:
            db.execute("UPDATE smtp_handoffs SET state='accepted'")
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        self.assert_sources_unmodified()

    def test_real_two_linux_writers_race_for_one_hmac_sealed_core_wal_adoption(self):
        script=r"""
import sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
from v10_original_scheduled_mail_core_wal_adoption import (
    adopt_original_v9_mail_holds_into_core_wal,
    V10OriginalMailWALAdoptionDenied,
)
try:
    adopt_original_v9_mail_holds_into_core_wal(
        backup=Path(sys.argv[1]),stage=Path(sys.argv[2]),
        expected_manifest_sha256=sys.argv[3],
        no_send_host_key=bytes.fromhex(sys.argv[4]),
        adoption_host_key=bytes.fromhex(sys.argv[5]),
        runtime_generation_sha256=sys.argv[6],
        reliability_relative="analytics.db",
    )
    print("CLAIMED",flush=True)
except V10OriginalMailWALAdoptionDenied:
    print("DENIED",flush=True)
"""
        params=[sys.executable,"-c",script,str(self.backup),str(self.stage),
                self.pin,self.no_send_key.hex(),self.adoption_key.hex(),
                self.generation]
        # Capture child diagnostics but never print source mail, paths,
        # HMAC keys or tracebacks to CI. If the race fails, emit ONLY
        # whitelisted status markers, exit codes and exception CLASS.
        a=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        b=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.addCleanup(lambda: a.poll() is None and a.kill())
        self.addCleanup(lambda: b.poll() is None and b.kill())
        captured=[p.communicate(timeout=25) for p in (a,b)]
        results=[out.decode("utf-8","replace").strip() for out,_ in captured]
        classified=[
            outcome if outcome in ("CLAIMED","DENIED") else "OTHER"
            for outcome in results
        ]
        exception_classes=[]
        for _,raw_errors in captured:
            # Final stderr line: Python class only, NEVER original text.
            types=re.findall(
                r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Denied)):",
                raw_errors.decode("utf-8","replace"),flags=re.MULTILINE,
            )
            exception_classes.append(
                types[-1].rsplit(".",1)[-1][:48] if types else "NONE"
            )
        diagnostic=(
            "source_original_core_wal_race outcomes="+",".join(classified)
            +" exitcodes="+",".join(str(p.returncode) for p in (a,b))
            +" exceptions="+",".join(exception_classes)
        )
        self.assertEqual(sorted(results),["CLAIMED","DENIED"],msg=diagnostic)
        self.assertEqual((a.returncode,b.returncode),(0,0),msg=diagnostic)
        self.assertEqual(self.verify()["core_held"],1)
        self.assert_sources_unmodified()

    def test_real_sigkill_after_original_core_wal_prepare_quarantines_partial_job(self):
        script=r"""
import os,signal,sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
import v10_original_scheduled_mail_core_wal_adoption as adapter
actual=adapter.DurableSMTPHandoffJournalV10.prepare
def crash_after_commit(self,*args,**kwargs):
    result=actual(self,*args,**kwargs)
    os.kill(os.getpid(),signal.SIGKILL)
adapter.DurableSMTPHandoffJournalV10.prepare=crash_after_commit
adapter.adopt_original_v9_mail_holds_into_core_wal(
    backup=Path(sys.argv[1]),stage=Path(sys.argv[2]),
    expected_manifest_sha256=sys.argv[3],
    no_send_host_key=bytes.fromhex(sys.argv[4]),
    adoption_host_key=bytes.fromhex(sys.argv[5]),
    runtime_generation_sha256=sys.argv[6],
    reliability_relative="analytics.db",
)
"""
        process=subprocess.Popen(
            [sys.executable,"-c",script,str(self.backup),str(self.stage),
             self.pin,self.no_send_key.hex(),self.adoption_key.hex(),self.generation],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        )
        self.assertEqual(process.wait(timeout=25),-signal.SIGKILL)
        root=self.stage/"v10-mail-core-wal-adoption"
        self.assertTrue(root.is_dir())
        self.assertFalse((root/"complete.v1.json").exists())
        self.assertEqual(self.core().audit_all(
            expected_source_manifest_sha256=self.pin,
        )["held"],1)
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify()
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.adopt()
        self.assert_sources_unmodified()

    def test_original_core_owner_browser_signed_rs256_can_preview_held_mail_without_smtp(self):
        self.adopt()
        # The real RSA/JWKS fixture is a shared class-owned cryptographic
        # key, just as in the original Core ASGI unittest runner; manually
        # composing a child fixture must initialize the class first.
        CoreASGIBridgeTests.setUpClass()
        core=CoreASGIBridgeTests("test_no_asgi_mount_without_exact_signed_core_pairing")
        core.setUp()
        self.addCleanup(core.doCleanups)
        ctx=core.fixture.bridge.authenticate_headers(core.headers)
        job,owner,payload=self.original_source_job()
        principal=ctx.caller.principal_id
        consent=AuthenticatedOriginalMailOwnerConsentV10(
            journal=self.core(),
            access_bridge=core.fixture.bridge,
            original_owner_for_verified_identity=lambda signed:(
                owner if signed.caller.principal_id==principal
                and signed.caller.tenant_id==ctx.caller.tenant_id else None
            ),
            host_hmac_key=b"K"*32,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        inventory=SourcePinnedOriginalScheduledMailInventoryV10(
            authority=consent,
            scheduler_snapshot=self.scheduler,
            expected_original_scheduler_sha256=self.original_snapshot_hash,
            original_v3_manifest_sha256=self.pin,
            original_smtp_replay_evidence_sha256=self.old.verify()[
                "original_smtp_replay_fence_evidence_sha256"
            ],
            current_generation_sha256=self.generation,
            explicit_development_opt_in=True,
        )
        grants=inventory(ctx)
        self.assertEqual(len(grants),1)
        self.assertEqual(grants[0].original_job_id,job)
        self.assertEqual(consent.status_for_grant(grant=grants[0]),"not-approved")
        gateway=core.fixture.new_gateway(
            settings=core.store._settings,
            file_store_status=core.store.status,
            file_upload=core.store,
            scheduled_mail_owner_consent=consent,
            scheduled_mail_grants=inventory,
            scheduled_mail_source_inventory=inventory,
            scheduled_mail_csrf_host_key=b"M"*32,
        )
        app=CoreV10ASGIAssembly(
            browser=CoreV10SignedBrowserASGI(
                gateway=gateway,bridge=core.fixture.bridge,
                store=core.store,public_host=HOST,
                explicit_development_opt_in=True,
            ),
            native_scope=core.native,explicit_development_opt_in=True,
        )
        async def original_browser():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=ORIGIN,trust_env=False,
            ) as client:
                view=await client.get("/owner/v10/mail",headers=core.headers)
                self.assertEqual(view.status_code,200)
                self.assertIn('action="/owner/v10/mail/preview"',view.text)
                self.assertNotIn(job,view.text)
                self.assertNotIn(payload["message"]["subject"],view.text)
                forged=await client.get(
                    "/owner/v10/mail",headers={
                        **core.headers,"Cf-Access-Jwt-Assertion":"not-signed",
                    },
                )
                self.assertEqual(forged.status_code,403)
                return view
        asyncio.run(original_browser())
        self.assertEqual(self.core().read_original(original_job_id=job).state,"held")
        self.assertEqual(consent.status_for_grant(grant=grants[0]),"not-approved")
        self.assertEqual(self.verify()["core_attempted"],0)
        self.assert_sources_unmodified()

    def test_explicit_nonroot_dev_flag_and_independent_adoption_hmac_required(self):
        self.adopt()
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify(key=self.no_send_key)
        with self.assertRaises(V10OriginalMailWALAdoptionDenied):
            self.verify(key=b"wrong")
        self.assertFalse(self.verify()["production_ready"])
        self.assert_sources_unmodified()


if __name__=="__main__":
    unittest.main()

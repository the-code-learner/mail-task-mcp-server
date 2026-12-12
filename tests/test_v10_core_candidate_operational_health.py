"""Real synthetic child + three ORIGINAL storage engines + frozen host health.

This is still development-only: the disabled scheduler worker is a *synthetic*
fence fixture. Its lack of a running thread does not substitute for a signed
Core service's enforced process/cgroup/network/SMTP deny-only policy.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime,timedelta,timezone
import hashlib
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest

from postmaster.core_candidate_health_v10 import (
    CandidateHealthDenied,CoreCandidateHostHealthV10,
    HostServiceEvidenceV10,SERVICE_MODES,
)
from postmaster.core_candidate_supervisor_v10 import (
    CoreCandidateCommandV10,LocalCoreCandidateSupervisorV10,
)
from postmaster.core_candidate_file_store_probe_v10 import (
    audit_original_frozen_filestore_v10,
)
from postmaster.core_candidate_operational_probes_v10 import (
    audit_original_frozen_scheduler_v10,audit_original_frozen_tracking_v10,
)
from postmaster.file_store import FileStore
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.link_tracking import LinkTrackingStore
from postmaster.generic_tracking_v983 import GenericTrackedLinkStoreV983
from postmaster.system_settings_restart_v10 import SystemSettingsRestartGateV10
from postmaster.system_settings_v10 import SystemSettingsV10

_READY=(
    "import os,time;"
    "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD']);"
    "os.write(fd,('POSTMASTER_V10_READY:'"
    "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']+'\\n').encode());"
    "time.sleep(8)"
)


def _backup(source:Path,target:Path):
    with closing(sqlite3.connect(source)) as src:
        with closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")


class _NoMail:
    def __init__(self):
        from types import SimpleNamespace
        self.settings=SimpleNamespace(
            email_address="sender@example.test",tracking_default=True,
        )
    def _validate_recipients(self,recipients):
        return list(recipients)
    def suppressed_recipients(self,recipients):
        return []
    def send_email(self,**kwargs):
        raise AssertionError("offline host candidate cannot send mail")


class OriginalOperationalHealthIntegration(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.base={"PATH":"/usr/bin","LANG":"C"}
        self.exe=Path("/usr/bin/python3").resolve()
        self.sha=hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.settings=SystemSettingsV10(
            str(self.root/"settings.db"),
            environment={"SCHEDULER_POLL_SECONDS":"15"},
        )
        self.restart=SystemSettingsRestartGateV10(
            registry=self.settings,host_key=b"r"*32,instance_id="real-offline-triple",
        )
        self.supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.restart,private_synthetic_workdir=self.root,
            explicit_development_opt_in=True,
        )
        self.command=CoreCandidateCommandV10(self.exe,self.sha,("-c",_READY))

        source=self.root/"real-original"
        source.mkdir()
        file_store=FileStore(
            db_path=str(source/"files.db"),root=str(source/"files"),
            max_bytes=8*1024*1024,max_total_bytes=16*1024*1024,
        )
        self.file=file_store.save_bytes(
            owner_id="fixture",filename="original.bin",data=b"original-content"*256,
        )
        self.file_db=self.root/"frozen-file.db"
        _backup(Path(file_store.db_path),self.file_db)
        self.file_root=self.root/"frozen-files"
        shutil.copytree(file_store.root,self.file_root)

        scheduler=SchedulerEngine(SchedulerSettings(
            db_path=str(source/"scheduler.db"),
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
        ))
        self.scheduler_service=ScheduledEmailService(scheduler,lambda _:_NoMail())
        due=(datetime.now(timezone.utc)+timedelta(days=10)).isoformat()
        self.job=self.scheduler_service.schedule(
            account_id="fixture-mail",send_at=due,
            message={"to":["person@example.test"],"subject":"test",
                     "body":"No SMTP must be invoked","track_opens":True},
            idempotency_key="host-triple-original",
        )
        self.scheduler_db=self.root/"frozen-scheduler.db"
        _backup(Path(scheduler.settings.db_path),self.scheduler_db)

        analytics=EmailAnalyticsStore(
            db_path=str(source/"analytics.db"),key_path=str(source/"analytics.key"),
        )
        link_store=LinkTrackingStore(analytics)
        GenericTrackedLinkStoreV983(analytics,file_store_provider=lambda:None)
        campaign=analytics.create_campaign(
            account_id="fixture-mail",sender="sender@example.test",
            subject="send fixture",track_opens=True,amp_used=False,
        )
        delivery=analytics.create_delivery(
            campaign_id=campaign["id"],account_id="fixture-mail",
            recipient="person@example.test",recipient_role="to",
        )
        analytics.record_open(delivery["tracking_token"],client_ip="127.0.0.1")
        self.tracking_db=self.root/"frozen-tracking.db"
        _backup(source/"analytics.db",self.tracking_db)

        self.synthetic={
            name:hashlib.sha256(
                ("offline-fenced-host-fixture|"+name).encode()
            ).hexdigest()
            for name in SERVICE_MODES
        }
        self.probes={
            name:(lambda p,r,s,name=name:
                HostServiceEvidenceV10(name,SERVICE_MODES[name],self.synthetic[name]))
            for name in SERVICE_MODES
        }
        self.probes["file_store"]=lambda p,r,s:(
            audit_original_frozen_filestore_v10(
                database=self.file_db,store_root=self.file_root,
            ).host_health_evidence()
        )
        self.probes["tracking"]=lambda p,r,s:(
            audit_original_frozen_tracking_v10(
                database=self.tracking_db,
            ).as_host_tracking_evidence()
        )
        def scheduler_probe(pid,revision,exe):
            # A synthetic disabled-thread check is NOT a production fence.
            self.assertIsNone(self.scheduler_service._thread)
            data=audit_original_frozen_scheduler_v10(
                database=self.scheduler_db,
            )
            digest=hashlib.sha256(
                ("synthetic-no-mail-worker|"+data.as_scheduler_data_digest()
                ).encode("ascii")
            ).hexdigest()
            return HostServiceEvidenceV10("scheduler","fenced",digest)
        self.probes["scheduler"]=scheduler_probe
        self.expected={
            name:self.probes[name](2,0,self.sha).evidence_sha256
            for name in SERVICE_MODES
        }

    def stage(self):
        policy=CoreCandidateHostHealthV10(
            expected_revision=0,expected_executable_sha256=self.sha,
            probes=self.probes,expected_evidence_sha256=self.expected,
            max_probe_seconds=5,explicit_development_opt_in=True,
        )
        return self.supervisor.stage_and_probe(
            ticket=self.restart.prepare(self.base),
            trusted_base_environment=self.base,candidate=self.command,
            authorized_by_host=True,host_health=policy,
        )

    def test_real_file_scheduler_and_tracking_snapshots_join_ten_service_health(self):
        with self.stage() as state:
            self.assertTrue(state.ready)
            self.assertTrue(state.host_health_verified)
            self.assertEqual(state.host_services_verified,10)
            self.assertTrue(state.synthetic_only)
        self.assertIsNone(self.scheduler_service._thread)

    def test_original_scheduled_mail_claim_after_pinning_denies_stage(self):
        with closing(sqlite3.connect(self.scheduler_db)) as db:
            db.execute("UPDATE jobs SET status='sending' WHERE id=?",
                       (self.job["id"],))
            db.commit()
            db.execute("PRAGMA journal_mode=DELETE")
        with self.assertRaises(CandidateHealthDenied):
            with self.stage():
                self.fail("in doubt SMTP handoff cannot pass Core probe")

    def test_original_tracking_event_mutation_after_pin_denies_stage(self):
        with closing(sqlite3.connect(self.tracking_db)) as db:
            db.execute("UPDATE tracking_deliveries SET open_count=9")
            db.commit()
            db.execute("PRAGMA journal_mode=DELETE")
        with self.assertRaises(CandidateHealthDenied):
            with self.stage():
                self.fail("lost original analytics events cannot pass Core probe")

    def test_original_file_store_blob_tamper_after_pin_denies_stage(self):
        d=self.file["sha256"]
        blob=self.file_root/"blobs"/d[:2]/d[2:]
        blob.write_bytes(b"tampered")
        with self.assertRaises(CandidateHealthDenied):
            with self.stage():
                self.fail("modified original FileStore cannot pass Core probe")


if __name__=="__main__":
    unittest.main()

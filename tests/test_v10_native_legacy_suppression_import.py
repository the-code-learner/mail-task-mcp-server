"""Real original-v9 ReliabilityStore suppression history -> native Core.

Uses actual old v9 constructors and a brand-new independently SHA-pinned
data+code snapshot, actual host CLI, nonroot original Fernet and rollback.
No production path, network, SMTP, remote plugin or original source write.
"""
from __future__ import annotations

import gc
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.delivery_reliability import ReliabilityStore
from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from postmaster.v10_core_legacy_suppression_import import (
    NativeV10LegacySuppressionImport,NativeV10LegacySuppressionDenied,
)
from postmaster.v10_core_suppression_registry import NativeV10SuppressionDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import create_offline_backup,verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original v9 encrypted state requires nonroot")
class NativeV10OriginalV9SuppressionImportTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        self.private=f.original.root/"private-original-v9-optout-import"
        self.private.mkdir(mode=0o700)
        self.original_pre_history_backup=f.original.backup
        self.original_pre_history_pin=f.original.pin

        # The real ORIGINAL v9 ReliabilityStore writes its actual
        # recipient_suppressions/suppression_events schema into ONLY a
        # disposable offline original-v9 fixture, never user data.
        original_v9=ReliabilityStore(
            db_path=str(f.original.data/"email_analytics.db"),
        )
        original_v9.suppress(
            "hidden@safe.example",reason="unsubscribe",
            source="one_click",related_delivery_id=f.original.delivery_id,
        )
        original_v9.suppress(
            "past@safe.example",reason="manual",source="original_operator",
        )
        original_v9.unsuppress("past@safe.example",source="original_operator")
        # Even old v9's unsuppress history must not be interpreted by
        # v10 as blanket permission to contact this recipient again.
        del original_v9
        # ORIGINAL v9 ReliabilityStore deliberately uses SQLite WAL.
        # Its context managers COMMIT but do not necessarily CLOSE the
        # underlying connections. A later Python GC finalizer can therefore
        # checkpoint the disposable old-v9 source *after* this test took
        # the physical .db SHA, producing a false data-mutation alarm.
        #
        # This is ONLY a synthetic offline test root. Settle the fixture's
        # pending commits BEFORE making its pinned backup and SHA. NEVER
        # run this checkpoint against a live v9 account or during upgrade.
        gc.collect()
        original_path=f.original.data/"email_analytics.db"
        connection=sqlite3.connect(str(original_path),timeout=10)
        try:
            busy,remaining,checkpointed=connection.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)",
            ).fetchone()
            self.assertEqual(busy,0,"synthetic v9 writer still active at offline snapshot")
            self.assertEqual(remaining,0,"synthetic v9 WAL must be fully settled")
            self.assertEqual(checkpointed,0,"synthetic v9 WAL must be fully settled")
        finally:
            connection.close()
        self.snapshot_again("source-with-v9-suppression-history")
        self.original_analytics_sha256=hashlib.sha256(
            (f.original.data/"email_analytics.db").read_bytes()
        ).hexdigest()
        # SQLite's verified offline backup uses a logical snapshot:
        # the staged database's bytes can be repacked/compacted even
        # while the original rows and historical events stay identical.
        # The importer intentionally hashes the exact admitted STAGED
        # inode, not the pre-snapshot physical SQLite file.
        self.staged_analytics_sha256=hashlib.sha256(
            (f.stage/"data"/"email_analytics.db").read_bytes()
        ).hexdigest()
        with sqlite3.connect(f.original.data/"email_analytics.db") as src, \
             sqlite3.connect(f.stage/"data"/"email_analytics.db") as staged:
            self.assertEqual(
                src.execute("SELECT COUNT(*) FROM recipient_suppressions").fetchone(),
                staged.execute("SELECT COUNT(*) FROM recipient_suppressions").fetchone(),
            )
            self.assertEqual(
                src.execute("SELECT COUNT(*) FROM suppression_events").fetchone(),
                staged.execute("SELECT COUNT(*) FROM suppression_events").fetchone(),
            )

    def snapshot_again(self,slug):
        f=self.f
        new_backup=f.original.root/(slug+"-signed-v9-snapshot")
        create_offline_backup(
            {"data":f.original.data,"code":f.original.code},
            new_backup,stopped_confirmed=True,
        )
        f.original.backup=new_backup
        f.original.pin=hashlib.sha256(
            (new_backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        f.stage=f.original.root/(slug+"-candidate-v10")
        f.rollback=f.original.root/(slug+"-rollback-original-v9")
        f.prepare_all()

    def core(self,*,private=None,operator=True,actor="original-owner",
             tenant="original-project"):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),principal_id=actor,tenant_id=tenant,
            operator_mail_metadata_allowed=operator,
        ))

    def cli(self,*,mode="--host-import-legacy-suppressions",
            generation=0,confirmed=True,operator=True,account=None,
            f=None,private=None,extra=()):
        source=f or self.f
        command=[
            sys.executable,"-m","postmaster.v10_core_standalone",
            "--upgrade","--stage",str(source.stage),
            "--candidate-env",str(source.new_env),
            "--broker-db",str(private or self.private/"authority.sqlite"),
            "--runtime-uid",str(os.geteuid()),
            "--tenant","original-project","--principal","original-owner",
            "--backup",str(source.original.backup),
            "--manifest-sha256",source.original.pin,
            "--old-private-env",str(source.old_env),
            "--rollback-rehearsal",str(source.rollback),
        ]
        if operator:
            command.append("--operator-mail-metadata")
        command.extend([
            mode,"--legacy-suppressions-account-id",
            account or "migration-mail-account",
        ])
        if mode=="--host-import-legacy-suppressions":
            command.extend([
                "--expected-suppression-generation",str(generation),
            ])
        if confirmed:
            command.append("--operator-confirmed")
        command.extend(extra)
        return subprocess.run(
            command,capture_output=True,text=True,check=False,timeout=60,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

    def draft(self,core):
        return core.mail_drafts.create(
            account_id="migration-mail-account",
            to=["past@safe.example"],cc=["copy@safe.example"],
            bcc=["hidden@safe.example"],subject="V9 exclusion never send",
            text_body="NATIVE_V10_ORIGINAL_V9_SUPPRESSION_HISTORY_PRIVATE",
            idempotency_key="native-real-v9-historical-suppression-draft-0001",
        )["draft_id"]

    def test_pinned_original_v9_global_audit_counts_no_secret_or_data_mutation(self):
        core=self.core()
        history=NativeV10LegacySuppressionImport(
            reader=core.migrated,registry=core.suppression_registry,
            caller=core._caller,
        )
        audit=history.audit(account_id="migration-mail-account")
        self.assertTrue(audit["ok"])
        self.assertEqual(audit["original_global_active_count"],1)
        self.assertEqual(audit["original_global_inactive_count"],1)
        self.assertEqual(audit["original_global_suppress_event_count"],2)
        self.assertEqual(audit["original_global_unsuppress_event_count"],1)
        self.assertEqual(audit["legacy_distinct_evidence_count"],3)
        self.assertEqual(audit["original_v9_source_sha256"],
                         self.staged_analytics_sha256)
        self.assertNotIn("_private_evidence",audit)
        self.assertFalse(audit["authoritative_optout_ingestion_complete"])
        self.assertFalse(audit["suppression_policy_verified"])
        self.assertFalse(audit["smtp_send_possible"])
        self.assertFalse(audit["approved_to_send"])
        for private in (
            "hidden@safe.example","past@safe.example",
            "one_click","original_operator",
        ):
            self.assertNotIn(private,json.dumps(audit))
        proc=self.cli(mode="--host-audit-legacy-suppressions",confirmed=False)
        self.assertEqual(proc.returncode,0,msg=proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["legacy_distinct_evidence_count"],3)
        self.assertNotIn("hidden@safe.example",proc.stdout+proc.stderr)
        self.assertFalse((self.private/"authority.sqlite").read_bytes().count(
            b"hidden@safe.example"
        ))
        self.assertEqual(hashlib.sha256(
            (self.f.original.data/"email_analytics.db").read_bytes()
        ).hexdigest(),self.original_analytics_sha256)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertTrue(verify_backup(self.original_pre_history_backup)["ok"])

    def test_actual_host_cli_import_preserves_inactive_history_and_is_idempotent(self):
        core=self.core()
        draft=self.draft(core)
        before=core.mail_send_review.prepare(
            draft_id=draft,expected_draft_revision=1,
            idempotency_key="before-original-v9-historical-import-001",
        )
        self.assertFalse(before["local_suppression_snapshot_still_current"])
        imported=self.cli()
        self.assertEqual(imported.returncode,0,msg=imported.stderr)
        receipt=json.loads(imported.stdout)
        self.assertEqual(receipt["suppression_generation"],1)
        self.assertEqual(receipt["added_evidence_count"],3)
        self.assertEqual(receipt["added_block_count"],2)
        self.assertEqual(receipt["original_v9_source_sha256"],
                         self.staged_analytics_sha256)
        self.assertTrue(receipt[
            "global_legacy_scope_requires_explicit_sender_mapping"
        ])
        self.assertTrue(receipt["historical_ignored_contacts_not_yet_reconciled"])
        self.assertFalse(receipt["authoritative_optout_ingestion_complete"])
        self.assertFalse(receipt["suppression_policy_verified"])
        self.assertFalse(receipt["smtp_send_possible"])
        for forbidden in (
            "hidden@safe.example","past@safe.example",
            "original_operator","one_click",
        ):
            self.assertNotIn(forbidden,imported.stdout+imported.stderr)
        reboot=self.core()
        decision=reboot.suppression_registry.check_draft(draft_id=draft)
        self.assertEqual(decision["locally_blocked_recipient_count"],2)
        self.assertFalse(decision["local_suppression_clear"])
        stale=reboot.mail_send_review.list()["requests"][0]
        self.assertEqual(stale["request_id"],before["request_id"])
        self.assertFalse(stale["local_suppression_snapshot_still_current"])
        repeat=self.cli(generation=1)
        self.assertEqual(repeat.returncode,0,msg=repeat.stderr)
        self.assertEqual(json.loads(repeat.stdout)["added_evidence_count"],0)
        self.assertEqual(json.loads(repeat.stdout)["suppression_generation"],1)
        self.assertEqual(self.cli(generation=0).returncode,2)
        with reboot.broker._lock,reboot.broker._connect() as db:
            row=reboot.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account",
            )
            state=reboot.suppression_registry._validated_row(row)
        self.assertEqual(state["format"],2)
        self.assertEqual(len(state["items"]),3)
        self.assertEqual(
            {x["source_kind"] for x in state["items"]},
            {"legacy_v9_active_suppression","legacy_v9_suppress_event"},
        )
        raw=(self.private/"authority.sqlite").read_bytes()
        self.assertNotIn(b"hidden@safe.example",raw)
        self.assertNotIn(b"past@safe.example",raw)
        self.assertFalse(reboot.status()["mail_send_enabled"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertEqual(hashlib.sha256(
            (self.f.original.data/"email_analytics.db").read_bytes()
        ).hexdigest(),self.original_analytics_sha256)

    def test_local_human_evidence_survives_original_v9_import_and_copy_restore(self):
        core=self.core()
        draft=self.draft(core)
        first=core.suppression_registry.append_by_host(
            account_id="migration-mail-account",
            blocked_emails=["hidden@safe.example"],
            source_kind="explicit_opt_out",evidence_ref="separate-host-human-proof-2026",
            expected_generation=0,
            authorized_operator="original-owner",operator_confirmed=True,
        )
        self.assertEqual(first["added_block_count"],1)
        imported=self.cli(generation=1)
        self.assertEqual(imported.returncode,0,msg=imported.stderr)
        receipt=json.loads(imported.stdout)
        self.assertEqual(receipt["suppression_generation"],2)
        self.assertEqual(receipt["added_evidence_count"],3)
        self.assertEqual(receipt["added_block_count"],1)
        restored_before=self.core()
        with restored_before.broker._lock,restored_before.broker._connect() as db:
            row=restored_before.suppression_registry._get_in_tx(
                db,account_id="migration-mail-account",
            )
            evidence=restored_before.suppression_registry._validated_row(row)
        self.assertEqual(len(evidence["items"]),4)
        backup=self.f.original.root/"private-v10-plus-original-v9-evidence-backup"
        target=self.f.original.root/"recovered-v10-plus-original-v9-evidence"
        pin=create_private_snapshot(
            source_core=self.private,destination=backup,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(restore_private_core_copy(
            snapshot=backup,pinned_manifest_sha256=pin,destination=target,
        )["ok"])
        resumed=self.core(private=target)
        self.assertEqual(resumed.suppression_registry.check_draft(
            draft_id=draft,
        )["locally_blocked_recipient_count"],2)
        with resumed.broker._lock,resumed.broker._connect() as db:
            data=resumed.suppression_registry._validated_row(
                resumed.suppression_registry._get_in_tx(
                    db,account_id="migration-mail-account",
                ),
            )
        self.assertEqual(len(data["items"]),4)
        self.assertEqual(resumed.suppression_registry.check_draft(
            draft_id=draft,
        )["suppression_generation"],2)
        self.assertFalse(resumed.status()["live_cutover_authorized"])
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_missing_operator_wrong_scope_or_stdio_import_is_never_allowed(self):
        for kwargs in (
            {"confirmed":False},
            {"operator":False},
            {"extra":("--operator-imap-exact-host","imap.example.test")},
            {"account":"unknown-original-sender"},
        ):
            with self.subTest(kwargs=kwargs):
                rejected=self.cli(**kwargs)
                self.assertEqual(rejected.returncode,2)
                self.assertNotIn("hidden@safe.example",rejected.stderr)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        rejected=self.cli(
            mode="--stdio",extra=("--expected-suppression-generation","0"),
        )
        self.assertEqual(rejected.returncode,2)
        self.assertIsNone(self.core(operator=False).suppression_registry)
        self.assertFalse(self.core().status()["mail_send_enabled"])

    def test_oversized_original_v9_history_fails_before_any_partial_copy(self):
        # The older instance-global event ledger can grow beyond the
        # deliberately capped atomic Core v10 import. Never import only
        # the first page or silently let a stale recipient be contacted.
        analytics=self.f.original.data/"email_analytics.db"
        with sqlite3.connect(analytics) as db:
            db.executemany(
                "INSERT INTO suppression_events("
                "recipient,action,reason,source,related_delivery_id,created_at"
                ") VALUES(?,?,?,?,?,?)",
                (
                    (f"overflow{index:04d}@safe.example","suppress",
                     "unsubscribe","original_newsletter","",
                     "2026-12-07T21:00:00+00:00")
                    for index in range(2001)
                ),
            )
        self.snapshot_again("oversized-v9-suppression-history")
        result=self.cli()
        self.assertEqual(result.returncode,2)
        self.assertNotIn("overflow0000@safe.example",result.stderr)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])
        self.assertFalse(self.core().status()["live_cutover_authorized"])

    def test_invalid_original_v9_event_fails_entire_host_import_without_partial_rows(self):
        # A NEW, independently verified source snapshot containing
        # malformed historical evidence is refused, rather than silently
        # dropping one event and treating the rest as complete.
        analytics=self.f.original.data/"email_analytics.db"
        with sqlite3.connect(analytics) as db:
            db.execute(
                "INSERT INTO suppression_events("
                "recipient,action,reason,source,related_delivery_id,created_at"
                ") VALUES(?,?,?,?,?,?)",
                (
                    "invalid\r\nBcc:leak@example.test","suppress","manual",
                    "operator","","2026-12-07T21:00:00+00:00",
                ),
            )
        self.snapshot_again("corrupt-but-signed-v9-legacy-history")
        res=self.cli()
        self.assertEqual(res.returncode,2)
        self.assertNotIn("Bcc:leak",res.stderr+res.stdout)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "legacy original no-history source needs nonroot")
class NativeV10OriginalV9MissingHistoryDeniedTests(unittest.TestCase):
    def test_older_v9_analytics_without_reliability_tables_denies_completeness(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        private=f.original.root/"older-v9-no-reliability-tables-private"
        private.mkdir(mode=0o700)
        core=NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            broker_db=private/"authority.sqlite",
            runtime_uid=os.geteuid(),
            principal_id="original-owner",tenant_id="original-project",
            operator_mail_metadata_allowed=True,
        ))
        importer=NativeV10LegacySuppressionImport(
            reader=core.migrated,registry=core.suppression_registry,
            caller=core._caller,
        )
        with self.assertRaises(NativeV10LegacySuppressionDenied):
            importer.audit(account_id="migration-mail-account")
        with self.assertRaises(NativeV10LegacySuppressionDenied):
            importer.import_by_host(
                account_id="migration-mail-account",
                expected_generation=0,authorized_operator="original-owner",
                operator_confirmed=True,
            )
        with sqlite3.connect(private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_core_local_optouts"
            ).fetchone()[0],0)
        self.assertTrue(verify_backup(f.original.backup)["ok"])
        self.assertFalse(core.status()["live_cutover_authorized"])


if __name__=="__main__":
    unittest.main()

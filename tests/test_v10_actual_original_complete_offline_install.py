"""Actual unified install transaction: first-party frozen original v9 nine services.

Test a single one-use call that truly runs original v9 full DATA+CODE backup
replay/rollback, external private config, encrypted accounts, original nine
services, active SMTP replay fence, HMAC no-send migration and original Core
FULL-WAL held import. Real SIGKILL and two independent OS writers included.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from test_v10_actual_original_scheduled_mail_no_send_adapter import (
    RealOriginalV9ScheduledMailNoSendMigrationTests,
)
from test_v10_external_config_audit import PrivateExternalConfigurationPreservation
from v10_migration_safety import create_offline_backup,_logical_sql_digest
from v10_original_complete_offline_install_workflow import (
    V10OriginalCompleteOfflineInstallDenied,
    complete_original_v10_offline_install,
    verify_original_v10_complete_offline_install,
)
from v10_offline_transactional_candidate_controller import (
    verify_offline_transaction,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10


class RealOriginalCompleteOfflineInstallWorkflowTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory source-backed nonroot original complete workflow")
        base=RealOriginalV9ScheduledMailNoSendMigrationTests(
            "test_all_real_original_nine_services_eight_sqlite_and_keys_migrate_mail_hold"
        )
        base.setUp()
        self.base=base
        self.addCleanup(base.doCleanups)
        old,backup,stage,pin=base._real_original_nine_service()
        self.old=old
        self.backup=backup
        self.pin=pin
        self.worktmp=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-offline-ci-",dir="/tmp"
        )
        self.addCleanup(self.worktmp.cleanup)
        self.workspace=Path(self.worktmp.name)
        self.job="full-v9-original"
        self.key=os.urandom(32)
        self.no_send_key=os.urandom(32)
        self.adoption_key=os.urandom(32)
        self.generation=hashlib.sha256(
            b"full-original-nine-service-offline-unique-ci-generation"
        ).hexdigest()
        self.candidate_env=old.candidate_env
        self.old_env=old.original_env
        self.original_data=(
            hashlib.sha256((self.old.data/"scheduler.db").read_bytes()).digest(),
            _logical_sql_digest(self.old.data/"analytics.db"),
            hashlib.sha256((self.old.code/".postmaster-runtime-control.json").read_bytes()).digest()
            if (self.old.code/".postmaster-runtime-control.json").exists()
            else hashlib.sha256(b"absent-original-v9-release-setting").digest(),
            hashlib.sha256((backup/"postmaster-v9-backup-manifest.json").read_bytes()).digest(),
        )

    def assert_original_untouched(self):
        actual=(
            hashlib.sha256((self.old.data/"scheduler.db").read_bytes()).digest(),
            _logical_sql_digest(self.old.data/"analytics.db"),
            hashlib.sha256((self.old.code/".postmaster-runtime-control.json").read_bytes()).digest()
            if (self.old.code/".postmaster-runtime-control.json").exists()
            else hashlib.sha256(b"absent-original-v9-release-setting").digest(),
            hashlib.sha256((self.backup/"postmaster-v9-backup-manifest.json").read_bytes()).digest(),
        )
        self.assertEqual(
            self.original_data,actual,
            "original v9 source mutated: only evidence SLOT numbers "+
            str([i for i,(before,after) in enumerate(zip(self.original_data,actual))
                 if before!=after]),
        )

    def call(self,*,job=None,mode="upgrade",candidate=None,old=None,
             backup=None,pin=None,key=None,no_send=None,adoption=None,
             gen=None,uid=None,native_ninth_staging_only=False):
        return complete_original_v10_offline_install(
            self.workspace,self.job if job is None else job,mode=mode,
            candidate_environment=self.candidate_env if candidate is None else candidate,
            runtime_uid=os.geteuid() if uid is None else uid,
            admission_host_key=self.key if key is None else key,
            original_backup=self.backup if backup is None else backup,
            pinned_manifest_sha256=self.pin if pin is None else pin,
            old_environment=self.old_env if old is None else old,
            no_send_host_key=self.no_send_key if no_send is None else no_send,
            adoption_host_key=self.adoption_key if adoption is None else adoption,
            runtime_generation_sha256=self.generation if gen is None else gen,
            reliability_relative="analytics.db",
            native_ninth_staging_only=native_ninth_staging_only,
        )

    def reopen(self,*,job=None,mode="upgrade",candidate=None,old=None,
               backup=None,pin=None,key=None,no_send=None,adoption=None,
               gen=None,uid=None,native_ninth_staging_only=False):
        return verify_original_v10_complete_offline_install(
            self.workspace,self.job if job is None else job,mode=mode,
            candidate_environment=self.candidate_env if candidate is None else candidate,
            runtime_uid=os.geteuid() if uid is None else uid,
            admission_host_key=self.key if key is None else key,
            original_backup=self.backup if backup is None else backup,
            pinned_manifest_sha256=self.pin if pin is None else pin,
            old_environment=self.old_env if old is None else old,
            no_send_host_key=self.no_send_key if no_send is None else no_send,
            adoption_host_key=self.adoption_key if adoption is None else adoption,
            runtime_generation_sha256=self.generation if gen is None else gen,
            reliability_relative="analytics.db",
            native_ninth_staging_only=native_ninth_staging_only,
        )

    def paths(self):
        stage=self.workspace/self.job/"candidate-v10"
        return stage,stage/"v10-mail-core-wal-adoption"/"original-core-smtp"

    def test_one_call_full_original_nine_service_upgrade_wal_restore_and_private_config(self):
        record=self.call()
        self.assertEqual(record["install_mode"],"upgrade")
        self.assertTrue(record["original_full_v9_data_code_restore_verified"])
        self.assertTrue(record["original_9_service_and_unknown_secrets_verified"])
        self.assertTrue(record["original_external_config_and_crypto_verified"])
        self.assertEqual(record["original_pending_mail_in_core_full_wal_held"],1)
        self.assertFalse(record["automatic_delivery_allowed"])
        self.assertFalse(record["owner_explicitly_authorized_active_mail"])
        self.assertFalse(record["production_ready"])
        stage,core=self.paths()
        self.assertTrue((stage/"v10-mail-adapter"/"original-v9-mail-holds.sqlite3").is_file())
        self.assertTrue((core/"v10-smtp-handoff-journal.sqlite3").is_file())
        self.assertTrue((self.workspace/self.job/"rollback-v9"/"code").is_dir())
        self.assertEqual(self.reopen(),record)
        self.assert_original_untouched()

        # Actual ninth-store fixture uses the SAME original complete
        # installer/held mail transaction, not a second installer.
        from postmaster.structured_data_v980 import StructuredDataService
        from v10_original_structured_data_backup import mount_offline_staged_original_structured_data,OriginalStructuredDataDenied
        native_path=self.old.data/"structured-data-v980.db"
        native=StructuredDataService(native_path)
        native.create_table("user-a","project-a","inventory",[{"name":"amount","type":"integer"}])
        original_row=native.insert("user-a","project-a","inventory",{"amount":7})
        native_path.chmod(0o600)
        # Use the original fixture's independent private root.
        backup=self.old.root/"ninth-source-backup"
        create_offline_backup({"data":self.old.data,"code":self.old.code},backup,stopped_confirmed=True)
        pin=hashlib.sha256((backup/"postmaster-v9-backup-manifest.json").read_bytes()).hexdigest()
        source_before=hashlib.sha256(native_path.read_bytes()).hexdigest()
        args=dict(job="full-v9-original-ninth",backup=backup,pin=pin,native_ninth_staging_only=True)
        ninth=self.call(**args)
        self.assertTrue(ninth["original_native_ninth_stage_verified"])
        self.assertFalse(ninth["original_9_service_and_unknown_secrets_verified"])
        self.assertFalse(ninth["native_ninth_runtime_admission_verified"])
        self.assertEqual(ninth["original_pending_mail_in_core_full_wal_held"],1)
        self.assertEqual(ninth["structured_data_backup_receipt"]["native_rows"],1)
        self.assertEqual(self.reopen(**args),ninth)
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen(**{**args,"native_ninth_staging_only":False})
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen(**args,key=os.urandom(32))
        params=dict(workspace=self.workspace,job_id=args["job"],mode="upgrade",
            candidate_environment=self.candidate_env,runtime_uid=os.geteuid(),
            admission_host_key=self.key,original_backup=backup,pinned_manifest_sha256=pin,
            old_environment=self.old_env,no_send_host_key=self.no_send_key,
            adoption_host_key=self.adoption_key,runtime_generation_sha256=self.generation,
            reliability_relative="analytics.db",native_ninth_staging_only=True)
        with mount_offline_staged_original_structured_data(
            offline_install_parameters=params,explicit_development_opt_in=True,
        ) as (mount,receipt):
            self.assertEqual(receipt,ninth["structured_data_backup_receipt"])
            mount.prove_unchanged()
        with self.assertRaises(OriginalStructuredDataDenied):
            with mount_offline_staged_original_structured_data(
                offline_install_parameters={**params,"native_ninth_staging_only":False},
                explicit_development_opt_in=True,
            ):self.fail("eight-store receipt cannot mount ninth")
        from v10_original_structured_data_private_runtime import open_offline_staged_original_structured_data_private
        from postmaster.core_mcp_structured_data_v10 import NativeStructuredDataDenied
        private_root=self.workspace/"candidate-native-ninth-private"
        private_root.mkdir(mode=0o700)
        with open_offline_staged_original_structured_data_private(
            offline_install_parameters=params,private_root=private_root,
            lease_by_host=lambda:True,explicit_development_opt_in=True,
        ) as (service,handoff):
            self.assertTrue(handoff["original_signed_offline_stage_verified"])
            self.assertTrue(handoff["same_verified_stage_fd_used_for_private_copy"])
            self.assertFalse(handoff["signed_generation_integrated"])
            scope=("user-a","project-a")
            with service.request(scope=scope,operation="db_query",recheck=lambda:True):
                self.assertEqual(service.query(*scope,"inventory")["rows"][0]["amount"],7)
            with service.request(scope=scope,operation="db_update",recheck=lambda:True):
                service.update(*scope,"inventory",{"_row_id":original_row["row_id"]},{"amount":29})
            with service.request(scope=scope,operation="db_query",recheck=lambda:True):
                row=service.query(*scope,"inventory")["rows"][0]
                self.assertEqual((row["_row_id"],row["amount"]),(original_row["row_id"],29))
        with self.assertRaises(NativeStructuredDataDenied):service._pin()
        self.assertEqual(self.reopen(**args),ninth)
        from v10_original_stage_sqlite_core_mount import (
            open_original_migrated_nine_sqlite_in_core,open_original_migrated_eight_sqlite_in_core,
            V10OriginalStageDataMountDenied,
        )
        from v10_original_nine_db_private_derivative import (
            derive_private_original_nine_sqlite,verify_private_original_nine_sqlite,
        )
        from v10_original_eight_db_private_derivative import OriginalV10EightDBDerivativeDenied
        from v10_original_mutable_generation_recovery import _db_inventory_for_stores,OriginalV10GenerationRecoveryDenied
        with self.assertRaises(V10OriginalStageDataMountDenied):
            open_original_migrated_eight_sqlite_in_core(
                offline_install_parameters=params,explicit_readonly_core_opt_in=True)
        db_root=self.workspace/"candidate-derived-v10-sqlite"
        db_root.mkdir(mode=0o700)
        clone_args=dict(offline_install_parameters=params,root=db_root,
            candidate_name="candidate-nine",host_key=os.urandom(32),explicit_development_opt_in=True)
        initial=derive_private_original_nine_sqlite(**clone_args)
        self.assertEqual(initial["actual_first_party_original_sqlite_copies_verified"],9)
        self.assertEqual(initial["native_structured_rows"],1)
        self.assertTrue(initial["shared_generation_inventory_verified"])
        self.assertFalse(initial["signed_generation_integrated"])
        self.assertEqual(verify_private_original_nine_sqlite(**clone_args),initial)
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            verify_private_original_nine_sqlite(**{**clone_args,"host_key":os.urandom(32)})
        data=db_root/"candidate-nine"/"data"
        with open_original_migrated_nine_sqlite_in_core(
            offline_install_parameters=params,explicit_readonly_core_opt_in=True,
        ) as unified:
            self.assertEqual(len(unified.names),9)
            # Original recovery inventory must not accept a silently
            # expanded namespace, nor a hidden tenth private file.
            with self.assertRaises(OriginalV10GenerationRecoveryDenied):
                _db_inventory_for_stores(unified._stores,data)
            extra=data/"extra.db"
            extra.write_bytes(b"fixture extra")
            extra.chmod(0o600)
            with self.assertRaises(OriginalV10GenerationRecoveryDenied):
                _db_inventory_for_stores(unified._stores,data,native_ninth=True)
            extra.unlink()
            # Genuine native mutation changes the schema cardinality. The
            # shared inventory accepts a valid native table but not the old
            # initial byte-parity receipt.
            clone=StructuredDataService(data/unified._stores["structured_data"].relative)
            clone.create_table("user-a","project-a","new_table",[{"name":"amount","type":"integer"}])
            clone.insert("user-a","project-a","new_table",{"amount":17})
            dbs,sql=_db_inventory_for_stores(unified._stores,data,native_ninth=True)
            self.assertEqual(len(dbs),9)
            self.assertEqual(sql["rows"]["structured_data_tables"],2)
            self.assertEqual(sql["rows"]["structured_data"],2)
        with self.assertRaises(OriginalV10EightDBDerivativeDenied):
            verify_private_original_nine_sqlite(**clone_args)
        self.assertEqual(hashlib.sha256(native_path.read_bytes()).hexdigest(),source_before)
        self.assert_original_untouched()

    def test_real_native_core_wal_all_imports_held_zero_attempt_and_no_original_payloads(self):
        self.call()
        stage,path=self.paths()
        journal=DurableSMTPHandoffJournalV10(path)
        report=journal.audit_all(expected_source_manifest_sha256=self.pin)
        self.assertEqual(report["held"],1)
        self.assertEqual(report["in_doubt"],0)
        self.assertEqual(report["accepted"],0)
        self.assertEqual(report["event_count"],1)
        row=(path/"v10-smtp-handoff-journal.sqlite3").read_bytes()
        self.assertNotIn(b"unsubscribed.person@example.test",row)
        self.assertFalse(self.reopen()["automatic_delivery_allowed"])
        self.assert_original_untouched()

    def test_original_full_v9_code_and_rollback_unchanged_after_mail_adapter(self):
        self.call()
        result=verify_offline_transaction(
            self.workspace,self.job,mode="upgrade",
            original_backup=self.backup,pinned_manifest_sha256=self.pin,
        )
        self.assertTrue(result["original_v9_data_and_code_restore_verified"])
        backup_original=(self.backup/"data"/"scheduler.db").read_bytes()
        stage,_=self.paths()
        self.assertEqual((stage/"data"/"scheduler.db").read_bytes(),backup_original)
        self.assertEqual(
            (self.workspace/self.job/"rollback-v9"/"data"/"scheduler.db").read_bytes(),
            backup_original,
        )
        self.assert_original_untouched()

    def test_full_workflow_is_one_use_never_resumes_or_overwrites(self):
        first=self.call()
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.call()
        self.assertEqual(first,self.reopen())
        self.assert_original_untouched()

    def test_wrong_externally_pinned_v9_manifest_denied_before_creating_job(self):
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.call(pin="f"*64)
        self.assertFalse((self.workspace/self.job).exists())
        self.assert_original_untouched()

    def test_private_candidate_smtp_password_changed_fails_and_quarantines_full_job(self):
        before=self.candidate_env.read_bytes()
        try:
            # This genuine source-backed original fixture has a MAIL_PASSWORD
            # credential but no IMAP_HOST setting: adding an unrelated new
            # field is allowed by the actual v9 parity rules. Replace the
            # EXISTING original mail password to prove the migration refuses
            # a real changed secret, rather than assuming an absent field.
            original=b"MAIL_PASSWORD=dummy-private-never-log"
            self.assertIn(original,before)
            self.candidate_env.write_bytes(before.replace(
                original,b"MAIL_PASSWORD=attacker-replaced-original-secret",
            ))
            self.candidate_env.chmod(0o600)
            with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
                self.call()
            self.assertTrue((self.workspace/self.job).is_dir())
            with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
                self.call()
            self.assertFalse((self.workspace/self.job/"candidate-v10"/
                              "v10-offline-complete-admission").exists())
        finally:
            self.candidate_env.write_bytes(before)
            self.candidate_env.chmod(0o600)
        self.assert_original_untouched()

    def test_unknown_original_plugin_sqlite_refused_before_mail_adoption(self):
        db=self.old.data/"old-plugin-opaque.db"
        with sqlite3.connect(db) as con:
            con.execute("CREATE TABLE private_legacy_state(value BLOB)")
            con.execute("INSERT INTO private_legacy_state VALUES (?)",(b"private",))
        self.backup=self.workspace.parent/("v10-other-"+self.job+"-backup")
        # A truly NEW independent backup pin is required for the changed
        # fixture, not reusing the original manifest SHA.
        create_offline_backup(
            {"data":self.old.data,"code":self.old.code},
            self.backup,stopped_confirmed=True,
        )
        self.pin=hashlib.sha256(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        self.original_data=(
            hashlib.sha256((self.old.data/"scheduler.db").read_bytes()).digest(),
            _logical_sql_digest(self.old.data/"analytics.db"),
            hashlib.sha256((self.old.code/".postmaster-runtime-control.json").read_bytes()).digest()
            if (self.old.code/".postmaster-runtime-control.json").exists()
            else hashlib.sha256(b"absent-original-v9-release-setting").digest(),
            hashlib.sha256((self.backup/"postmaster-v9-backup-manifest.json").read_bytes()).digest(),
        )
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.call()
        stage,_=self.paths()
        self.assertTrue((stage/"data"/"old-plugin-opaque.db").is_file())
        self.assertFalse((stage/"v10-mail-adapter").exists())
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.call(job="ninth-with-unknown-plugin",native_ninth_staging_only=True)
        self.assertFalse((self.workspace/"ninth-with-unknown-plugin"/"candidate-v10"/"v10-mail-adapter").exists())
        self.assert_original_untouched()

    def test_tampered_original_stage_prevents_reopen_even_with_final_hmac_receipt(self):
        self.call()
        stage,_=self.paths()
        with sqlite3.connect(stage/"data"/"scheduler.db") as con:
            con.execute(
                "UPDATE jobs SET status='completed' "
                "WHERE action_type='scheduled_email_send'"
            )
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen()
        self.assert_original_untouched()

    def test_tampered_original_rollback_code_refuses_complete_approval(self):
        self.call()
        code=self.workspace/self.job/"rollback-v9"/"code"
        (code/"foreign-producer-file").write_bytes(b"attacker")
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen()
        self.assert_original_untouched()

    def test_forged_hmac_final_receipt_or_changed_runtime_generation_rejected(self):
        self.call()
        stage,_=self.paths()
        marker=stage/"v10-offline-complete-admission"/"complete.v1.json"
        original=json.loads(marker.read_text())
        original["scheduled_legacy_jobs_held_in_real_core_wal"]=900
        marker.write_text(json.dumps(original))
        marker.chmod(0o600)
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen()
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen(gen="f"*64)
        self.assert_original_untouched()

    def test_private_config_world_readable_or_different_host_key_denied(self):
        self.call()
        self.candidate_env.chmod(0o644)
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen()
        self.candidate_env.chmod(0o600)
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen(key=os.urandom(32))
        self.assert_original_untouched()

    def test_missing_or_changed_native_core_mail_holds_refuses_reopen(self):
        self.call()
        _,root=self.paths()
        with sqlite3.connect(root/"v10-smtp-handoff-journal.sqlite3") as db:
            db.execute("UPDATE smtp_handoffs SET state='accepted'")
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen()
        self.assert_original_untouched()

    def test_true_fresh_install_from_one_entrypoint_cannot_inherit_phantom_v9(self):
        # Same real controller + host HMAC, but NO original source, no
        # rollback clone, no source key, no no-send or Core SMTP queue.
        fresh=complete_original_v10_offline_install(
            self.workspace,"fresh",mode="fresh",
            candidate_environment=self.candidate_env,
            runtime_uid=os.geteuid(),admission_host_key=self.key,
        )
        self.assertEqual(fresh["install_mode"],"fresh")
        self.assertFalse(fresh["original_full_v9_data_code_restore_verified"])
        self.assertFalse(fresh["original_9_service_and_unknown_secrets_verified"])
        self.assertTrue(fresh["fresh_has_zero_phantom_v9_mail"])
        self.assertEqual(fresh["original_pending_mail_in_core_full_wal_held"],0)
        self.assertFalse((self.workspace/"fresh"/"rollback-v9").exists())
        self.assertFalse((self.workspace/"fresh"/"candidate-v10"/"v10-mail-adapter").exists())
        self.assertEqual(fresh,verify_original_v10_complete_offline_install(
            self.workspace,"fresh",mode="fresh",
            candidate_environment=self.candidate_env,
            runtime_uid=os.geteuid(),admission_host_key=self.key,
        ))
        # Real complete first-install workflow MUST use the same pinned
        # private fresh marker as the standalone 40-case isolated OCI.
        # Even with an otherwise valid HMAC completion receipt, a
        # hardlinked marker is not a trusted one-use stage intent.
        stage=self.workspace/"fresh"/"candidate-v10"
        marker=stage/"data"/".postmaster-v10-state.json"
        value=json.loads(marker.read_text())
        self.assertEqual(value["install_mode"],"fresh")
        self.assertIsNone(value["backup_manifest_sha256"])
        self.assertFalse(value["authorized_for_live_cutover"])
        self.assertEqual(marker.stat().st_mode & 0o777,0o600)
        self.assertEqual(marker.stat().st_nlink,1)
        # Place the alias outside the job, so denial is specifically
        # caused by the marker inode link count, not the job entry allowlist.
        os.link(marker,self.workspace/"outside-job-hardlink-marker")
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            verify_original_v10_complete_offline_install(
                self.workspace,"fresh",mode="fresh",
                candidate_environment=self.candidate_env,
                runtime_uid=os.geteuid(),admission_host_key=self.key,
            )
        self.assert_original_untouched()

    def test_real_two_linux_writers_race_for_one_complete_upgrade_no_duplicate_wal(self):
        script=r"""
import sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
from v10_original_complete_offline_install_workflow import (
    complete_original_v10_offline_install,
    V10OriginalCompleteOfflineInstallDenied,
)
try:
    complete_original_v10_offline_install(
        Path(sys.argv[1]),"two-process-race",mode="upgrade",
        original_backup=Path(sys.argv[2]),
        pinned_manifest_sha256=sys.argv[3],
        old_environment=Path(sys.argv[4]),
        candidate_environment=Path(sys.argv[5]),
        runtime_uid=65532,
        admission_host_key=bytes.fromhex(sys.argv[6]),
        no_send_host_key=bytes.fromhex(sys.argv[7]),
        adoption_host_key=bytes.fromhex(sys.argv[8]),
        runtime_generation_sha256=sys.argv[9],
        reliability_relative="analytics.db",
    )
    print("CLAIMED",flush=True)
except V10OriginalCompleteOfflineInstallDenied:
    print("DENIED",flush=True)
"""
        params=[sys.executable,"-c",script,str(self.workspace),
                str(self.backup),self.pin,str(self.old_env),
                str(self.candidate_env),self.key.hex(),
                self.no_send_key.hex(),self.adoption_key.hex(),self.generation]
        a=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        b=subprocess.Popen(params,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: a.poll() is None and a.kill())
        self.addCleanup(lambda: b.poll() is None and b.kill())
        result=[p.communicate(timeout=55)[0].decode().strip() for p in (a,b)]
        self.assertEqual(sorted(result),["CLAIMED","DENIED"])
        self.assertEqual((a.returncode,b.returncode),(0,0))
        got=self.reopen(job="two-process-race")
        self.assertEqual(got["original_pending_mail_in_core_full_wal_held"],1)
        self.assert_original_untouched()

    def test_real_sigkill_after_native_core_wal_adoption_never_promotes_partial_workflow(self):
        script=r"""
import os,signal,sys
from pathlib import Path
sys.path.insert(0,"/opt/postmaster/scripts")
import v10_original_complete_offline_install_workflow as workflow
actual=workflow.adopt_original_v9_mail_holds_into_core_wal
def kill_after(*args,**kwargs):
    result=actual(*args,**kwargs)
    os.kill(os.getpid(),signal.SIGKILL)
workflow.adopt_original_v9_mail_holds_into_core_wal=kill_after
workflow.complete_original_v10_offline_install(
    Path(sys.argv[1]),"kernel-crash",mode="upgrade",
    original_backup=Path(sys.argv[2]),
    pinned_manifest_sha256=sys.argv[3],
    old_environment=Path(sys.argv[4]),
    candidate_environment=Path(sys.argv[5]),
    runtime_uid=65532,
    admission_host_key=bytes.fromhex(sys.argv[6]),
    no_send_host_key=bytes.fromhex(sys.argv[7]),
    adoption_host_key=bytes.fromhex(sys.argv[8]),
    runtime_generation_sha256=sys.argv[9],
    reliability_relative="analytics.db",
)
"""
        proc=subprocess.Popen(
            [sys.executable,"-c",script,str(self.workspace),
             str(self.backup),self.pin,str(self.old_env),
             str(self.candidate_env),self.key.hex(),
             self.no_send_key.hex(),self.adoption_key.hex(),self.generation],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        )
        self.assertEqual(proc.wait(timeout=55),-signal.SIGKILL)
        stage=self.workspace/"kernel-crash"/"candidate-v10"
        self.assertTrue((stage/"v10-mail-core-wal-adoption"/"complete.v1.json").is_file())
        self.assertFalse((stage/"v10-offline-complete-admission"/"complete.v1.json").exists())
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.reopen(job="kernel-crash")
        with self.assertRaises(V10OriginalCompleteOfflineInstallDenied):
            self.call(job="kernel-crash")
        self.assert_original_untouched()


if __name__=="__main__":
    unittest.main()

"""Real original v9 V3 two-volume backup inventory sentinel: reject any
unrecognized plugin SQLite or private key before a new v10 image starts.

Builds genuine original nine-service fixture and always reconstructs a
NEW independently pinned full v3 original archive after adding a
historical plugin DB/key or opaque file. All tests are disposable.
"""
from __future__ import annotations

from contextlib import redirect_stdout,closing
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import test_v10_manifest_pinned_nine_service_preflight as prior_nine
from v10_external_config_audit import read_private_env_values
from v10_install_preflight import main,preflight_upgrade
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade
from v10_original_db_secret_inventory_gate import (
    V10OriginalInventoryDenied,audit_strict_original_db_secret_inventory_v10,
)


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "full real original POSIX V3 snapshot ownership requires nonroot")
class CompleteOriginalDBAndKeySentinelTests(unittest.TestCase):
    def setUp(self):
        old=prior_nine.FullyPinnedOriginalNineServiceMailPreflightTests(
            "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.root=old.root
        self.data=old.data
        self.code=old.code
        self.original_env=old.original_env
        self.candidate_env=old.candidate_env
        self.backup=old.backup
        self.stage=old.stage
        self.pin=old.pin

    def audit(self,**kwargs):
        return audit_strict_original_db_secret_inventory_v10(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin,
            old_environment=read_private_env_values(self.original_env),
            candidate_environment=read_private_env_values(self.candidate_env),
            **kwargs,
        )

    def upgrade(self,**kwargs):
        return preflight_upgrade(
            staged=self.stage,original_backup=self.backup,
            pinned_manifest_sha256=self.pin,
            old_environment=self.original_env,
            candidate_environment=self.candidate_env,
            runtime_uid=os.getuid(),
            **kwargs,
        )

    def repin(self):
        # The old source has been modified in a TEMP FIXTURE. Build a
        # FRESH original manifest/backup, do not retrofit an existing SHA.
        tag=self.id().split(".")[-1]
        self.backup=self.root/(tag+"-original-pinned-backup")
        self.stage=self.root/(tag+"-staged-v10-copy")
        create_offline_backup(
            {"data":self.data,"code":self.code},
            self.backup,stopped_confirmed=True,
        )
        manifest=self.backup/"postmaster-v9-backup-manifest.json"
        self.pin=hashlib.sha256(manifest.read_bytes()).hexdigest()
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pin,
            protected=(self.data,self.code),
        )

    def write_state(self,relative,*,scope="data",db=False,raw=None):
        root=self.data if scope=="data" else self.code
        path=root/relative
        path.parent.mkdir(parents=True,exist_ok=True)
        if db:
            with closing(sqlite3.connect(path)) as con:
                con.execute(
                    "CREATE TABLE private_original_v9_plugin_state"
                    "(id INTEGER PRIMARY KEY, payload BLOB)"
                )
                con.execute(
                    "INSERT INTO private_original_v9_plugin_state "
                    "VALUES (1,?)",(sqlite3.Binary(b"original-v9-private-mcp"),),
                )
                con.commit()
        else:
            path.write_bytes(raw if raw is not None else b"original-v9-private-secret-opaque")
        path.chmod(0o600)
        self.repin()
        return path

    def structured_audit(self,**changes):
        from v10_original_structured_data_backup import audit_original_structured_data_backup
        return audit_original_structured_data_backup(**{
            "backup":self.backup,"stage":self.stage,"expected_manifest_sha256":self.pin,
            "old_environment":read_private_env_values(self.original_env),
            "candidate_environment":read_private_env_values(self.candidate_env),**changes})

    def native_inventory_preview(self,**changes):
        from v10_original_db_secret_inventory_gate import preview_original_native_inventory_with_structured_data
        return preview_original_native_inventory_with_structured_data(**{
            "backup":self.backup,"stage":self.stage,"expected_manifest_sha256":self.pin,
            "old_environment":read_private_env_values(self.original_env),
            "candidate_environment":read_private_env_values(self.candidate_env),
            "explicit_development_opt_in":True,**changes})

    def test_native_structured_data_real_backup_stage_and_restore(self):
        from postmaster.structured_data_v980 import StructuredDataService
        from shutil import copy2
        path=self.data/"structured-data-v980.db"
        service=StructuredDataService(path)
        # Actual original service, not hand-written metadata or schema.
        service.create_table("user-a","project-a","inventory",[
            {"name":"name","type":"text"},{"name":"amount","type":"integer"}])
        service.insert("user-a","project-a","inventory",{"name":"private-fixture-row","amount":7})
        path.chmod(0o600)
        self.repin()
        result=self.structured_audit()
        self.assertEqual(result["state"],"verified_native_snapshot_and_stage")
        self.assertEqual(result["native_tables"],1)
        self.assertEqual(result["native_rows"],1)
        self.assertGreater(result["metadata_counts"]["sd_audit"],0)
        self.assertFalse(result["runtime_admission_verified"])
        self.assertNotIn("private-fixture-row",repr(result))
        self.assertNotIn("inventory",repr(result))
        self.assertEqual(self.structured_audit(),result)
        inventory=self.native_inventory_preview()
        self.assertTrue(inventory["strict_original_native_inventory_preview_verified"])
        self.assertEqual(inventory["original_sqlite_databases_classified"],9)
        self.assertEqual(inventory["original_secret_containers_classified"],3)
        self.assertFalse(inventory["strict_original_db_secret_inventory_source_pinned"])
        self.assertFalse(inventory["native_ninth_runtime_admission_verified"])
        self.assertFalse(inventory["live_cutover_authorized"])
        self.assertEqual(inventory["structured_data_backup_receipt"],result)
        restored=self.root/"structured-data-independent-restore.db"
        copy2(self.stage/"data"/"structured-data-v980.db",restored)
        original=StructuredDataService(restored)
        rows=original.query("user-a","project-a","inventory")
        self.assertIn("private-fixture-row",repr(rows))
        original.insert("user-a","project-a","inventory",{"name":"restore-only","amount":8})
        self.assertEqual(self.structured_audit(),result)
        # The current eight-store runtime MUST still refuse to activate
        # with this ninth native store until it is actually connected.
        with self.assertRaises(V10OriginalInventoryDenied):self.audit()
        # Real ninth source mount retains distinct kernel FDs and refuses
        # identical bytes installed at a different stage inode mid-lease.
        from v10_original_structured_data_backup import (
            mount_verified_original_structured_data,OriginalStructuredDataDenied,
        )
        params=dict(backup=self.backup,stage=self.stage,expected_manifest_sha256=self.pin,
            old_environment=read_private_env_values(self.original_env),
            candidate_environment=read_private_env_values(self.candidate_env))
        with mount_verified_original_structured_data(**params) as (mount,receipt):
            self.assertEqual(receipt,result)
            self.assertNotEqual(mount.backup_store.identity[:2],mount.stage_store.identity[:2])
            self.assertEqual(os.fstat(mount.stage_store.fd).st_ino,mount.stage_store.identity[1])
            mount.prove_unchanged()
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(mount.prove_physical_unchanged).result(timeout=10)
        with self.assertRaises(OSError):os.fstat(mount.stage_store.fd)
        staged=self.stage/"data"/path.name
        replacement=self.stage/"data"/"fixture-replacement.db"
        with self.assertRaises(OriginalStructuredDataDenied):
            with mount_verified_original_structured_data(**params) as (mount,receipt):
                copy2(staged,replacement)
                os.replace(replacement,staged)
                self.assertEqual(hashlib.sha256(staged.read_bytes()).hexdigest(),result["physical_sha256"])
                # The public context rechecks the still-held original FD
                # at exit, even if the body did not call prove_unchanged.
        with self.assertRaises(OSError):os.fstat(mount.stage_store.fd)

    def test_structured_data_absence_and_path_mismatch(self):
        from v10_original_structured_data_backup import OriginalStructuredDataDenied
        self.assertEqual(self.structured_audit()["state"],"implicit_default_absent")
        preview=self.native_inventory_preview()
        self.assertEqual(preview["original_sqlite_databases_classified"],8)
        self.assertFalse(preview["strict_original_db_secret_inventory_source_pinned"])
        with self.assertRaises(V10OriginalInventoryDenied):self.native_inventory_preview(explicit_development_opt_in=False)
        with self.assertRaises(OriginalStructuredDataDenied):
            self.structured_audit(old_environment={"POSTMASTER_STRUCTURED_DATA_DB":b"/data/missing.db"},
                candidate_environment={"POSTMASTER_STRUCTURED_DATA_DB":b"/data/missing.db"})
        with self.assertRaises(OriginalStructuredDataDenied):
            self.structured_audit(candidate_environment={"POSTMASTER_STRUCTURED_DATA_DB":b"/data/other.db"})

    def test_structured_data_name_is_not_schema_admission(self):
        from v10_original_structured_data_backup import OriginalStructuredDataDenied
        self.write_state("structured-data-v980.db",db=True)
        with self.assertRaises(OriginalStructuredDataDenied):self.structured_audit()
        with self.assertRaises(V10OriginalInventoryDenied):self.audit()
        with self.assertRaises(V10OriginalInventoryDenied):self.native_inventory_preview()

    def test_verified_ninth_db_does_not_whitelist_other_sqlite_or_secret(self):
        from postmaster.structured_data_v980 import StructuredDataService
        path=self.data/"structured-data-v980.db"
        service=StructuredDataService(path)
        service.create_table("user-a","project-a","inventory",[{"name":"amount","type":"integer"}])
        service.insert("user-a","project-a","inventory",{"amount":7})
        path.chmod(0o600)
        # Rebuild a fresh original archive including a disguised plugin DB.
        self.write_state("plugins/third-party.cache",db=True)
        self.assertEqual(self.structured_audit()["native_rows"],1)
        with self.assertRaises(V10OriginalInventoryDenied):self.native_inventory_preview()
        (self.data/"plugins/third-party.cache").unlink()
        # repin() deliberately uses unique fixture roots; remove only the
        # disposable previous fixture archive by choosing a new test suffix.
        from shutil import rmtree
        rmtree(self.backup);rmtree(self.stage)
        self.write_state("plugins/third-party.key",raw=b"fixture-private-key")
        with self.assertRaises(V10OriginalInventoryDenied):self.native_inventory_preview()

    def test_exact_eight_known_databases_three_original_keys_full_archive_pinned(self):
        before=(self.backup/"postmaster-v9-backup-manifest.json").read_bytes()
        result=self.audit()
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertTrue(result["strict_five_store_source_pinned"])
        self.assertTrue(result["strict_eight_store_source_pinned"])
        self.assertTrue(result["strict_nine_service_source_pinned"])
        self.assertTrue(result["strict_original_db_secret_inventory_source_pinned"])
        self.assertEqual(result["original_sqlite_databases_classified"],8)
        self.assertEqual(result["original_secret_containers_classified"],3)
        self.assertGreater(result["original_persistent_files_inventory_checked"],10)
        self.assertEqual(result["unclassified_original_sqlite_databases"],0)
        self.assertEqual(result["unclassified_original_secret_containers"],0)
        self.assertEqual(len(result["original_inventory_sha256"]),64)
        self.assertTrue(result["requires_any_other_plugin_or_opaque_state_adapter"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(self.audit(),result)
        self.assertEqual(
            (self.backup/"postmaster-v9-backup-manifest.json").read_bytes(),before
        )
        self.assertNotIn("unsubscribed.person@example.test",repr(result))

    def test_combined_new_cli_implies_all_four_five_eight_nine_checks(self):
        result=self.upgrade(strict_original_db_secret_inventory=True)
        for key in ("strict_four_store_source_pinned",
                    "strict_five_store_source_pinned",
                    "strict_eight_store_source_pinned",
                    "strict_nine_service_source_pinned",
                    "strict_original_db_secret_inventory_source_pinned"):
            self.assertTrue(result[key],key)
        for key in ("requires_strict_four_store_or_versioned_legacy_adapter",
                    "requires_strict_five_store_or_versioned_legacy_adapter",
                    "requires_strict_eight_store_or_versioned_legacy_adapter",
                    "requires_strict_nine_service_or_versioned_legacy_adapter",
                    "requires_strict_original_db_secret_inventory_or_plugin_adapter"):
            self.assertFalse(result[key],key)
        self.assertEqual(result["original_sqlite_databases_classified"],8)
        self.assertEqual(result["original_secret_containers_classified"],3)
        self.assertEqual(result["strict_nine_service_active_suppressions"],1)
        self.assertEqual(result["strict_eight_store_mailbox_messages"],1)
        self.assertEqual(result["strict_five_store_knowledge_items_verified"],3)
        self.assertFalse(result["live_cutover_authorized"])

    def test_previous_nine_service_unclassified_stores_never_claim_all_known(self):
        result=self.upgrade(strict_nine_service=True)
        self.assertTrue(result["strict_nine_service_source_pinned"])
        self.assertFalse(result["strict_original_db_secret_inventory_source_pinned"])
        self.assertTrue(result["requires_strict_original_db_secret_inventory_or_plugin_adapter"])
        self.assertEqual(result["original_sqlite_databases_classified"],0)
        self.assertEqual(result["original_secret_containers_classified"],0)
        self.assertFalse(result["live_cutover_authorized"])

    def test_cli_prints_only_redacted_counts_never_secret_paths(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--upgrade","--strict-original-db-secret-inventory",
                "--staged",str(self.stage),
                "--original-backup",str(self.backup),
                "--backup-manifest-sha256",self.pin,
                "--old-private-env",str(self.original_env),
                "--candidate-env",str(self.candidate_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,0,out.getvalue())
        payload=json.loads(out.getvalue())
        self.assertEqual(payload["original_sqlite_databases_classified"],8)
        self.assertEqual(payload["original_secret_containers_classified"],3)
        self.assertFalse(payload["live_cutover_authorized"])
        for secret in (
            "unsubscribed.person@example.test","private-fixture-smtp",
            "Original project memory","original-v9-private-secret",
            str(self.root),"user-a","receiver@example.test",
        ):
            self.assertNotIn(secret,out.getvalue())

    def test_unknown_original_plugin_database_under_data_requires_adapter(self):
        self.write_state("crm/customer-history.db",db=True)
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()
        # The base full archive DID preserve the original bytes. This
        # gate forbids assuming a plugin can use them automatically.
        self.assertTrue((self.stage/"data"/"crm/customer-history.db").is_file())

    def test_unknown_top_level_original_user_database_is_never_ignored(self):
        self.write_state("other-original.db",db=True)
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_unknown_original_code_volume_plugin_database_denied(self):
        self.write_state("plugins/old-crm/account-index.sqlite",scope="code",db=True)
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()
        self.assertTrue(
            (self.stage/"data"/".postmaster-v10-migration"/"legacy-code"
             /"plugins"/"old-crm"/"account-index.sqlite").is_file()
        )

    def test_unknown_original_sqlite3_extension_denied(self):
        self.write_state("plugins/plugin-metadata.sqlite3",db=True)
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_actual_sqlite_in_custom_extension_detected_by_magic(self):
        self.write_state("plugins/private-data.cache",db=True)
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_unknown_original_private_key_must_not_be_rotated_or_admitted(self):
        path=self.write_state("plugins/third-party/service.key")
        self.assertEqual(
            path.read_bytes(),(self.stage/"data"/"plugins/third-party/service.key").read_bytes()
        )
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_private_PEM_in_original_code_volume_denied(self):
        self.write_state(
            "plugins/crm/private-key.pem",scope="code",
            raw=b"-----BEGIN PRIVATE KEY-----\nORIGINAL-FIXTURE\n",
        )
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_p12_private_material_in_original_data_denied(self):
        self.write_state("plugins/crm/original.p12")
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_original_pfx_in_code_volume_denied(self):
        self.write_state("plugins/ssl/legacy.pfx",scope="code")
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_original_hidden_dot_env_configuration_denied(self):
        self.write_state(".env",scope="code",raw=b"PRIVATE_MAIL_PASSWORD=original-not-real\n")
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_original_dot_env_local_file_denied(self):
        self.write_state("plugins/sender/.env.local",scope="code")
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_original_untracked_credentials_extension_denied(self):
        self.write_state("plugins/secret-store/private.credentials")
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_original_untracked_secret_extension_denied(self):
        self.write_state("plugins/sender/replay.secret")
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_unrelated_original_opaque_json_still_copied_but_plugin_review_remains_required(self):
        payload=b'{"custom_project":"original-v9-test","enabled":true}'
        self.write_state("plugins/crm/original-project.json",raw=payload)
        result=self.audit()
        self.assertTrue(result["strict_original_db_secret_inventory_source_pinned"])
        self.assertTrue(result["requires_any_other_plugin_or_opaque_state_adapter"])
        self.assertEqual(
            (self.stage/"data"/"plugins/crm/original-project.json").read_bytes(),payload
        )
        self.assertFalse(result["live_cutover_authorized"])

    def test_manifest_digest_pin_mismatch_denied_without_candidate_self_pin(self):
        self.pin="0"*64
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_original_complete_code_root_required(self):
        (self.backup/"code"/".postmaster-runtime-control.json").unlink()
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit()

    def test_nonliteral_unbounded_record_budget_denied(self):
        for limit in (0,-1,False,"200",200001):
            with self.subTest(limit=limit):
                with self.assertRaises(V10OriginalInventoryDenied):
                    self.audit(max_records=limit)
        with self.assertRaises(V10OriginalInventoryDenied):
            self.audit(max_records=3)

    def test_fresh_setup_refuses_upgrade_only_original_db_secret_inventory(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--fresh","--strict-original-db-secret-inventory",
                "--staged",str(self.stage),
                "--candidate-env",str(self.candidate_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,2)
        self.assertFalse(json.loads(out.getvalue())["live_cutover_authorized"])

    def test_unknown_secret_failure_message_does_not_disclose_path_or_value(self):
        sentinel=b"DO-NOT-LOG-MY-REAL-PLUGIN-KEY-MATERIAL"
        self.write_state("plugins/secret-person-identifiable.key",raw=sentinel)
        try:
            self.audit()
        except V10OriginalInventoryDenied as exc:
            self.assertNotIn("secret-person-identifiable",str(exc))
            self.assertNotIn(sentinel.decode(),str(exc))
            self.assertNotIn(str(self.root),str(exc))
        else:
            self.fail("unclassified plugin key was accepted")


if __name__=="__main__":
    unittest.main()

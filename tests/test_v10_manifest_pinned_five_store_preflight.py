"""Complete externally pinned V3 backup -> FIVE original Postmaster stores.

Real original v9 KnowledgeStore, KnowledgeScopeStore, FTS5, revision history,
raw embedding BLOBs, plus all previous mail account Fernet, encrypted IMAP/
SMTP, scheduler, analytics and FileStore migration fixtures. Entirely offline.
"""
from __future__ import annotations

from contextlib import closing,redirect_stdout
from io import StringIO
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import test_v10_manifest_pinned_four_store_preflight as prior_backup_fixture
from postmaster.knowledge_store import KnowledgeStore
from postmaster.knowledge_scopes import KnowledgeScopeStore
from v10_migration_safety import create_offline_backup
from v10_state_transition import stage_verified_upgrade
from v10_external_config_audit import read_private_env_values
from v10_strict_five_store_preflight import (
    V10StrictFiveStoreDenied,audit_strict_five_store_v10_backup,
)
from v10_install_preflight import main,preflight_upgrade
from test_v10_core_candidate_copy_parity import _edit_frozen


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "actual original v3 backup POSIX ownership needs nonroot runner")
class OriginalV3ManifestFiveStoreUpgradeTests(unittest.TestCase):
    def setUp(self):
        prev=prior_backup_fixture.ExternallyPinnedManifestParityTests(
            "test_pinned_v3_four_store_recovers_every_original_mail_identity"
        )
        prev.setUp()
        self.prev=prev
        self.addCleanup(prev.doCleanups)
        self.root=prev.root
        self.knowledge_path=prev.data/"knowledge.db"
        self.store=KnowledgeStore(db_path=str(self.knowledge_path),chunk_chars=300)
        self.scope=KnowledgeScopeStore(db_path=str(self.knowledge_path))
        self.memory=self.store.create_item(
            kind="memory",owner_id="user-a",project_id="project-a",
            title="Original project memory",
            content=(
                "The old version remembers the complete integration graph. "
                "Every history entry must survive independently of the visible KPI."
            )*6,
            tags=["original","history"],priority=0.9,
            always_include=True,actor="original-v9",
        )
        self.skill=self.store.create_item(
            kind="skill",owner_id="user-a",project_id=None,
            title="Original persistent skill",
            content="Original v9 review workflow and safe mail operation.",
            tags=["skill","workflow"],actor="original-v9",
        )
        self.disabled=self.store.create_item(
            kind="memory",owner_id="user-a",project_id="project-b",
            title="Disabled but still legally preserved",
            content="An old disabled personal note is still user-owned state.",
            enabled=False,actor="original-v9",
        )
        for item in (self.memory,self.skill,self.disabled):
            self.scope.sync_primary(
                item["id"],owner_id=item["owner_id"],project_id=item["project_id"],
            )
        self.store.update_item(
            self.memory["id"],
            content=self.memory["content"]+" Updated source history preserved.",
            actor="original-v9",
        )
        self.scope.set_scopes(
            self.memory["id"],
            [
                {"owner_id":"user-a","project_id":"project-a"},
                {"owner_id":"user-a","project_id":"project-b"},
            ],
            primary_owner_id="user-a",primary_project_id="project-a",
        )
        chunk=self.store.chunks_for_embedding(
            item_id=self.memory["id"],
        )[0]["chunk_id"]
        self.vector_chunk=chunk
        self.vector=struct.pack("<fff",0.125,0.75,-1.0)
        self.store.save_embedding(chunk,self.vector,3,"original-v9-vector")
        self.old=dict(prev.old)
        self.new=dict(prev.candidate)
        self.old["CONTEXT_DB_PATH"]="/data/knowledge.db"
        self.new["CONTEXT_DB_PATH"]="/data/knowledge.db"
        prev._write_env(prev.old_env,self.old)
        prev._write_env(prev.new_env,self.new)
        # Reconstruct a completely NEW and separately pinned full v3
        # snapshot after the real knowledge is populated. Never mutate
        # the previous backup manifest to include new files.
        self.backup=prev.root/"v3-original-with-knowledge"
        self.stage=prev.root/"stage-five-real-databases"
        create_offline_backup(
            {"data":prev.data,"code":prev.code},
            self.backup,stopped_confirmed=True,
        )
        self.manifest=self.backup/"postmaster-v9-backup-manifest.json"
        self.pin=hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        stage_verified_upgrade(
            self.backup,self.stage,expected_manifest_sha256=self.pin,
            protected=(prev.data,prev.code),
        )
        self.old_env=prev.old_env
        self.new_env=prev.new_env

    def full(self,**kwargs):
        return audit_strict_five_store_v10_backup(
            backup=self.backup,stage=self.stage,
            expected_manifest_sha256=self.pin,
            old_environment=read_private_env_values(self.old_env),
            candidate_environment=read_private_env_values(self.new_env),
            **kwargs,
        )

    def unified(self,**kwargs):
        return preflight_upgrade(
            staged=self.stage,original_backup=self.backup,
            pinned_manifest_sha256=self.pin,
            old_environment=self.old_env,
            candidate_environment=self.new_env,
            runtime_uid=os.getuid(),
            **kwargs,
        )

    def test_exact_five_original_sources_crypto_accounts_skills_and_vectors(self):
        before=self.manifest.read_bytes()
        result=self.full()
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertTrue(result["strict_five_store_source_pinned"])
        self.assertEqual(result["knowledge_original_items"],3)
        self.assertGreaterEqual(result["knowledge_original_scoped_links"],4)
        self.assertEqual(result["knowledge_original_embedded_chunks"],1)
        self.assertGreaterEqual(result["knowledge_original_tables_compared"],10)
        self.assertGreater(result["knowledge_original_rows_compared"],15)
        self.assertEqual(result["original_mail_accounts"],2)
        self.assertEqual(result["verified_original_encrypted_mail_tokens"],4)
        self.assertEqual(result["pending_mail_sender_bindings"],1)
        self.assertEqual(result["original_unique_file_blobs_verified"],2)
        self.assertTrue(result["original_tracking_binary_hmac_key_preserved"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(result,self.full())
        self.assertEqual(self.manifest.read_bytes(),before)
        self.assertNotIn("Original project memory",repr(result))

    def test_unified_preflight_five_requires_original_four_and_all_knowledge(self):
        result=self.unified(strict_five_store=True)
        self.assertTrue(result["ok"])
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertTrue(result["strict_five_store_source_pinned"])
        self.assertEqual(result["strict_five_store_knowledge_items_verified"],3)
        self.assertEqual(result["strict_five_store_embedded_chunks_verified"],1)
        self.assertFalse(result["requires_strict_four_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["requires_strict_five_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_only_four_selected_stores_does_not_claim_knowledge(self):
        result=self.unified(strict_four_store=True)
        self.assertTrue(result["strict_four_store_source_pinned"])
        self.assertFalse(result["strict_five_store_source_pinned"])
        self.assertTrue(result["requires_strict_five_store_or_versioned_legacy_adapter"])
        self.assertEqual(result["strict_five_store_knowledge_items_verified"],0)
        self.assertFalse(result["live_cutover_authorized"])

    def test_cli_five_is_still_development_only_and_does_not_log_secrets(self):
        output=StringIO()
        with redirect_stdout(output):
            code=main([
                "--upgrade","--strict-five-store",
                "--staged",str(self.stage),
                "--original-backup",str(self.backup),
                "--backup-manifest-sha256",self.pin,
                "--old-private-env",str(self.old_env),
                "--candidate-env",str(self.new_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(code,0,output.getvalue())
        report=json.loads(output.getvalue())
        self.assertEqual(report["strict_five_store_knowledge_items_verified"],3)
        self.assertFalse(report["live_cutover_authorized"])
        for secret in (
            "dummy-private-never-log","private-fixture-imap-STRONG-never-expose",
            "Original project memory","Original persistent skill",
            "Original v9 review workflow","user-a",
            "person@example.test",str(self.root),
        ):
            self.assertNotIn(secret,output.getvalue())

    def test_target_can_have_new_v10_metadata_without_erasing_old_items(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute("ALTER TABLE knowledge_items ADD COLUMN v10_optional_note TEXT")
            db.execute("CREATE TABLE v10_extra_knowledge(id TEXT PRIMARY KEY)")
        self.assertTrue(self.full()["strict_five_store_source_pinned"])

    def test_missing_original_knowledge_db_denies_without_placeholder_creation(self):
        (self.stage/"data"/"knowledge.db").unlink()
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_source_pinned_backup_manifest_does_not_accept_target_self_pinning(self):
        self.pin="0"*64
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_original_memory_or_disabled_skill_row_removed_denies(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute("DELETE FROM knowledge_items WHERE id=?",(self.disabled["id"],))
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_silent_secondary_project_scope_drop_denied_even_if_primary_valid(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute(
                "DELETE FROM knowledge_item_scopes "
                "WHERE item_id=? AND project_id='project-b'",
                (self.memory["id"],),
            )
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_original_revision_history_deleted_while_current_text_kept_denied(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute(
                "DELETE FROM knowledge_revisions WHERE item_id=? AND revision=1",
                (self.memory["id"],),
            )
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_embedding_model_same_but_vector_bytes_replaced_denied(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute(
                "UPDATE knowledge_chunks SET embedding=? WHERE id=?",
                (sqlite3.Binary(struct.pack("<fff",1.25,2.0,3.0)),
                 self.vector_chunk),
            )
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_ftsvector_index_corruption_cannot_be_hidden_by_kpi_counts(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute(
                "DELETE FROM knowledge_fts WHERE item_id=?",
                (self.skill["id"],),
            )
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_original_custom_context_path_without_backed_data_is_denied(self):
        prev=dict(self.old)
        next_env=dict(self.new)
        prev["CONTEXT_DB_PATH"]="/data/unknown/not-a-migrated-knowledge.db"
        next_env["CONTEXT_DB_PATH"]=prev["CONTEXT_DB_PATH"]
        self.prev._write_env(self.old_env,prev)
        self.prev._write_env(self.new_env,next_env)
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_legacy_code_volume_context_path_needs_adapter(self):
        prev=dict(self.old)
        next_env=dict(self.new)
        prev["CONTEXT_DB_PATH"]="/opt/postmaster/private/knowledge.db"
        next_env["CONTEXT_DB_PATH"]=(
            "/data/.postmaster-v10-migration/legacy-code/private/knowledge.db"
        )
        self.prev._write_env(self.old_env,prev)
        self.prev._write_env(self.new_env,next_env)
        with self.assertRaisesRegex(V10StrictFiveStoreDenied,"adapter"):
            self.full()

    def test_missing_old_scope_extension_requires_explicit_adapter(self):
        with _edit_frozen(self.stage/"data"/"knowledge.db") as db:
            db.execute("DROP TABLE knowledge_item_scopes")
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_incomplete_knowledge_wal_is_not_a_valid_restored_snapshot(self):
        sidecar=self.stage/"data"/"knowledge.db-wal"
        sidecar.write_bytes(b"unfinished-transaction")
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_original_multi_store_parity_still_fences_wrong_mail_key(self):
        # Fifth check must not accidentally omit the original four-store
        # encryption keys or permit a restarted SMTP sender.
        (self.stage/"data"/"mail_accounts.key").write_bytes(b"altered-fernet")
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full()

    def test_fresh_install_refuses_legacy_five_store_requested_from_cli(self):
        output=StringIO()
        with redirect_stdout(output):
            rc=main([
                "--fresh","--strict-five-store",
                "--staged",str(self.stage),
                "--candidate-env",str(self.new_env),
                "--runtime-uid",str(os.getuid()),
            ])
        self.assertEqual(rc,2)
        self.assertFalse(json.loads(output.getvalue())["live_cutover_authorized"])

    def test_strict_stage_resource_budget_refuses_partial_success(self):
        with self.assertRaises(V10StrictFiveStoreDenied):
            self.full(max_rows=3)

    def test_original_four_store_only_upgrade_but_no_knowledge_proof_never_authorized(self):
        result=self.unified(strict_four_store=False,strict_five_store=False)
        self.assertTrue(result["ok"])
        self.assertFalse(result["strict_four_store_source_pinned"])
        self.assertFalse(result["strict_five_store_source_pinned"])
        self.assertTrue(result["requires_strict_five_store_or_versioned_legacy_adapter"])
        self.assertFalse(result["live_cutover_authorized"])


if __name__=="__main__":
    unittest.main()

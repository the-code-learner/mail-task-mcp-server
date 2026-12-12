from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import io
import os
import multiprocessing
import re
import sqlite3
import tempfile
import threading
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from postmaster.file_store import FileStore, FileStoreError
from postmaster.system_settings_v10 import (
    CORE_SETTINGS, SettingSpec, SettingsConflict, SettingsError, SystemSettingsV10,
)
from postmaster.system_environment_inventory_v10 import (
    environment_names_from_python, discover_runtime_environment_names,
)
from postmaster.webgui_system_settings_v10 import CoreSystemSettingsWSGI


def _separate_worker_quota(db_path, blob_root, barrier, result_queue, index):
    try:
        # Own SQLite connections and FileStore instance in each OS process.
        store = FileStore(db_path=db_path, root=blob_root, max_bytes=900, max_total_bytes=1000)
        barrier.wait(timeout=10)
        store.save_bytes(
            owner_id="multiprocess", filename=f"worker-{index}.bin",
            data=bytes([index + 1]) * 700,
        )
        result_queue.put("saved")
    except FileStoreError:
        result_queue.put("rejected")
    except Exception as exc:
        result_queue.put("unexpected:" + type(exc).__name__ + ":" + str(exc))


class SystemSettingsV10Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.settings_path = str(self.path / "settings.db")
        self.env = {
            "FILE_STORE_MAX_BYTES": str(8 * 1024 * 1024),
            "FILE_STORE_MAX_TOTAL_BYTES": str(90 * 1024 * 1024),
            "MAIL_PASSWORD": "never-expose-me",
            "MCP_HOST": "0.0.0.0",
        }
        self.settings = SystemSettingsV10(self.settings_path, environment=self.env)

    def tearDown(self):
        self.temp.cleanup()

    def store(self, **kw):
        return FileStore(
            db_path=str(self.path / "files.db"),
            root=str(self.path / "files"),
            settings=self.settings,
            **kw,
        )

    def test_additional_source_variables_are_inventory_only_and_redacted(self):
        sample = '''
import os
from os import getenv as env
a = os.getenv("V10_UNKNOWN_SECRET", "")
b = os.environ.get("V10_UNKNOWN_SECRET")
c = os.environ["V10_SOURCE_ONLY"]
d = env("V10_FROM_ALIAS", "")
e = os.getenv("not_a_system_key", "")
'''
        self.assertEqual(
            environment_names_from_python(sample),
            frozenset({"V10_UNKNOWN_SECRET", "V10_SOURCE_ONLY", "V10_FROM_ALIAS"})
        )
        self.assertIn("FILE_STORE_DB_PATH", discover_runtime_environment_names(
            Path(__file__).resolve().parents[1] / "src" / "postmaster"))
        dynamic_spec = self.settings.resolve("V10_UNKNOWN_SECRET") if "V10_UNKNOWN_SECRET" in self.settings.specs else None
        if dynamic_spec is not None:
            self.assertFalse(dynamic_spec["editable"])
            self.assertIsNone(dynamic_spec["value"])
        # A new source variable is protected even when the host accidentally
        # adds a value in the process environment.
        specs = dict(CORE_SETTINGS)
        specs["UNCLASSIFIED_SECRET"] = SettingSpec(
            "UNCLASSIFIED_SECRET", "", mode="bootstrap", secret=True,
        )
        registry = SystemSettingsV10(
            self.settings_path, environment={"UNCLASSIFIED_SECRET": "top-secret"},
            specs=specs,
        )
        row = registry.resolve("UNCLASSIFIED_SECRET")
        self.assertEqual(row["source"], "environment")
        self.assertIsNone(row["value"])
        self.assertFalse(row["editable"])
        self.assertNotIn("top-secret", str(registry.catalog()))
        with self.assertRaises(SettingsError):
            registry.update({"UNCLASSIFIED_SECRET": "overridden"}, actor="admin", expected_revision=0)

    def test_all_legacy_compose_system_variables_classified(self):
        compose = (Path(__file__).resolve().parents[1] / "postmaster-mcp.yml").read_text()
        # Verify exactly the old v9 environment block; do not execute YAML or
        # import source from the currently installed v9 runtime.
        raw = compose.split("    environment:", 1)[1].split("    command:", 1)[0]
        names = set(re.findall(r"^      ([A-Z][A-Z0-9_]*):", raw, flags=re.MULTILINE))
        self.assertGreaterEqual(len(names), 65)
        self.assertEqual(names - set(CORE_SETTINGS), set())

    def test_precedence_persistence_audit_restore_and_cas(self):
        self.assertEqual(self.settings.get("FILE_STORE_MAX_BYTES"), str(8 * 1024 * 1024))
        self.assertEqual(self.settings.resolve("FILE_STORE_MAX_BYTES")["source"], "environment")
        self.assertEqual(self.settings.revision(), 0)
        revision = self.settings.update(
            {"FILE_STORE_MAX_BYTES": str(50 * 1024 * 1024)},
            expected_revision=0, actor="admin@example.org",
        )
        self.assertEqual(revision, 1)
        self.assertEqual(self.settings.resolve("FILE_STORE_MAX_BYTES")["source"], "webgui")
        other = SystemSettingsV10(self.settings_path, environment=self.env)
        self.assertEqual(other.get("FILE_STORE_MAX_BYTES"), str(50 * 1024 * 1024))
        self.assertEqual(other.revision(), 1)
        self.assertEqual(other.audit()[0]["action"], "set")
        with self.assertRaises(SettingsConflict):
            other.update({"FILE_STORE_MAX_BYTES": "1"}, actor="admin", expected_revision=0)
        self.assertEqual(self.settings.reset(
            ["FILE_STORE_MAX_BYTES"], actor="admin", expected_revision=1
        ), 2)
        self.assertEqual(self.settings.get("FILE_STORE_MAX_BYTES"), str(8 * 1024 * 1024))
        self.assertEqual(self.settings.resolve("FILE_STORE_MAX_BYTES")["source"], "environment")
        self.assertEqual(other.audit()[0]["action"], "reset")

    def test_invalid_unknown_bootstrap_secret_and_review(self):
        before = self.settings.revision()
        for bad in ("0", "-1", "abc", "inf", "1.5", str(2**46)):
            with self.subTest(bad=bad), self.assertRaises(SettingsError):
                self.settings.update(
                    {"FILE_STORE_MAX_BYTES": bad}, actor="admin", expected_revision=before
                )
        for forbidden in ("MCP_PORT", "MAIL_PASSWORD", "SUPER_ADMIN_BYPASS"):
            with self.subTest(forbidden=forbidden), self.assertRaises(SettingsError):
                self.settings.update({forbidden: "123"}, actor="admin", expected_revision=before)
        with self.assertRaises(SettingsError):
            self.settings.update(
                {"ALLOW_PREVIOUS_SENT_RECIPIENTS": "false"},
                actor="admin", expected_revision=before
            )
        self.assertEqual(self.settings.revision(), before)
        self.assertNotIn("never-expose-me", str(self.settings.catalog()))
        self.assertIsNone(self.settings.resolve("MAIL_PASSWORD")["value"])
        self.assertFalse(self.settings.resolve("MAIL_PASSWORD")["editable"])
        self.assertFalse(self.settings.resolve("MCP_HOST")["editable"])
        self.assertTrue(all(k in CORE_SETTINGS for k in (
            "FILE_STORE_MAX_BYTES", "FILE_STORE_MAX_TOTAL_BYTES",
            "FILE_STORE_MAX_FILES", "FILE_STORE_TEXT_MAX_CHARS",
        )))

    def test_restart_staging_is_safe_and_does_not_mutate_process(self):
        self.settings.update({
            "MAX_MESSAGE_BYTES": "7340032",
            "FILE_STORE_MAX_BYTES": "52428800",
        }, actor="admin", expected_revision=0)
        self.assertEqual(self.settings.restart_overrides(), {"MAX_MESSAGE_BYTES": "7340032"})
        original = {"MAX_MESSAGE_BYTES": "4096", "MCP_PORT": "8000", "UNRELATED_TOKEN": "secret"}
        child_env = self.settings.startup_environment(original)
        self.assertEqual(child_env["MAX_MESSAGE_BYTES"], "7340032")
        self.assertEqual(child_env["MCP_PORT"], "8000")
        self.assertEqual(child_env["UNRELATED_TOKEN"], "secret")
        self.assertEqual(original["MAX_MESSAGE_BYTES"], "4096")
        self.assertNotIn("FILE_STORE_MAX_BYTES", child_env)
        self.settings.register(SettingSpec("PLUGIN_CRM_DEBUG", "false", "bool", mode="restart"))
        self.settings.update({"PLUGIN_CRM_DEBUG": "true"}, actor="admin", expected_revision=1)
        self.assertEqual(self.settings.restart_overrides(), {"MAX_MESSAGE_BYTES": "7340032"})
        self.assertNotIn("PLUGIN_CRM_DEBUG", self.settings.startup_environment(original))

    def test_plugin_settings_must_be_registered(self):
        with self.assertRaises(SettingsError):
            self.settings.register(SettingSpec("MCP_PRIVILEGED", "false", "bool"))
        self.settings.register(SettingSpec("PLUGIN_CRM_BATCH_LIMIT", "100", "int", 1, 1000, "hot"))
        self.assertEqual(self.settings.get("PLUGIN_CRM_BATCH_LIMIT"), "100")
        self.settings.update(
            {"PLUGIN_CRM_BATCH_LIMIT": "400"}, actor="admin", expected_revision=0
        )
        self.assertEqual(self.settings.get("PLUGIN_CRM_BATCH_LIMIT"), "400")

    def test_large_archive_36_mib_and_integrity(self):
        store = self.store()
        self.settings.update({
            "FILE_STORE_MAX_BYTES": str(50 * 1024 * 1024),
            "FILE_STORE_MAX_TOTAL_BYTES": str(500 * 1024 * 1024),
        }, actor="admin", expected_revision=0)
        raw_data = os.urandom(36 * 1024 * 1024)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, mode="w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("build-asset.bin", raw_data)
        payload = stream.getvalue()
        self.assertGreater(len(payload), 36 * 1024 * 1024)
        sha256 = hashlib.sha256(payload).hexdigest()
        info = store.save_stream(
            owner_id="alice", filename="private-archive.zip",
            stream=io.BytesIO(payload),
        )
        self.assertEqual(info["sha256"], sha256)
        restored = store.resolve_blob(info["id"])[1].read_bytes()
        self.assertEqual(hashlib.sha256(restored).hexdigest(), sha256)
        with zipfile.ZipFile(io.BytesIO(restored)) as archive:
            self.assertEqual(archive.testzip(), None)
            self.assertEqual(archive.read("build-asset.bin"), raw_data)
        status = store.status()
        self.assertEqual(status["logical_bytes"], len(payload))
        self.assertEqual(status["reserved_bytes"], 0)
        self.assertEqual(status["max_bytes_per_file"], 50 * 1024 * 1024)
        self.assertEqual(status["available_bytes"], 500 * 1024 * 1024 - len(payload))
        self.assertEqual(status["effective_max_file_bytes"], 50 * 1024 * 1024)
        self.assertEqual(status["configuration_source"], "webgui")

    def test_utf8_large_text_count_streaming_and_broken_digest(self):
        store = self.store(max_bytes=3 * 1024 * 1024,
                           max_total_bytes=4 * 1024 * 1024,
                           text_max_chars=2_000_000)
        # Three-byte UTF-8 code point straddles the 1 MiB read boundary.
        original = b"a" * (store.IO_CHUNK_BYTES - 1) + "€".encode() + b"b" * 2048
        entry = store.save_stream(
            owner_id="o", filename="utf8-large.txt",
            stream=io.BytesIO(original),
        )
        row = store.read_text(entry["id"], max_chars=store.IO_CHUNK_BYTES + 2)
        self.assertTrue(row["truncated"])
        self.assertEqual(row["returned_chars"], store.IO_CHUNK_BYTES + 2)
        self.assertTrue(row["text"].endswith("€bb"))
        self.assertEqual(row["total_chars"], store.IO_CHUNK_BYTES + 2048)
        blob = store.resolve_blob(entry["id"])[1]
        blob.write_bytes(b"b" + original[1:])
        with self.assertRaisesRegex(FileStoreError, "integrity"):
            store.read_text(entry["id"], max_chars=100)

    def test_real_filesystem_available_bytes_in_effective_limit(self):
        from types import SimpleNamespace
        store = self.store(max_bytes=10_000_000, max_total_bytes=10_000_000)
        with patch("postmaster.file_store.shutil.disk_usage",
                   return_value=SimpleNamespace(free=512)):
            status = store.status()
        self.assertEqual(status["filesystem_free_bytes"], 512)
        self.assertEqual(status["effective_max_file_bytes"], 512)

    def test_config_source_uses_injected_deployment_not_global_os_environ(self):
        store = self.store()
        self.assertEqual(store.status()["configuration_source"], "environment")
        self.settings.update({"FILE_STORE_MAX_BYTES": "20000000"}, actor="admin", expected_revision=0)
        self.assertEqual(store.status()["configuration_source"], "webgui")

    def test_pending_blob_gc_is_recovered_without_data_loss(self):
        store = self.store(max_total_bytes=200, max_bytes=200)
        a = store.save_bytes(owner_id="alice", filename="first.bin", data=b"content")
        digest = a["sha256"]
        self.assertTrue(store.resolve_blob(a["id"])[1].exists())
        store.delete(a["id"])
        with sqlite3.connect(store.db_path) as db:
            db.execute(
                "INSERT INTO file_store_pending_gc(sha256,created_epoch) VALUES (?,?)",
                (digest, 0)
            )
        reopened = self.store(max_total_bytes=200, max_bytes=200)
        self.assertEqual(reopened.status()["files"], 0)
        with sqlite3.connect(reopened.db_path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM file_store_pending_gc").fetchone()[0], 0)
        entry = reopened.save_bytes(owner_id="alice", filename="second.bin", data=b"content")
        self.assertEqual(reopened.raw_bytes(entry["id"])[1], b"content")

    def test_chunked_stream_reservation_fails_at_quota_boundary_and_cleans_up(self):
        store = self.store(max_bytes=3 * 1024 * 1024,
                           max_total_bytes=1400 * 1024)
        blob = io.BytesIO(b"x" * (2 * 1024 * 1024))
        with self.assertRaisesRegex(FileStoreError, "total-size limit"):
            store.save_stream(owner_id="owner", filename="over-quota.zip", stream=blob)
        status = store.status()
        self.assertEqual(status["reserved_bytes"], 0)
        self.assertEqual(status["files"], 0)
        self.assertEqual(list(store.incoming_root.iterdir()), [])
        self.assertEqual(list((store.blob_root).glob("[0-9a-f][0-9a-f]/*")), [])

    def test_original_core_commit_guard_stays_held_until_file_metadata_is_durable(self):
        store = self.store(max_bytes=4096, max_total_bytes=8192)
        events = []
        @contextmanager
        def exact_core_authorization():
            events.append("authority-enter")
            self.assertEqual(store.status()["files"],0)
            try:
                yield
            finally:
                # A session revoker cannot acquire the original authority
                # lock until this guard exits. FileStore metadata MUST
                # already be committed and readable at that moment.
                self.assertEqual(store.status()["files"],1)
                self.assertEqual(store.status()["reserved_uploads"],0)
                events.append("authority-exit")
        saved = store.save_stream(
            owner_id="core-owner", project_id="tenant-a",
            filename="fenced.bin", stream=io.BytesIO(b"private-original"),
            before_commit=lambda: exact_core_authorization(),
        )
        self.assertEqual(saved["sha256"],
                         hashlib.sha256(b"private-original").hexdigest())
        self.assertEqual(events,["authority-enter","authority-exit"])

    def test_rejected_core_commit_authority_leaves_no_blob_or_file(self):
        store = self.store(max_bytes=4096, max_total_bytes=8192)
        @contextmanager
        def revoked_original_core_session():
            raise PermissionError("original verified Core session revoked")
            yield
        with self.assertRaises(PermissionError):
            store.save_stream(
                owner_id="core-owner",filename="denied.bin",
                stream=io.BytesIO(b"must-not-be-published"),
                before_commit=lambda: revoked_original_core_session(),
            )
        with self.assertRaisesRegex(FileStoreError,"authority"):
            store.save_stream(
                owner_id="core-owner",filename="invalid-fence.bin",
                stream=io.BytesIO(b"must-not-be-published"),
                before_commit=lambda: object(),
            )
        self.assertEqual(store.status()["files"],0)
        self.assertEqual(store.status()["reserved_uploads"],0)
        self.assertEqual(list(store.incoming_root.iterdir()),[])
        self.assertEqual(
            len(list(store.blob_root.glob("[0-9a-f][0-9a-f]/*"))),0,
        )

    def test_stream_reads_are_bounded_and_never_request_entire_payload(self):
        store = self.store(max_bytes=6 * 1024 * 1024,
                           max_total_bytes=6 * 1024 * 1024)
        class GuardedReader:
            def __init__(self):
                self.input = io.BytesIO(b"x" * (3 * 1024 * 1024 + 19))
                self.max_seen = 0
            def read(self, size=-1):
                if size < 0 or size > store.IO_CHUNK_BYTES:
                    raise AssertionError("unbounded input read")
                self.max_seen = max(self.max_seen, size)
                return self.input.read(size)
        guarded = GuardedReader()
        saved = store.save_stream(owner_id="o", filename="large.bin",
                                  stream=guarded)
        self.assertEqual(saved["size_bytes"], 3 * 1024 * 1024 + 19)
        self.assertEqual(guarded.max_seen, store.IO_CHUNK_BYTES)
        self.assertEqual(store.status()["reserved_bytes"], 0)

    def test_corrupted_existing_shared_digest_fails_closed(self):
        store = self.store(max_bytes=1024, max_total_bytes=2048)
        row = store.save_bytes(owner_id="o", filename="one.bin", data=b"abcdef")
        blob = store.resolve_blob(row["id"])[1]
        blob.write_bytes(b"ABCDEF")
        with self.assertRaisesRegex(FileStoreError, "integrity"):
            store.save_stream(
                owner_id="o", filename="second.bin",
                stream=io.BytesIO(b"abcdef"),
            )
        self.assertEqual(store.status()["files"], 1)
        self.assertEqual(store.status()["reserved_uploads"], 0)
        self.assertEqual(list(store.incoming_root.iterdir()), [])
        with self.assertRaisesRegex(FileStoreError, "integrity"):
            store.raw_bytes(row["id"])

    def test_large_configured_file_count_keeps_tag_filtering_paged(self):
        store = self.store(max_bytes=20, max_total_bytes=200_000, max_files=4_000_000)
        for i in range(90):
            store.save_bytes(
                owner_id="tag-owner",
                filename=f"file-{i}.txt",
                data=f"{i}".encode(),
                tags=["hit"] if i % 9 == 0 else ["not-hit"],
            )
        matched = store.list_files(owner_id="tag-owner", tag="hit", limit=3, offset=4)
        self.assertEqual(len(matched), 3)
        self.assertTrue(all("hit" in row["tags"] for row in matched))
        self.assertEqual(
            len(store.list_files(owner_id="tag-owner", tag="hit", limit=1000)),10
        )
        self.assertEqual(
            len(store.list_files(owner_id="tag-owner", tag="hit", limit=10, offset=11)),0
        )

    def test_file_count_exhaustion_sets_effective_limit_zero(self):
        store = self.store(max_bytes=1024, max_total_bytes=100000, max_files=1)
        store.save_bytes(owner_id="o", filename="first.bin", data=b"a")
        status = store.status()
        self.assertEqual(status["available_file_slots"], 0)
        self.assertEqual(status["effective_max_file_bytes"], 0)
        with self.assertRaisesRegex(FileStoreError, "file store limit"):
            store.save_bytes(owner_id="o", filename="second.bin", data=b"b")

    def test_inband_base64_fails_for_large_files_but_streaming_resource_remains(self):
        store = self.store(max_bytes=18 * 1024 * 1024,
                           max_total_bytes=32 * 1024 * 1024)
        info = store.save_stream(
            owner_id="o", filename="big.bin",
            stream=io.BytesIO(b"x" * (17 * 1024 * 1024)),
        )
        with self.assertRaisesRegex(FileStoreError, "in-band base64"):
            store.read_base64(info["id"])
        from postmaster.file_handoff import (
            read_stored_file_resource, stored_file_resource_result,
        )
        with self.assertRaisesRegex(FileStoreError, "in-band MCP resource"):
            read_stored_file_resource(store, info["id"])
        response = stored_file_resource_result(
            store, info["id"], transport="mcp",
        )
        self.assertTrue(response.is_error)
        self.assertIn("streaming HTTPS",response.content[0].text)
        self.assertEqual(store.resolve_blob(info["id"])[1].stat().st_size,
                         17 * 1024 * 1024)

    def test_symlink_blob_digest_cannot_poison_new_committed_file(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unsupported")
        store = self.store(max_bytes=1024,max_total_bytes=2048)
        payload = b"safe"
        digest = hashlib.sha256(payload).hexdigest()
        candidate = store.blob_root / digest[:2]
        candidate.mkdir()
        target = self.path / "external"
        target.write_bytes(payload)
        (candidate / digest[2:]).symlink_to(target)
        with self.assertRaisesRegex(FileStoreError, "symbolic"):
            store.save_bytes(owner_id="o", filename="symlink.bin", data=payload)
        self.assertEqual(store.status()["files"], 0)
        self.assertEqual(store.status()["reserved_uploads"], 0)
        self.assertEqual(target.read_bytes(), payload)

    def test_capacity_reduction_preserves_existing_files(self):
        store = self.store()
        entry = store.save_bytes(owner_id="alice", filename="existing.bin", data=b"a" * 800)
        self.settings.update(
            {"FILE_STORE_MAX_TOTAL_BYTES": "400"},
            actor="admin", expected_revision=0
        )
        self.assertEqual(store.status()["effective_max_file_bytes"], 0)
        with self.assertRaisesRegex(FileStoreError, "total-size limit"):
            store.save_bytes(owner_id="alice", filename="new.bin", data=b"b")
        self.assertEqual(store.raw_bytes(entry["id"])[1], b"a" * 800)
        self.assertEqual(store.status()["files"], 1)

    def test_multi_worker_reservation_prevents_double_spending(self):
        self.settings.update({
            "FILE_STORE_MAX_BYTES": "900",
            "FILE_STORE_MAX_TOTAL_BYTES": "1000",
        }, actor="admin", expected_revision=0)
        stores = [self.store(), self.store()]
        barrier = threading.Barrier(2)
        def upload(idx):
            barrier.wait(timeout=5)
            try:
                stores[idx].save_bytes(
                    owner_id="alice", filename=f"concurrent-{idx}.bin",
                    data=bytes([idx + 1]) * 700,
                )
                return "saved"
            except FileStoreError:
                return "rejected"
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(upload, (0, 1)))
        self.assertEqual(sorted(outcomes), ["rejected", "saved"])
        self.assertEqual(stores[0].status()["logical_bytes"], 700)
        self.assertEqual(stores[1].status()["reserved_bytes"], 0)

    @unittest.skipUnless(os.name == "posix", "process test uses POSIX fork")
    def test_separate_os_processes_share_atomic_logical_capacity(self):
        ctx = multiprocessing.get_context("fork")
        barrier = ctx.Barrier(2)
        results = ctx.Queue()
        root = str(self.path / "multiprocess-blobs")
        path = str(self.path / "multiprocess.db")
        processes = [
            ctx.Process(
                target=_separate_worker_quota,
                args=(path, root, barrier, results, index),
            ) for index in range(2)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=20)
        try:
            self.assertTrue(all(not process.is_alive() and process.exitcode == 0
                                for process in processes))
            self.assertEqual(sorted(results.get(timeout=2) for _ in processes),
                             ["rejected", "saved"])
            final = FileStore(db_path=path, root=root, max_bytes=900, max_total_bytes=1000)
            self.assertEqual(final.status()["logical_bytes"], 700)
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=5)

    def test_old_v9_file_metadata_and_blob_survive_additive_v10_upgrade(self):
        db_path = self.path / "legacy-files.db"
        blob_root = self.path / "original-files"
        blob = b"original v9 Stored File content; do not overwrite"
        sha256 = hashlib.sha256(blob).hexdigest()
        canonical = blob_root / "blobs" / sha256[:2] / sha256[2:]
        canonical.parent.mkdir(parents=True)
        canonical.write_bytes(blob)
        with sqlite3.connect(db_path) as db:
            db.executescript("""
                CREATE TABLE stored_files(
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL, project_id TEXT,
                    filename TEXT NOT NULL, media_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL, sha256 TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
            """)
            db.execute("""
                INSERT INTO stored_files VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                "v9-real-file-id", "original-owner", "original-project",
                "v9-archive.txt", "text/plain", len(blob), sha256,
                "original-record", '["legacy"]', "2026-01-01", "2026-01-01",
            ))
        store = FileStore(db_path=str(db_path), root=str(blob_root),
                          settings=self.settings)
        self.assertEqual(store.status()["files"], 1)
        self.assertEqual(store.raw_bytes("v9-real-file-id")[1], blob)
        self.assertEqual(store.get_info("v9-real-file-id")["tags"], ["legacy"])
        self.settings.update({
            "FILE_STORE_MAX_BYTES": str(50 * 1024 * 1024),
            "FILE_STORE_MAX_TOTAL_BYTES": str(500 * 1024 * 1024),
        }, actor="admin", expected_revision=0)
        new_file = store.save_stream(
            owner_id="original-owner", filename="new-v10.bin",
            stream=io.BytesIO(b"new-value"),
        )
        self.assertEqual(store.raw_bytes("v9-real-file-id")[1], blob)
        self.assertEqual(store.status()["files"], 2)
        with sqlite3.connect(db_path) as db:
            old = db.execute(
                "SELECT filename,sha256,description,tags_json "
                "FROM stored_files WHERE id='v9-real-file-id'"
            ).fetchone()
            self.assertEqual(old, (
                "v9-archive.txt", sha256, "original-record", '["legacy"]',
            ))
        self.assertEqual(store.raw_bytes(new_file["id"])[1], b"new-value")

    def test_last_reference_delete_does_not_unlink_pinned_inflight_digest(self):
        source = self.store(max_bytes=4096, max_total_bytes=4096)
        payload = b"content that is deduplicated and raced"
        old = source.save_bytes(owner_id="alice", filename="old.bin", data=payload)
        writer = self.store(max_bytes=4096, max_total_bytes=4096)
        pinned = threading.Event()
        release = threading.Event()
        actual_pin = writer._pin_reservation_digest

        def pause_after_pinning(*args):
            actual_pin(*args)
            pinned.set()
            if not release.wait(timeout=10):
                raise AssertionError("digest-fence concurrent test did not resume")

        writer._pin_reservation_digest = pause_after_pinning
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                writer.save_stream,
                owner_id="alice", filename="replaced.bin",
                stream=io.BytesIO(payload),
            )
            try:
                self.assertTrue(pinned.wait(timeout=10))
                removed = source.delete(old["id"])
                self.assertFalse(removed["blob_deleted"])
                release.set()
                replacement = future.result(timeout=10)
            finally:
                release.set()
        self.assertEqual(source.status()["files"], 1)
        self.assertEqual(source.status()["reserved_uploads"], 0)
        self.assertEqual(source.raw_bytes(replacement["id"])[1], payload)
        self.assertEqual(source.status()["unique_blobs"], 1)

    def test_failed_blob_write_frees_reservation_and_temp(self):
        store = self.store()
        with patch("postmaster.file_store.os.link", side_effect=OSError("disk unavailable")):
            with self.assertRaisesRegex(OSError, "disk unavailable"):
                store.save_bytes(owner_id="alice", filename="failed.bin", data=b"abc")
        self.assertEqual(store.status()["reserved_bytes"], 0)
        self.assertEqual(store.status()["files"], 0)
        self.assertFalse(list((self.path / "files" / "blobs").rglob("*.tmp-*")))

    def test_dedup_consumes_logical_not_physical_capacity(self):
        store = self.store(max_total_bytes=12, max_bytes=12)
        a = store.save_bytes(owner_id="alice", filename="one.bin", data=b"abcdef")
        b = store.save_bytes(owner_id="alice", filename="two.bin", data=b"abcdef")
        self.assertEqual(a["sha256"], b["sha256"])
        status = store.status()
        self.assertEqual(status["unique_blobs"], 1)
        self.assertEqual(status["logical_bytes"], 12)
        self.assertEqual(status["effective_max_file_bytes"], 0)
        with self.assertRaisesRegex(FileStoreError, "total-size limit"):
            store.save_bytes(owner_id="alice", filename="three.bin", data=b"x")

    def test_stale_reservation_reclaims_capacity(self):
        store = self.store(max_total_bytes=10, max_bytes=10)
        with sqlite3.connect(store.db_path) as db:
            db.execute(
                "INSERT INTO file_store_reservations(token,file_id,size_bytes,created_epoch) VALUES (?,?,?,?)",
                ("expired", "expired-file", 10, 0)
            )
        store.save_bytes(owner_id="alice", filename="valid.bin", data=b"foo")
        self.assertEqual(store.status()["reserved_bytes"], 0)


class SettingsWSGIHelpersTests(unittest.TestCase):
    def test_exact_unit_calculation_and_no_fractional_bytes(self):
        f = CoreSystemSettingsWSGI._normalize_value
        self.assertEqual(f({
            "key": "FILE_STORE_MAX_BYTES", "value": "50", "unit": "MiB"
        }), "52428800")
        self.assertEqual(f({
            "key": "FILE_STORE_MAX_TOTAL_BYTES", "value": "0.5", "unit": "GiB"
        }), "536870912")
        with self.assertRaises(SettingsError):
            f({"key": "FILE_STORE_MAX_BYTES", "value": "0.1", "unit": "B"})
        with self.assertRaises(SettingsError):
            f({"key": "FILE_STORE_MAX_BYTES", "value": "NaN", "unit": "MiB"})

    def test_form_csrf_and_origin(self):
        instance = object.__new__(CoreSystemSettingsWSGI)
        instance._origin = "https://postmaster.example.org"
        instance._key = b"c" * 32
        class Caller:
            tenant_id = "default"
            principal_id = "admin"
        class Auth:
            caller = Caller()
            session_id = "sample-session-id-long"
        csrf = instance._csrf(Auth())
        body = urlencode({
            "csrf": csrf, "action": "save", "key": "FILE_STORE_MAX_BYTES",
            "value": "50", "unit": "MiB", "revision": "0",
        }).encode()
        def env(origin, wire):
            return {
                "HTTP_ORIGIN": origin,
                "CONTENT_TYPE": "application/x-www-form-urlencoded",
                "CONTENT_LENGTH": str(len(wire)),
                "wsgi.input": io.BytesIO(wire),
            }
        self.assertEqual(instance._read_post(env(instance._origin, body), Auth())["key"],
                         "FILE_STORE_MAX_BYTES")
        with self.assertRaises(Exception):
            instance._read_post(env("https://evil.example", body), Auth())
        tampered = body.replace(b"revision=0", b"revision=1&revision=0")
        with self.assertRaises(Exception):
            instance._read_post(env(instance._origin, tampered), Auth())


if __name__ == "__main__":
    unittest.main()

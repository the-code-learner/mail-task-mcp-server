"""Frozen original v10 FileStore proof: live implementation, offline bytes only."""
from __future__ import annotations

from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest

from postmaster.file_store import FileStore
from postmaster.core_candidate_file_store_probe_v10 import (
    FrozenFileStoreDenied, audit_original_frozen_filestore_v10,
)


class FrozenOriginalFileStoreTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        source=self.root/"original-synthetic"
        source.mkdir()
        self.store=FileStore(
            db_path=str(source/"files.db"),root=str(source/"files"),
            max_bytes=32*1024*1024,max_total_bytes=64*1024*1024,
        )
        self.file=self.store.save_bytes(
            owner_id="fixture-owner",project_id="synthetic-project",
            filename="note.txt",data=b"staged-v10-file-content",
        )
        self.duplicate=self.store.save_bytes(
            owner_id="fixture-owner",project_id="synthetic-project",
            filename="second.txt",data=b"staged-v10-file-content",
        )
        self.frozen=self.root/"frozen-offline"
        self.frozen.mkdir()
        self.db=self.frozen/"files.db"
        with closing(sqlite3.connect(self.store.db_path)) as source_db:
            with closing(sqlite3.connect(self.db)) as frozen_db:
                source_db.backup(frozen_db)
        shutil.copytree(self.store.root,self.frozen/"files")
        self.blobs=self.frozen/"files"/"blobs"

    @contextmanager
    def edit_frozen_database(self):
        # The original FileStore DB is WAL-mode. Editing an already frozen
        # disposable copy can create a fresh WAL even after COMMIT; seal the
        # *test snapshot* again before invoking the immutable auditor.
        with closing(sqlite3.connect(self.db)) as db:
            try:
                yield db
                db.commit()
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                db.execute("PRAGMA journal_mode=DELETE")
            except BaseException:
                db.rollback()
                raise

    def audit(self,**kwargs):
        return audit_original_frozen_filestore_v10(
            database=self.db,store_root=self.frozen/"files",
            **kwargs,
        )

    def blob(self,digest=None):
        d=digest or self.file["sha256"]
        return self.blobs/d[:2]/d[2:]

    def test_real_file_store_dedup_byte_exact_and_no_snapshot_writes(self):
        db_before=hashlib.sha256(self.db.read_bytes()).hexdigest()
        blob_before=self.blob().read_bytes()
        result=self.audit()
        self.assertEqual(result.file_count,2)
        self.assertEqual(result.unique_blobs,1)
        self.assertEqual(result.logical_bytes,2*len(blob_before))
        self.assertEqual(result.physical_bytes,len(blob_before))
        self.assertEqual(len(result.evidence_sha256),64)
        self.assertTrue(result.synthetic_offline_only)
        self.assertEqual(result.host_health_evidence().observed_mode,"read_only")
        self.assertEqual(self.blob().read_bytes(),blob_before)
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).hexdigest(),db_before)
        self.assertFalse((self.db.with_name(self.db.name+"-wal")).exists())

    def test_deterministic_original_bytes_and_changed_offline_copy(self):
        first=self.audit()
        self.assertEqual(first,self.audit())
        with self.edit_frozen_database() as db:
            db.execute("UPDATE stored_files SET owner_id='changed' WHERE id=?",
                       (self.file["id"],))
        self.assertNotEqual(first.evidence_sha256,self.audit().evidence_sha256)

    def test_corrupted_original_blob_rejected(self):
        blob=self.blob()
        blob.write_bytes(b"corrupted"+b"x"*(blob.stat().st_size-9))
        with self.assertRaisesRegex(FrozenFileStoreDenied,"SHA-256"):
            self.audit()

    def test_missing_original_blob_rejected(self):
        self.blob().unlink()
        with self.assertRaises(FrozenFileStoreDenied):
            self.audit()

    def test_symlinked_blob_to_external_file_rejected(self):
        p=self.blob()
        external=self.root/"outside"
        external.write_bytes(p.read_bytes())
        p.unlink()
        p.symlink_to(external)
        with self.assertRaises(FrozenFileStoreDenied):
            self.audit()

    def test_orphaned_blob_in_stage_rejected(self):
        orphan=self.blobs/"aa"/("b"*62)
        orphan.parent.mkdir()
        orphan.write_bytes(b"hidden-not-indexed")
        with self.assertRaisesRegex(FrozenFileStoreDenied,"orphan"):
            self.audit()

    def test_reservation_and_pending_gc_require_quiescence(self):
        with self.edit_frozen_database() as db:
            db.execute(
                "INSERT INTO file_store_reservations"
                "(token,file_id,size_bytes,created_epoch,sha256) VALUES (?,?,?,?,?)",
                ("a"*32,"reserved",5,0,""),
            )
        with self.assertRaisesRegex(FrozenFileStoreDenied,"unfinished"):
            self.audit()
        with self.edit_frozen_database() as db:
            db.execute("DELETE FROM file_store_reservations")
            db.execute(
                "INSERT INTO file_store_pending_gc(sha256,created_epoch)"
                " VALUES (?,?)",("f"*64,1),
            )
        with self.assertRaisesRegex(FrozenFileStoreDenied,"unfinished"):
            self.audit()

    def test_incoming_upload_bytes_rejected(self):
        incoming=self.blobs/".incoming"/("a"*32)
        incoming.write_bytes(b"unfinished")
        with self.assertRaisesRegex(FrozenFileStoreDenied,"incoming"):
            self.audit()

    def test_symlinked_metadata_refused(self):
        before=self.db.read_bytes()
        self.db.unlink()
        actual=self.root/"external.db"
        actual.write_bytes(before)
        self.db.symlink_to(actual)
        with self.assertRaises(FrozenFileStoreDenied):
            self.audit()

    def test_unsafe_writable_blob_refused(self):
        p=self.blob()
        p.chmod(0o666)
        try:
            with self.assertRaises(FrozenFileStoreDenied):
                self.audit()
        finally:
            p.chmod(0o600)

    def test_wal_sidecar_denied_even_if_empty(self):
        sidecar=self.db.with_name(self.db.name+"-wal")
        sidecar.write_bytes(b"")
        with self.assertRaisesRegex(FrozenFileStoreDenied,"WAL"):
            self.audit()

    def test_forged_inconsistent_content_length_rejected(self):
        with self.edit_frozen_database() as db:
            db.execute(
                "UPDATE stored_files SET size_bytes=size_bytes+1 WHERE id=?",
                (self.file["id"],),
            )
        with self.assertRaisesRegex(FrozenFileStoreDenied,"inconsistent"):
            self.audit()

    def test_missing_original_schema_rejected(self):
        with self.edit_frozen_database() as db:
            db.execute("DROP TABLE file_store_pending_gc")
        with self.assertRaises(FrozenFileStoreDenied):
            self.audit()

    def test_bounded_audit_rejects_oversized_snapshot(self):
        with self.assertRaises(FrozenFileStoreDenied):
            self.audit(max_read_bytes=32)
        with self.assertRaises(FrozenFileStoreDenied):
            self.audit(max_files=1)

    def test_real_multimegabyte_zip_bytes_are_hashed_in_chunks(self):
        import io,zipfile
        payload=b"Z"*(9*1024*1024)
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.bin",payload)
        info=self.store.save_bytes(
            owner_id="fixture-owner",filename="original.zip",
            data=buf.getvalue(),
        )
        # Refresh the frozen copy via the same real SQLite backup API;
        # use no live FileStore connection in the verifier.
        with closing(sqlite3.connect(self.store.db_path)) as source_db:
            with closing(sqlite3.connect(self.db)) as frozen_db:
                source_db.backup(frozen_db)
        shutil.copytree(self.store.root,self.frozen/"files",dirs_exist_ok=True)
        proof=self.audit()
        self.assertEqual(proof.file_count,3)
        self.assertEqual(proof.unique_blobs,2)
        self.assertEqual(
            self.blob(info["sha256"]).read_bytes(),buf.getvalue()
        )


if __name__=="__main__":
    unittest.main()

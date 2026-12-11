from __future__ import annotations

import base64
import binascii
import codecs
from contextlib import nullcontext
import hashlib
import io
import json
import mimetypes
import os
import shutil
import sqlite3
import stat
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection


class FileStoreError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def re_fullmatch_token(value: str) -> bool:
    return len(value) == 32 and all(ch in "0123456789abcdef" for ch in value)


def _fsync_directory(path: Path) -> None:
    """Do not publish committed metadata before its new blob link is durable."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _clean_tags(tags: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in tags or []:
        tag = str(raw).strip().lower()
        if not tag or tag in seen:
            continue
        if len(tag) > 64:
            raise FileStoreError("file tags must be at most 64 characters")
        seen.add(tag)
        out.append(tag)
        if len(out) >= 32:
            break
    return out


def _safe_filename(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        raise FileStoreError("filename is required")
    if len(value) > 255:
        raise FileStoreError("filename must be at most 255 characters")
    if "\x00" in value or "/" in value or "\\" in value or value in {".", ".."}:
        raise FileStoreError("filename must be a plain file name without path components")
    return value


class FileStore:
    """Persistent File Store with deduplication and cross-process quota reservations."""

    RESERVATION_TTL_SECONDS = 3600
    IO_CHUNK_BYTES = 1024 * 1024
    MAX_INLINE_BASE64_BYTES = 16 * 1024 * 1024

    def __init__(
        self,
        db_path: str | None = None,
        root: str | None = None,
        max_bytes: int | None = None,
        max_total_bytes: int | None = None,
        max_files: int | None = None,
        text_max_chars: int | None = None,
        settings: Any | None = None,
    ) -> None:
        self.db_path = db_path or os.getenv("FILE_STORE_DB_PATH", "/data/files.db")
        self.root = Path(root or os.getenv("FILE_STORE_ROOT", "/data/files"))
        # Explicit test/migration arguments take precedence; otherwise consult the
        # shared v10 registry on every operation. Do not mutate os.environ.
        self._settings = settings
        self._explicit_limits = {
            "FILE_STORE_MAX_BYTES": max_bytes,
            "FILE_STORE_MAX_TOTAL_BYTES": max_total_bytes,
            "FILE_STORE_MAX_FILES": max_files,
            "FILE_STORE_TEXT_MAX_CHARS": text_max_chars,
        }
        self.blob_root = self.root / "blobs"
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.blob_root.mkdir(parents=True, exist_ok=True)
        if self.root.is_symlink() or self.blob_root.is_symlink():
            raise FileStoreError("file store root must not be a symbolic link")
        self.incoming_root = self.blob_root / ".incoming"
        if self.incoming_root.is_symlink():
            raise FileStoreError("upload staging path must not be a symbolic link")
        self.incoming_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _limit(self, key: str, default: int, maximum: int) -> int:
        explicit = self._explicit_limits[key]
        try:
            raw = (explicit if explicit is not None else
                   self._settings.get(key) if self._settings is not None else
                   os.getenv(key, str(default)))
            value = int(raw)
        except (ValueError, TypeError) as exc:
            raise FileStoreError(f"{key} must be a positive integer") from exc
        if not 1 <= value <= maximum:
            raise FileStoreError(f"{key} must be between 1 and {maximum}")
        return value

    @property
    def max_bytes(self) -> int:
        return self._limit("FILE_STORE_MAX_BYTES", 1024 * 1024, 2**45)

    @property
    def max_total_bytes(self) -> int:
        return self._limit("FILE_STORE_MAX_TOTAL_BYTES", 100 * 1024 * 1024, 2**50)

    @property
    def max_files(self) -> int:
        return self._limit("FILE_STORE_MAX_FILES", 1000, 10_000_000)

    @property
    def text_max_chars(self) -> int:
        return self._limit("FILE_STORE_TEXT_MAX_CHARS", 200000, 2_000_000)

    def _conn(self, *, read_only: bool = False) -> sqlite3.Connection:
        """One owned SQLite handle per scope, no WAL checkpoint from reads.

        Write transactions keep the original BEGIN IMMEDIATE/lock ordering.
        SQLite's ordinary connection context commits or rolls back but does
        NOT close; use the v10 owned connection and retire its FD in finally.
        Pure lookup/list/status code uses a query-only file URI instead of
        setting journal_mode=WAL on a nominal reader.
        """
        if read_only:
            uri = Path(self.db_path).absolute().as_uri() + "?mode=ro"
            conn = sqlite3.connect(
                uri, timeout=20, uri=True, factory=OwnedSQLiteConnection,
            )
        else:
            conn = sqlite3.connect(
                self.db_path, timeout=20, factory=OwnedSQLiteConnection,
            )
        try:
            conn.row_factory = sqlite3.Row
            if read_only:
                conn.execute("PRAGMA query_only=ON")
            else:
                conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=20000")
        except BaseException:
            conn.close()
            raise
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS stored_files (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    project_id TEXT,
                    filename TEXT NOT NULL,
                    media_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_stored_files_scope
                    ON stored_files(owner_id, project_id, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_stored_files_sha
                    ON stored_files(sha256);
                CREATE TABLE IF NOT EXISTS file_store_reservations (
                    token TEXT PRIMARY KEY,
                    file_id TEXT NOT NULL UNIQUE,
                    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
                    created_epoch INTEGER NOT NULL,
                    sha256 TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_file_store_reservations_created
                    ON file_store_reservations(created_epoch);
                CREATE TABLE IF NOT EXISTS file_store_pending_gc (
                    sha256 TEXT PRIMARY KEY, created_epoch INTEGER NOT NULL
                );
                """
            )
            # WIP v10 databases created before digest-aware reservations remain
            # readable. This additive migration does not touch any stored file.
            columns = {row[1] for row in conn.execute(
                "PRAGMA table_info(file_store_reservations)"
            )}
            if "sha256" not in columns:
                conn.execute(
                    "ALTER TABLE file_store_reservations ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''"
                )
        # Expire unfinished writer leases first, then resolve durable GC
        # tombstones; otherwise a stale lease could unnecessarily block GC
        # until an additional process restart.
        self._reap_stale_upload_temps()
        self._recover_pending_gc()

    def _reap_stale_upload_temps(self) -> None:
        """Only unlink old, unreferenced private upload staging files.

        Never delete staging files of an active reservation from another
        worker. Temporary blobs have random token names, not user filenames.
        """
        cutoff = int(time.time()) - self.RESERVATION_TTL_SECONDS
        with self._lock, self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM file_store_reservations WHERE created_epoch < ?",
                (cutoff,),
            )
            active = {
                row[0] for row in db.execute(
                    "SELECT token FROM file_store_reservations"
                )
            }
        for item in self.incoming_root.iterdir():
            if (item.is_symlink() or not item.is_file()
                    or item.name in active
                    or not re_fullmatch_token(item.name)):
                continue
            try:
                if int(item.stat().st_mtime) < cutoff:
                    item.unlink()
            except FileNotFoundError:
                pass

    def _finalize_pending_gc(self, digest: str) -> bool:
        """Unlink only behind a durable digest tombstone and SQLite writer fence.

        A crash after deleting a last file but before blob reclamation leaves
        a recoverable pending_gc entry, never a dangling committed reference.
        """
        deleted = False
        with self._lock, self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            pending = conn.execute(
                "SELECT 1 FROM file_store_pending_gc WHERE sha256=?", (digest,)
            ).fetchone()
            if pending is None:
                return False
            refs = conn.execute(
                "SELECT COUNT(*) FROM stored_files WHERE sha256=?", (digest,)
            ).fetchone()[0]
            reserved = conn.execute(
                "SELECT COUNT(*) FROM file_store_reservations WHERE sha256=?", (digest,)
            ).fetchone()[0]
            if refs:
                # A surviving or newly committed reference makes this old
                # tombstone obsolete; never leave an upload-blocking marker.
                conn.execute(
                    "DELETE FROM file_store_pending_gc WHERE sha256=?", (digest,)
                )
                return False
            if reserved:
                # A concurrent in-flight writer has priority over reclamation.
                return False
            path = self._blob_path(digest)
            try:
                path.unlink()
                deleted = True
            except FileNotFoundError:
                pass
            try:
                path.parent.rmdir()
            except OSError:
                pass
            conn.execute("DELETE FROM file_store_pending_gc WHERE sha256=?", (digest,))
        return deleted

    def _recover_pending_gc(self) -> None:
        with self._conn(read_only=True) as conn:
            pending = [row[0] for row in conn.execute(
                "SELECT sha256 FROM file_store_pending_gc LIMIT 10000"
            )]
        for digest in pending:
            self._finalize_pending_gc(digest)

    def _snapshot(self, row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        try:
            tags = json.loads(d.pop("tags_json", "[]"))
        except Exception:
            tags = []
        d["tags"] = [str(x) for x in tags if str(x).strip()]
        return d

    def _blob_path(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(ch not in "0123456789abcdef" for ch in sha256):
            raise FileStoreError("invalid blob digest")
        return self.blob_root / sha256[:2] / sha256[2:]

    def _enforce_capacity(self, conn: sqlite3.Connection, incoming_size: int) -> None:
        count, total = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM stored_files"
        ).fetchone()
        reserved_count, reserved_size = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM file_store_reservations"
        ).fetchone()
        if int(count) + int(reserved_count) >= self.max_files:
            raise FileStoreError(f"file store limit reached ({self.max_files} files)")
        remaining = max(0, self.max_total_bytes - int(total) - int(reserved_size))
        if incoming_size > remaining:
            raise FileStoreError(
                f"file store total-size limit exceeded: available={remaining}, requested={incoming_size} bytes"
            )

    def _increase_reservation(self, token: str, fid: str, size: int, delta: int) -> None:
        with self._lock, self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM file_store_reservations WHERE created_epoch < ?",
                (int(time.time()) - self.RESERVATION_TTL_SECONDS,),
            )
            row = db.execute(
                "SELECT size_bytes FROM file_store_reservations "
                "WHERE token=? AND file_id=?",
                (token, fid),
            ).fetchone()
            if row is None or int(row[0]) != size:
                raise FileStoreError("upload reservation unavailable or changed")
            if size + delta > self.max_bytes:
                raise FileStoreError(
                    f"file exceeds FILE_STORE_MAX_BYTES ({self.max_bytes} bytes)"
                )
            # Existing reservation size is part of the shared occupied space;
            # only the requested incremental bytes need admission.
            self._enforce_capacity_for_chunk(db, delta)
            db.execute(
                "UPDATE file_store_reservations SET size_bytes=?, created_epoch=? "
                "WHERE token=? AND file_id=?",
                (size + delta, int(time.time()), token, fid),
            )

    def _enforce_capacity_for_chunk(self, db: sqlite3.Connection, incoming: int) -> None:
        used = int(db.execute(
            "SELECT COALESCE(SUM(size_bytes),0) FROM stored_files"
        ).fetchone()[0])
        reserved = int(db.execute(
            "SELECT COALESCE(SUM(size_bytes),0) FROM file_store_reservations"
        ).fetchone()[0])
        available = max(0, self.max_total_bytes - used - reserved)
        if incoming > available:
            raise FileStoreError(
                "file store total-size limit exceeded: "
                f"available={available}, requested={incoming} bytes"
            )

    def _pin_reservation_digest(
        self, token: str, fid: str, digest: str, size: int
    ) -> None:
        with self._lock, self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            lease = db.execute(
                "SELECT size_bytes FROM file_store_reservations "
                "WHERE token=? AND file_id=?",
                (token, fid),
            ).fetchone()
            if lease is None or int(lease[0]) != size:
                raise FileStoreError("upload capacity reservation expired")
            if db.execute(
                "SELECT 1 FROM file_store_pending_gc WHERE sha256=?", (digest,)
            ).fetchone():
                raise FileStoreError("file blob maintenance pending; retry upload")
            if db.execute(
                "SELECT 1 FROM stored_files WHERE id=?", (fid,)
            ).fetchone():
                raise FileStoreError("file id already exists")
            db.execute(
                "UPDATE file_store_reservations SET sha256=?,created_epoch=? "
                "WHERE token=?", (digest, int(time.time()), token)
            )

    def _secure_blob_path(self, digest: str) -> Path:
        blob = self._blob_path(digest)
        if (self.blob_root.is_symlink() or blob.parent.is_symlink()
                or blob.is_symlink()):
            raise FileStoreError("file blob path cannot contain symbolic links")
        blob.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if blob.parent.is_symlink():
            raise FileStoreError("file blob directory cannot be a symbolic link")
        return blob

    def _verify_blob(self, blob: Path, expected_digest: str, length: int) -> None:
        if blob.is_symlink() or not blob.is_file():
            raise FileStoreError("existing file blob is not a regular file")
        if blob.stat().st_size != length:
            raise FileStoreError("existing file blob failed size verification")
        hash_value = hashlib.sha256()
        # Open the inode itself without following a swapped symlink between
        # validation and read. This is a Core-owned trust boundary.
        fd = os.open(blob, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise FileStoreError("existing file blob is not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                while chunk := handle.read(self.IO_CHUNK_BYTES):
                    hash_value.update(chunk)
        finally:
            os.close(fd)
        if hash_value.hexdigest() != expected_digest:
            raise FileStoreError("existing file blob failed integrity verification")

    def save_stream(
        self,
        *,
        owner_id: str,
        filename: str,
        stream: Any,
        project_id: str | None = None,
        media_type: str | None = None,
        description: str = "",
        tags: list[str] | None = None,
        file_id: str | None = None,
        before_commit: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Accept bounded binary chunks with durable, atomic quota growth.

        This does not read the entire upload into RAM. Nothing becomes visible
        in the canonical file index until the blob link has been SHA-verified,
        fsynced and atomically committed with the reservation release.
        """
        owner = str(owner_id or "").strip()
        if not owner:
            raise FileStoreError("owner_id is required")
        filename = _safe_filename(filename)
        if not callable(getattr(stream, "read", None)):
            raise FileStoreError("binary input stream is required")
        project_id = str(project_id).strip() if project_id else None
        guessed = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        media_type = str(media_type or guessed).strip() or "application/octet-stream"
        if len(media_type) > 200 or any(ch in media_type for ch in "\r\n"):
            raise FileStoreError("invalid media_type")
        description = str(description or "").strip()
        if len(description) > 4000:
            raise FileStoreError("description must be at most 4000 characters")
        clean_tags = _clean_tags(tags)
        fid = str(file_id or uuid.uuid4())
        now = _now()
        token = uuid.uuid4().hex
        incoming = self.incoming_root / token
        if (self.root.is_symlink() or self.blob_root.is_symlink()
                or self.incoming_root.is_symlink()):
            raise FileStoreError("upload staging directory is untrusted")
        if incoming.is_symlink() or incoming.exists():
            raise FileStoreError("unsafe upload staging path")
        with self._lock, self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            # Safe on long-lived workers: clean crashed reservation rows
            # during admission, not only when the FileStore was constructed.
            db.execute(
                "DELETE FROM file_store_reservations WHERE created_epoch < ?",
                (int(time.time()) - self.RESERVATION_TTL_SECONDS,),
            )
            # A single transaction fences all independent OS processes.
            self._enforce_capacity(db, 0)
            if db.execute(
                "SELECT 1 FROM stored_files WHERE id=?", (fid,)
            ).fetchone():
                raise FileStoreError(f"file id already exists: {fid}")
            db.execute(
                "INSERT INTO file_store_reservations"
                "(token,file_id,size_bytes,created_epoch,sha256) "
                "VALUES (?,?,?,?,?)",
                (token, fid, 0, int(time.time()), ""),
            )
        size = 0
        digest: str | None = None
        created_link = False
        digest_obj = hashlib.sha256()
        try:
            with incoming.open("xb") as target:
                try:
                    os.chmod(incoming, 0o600)
                except OSError:
                    pass
                while True:
                    chunk = stream.read(self.IO_CHUNK_BYTES)
                    if not isinstance(chunk, bytes):
                        raise FileStoreError("upload stream must yield bytes")
                    if not chunk:
                        break
                    if len(chunk) > self.IO_CHUNK_BYTES:
                        raise FileStoreError("upload stream exceeded bounded chunk size")
                    self._increase_reservation(token, fid, size, len(chunk))
                    target.write(chunk)
                    digest_obj.update(chunk)
                    size += len(chunk)
                target.flush()
                os.fsync(target.fileno())
            digest = digest_obj.hexdigest()
            self._pin_reservation_digest(token, fid, digest, size)
            blob = self._secure_blob_path(digest)
            try:
                os.link(incoming, blob)
                created_link = True
                _fsync_directory(blob.parent)
            except FileExistsError:
                pass
            # Do not let a corrupted pre-existing shared digest enter the
            # committed metadata even if the filename and byte count agree.
            self._verify_blob(blob, digest, size)
            # The trusted v10 Core callback runs AFTER staging and SHA
            # verification. A legacy callback may simply validate and return
            # None. An authenticated v10 host may additionally return a Core
            # authority ContextManager; it MUST stay held over the FileStore
            # metadata commit to serialize with concurrent Core session revoke.
            # No client/MCP-provided callback is accepted by the HTTP router.
            commit_guard = nullcontext()
            if before_commit is not None:
                if not callable(before_commit):
                    raise FileStoreError("trusted upload authorization unavailable")
                returned_guard = before_commit()
                if returned_guard is not None:
                    if (not callable(getattr(returned_guard, "__enter__", None))
                            or not callable(getattr(returned_guard, "__exit__", None))):
                        raise FileStoreError("invalid Core commit authority fence")
                    commit_guard = returned_guard
            # Lock order: Core authority -> FileStore SQL reservation/metadata.
            # The Core gate lasts only for this short transaction, not the
            # expensive network transfer or incremental upload chunks.
            with commit_guard, self._lock, self._conn() as db:
                db.execute("BEGIN IMMEDIATE")
                lease = db.execute(
                    "SELECT size_bytes,sha256 FROM file_store_reservations "
                    "WHERE token=? AND file_id=?", (token, fid)
                ).fetchone()
                if (lease is None or int(lease[0]) != size
                        or lease[1] != digest):
                    raise FileStoreError("upload capacity reservation expired")
                db.execute(
                    """
                    INSERT INTO stored_files(
                        id, owner_id, project_id, filename, media_type, size_bytes, sha256,
                        description, tags_json, created_at, updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        fid, owner, project_id, filename, media_type, size, digest,
                        description, json.dumps(clean_tags, ensure_ascii=False), now, now,
                    ),
                )
                db.execute(
                    "DELETE FROM file_store_reservations WHERE token=?", (token,)
                )
                # A previous failed upload may have left a tombstone while
                # this digest was reserved; committed metadata now owns it.
                db.execute(
                    "DELETE FROM file_store_pending_gc WHERE sha256=?", (digest,)
                )
        except BaseException:
            # A callback/revocation/ENOSPC failure can happen AFTER the
            # canonical link is created. Never leave an unreferenced blob
            # consuming disk indefinitely, but never unlink a shared blob
            # while other writers hold reservations or committed references.
            with self._lock, self._conn() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "DELETE FROM file_store_reservations WHERE token=?", (token,)
                )
                if created_link and digest is not None:
                    refs = db.execute(
                        "SELECT COUNT(*) FROM stored_files WHERE sha256=?",
                        (digest,),
                    ).fetchone()[0]
                    if not refs:
                        db.execute(
                            "INSERT OR IGNORE INTO file_store_pending_gc"
                            "(sha256,created_epoch) VALUES (?,?)",
                            (digest, int(time.time())),
                        )
            if created_link and digest is not None:
                self._finalize_pending_gc(digest)
            raise
        finally:
            # Remove only this worker's private staging name. A crashed worker
            # leaves a time-bounded .incoming orphan, never a partial file row.
            try:
                incoming.unlink(missing_ok=True)
            except OSError:
                pass
        return self.get_info(fid)

    def save_bytes(
        self,
        *,
        owner_id: str,
        filename: str,
        data: bytes,
        project_id: str | None = None,
        media_type: str | None = None,
        description: str = "",
        tags: list[str] | None = None,
        file_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise FileStoreError("file data must be bytes")
        return self.save_stream(
            owner_id=owner_id,
            filename=filename,
            stream=io.BytesIO(data),
            project_id=project_id,
            media_type=media_type,
            description=description,
            tags=tags,
            file_id=file_id,
        )

    def save_base64(self, *, content_base64: str, **kwargs: Any) -> dict[str, Any]:
        raw = str(content_base64 or "").strip()
        if len(raw) > ((self.max_bytes + 2) // 3) * 4 + 16:
            raise FileStoreError("base64 payload exceeds configured file-size limit")
        try:
            data = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise FileStoreError("content_base64 is not valid base64") from exc
        return self.save_bytes(data=data, **kwargs)

    def save_text(self, *, content: str, media_type: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self.save_bytes(
            data=str(content).encode("utf-8"),
            media_type=media_type or "text/plain; charset=utf-8",
            **kwargs,
        )

    def get_info(self, file_id: str) -> dict[str, Any]:
        with self._conn(read_only=True) as conn:
            row = conn.execute("SELECT * FROM stored_files WHERE id=?", (str(file_id),)).fetchone()
        if not row:
            raise FileStoreError("stored file not found")
        return self._snapshot(row)

    def list_files(
        self,
        *,
        owner_id: str | None = None,
        project_id: str | None = None,
        include_global: bool = True,
        tag: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        args: list[Any] = []
        if owner_id:
            where.append("owner_id=?")
            args.append(str(owner_id))
        if project_id is not None:
            if include_global:
                where.append("(project_id=? OR project_id IS NULL)")
                args.append(str(project_id))
            else:
                where.append("project_id=?")
                args.append(str(project_id))
        requested_limit = max(1, min(int(limit), 1000))
        requested_offset = max(0, int(offset))
        sql = "SELECT * FROM stored_files" + (
            " WHERE " + " AND ".join(where) if where else ""
        ) + " ORDER BY updated_at DESC"
        if not tag:
            with self._conn(read_only=True) as conn:
                return [
                    self._snapshot(row) for row in conn.execute(
                        sql + " LIMIT ? OFFSET ?", (*args, requested_limit, requested_offset)
                    )
                ]
        # In v10 FILE_STORE_MAX_FILES can be much larger than the old 10k
        # clamp. Never materialize up to millions of rows just to filter tags
        # after pagination: scan the database cursor in bounded batches and
        # stop once the requested matching page has been collected.
        wanted = str(tag).strip().lower()
        matched = 0
        items: list[dict[str, Any]] = []
        with self._conn(read_only=True) as conn:
            cursor = conn.execute(sql, args)
            while rows := cursor.fetchmany(256):
                for record in rows:
                    item = self._snapshot(record)
                    if wanted not in item.get("tags", []):
                        continue
                    if matched >= requested_offset:
                        items.append(item)
                        if len(items) >= requested_limit:
                            return items
                    matched += 1
        return items

    def resolve_blob(self, file_id: str) -> tuple[dict[str, Any], Path]:
        """Resolve one canonical content-addressed blob without loading its bytes into memory."""
        info = self.get_info(file_id)
        path = self._blob_path(str(info["sha256"]))
        if path.parent.is_symlink() or path.is_symlink():
            raise FileStoreError("stored blob path is not a trusted regular file")
        try:
            actual_size = path.stat().st_size
        except FileNotFoundError as exc:
            raise FileStoreError("stored blob is missing from disk") from exc
        except OSError as exc:
            raise FileStoreError(f"stored blob could not be inspected: {exc}") from exc
        if actual_size != int(info["size_bytes"]):
            raise FileStoreError("stored blob failed size verification")
        return info, path

    def _read_bytes(self, file_id: str) -> tuple[dict[str, Any], bytes]:
        info, path = self.resolve_blob(file_id)
        try:
            data = path.read_bytes()
        except FileNotFoundError as exc:
            raise FileStoreError("stored blob is missing from disk") from exc
        if hashlib.sha256(data).hexdigest() != info["sha256"]:
            raise FileStoreError("stored blob failed integrity verification")
        return info, data

    def read_base64(self, file_id: str) -> dict[str, Any]:
        info = self.get_info(file_id)
        if int(info["size_bytes"]) > self.MAX_INLINE_BASE64_BYTES:
            raise FileStoreError(
                "file too large for in-band base64; use the authenticated "
                "file resource or streaming download instead"
            )
        info, data = self._read_bytes(file_id)
        return {"ok": True, "file": info, "content_base64": base64.b64encode(data).decode("ascii")}

    def read_text(self, file_id: str, *, max_chars: int | None = None) -> dict[str, Any]:
        """Validate all UTF-8 and SHA-256 without loading large blobs in RAM."""
        info, path = self.resolve_blob(file_id)
        limit = self.text_max_chars if max_chars is None else max(
            1, min(int(max_chars), self.text_max_chars)
        )
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        digest = hashlib.sha256()
        length = 0
        total_chars = 0
        prefix: list[str] = []
        prefix_chars = 0
        try:
            with path.open("rb") as handle:
                while data := handle.read(self.IO_CHUNK_BYTES):
                    digest.update(data)
                    length += len(data)
                    decoded = decoder.decode(data, final=False)
                    total_chars += len(decoded)
                    if prefix_chars < limit:
                        keep = decoded[:limit - prefix_chars]
                        prefix.append(keep)
                        prefix_chars += len(keep)
            decoded = decoder.decode(b"", final=True)
            total_chars += len(decoded)
            if prefix_chars < limit:
                keep = decoded[:limit - prefix_chars]
                prefix.append(keep)
                prefix_chars += len(keep)
        except UnicodeDecodeError as exc:
            raise FileStoreError(
                "file is not valid UTF-8 text; use get_file_base64 instead"
            ) from exc
        except FileNotFoundError as exc:
            raise FileStoreError("stored blob is missing from disk") from exc
        if length != int(info["size_bytes"]) or digest.hexdigest() != info["sha256"]:
            raise FileStoreError("stored blob failed integrity verification")
        return {
            "ok": True,
            "file": info,
            "text": "".join(prefix),
            "truncated": total_chars > limit,
            "returned_chars": prefix_chars,
            "total_chars": total_chars,
        }

    def update_metadata(
        self,
        file_id: str,
        *,
        filename: str | None = None,
        media_type: str | None = None,
        description: str | None = None,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        current = self.get_info(file_id)
        new_filename = _safe_filename(filename) if filename is not None else current["filename"]
        new_media = str(media_type).strip() if media_type is not None else current["media_type"]
        if not new_media or len(new_media) > 200 or any(ch in new_media for ch in "\r\n"):
            raise FileStoreError("invalid media_type")
        new_description = str(description).strip() if description is not None else current["description"]
        if len(new_description) > 4000:
            raise FileStoreError("description must be at most 4000 characters")
        new_tags = _clean_tags(tags) if tags is not None else current["tags"]
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE stored_files SET filename=?,media_type=?,description=?,tags_json=?,updated_at=? WHERE id=?",
                (new_filename, new_media, new_description, json.dumps(new_tags, ensure_ascii=False), _now(), str(file_id)),
            )
        return self.get_info(file_id)

    def delete(
        self, file_id: str, *,
        expected_sha256: str | None = None,
        before_commit: Callable[[], Any] | None = None,
    ) -> dict[str, Any]:
        """Delete one record under optional v10 authenticated commit guard.

        The exact digest precondition is always verified INSIDE the FileStore
        writer transaction. The original Core authenticated session guard
        spans this same transaction, serializing with concurrent revocations.
        Unqualified historical v9 calls retain their original semantics.
        """
        guard = nullcontext()
        if before_commit is not None:
            if not callable(before_commit):
                raise FileStoreError("trusted delete authority unavailable")
            supplied = before_commit()
            if supplied is not None:
                if (not callable(getattr(supplied, "__enter__", None))
                        or not callable(getattr(supplied, "__exit__", None))):
                    raise FileStoreError("invalid Core delete authority fence")
                guard = supplied
        if expected_sha256 is not None and (
            type(expected_sha256) is not str
            or len(expected_sha256) != 64
            or any(c not in "0123456789abcdef" for c in expected_sha256)
        ):
            raise FileStoreError("exact original SHA-256 delete precondition required")
        # Publish last-ref GC as durable tombstone under the SAME writer
        # transaction as metadata deletion. Concurrent uploads reserve a
        # digest first and prevent its orphan blob from being unlinked.
        with guard, self._lock, self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM stored_files WHERE id=?", (str(file_id),)
            ).fetchone()
            if row is None:
                raise FileStoreError("stored file not found")
            digest = str(row["sha256"])
            if expected_sha256 is not None and digest != expected_sha256:
                raise FileStoreError("stored file digest changed before authorized delete")
            conn.execute("DELETE FROM stored_files WHERE id=?", (str(file_id),))
            refs = int(conn.execute(
                "SELECT COUNT(*) FROM stored_files WHERE sha256=?", (digest,)
            ).fetchone()[0])
            reserved = int(conn.execute(
                "SELECT COUNT(*) FROM file_store_reservations WHERE sha256=?", (digest,)
            ).fetchone()[0])
            if not refs and not reserved:
                conn.execute(
                    "INSERT OR IGNORE INTO file_store_pending_gc(sha256,created_epoch) VALUES (?,?)",
                    (digest, int(time.time()))
                )
        blob_deleted = self._finalize_pending_gc(digest) if not refs and not reserved else False
        return {"ok": True, "deleted": str(file_id), "blob_deleted": blob_deleted}

    def raw_bytes(self, file_id: str) -> tuple[dict[str, Any], bytes]:
        """Trusted internal helper for MCP resources and authenticated dashboard operations."""
        return self._read_bytes(file_id)

    def status(self) -> dict[str, Any]:
        with self._conn(read_only=True) as conn:
            count, total, unique_blobs = conn.execute(
                "SELECT COUNT(*),COALESCE(SUM(size_bytes),0),COUNT(DISTINCT sha256) FROM stored_files"
            ).fetchone()
            reserved_count, reserved_bytes = conn.execute(
                "SELECT COUNT(*),COALESCE(SUM(size_bytes),0) FROM file_store_reservations"
            ).fetchone()
        available = max(0, self.max_total_bytes - int(total) - int(reserved_bytes))
        slots = max(0, self.max_files - int(count) - int(reserved_count))
        configured = self.max_bytes
        try:
            physical_free: int | None = shutil.disk_usage(self.root).free
        except OSError:
            physical_free = None
        effective = min(configured, available)
        if physical_free is not None:
            effective = min(effective, physical_free)
        config_source = (
            "explicit" if self._explicit_limits["FILE_STORE_MAX_BYTES"] is not None
            else self._settings.resolve("FILE_STORE_MAX_BYTES")["source"]
            if self._settings is not None
            else "environment" if "FILE_STORE_MAX_BYTES" in os.environ
            else "default"
        )
        return {
            "ok": True,
            "db_path": self.db_path,
            "root": str(self.root),
            "files": int(count),
            "logical_bytes": int(total),
            "unique_blobs": int(unique_blobs),
            "max_bytes_per_file": configured,
            "effective_max_file_bytes": effective if slots else 0,
            "available_file_slots": slots,
            "filesystem_free_bytes": physical_free,
            "max_total_bytes": self.max_total_bytes,
            "max_files": self.max_files,
            "text_max_chars": self.text_max_chars,
            "reserved_bytes": int(reserved_bytes),
            "reserved_uploads": int(reserved_count),
            "available_bytes": available,
            "dynamic_hard_max_bytes": available,
            "configuration_source": config_source,
            "restart_required": False,
        }

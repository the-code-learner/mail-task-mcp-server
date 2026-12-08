"""Read-only ACTUAL original Postmaster knowledge, scope, FTS and embedding probe.

This composes an optional FIFTH Core service under the original signed Access
and read-only FastMCP ASGI gate. It additionally verifies exact legacy
knowledge source -> staged-copy migration, including all original FTS5 shadow
tables, search content, revision history, scopes, tag links and raw embedding
BLOBs. No KnowledgeStore/KnowledgeScopeStore constructor is ever called by
an AUDIT: both constructors may create/migrate data.

All paths MUST reside under disposable OS temp on this development-only
surface. Source migration pins MUST come from a trusted independently
verified backup, not from the candidate itself. No promotion or live action.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import struct
import tempfile
from typing import Any
from urllib.parse import quote

from .core_candidate_file_store_probe_v10 import (
    FrozenFileStoreDenied,_path,_hash_inode,
)
from .core_candidate_copy_parity_v10 import (
    FrozenMigrationParityDenied,_check_frozen,_compare_one,
)
from .knowledge_store import KnowledgeStore
from .knowledge_scopes import KnowledgeScopeStore

_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_DB=512*1024*1024
_MAX_ROWS=75000
_MAX_CELL=8*1024*1024
_REQUIRED={
    "knowledge_items":{
        "id","owner_id","project_id","kind","title","content","priority",
        "always_include","enabled","metadata_json","revision","created_at","updated_at",
    },
    "knowledge_revisions":{"id","item_id","revision","snapshot_json","created_at","actor"},
    "knowledge_tags":{"tag","created_at"},
    "knowledge_item_tags":{"item_id","tag"},
    "knowledge_chunks":{
        "id","item_id","chunk_index","content","char_start","char_end",
        "embedding","embedding_dims","embedding_model","embedded_at",
    },
    "knowledge_fts":{"chunk_id","item_id","title","content","tags"},
    "knowledge_audit":{
        "id","item_id","owner_id","project_id","action","actor","details_json","created_at",
    },
    "knowledge_item_scopes":{"item_id","owner_id","project_id","is_primary","created_at"},
    "knowledge_scope_audit":{"id","item_id","action","details_json","created_at"},
}


class CoreV10KnowledgeReadinessDenied(RuntimeError):
    """Missing, mutated or incomplete original knowledge source and projections."""


@dataclass(frozen=True)
class KnowledgeSnapshotV10:
    original_logical_sha256: str
    original_items: int
    original_revision_rows: int
    original_chunks: int
    original_embedded_chunks: int
    original_scoped_links: int
    original_policy_rows: int
    production_ready: bool = False


@dataclass(frozen=True)
class FrozenKnowledgeParityV10:
    source_sha256: str
    target_sha256: str
    logical_sha256: str
    compared_original_tables: int
    compared_original_rows: int
    original_items: int
    original_embedded_chunks: int
    original_scoped_links: int
    source_pinned_offline_only: bool = True
    production_migration_authorized: bool = False


def _check_path(path:Path,*,frozen:bool=False,max_db_bytes:int=_MAX_DB)->Path:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=2**40
    ):
        raise CoreV10KnowledgeReadinessDenied("trusted bounded absolute knowledge DB required")
    try:
        _path(path,directory=False)
        root=Path(tempfile.gettempdir()).resolve(strict=True)
        if path==root or not path.is_relative_to(root):
            raise CoreV10KnowledgeReadinessDenied(
                "real knowledge staging must be disposable, never /data"
            )
        if path.stat().st_size>max_db_bytes:
            raise CoreV10KnowledgeReadinessDenied("knowledge state budget exceeded")
        for ancestor in path.parents:
            if ancestor==root:
                break
            if ancestor.is_symlink():
                raise CoreV10KnowledgeReadinessDenied("linked knowledge ancestor")
        if frozen and any(path.with_name(path.name+s).exists()
                          for s in ("-wal","-shm","-journal")):
            raise CoreV10KnowledgeReadinessDenied("original frozen knowledge still has WAL")
        return path
    except (OSError,FrozenFileStoreDenied) as exc:
        raise CoreV10KnowledgeReadinessDenied("unsafe original knowledge path") from exc


def _q(name:str)->str:
    if type(name) is not str or not 1<=len(name)<=128 or "\x00" in name:
        raise CoreV10KnowledgeReadinessDenied("unbounded original knowledge schema")
    return '"'+name.replace('"','""')+'"'


def _feed(h:Any,value:object)->None:
    if value is None:
        kind=b"N";raw=b""
    elif type(value) is int:
        kind=b"I";raw=str(value).encode("ascii")
    elif type(value) is float:
        kind=b"F";raw=value.hex().encode("ascii")
    elif type(value) is str:
        kind=b"T";raw=value.encode("utf-8","strict")
    elif type(value) is bytes:
        kind=b"B";raw=value
    else:
        raise CoreV10KnowledgeReadinessDenied("unsafe knowledge SQLite storage class")
    if len(raw)>_MAX_CELL:
        raise CoreV10KnowledgeReadinessDenied("unbounded original knowledge cell")
    h.update(kind+struct.pack(">Q",len(raw))+raw)


def _snapshot(db:sqlite3.Connection,*,max_rows:int)->KnowledgeSnapshotV10:
    if not db.in_transaction:
        raise CoreV10KnowledgeReadinessDenied("consistent knowledge transaction mandatory")
    if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
        raise CoreV10KnowledgeReadinessDenied("original knowledge SQLite integrity invalid")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise CoreV10KnowledgeReadinessDenied("original knowledge scope/tag FK broken")
    objects=list(db.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master "
        "WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name,tbl_name"
    ))
    if len(objects)>256:
        raise CoreV10KnowledgeReadinessDenied("unbounded original knowledge schema size")
    tables={row[1] for row in objects if row[0]=="table"}
    if not set(_REQUIRED)<=tables:
        raise CoreV10KnowledgeReadinessDenied("original knowledge/scopes/FTS schema missing")
    for table,expected in _REQUIRED.items():
        found={str(row[1]) for row in db.execute("PRAGMA table_info("+_q(table)+")")}
        if not expected<=found:
            raise CoreV10KnowledgeReadinessDenied("original knowledge schema fields incomplete")
    items=int(db.execute("SELECT COUNT(*) FROM knowledge_items").fetchone()[0])
    revisions=int(db.execute("SELECT COUNT(*) FROM knowledge_revisions").fetchone()[0])
    chunks=int(db.execute("SELECT COUNT(*) FROM knowledge_chunks").fetchone()[0])
    embeds=int(db.execute(
        "SELECT COUNT(*) FROM knowledge_chunks WHERE embedding IS NOT NULL"
    ).fetchone()[0])
    scopes=int(db.execute("SELECT COUNT(*) FROM knowledge_item_scopes").fetchone()[0])
    if max(items,revisions,chunks,scopes)>max_rows:
        raise CoreV10KnowledgeReadinessDenied("knowledge original row budget exhausted")
    if items and (
        db.execute("""
            SELECT 1 FROM knowledge_items i
            WHERE i.kind NOT IN ('memory','skill') OR i.revision<1
               OR i.owner_id='' OR i.title='' OR i.content=''
               OR i.enabled NOT IN (0,1) OR i.always_include NOT IN (0,1)
               OR (SELECT COUNT(*) FROM knowledge_item_scopes s
                   WHERE s.item_id=i.id AND s.is_primary=1)!=1
               OR NOT EXISTS(
                   SELECT 1 FROM knowledge_item_scopes s
                   WHERE s.item_id=i.id AND s.is_primary=1
                     AND s.owner_id=i.owner_id
                     AND s.project_id=COALESCE(i.project_id,''))
               OR NOT EXISTS(
                   SELECT 1 FROM knowledge_revisions r
                   WHERE r.item_id=i.id AND r.revision=i.revision)
               OR NOT EXISTS(
                   SELECT 1 FROM knowledge_chunks c WHERE c.item_id=i.id)
            LIMIT 1
        """).fetchone() is not None
    ):
        raise CoreV10KnowledgeReadinessDenied(
            "original memory/skill revision, ownership or primary scope missing"
        )
    if db.execute("""
        SELECT 1 FROM knowledge_item_scopes s
        LEFT JOIN knowledge_items i ON i.id=s.item_id
        WHERE i.id IS NULL OR s.is_primary NOT IN (0,1)
        LIMIT 1
    """).fetchone():
        raise CoreV10KnowledgeReadinessDenied("orphaned knowledge project scope")
    if db.execute("""
        SELECT 1 FROM knowledge_chunks c
        LEFT JOIN knowledge_items i ON i.id=c.item_id
        WHERE i.id IS NULL OR c.chunk_index<0
           OR c.char_start<0 OR c.char_end<c.char_start
           OR (c.embedding IS NULL AND (c.embedding_dims IS NOT NULL
                                       OR c.embedding_model IS NOT NULL))
           OR (c.embedding IS NOT NULL AND (
                c.embedding_dims IS NULL OR c.embedding_dims<=0
                OR c.embedding_model IS NULL OR c.embedding_model=''))
        LIMIT 1
    """).fetchone():
        raise CoreV10KnowledgeReadinessDenied("orphaned knowledge chunk or corrupt embedding")
    if db.execute("""
        SELECT 1 FROM knowledge_item_tags t
        LEFT JOIN knowledge_items i ON i.id=t.item_id
        LEFT JOIN knowledge_tags g ON g.tag=t.tag
        WHERE i.id IS NULL OR g.tag IS NULL
        LIMIT 1
    """).fetchone():
        raise CoreV10KnowledgeReadinessDenied("knowledge tags lost parent reference")
    # Preserve the actual FTS5 exposed projection, not only SQL rows in
    # knowledge_chunks. All FTS5 shadow posting/segment tables are also
    # hashed below, so a corruption of the inverted index changes evidence.
    if db.execute("SELECT COUNT(*) FROM knowledge_fts").fetchone()[0]!=chunks:
        raise CoreV10KnowledgeReadinessDenied("FTS original chunk count mismatch")
    if db.execute("""
        SELECT 1 FROM knowledge_fts f
        LEFT JOIN knowledge_chunks c ON c.id=f.chunk_id
        LEFT JOIN knowledge_items i ON i.id=f.item_id
        WHERE c.id IS NULL OR i.id IS NULL
           OR c.item_id!=f.item_id OR c.content!=f.content
           OR i.title!=f.title
        LIMIT 1
    """).fetchone():
        raise CoreV10KnowledgeReadinessDenied("FTS original item or text projection changed")
    # Original _tags_for() explicitly ORDERs by tag; avoid depending on
    # SQLite's unspecified group_concat iteration order or unsupported
    # correlated ORDER BY inside a derived table. Build a bounded
    # canonical projection once, then check every real FTS row.
    original_tags={}
    tracked_tags=0
    for item_id,tag in db.execute(
        "SELECT item_id,tag FROM knowledge_item_tags ORDER BY item_id,tag"
    ):
        tracked_tags+=1
        if tracked_tags>max_rows:
            raise CoreV10KnowledgeReadinessDenied("unbounded original tag links")
        original_tags.setdefault(item_id,[]).append(tag)
    for item_id,tags in db.execute("SELECT item_id,tags FROM knowledge_fts"):
        if tags!=" ".join(original_tags.get(item_id,[])):
            raise CoreV10KnowledgeReadinessDenied("original knowledge FTS tag projection changed")
    if db.execute("""
        SELECT 1 FROM knowledge_chunks c
        LEFT JOIN knowledge_fts f ON f.chunk_id=c.id AND f.item_id=c.item_id
        WHERE f.chunk_id IS NULL LIMIT 1
    """).fetchone():
        raise CoreV10KnowledgeReadinessDenied("original knowledge chunk missing FTS entry")
    h=hashlib.sha256(b"postmaster.v10.original-knowledge-logical.v1\0")
    count=0
    for kind,name,parent,ddl in objects:
        if kind not in {"table","index","view","trigger"}:
            raise CoreV10KnowledgeReadinessDenied("unexpected knowledge schema kind")
        for field in ("schema",kind,name,parent,ddl):
            _feed(h,field)
        if kind!="table":
            continue
        columns=list(db.execute("PRAGMA table_info("+_q(name)+")"))
        if not columns or len(columns)>100:
            raise CoreV10KnowledgeReadinessDenied("unverifiable knowledge source table")
        for column in columns:
            for field in column:
                _feed(h,field)
        select=",".join(_q(str(row[1])) for row in columns)
        row_hashes=[]
        for row in db.execute("SELECT "+select+" FROM "+_q(name)):
            count+=1
            if count>max_rows:
                raise CoreV10KnowledgeReadinessDenied("knowledge logical row budget exhausted")
            rh=hashlib.sha256(b"postmaster.v10.knowledge-original-row.v1\0")
            for value in row:
                _feed(rh,value)
            row_hashes.append(rh.digest())
        row_hashes.sort()
        _feed(h,name)
        _feed(h,len(row_hashes))
        for item in row_hashes:
            h.update(item)
    # Preserve future autoincrement identity floors even though SQLite
    # internals are excluded from the canonical user schema above.
    for name,value in db.execute(
        "SELECT name,seq FROM sqlite_sequence ORDER BY name"
    ):
        _feed(h,"sqlite_sequence")
        _feed(h,name)
        _feed(h,value)
    return KnowledgeSnapshotV10(
        original_logical_sha256=h.hexdigest(),
        original_items=items,original_revision_rows=revisions,
        original_chunks=chunks,original_embedded_chunks=embeds,
        original_scoped_links=scopes,original_policy_rows=count,
    )


def snapshot_actual_knowledge_v10(
    *,database:Path, frozen:bool=False,max_rows:int=_MAX_ROWS,
    max_db_bytes:int=_MAX_DB,
)->KnowledgeSnapshotV10:
    """Consistent WAL-aware original knowledge+scope DB, without constructors."""
    if type(max_rows) is not int or not 1<=max_rows<=500000:
        raise CoreV10KnowledgeReadinessDenied("invalid knowledge host row budget")
    path=_check_path(database,frozen=frozen,max_db_bytes=max_db_bytes)
    uri="file:"+quote(str(path),safe="/")+"?mode=ro"
    if frozen:
        uri+="&immutable=1"
    try:
        with closing(sqlite3.connect(uri,uri=True,timeout=5)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN")
            return _snapshot(db,max_rows=max_rows)
    except (sqlite3.Error,OSError,UnicodeError) as exc:
        raise CoreV10KnowledgeReadinessDenied(
            "original real knowledge read-only audit unavailable"
        ) from exc


class CoreV10LiveKnowledgeReadiness:
    """Actual original KnowledgeStore + KnowledgeScopeStore instance binding."""
    def __init__(
        self, *, knowledge_store:KnowledgeStore,
        original_scope_store:KnowledgeScopeStore,
        expected_logical_sha256:str, expected_items:int,
        expected_embedded_chunks:int,expected_scoped_links:int,
        explicit_development_opt_in:bool=False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(knowledge_store,KnowledgeStore)
            or not isinstance(original_scope_store,KnowledgeScopeStore)
            or type(knowledge_store.db_path) is not str
            or type(original_scope_store.db_path) is not str
            or knowledge_store.db_path!=original_scope_store.db_path
            or type(expected_logical_sha256) is not str
            or not _SHA.fullmatch(expected_logical_sha256)
            or type(expected_items) is not int or not 0<=expected_items<=500000
            or type(expected_embedded_chunks) is not int
            or not 0<=expected_embedded_chunks<=500000
            or type(expected_scoped_links) is not int
            or not 0<=expected_scoped_links<=500000
        ):
            raise CoreV10KnowledgeReadinessDenied(
                "host-pinned original KnowledgeStore+scope instances required"
            )
        self._knowledge=knowledge_store
        self._scopes=original_scope_store
        self._expected=expected_logical_sha256
        self._items=expected_items
        self._embedded=expected_embedded_chunks
        self._scoped=expected_scoped_links

    def verify_by_host(self)->KnowledgeSnapshotV10:
        observed=snapshot_actual_knowledge_v10(
            database=Path(self._knowledge.db_path),
        )
        if (
            not hmac.compare_digest(
                observed.original_logical_sha256,self._expected
            )
            or observed.original_items!=self._items
            or observed.original_embedded_chunks!=self._embedded
            or observed.original_scoped_links!=self._scoped
        ):
            raise CoreV10KnowledgeReadinessDenied(
                "real original memory, skills, embeddings or scopes drifted"
            )
        return observed


def prove_frozen_knowledge_migration_v10(
    *, original:Path, staged:Path,expected_original_database_sha256:str,
    max_rows:int=_MAX_ROWS,max_db_bytes:int=_MAX_DB,
)->FrozenKnowledgeParityV10:
    """Original frozen legacy knowledge/FTS/embeddings to staged copy parity.

    A source checksum must be obtained from an externally anchored V3
    backup manifest BEFORE staging. This function never computes its own
    trusted source pin and never opens running v9 volumes.
    """
    _check_path(original,frozen=True,max_db_bytes=max_db_bytes)
    _check_path(staged,frozen=True,max_db_bytes=max_db_bytes)
    try:
        pinned=_check_frozen(original,expected_original_database_sha256,
                             limit=max_db_bytes)
        target,_=_hash_inode(staged,max_bytes=max_db_bytes)
        _check_frozen(staged,target,limit=max_db_bytes)
        old=snapshot_actual_knowledge_v10(
            database=original,frozen=True,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        new=snapshot_actual_knowledge_v10(
            database=staged,frozen=True,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        tables,rows,original_rows_digest=_compare_one(
            store="knowledge",source=original,target=staged,
            max_rows=max_rows,
        )
        # Additive target table/column data may differ, but every
        # ORIGINAL source column/row, embedded vector and FTS5 segment
        # must still compare EXACTLY. Original SQLite sequences may only
        # advance, never regress (enforced by _compare_one).
        _check_frozen(original,pinned,limit=max_db_bytes)
        _check_frozen(staged,target,limit=max_db_bytes)
        binding=hashlib.sha256((
            "postmaster.v10.knowledge-frozen-migration.v1|"
            +old.original_logical_sha256+"|"+original_rows_digest
        ).encode("ascii")).hexdigest()
        return FrozenKnowledgeParityV10(
            source_sha256=pinned,target_sha256=target,
            logical_sha256=binding,compared_original_tables=tables,
            compared_original_rows=rows,original_items=old.original_items,
            original_embedded_chunks=old.original_embedded_chunks,
            original_scoped_links=old.original_scoped_links,
        )
    except (FrozenFileStoreDenied,FrozenMigrationParityDenied,
            sqlite3.Error) as exc:
        raise CoreV10KnowledgeReadinessDenied(
            "original knowledge source-to-staged parity cannot be proven"
        ) from exc


__all__=[
    "CoreV10KnowledgeReadinessDenied","KnowledgeSnapshotV10",
    "FrozenKnowledgeParityV10","CoreV10LiveKnowledgeReadiness",
    "snapshot_actual_knowledge_v10",
    "prove_frozen_knowledge_migration_v10",
]

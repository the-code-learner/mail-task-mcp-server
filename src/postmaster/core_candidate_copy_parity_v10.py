"""Host-only OFFLINE losslessness proof for three ORIGINAL v9-compatible stores.

Companion to the independent immutable FileStore/Scheduler/Tracking validators:
* compare every original *user* table's exact original columns and every
  typed row against a migration STAGED COPY, without modifying either side;
* preserve original autoincrement sequence floors;
* verify complete FileStore blobs on BOTH source and destination;
* reconcile active original stored-file tracked links against exact original
  content, owner/project/creation metadata in both snapshots;
* require pre-pinned source database SHA-256 values from the trusted host.

The resulting hash is NOT signed and does NOT prove all v9 data categories,
real service health, system config/secret migration or production rollback.
It must never be invoked on a running v9/Portainer database: first take
separately frozen, WAL-consistent snapshots with an independent backup tool.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import struct
from typing import Mapping
from urllib.parse import quote

from .core_candidate_file_store_probe_v10 import (
    FrozenFileStoreDenied, _path, _hash_inode,
    audit_original_frozen_filestore_v10,
)
from .core_candidate_operational_probes_v10 import (
    audit_original_frozen_scheduler_v10,
    audit_original_frozen_tracking_v10,
    FrozenOperationalStateDenied,
)

_STORE_NAMES=("file_store","scheduler","tracking")
_MAX_ROWS=150000
_MAX_DB_BYTES=512*1024*1024
_MAX_CELL_BYTES=8*1024*1024
_DEFAULT_TABLES=frozenset({"stored_files","file_store_reservations","file_store_pending_gc"})


class FrozenMigrationParityDenied(RuntimeError):
    """Source/target mismatch, unsafe frozen image, or missing original data."""


@dataclass(frozen=True)
class FrozenThreeStoreParityV10:
    source_digest_sha256: str
    staged_digest_sha256: str
    logical_parity_sha256: str
    compared_tables: int
    compared_rows: int
    verified_original_file_blobs: int
    verified_staged_file_blobs: int
    active_tracked_file_links: int
    three_store_only: bool = True
    production_migration_authorized: bool = False


def _quote(name:str)->str:
    return '"' + name.replace('"','""') + '"'


def _check_frozen(path:Path,expected_sha:str, *, limit:int)->str:
    if type(expected_sha) is not str or len(expected_sha)!=64 or any(
        c not in "0123456789abcdef" for c in expected_sha
    ):
        raise FrozenMigrationParityDenied("trusted host source SHA-256 pin required")
    try:
        _path(path,directory=False)
        if any(path.with_name(path.name+s).exists() for s in ("-wal","-shm","-journal")):
            raise FrozenMigrationParityDenied("frozen database has a pending journal")
        digest,_=_hash_inode(path,max_bytes=limit)
        if not hmac.compare_digest(digest,expected_sha):
            raise FrozenMigrationParityDenied("source database SHA-256 has changed")
        return digest
    except FrozenFileStoreDenied as exc:
        raise FrozenMigrationParityDenied("unsafe frozen source/target snapshot inode") from exc


def _tables(conn:sqlite3.Connection)->dict[str,tuple[str,...]]:
    result={}
    for (name,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ):
        if type(name) is not str or name.startswith("sqlite_"):
            continue
        result[name]=tuple(str(row[1]) for row in conn.execute(
            "PRAGMA table_info("+_quote(name)+")"
        ))
        if len(set(result[name]))!=len(result[name]) or not result[name]:
            raise FrozenMigrationParityDenied("original schema contains uncheckable columns")
    return result


def _typed_value_digest(h:object,v:object)->int:
    if v is None:
        marker=b"N";raw=b""
    elif type(v) is int:
        marker=b"I";raw=str(v).encode("ascii")
    elif type(v) is float:
        marker=b"F";raw=v.hex().encode("ascii")
    elif type(v) is str:
        marker=b"T";raw=v.encode("utf-8")
    elif type(v) is bytes:
        marker=b"B";raw=v
    else:
        raise FrozenMigrationParityDenied("unverifiable original SQLite storage class")
    if len(raw)>_MAX_CELL_BYTES:
        raise FrozenMigrationParityDenied("unbounded original SQLite value")
    h.update(marker+struct.pack(">Q",len(raw))+raw)
    return len(raw)


def _rows_hashes(
    db:sqlite3.Connection,table:str,columns:tuple[str,...], *,
    max_rows:int,
)->tuple[str,...]:
    selection=",".join(_quote(name) for name in columns)
    cur=db.execute(
        "SELECT "+selection+" FROM "+_quote(table)
    )
    hashes=[]
    for row in cur:
        if len(hashes)>=max_rows:
            raise FrozenMigrationParityDenied("original comparison row budget exceeded")
        h=hashlib.sha256(b"postmaster.v10.original-table-row.v1\0")
        for value in row:
            _typed_value_digest(h,value)
        hashes.append(h.hexdigest())
    hashes.sort()
    return tuple(hashes)


def _seq_floors(source:sqlite3.Connection,target:sqlite3.Connection)->None:
    def get(conn):
        exists=conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
        ).fetchone()
        if not exists:
            return {}
        return {str(name):int(seq) for name,seq in conn.execute(
            "SELECT name,seq FROM sqlite_sequence"
        )}
    old,new=get(source),get(target)
    for table,floor in old.items():
        if new.get(table,-1)<floor:
            raise FrozenMigrationParityDenied("original autoincrement sequence regressed")


def _compare_one(
    *, store:str,source:Path,target:Path,max_rows:int,
)->tuple[int,int,str]:
    old_uri="file:"+quote(str(source),safe="/")+"?mode=ro&immutable=1"
    new_uri="file:"+quote(str(target),safe="/")+"?mode=ro&immutable=1"
    with closing(sqlite3.connect(old_uri,uri=True)) as old:
        with closing(sqlite3.connect(new_uri,uri=True)) as new:
            for db in (old,new):
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                    raise FrozenMigrationParityDenied("original/target SQLite integrity failed")
            old_tables=_tables(old)
            new_tables=_tables(new)
            if set(old_tables)-set(new_tables):
                raise FrozenMigrationParityDenied("target dropped original SQLite tables")
            if store=="file_store" and not _DEFAULT_TABLES<=set(old_tables):
                raise FrozenMigrationParityDenied("original FileStore table missing")
            compared=0
            rows=0
            aggregate=hashlib.sha256(
                ("postmaster.v10.three-store-row-parity.v1|"+store+"\n").encode()
            )
            for table,columns in sorted(old_tables.items()):
                if not set(columns)<=set(new_tables[table]):
                    raise FrozenMigrationParityDenied("target dropped original SQLite fields")
                if rows>=max_rows:
                    raise FrozenMigrationParityDenied("original migration row budget exceeded")
                original=_rows_hashes(old,table,columns,max_rows=max_rows-rows)
                migrated=_rows_hashes(new,table,columns,max_rows=max_rows-rows)
                if original!=migrated:
                    raise FrozenMigrationParityDenied("original source row data lost or changed")
                aggregate.update(_quote(table).encode("utf-8")+b"\0")
                aggregate.update(struct.pack(">Q",len(original)))
                for digest in original:
                    aggregate.update(bytes.fromhex(digest))
                compared+=1
                rows+=len(original)
            _seq_floors(old,new)
            return compared,rows,aggregate.hexdigest()


def _file_link_scope(
    *,analytics_db:Path,file_db:Path, max_links:int,
)->int:
    analytics_uri="file:"+quote(str(analytics_db),safe="/")+"?mode=ro&immutable=1"
    file_uri="file:"+quote(str(file_db),safe="/")+"?mode=ro&immutable=1"
    with closing(sqlite3.connect(analytics_uri,uri=True)) as analytics:
        with closing(sqlite3.connect(file_uri,uri=True)) as files:
            analytics.execute("PRAGMA query_only=ON")
            files.execute("PRAGMA query_only=ON")
            field_names={
                str(row[1]) for row in analytics.execute(
                    "PRAGMA table_info(generic_tracking_links)"
                )
            }
            required={
                "id","owner_id","project_id","target_type","status",
                "stored_file_id","stored_file_sha256",
                "stored_file_created_at","stored_file_size_bytes",
            }
            if not required<=field_names:
                raise FrozenMigrationParityDenied("old stored-file tracking adapter required")
            rows=analytics.execute("""
                SELECT owner_id,project_id,status,stored_file_id,
                       stored_file_sha256,stored_file_created_at,
                       stored_file_size_bytes
                FROM generic_tracking_links
                WHERE target_type='stored_file'
            """)
            number=0
            for owner,project,status,file_id,sha,created_at,size in rows:
                number+=1
                if number>max_links:
                    raise FrozenMigrationParityDenied("tracked stored-file budget exceeded")
                if (
                    type(owner) is not str or not owner
                    or type(file_id) is not str or not file_id
                    or type(sha) is not str or len(sha)!=64
                    or type(created_at) is not str or not created_at
                    or type(size) is not int or size<0
                ):
                    raise FrozenMigrationParityDenied("stored-file capability metadata invalid")
                original=files.execute(
                    "SELECT owner_id,project_id,sha256,created_at,size_bytes "
                    "FROM stored_files WHERE id=?",(file_id,),
                ).fetchone()
                if original is None:
                    # Revoked links can legitimately retain the history of
                    # deleted file incarnations, but active broken links
                    # require explicit operator review before cutover.
                    if status=="revoked":
                        continue
                    raise FrozenMigrationParityDenied(
                        "active original tracked stored-file link has no backing file"
                    )
                if (
                    original[0]!=owner or original[1] not in {None,project}
                    or original[2]!=sha or original[3]!=created_at
                    or original[4]!=size
                ):
                    if status=="revoked":
                        # Historic dead capability must still be preserved in
                        # the original tracking table's row parity.
                        continue
                    raise FrozenMigrationParityDenied(
                        "tracked stored-file token points to changed incarnation/scope"
                    )
            return number


def prove_frozen_three_store_parity_v10(
    *,original:Mapping[str,Path],staged:Mapping[str,Path],
    expected_original_database_sha256:Mapping[str,str],
    original_file_root:Path,staged_file_root:Path,
    max_db_bytes:int=_MAX_DB_BYTES,max_rows:int=_MAX_ROWS,
) -> FrozenThreeStoreParityV10:
    """Fully compare original rows/blobs in 3 separately frozen data copies.

    Source SHA pins MUST have been attested from a trusted source before
    migration. In particular: do not compute them from the proposed target,
    or use these unsigned digests as proof of anti-rollback.
    """
    if (
        set(original)!=set(_STORE_NAMES)
        or set(staged)!=set(_STORE_NAMES)
        or set(expected_original_database_sha256)!=set(_STORE_NAMES)
        or type(max_rows) is not int or not 1<=max_rows<=2_000_000
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=2**40
    ):
        raise FrozenMigrationParityDenied("all three original/target host snapshots required")
    original_sha={}
    staged_sha={}
    try:
        for name in _STORE_NAMES:
            if not isinstance(original[name],Path) or not isinstance(staged[name],Path):
                raise FrozenMigrationParityDenied("staged database path must be trusted")
            original_sha[name]=_check_frozen(
                original[name],expected_original_database_sha256[name],
                limit=max_db_bytes,
            )
            target_digest,_=_hash_inode(
                _path(staged[name],directory=False),max_bytes=max_db_bytes,
            )
            staged_sha[name]=_check_frozen(
                staged[name],target_digest,limit=max_db_bytes,
            )
        old_file=audit_original_frozen_filestore_v10(
            database=original["file_store"],store_root=original_file_root,
            max_read_bytes=max_db_bytes,max_files=max_rows,
        )
        new_file=audit_original_frozen_filestore_v10(
            database=staged["file_store"],store_root=staged_file_root,
            max_read_bytes=max_db_bytes,max_files=max_rows,
        )
        original_sched=audit_original_frozen_scheduler_v10(
            database=original["scheduler"],max_db_bytes=max_db_bytes,
            max_rows=max_rows,
        )
        staged_sched=audit_original_frozen_scheduler_v10(
            database=staged["scheduler"],max_db_bytes=max_db_bytes,
            max_rows=max_rows,
        )
        original_tracking=audit_original_frozen_tracking_v10(
            database=original["tracking"],max_db_bytes=max_db_bytes,
            max_rows=max_rows,
        )
        staged_tracking=audit_original_frozen_tracking_v10(
            database=staged["tracking"],max_db_bytes=max_db_bytes,
            max_rows=max_rows,
        )
        # Receipts ensure all logical original content is readable and
        # structurally valid independently, before the row-by-row compare.
        old_links=_file_link_scope(
            analytics_db=original["tracking"],file_db=original["file_store"],
            max_links=max_rows,
        )
        new_links=_file_link_scope(
            analytics_db=staged["tracking"],file_db=staged["file_store"],
            max_links=max_rows,
        )
        if new_links!=old_links:
            raise FrozenMigrationParityDenied("original tracking capability count changed")
        compared_tables=0
        compared_rows=0
        roots=[]
        for name in _STORE_NAMES:
            tabs,rows,root=_compare_one(
                store=name,source=original[name],target=staged[name],
                max_rows=max_rows-compared_rows,
            )
            compared_tables+=tabs
            compared_rows+=rows
            roots.append([name,root])
        # Prevent source/target DB mutation even after the last row compare.
        for name in _STORE_NAMES:
            if _check_frozen(original[name],original_sha[name],limit=max_db_bytes)!=original_sha[name]:
                raise FrozenMigrationParityDenied("original source changed")
            if _check_frozen(staged[name],staged_sha[name],limit=max_db_bytes)!=staged_sha[name]:
                raise FrozenMigrationParityDenied("original target changed")
        canonical=json.dumps({
            "domain":"postmaster.v10.frozen-three-store-parity.v1",
            "root_digests":roots,
            "original_evidence":[old_file.evidence_sha256,
                                 original_sched.evidence_sha256,
                                 original_tracking.evidence_sha256],
            "migrated_evidence":[new_file.evidence_sha256,
                                 staged_sched.evidence_sha256,
                                 staged_tracking.evidence_sha256],
        },sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        source_baseline=hashlib.sha256(json.dumps(
            original_sha,sort_keys=True,separators=(",",":")
        ).encode("ascii")).hexdigest()
        target_baseline=hashlib.sha256(json.dumps(
            staged_sha,sort_keys=True,separators=(",",":")
        ).encode("ascii")).hexdigest()
        return FrozenThreeStoreParityV10(
            source_digest_sha256=source_baseline,
            staged_digest_sha256=target_baseline,
            logical_parity_sha256=hashlib.sha256(canonical).hexdigest(),
            compared_tables=compared_tables,
            compared_rows=compared_rows,
            verified_original_file_blobs=old_file.unique_blobs,
            verified_staged_file_blobs=new_file.unique_blobs,
            active_tracked_file_links=old_links,
        )
    except (FrozenFileStoreDenied,FrozenOperationalStateDenied,sqlite3.Error) as exc:
        raise FrozenMigrationParityDenied("three-store offline parity cannot be proven") from exc


__all__=[
    "FrozenMigrationParityDenied","FrozenThreeStoreParityV10",
    "prove_frozen_three_store_parity_v10",
]

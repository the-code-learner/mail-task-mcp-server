"""Manifest-bound read-only verification of the original native Structured Data DB.

This is a ninth-store migration preview, not authorization to activate the
existing eight-store runtime. Never whitelist an unknown SQLite by filename.
The existing complete inventory gate remains fail-closed until the private
derivative and runtime consume this independently verified native store.
"""
from __future__ import annotations

from contextlib import contextmanager, closing
import hashlib
from pathlib import Path
import re
import sqlite3
import stat

from v10_state_path_audit import _parse_legacy_path
from v10_state_transition import verify_upgrade_stage
from v10_strict_four_store_preflight import _pinned_backup_records,_require_record
from v10_migration_safety import _fingerprint

_KEY="POSTMASTER_STRUCTURED_DATA_DB"
_DEFAULT=b"/data/structured-data-v980.db"
_REQUIRED=frozenset({"sd_tables","sd_columns","sd_migrations","sd_audit","sd_idempotency",
                     "sd_overrides","sd_memory_links","sd_views"})
_PHYSICAL=re.compile(r"pm_[a-f0-9]{28}\Z")
_MAX_TABLES=10000


class OriginalStructuredDataDenied(PermissionError):
    """Fixed diagnostic without original data, table names or paths."""


def _deny():
    raise OriginalStructuredDataDenied("original native structured data backup verification refused") from None


def _paths(old,new,backup,stage,index):
    raw=old.get(_KEY,_DEFAULT)
    if type(raw) is not bytes or new.get(_KEY,_DEFAULT)!=raw:_deny()
    scope,relative=_parse_legacy_path(raw)
    if scope!="data" or not relative:_deny()
    src=backup/"data"/relative;dst=stage/"data"/relative
    for root,path in ((backup/"data",src),(stage/"data",dst)):
        if root.resolve(strict=True)!=root or not path.is_relative_to(root):_deny()
        if path.resolve(strict=False)!=path:_deny()
    # An absent configured source with a real default store is not empty.
    if relative!="structured-data-v980.db" and "structured-data-v980.db" in index:
        _deny()
    if relative not in index:
        # Only the implicit never-created default may be absent. An
        # explicitly configured store needs an operator resolution.
        if _KEY in old or _KEY in new or src.exists() or dst.exists():_deny()
        return None
    pin=_require_record(index=index,relative=relative,kind="sqlite")
    record=index[relative]
    if (record.get("integrity")!="ok" or type(record.get("logical_sha256")) is not str
        or re.fullmatch(r"[a-f0-9]{64}",record["logical_sha256"]) is None):_deny()
    if src.resolve(strict=True)!=src or dst.resolve(strict=True)!=dst:_deny()
    s=src.stat();d=dst.stat()
    if (not stat.S_ISREG(s.st_mode) or not stat.S_ISREG(d.st_mode)
        or s.st_nlink!=1 or d.st_nlink!=1 or (s.st_dev,s.st_ino)==(d.st_dev,d.st_ino)
        or any(p.with_name(p.name+suffix).exists() or p.with_name(p.name+suffix).is_symlink()
               for p in (src,dst) for suffix in ("-wal","-shm","-journal"))
        or _fingerprint(src)[0]!=pin or _fingerprint(dst)[0]!=pin):_deny()
    return src,dst,pin,record["logical_sha256"]


def _schema(db):
    if (db.execute("PRAGMA query_only").fetchone()[0]!=1
        or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
        or db.execute("PRAGMA foreign_key_check").fetchone() is not None):_deny()
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not _REQUIRED<=tables:_deny()
    if db.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view') OR (type='table' AND upper(ltrim(sql)) LIKE 'CREATE VIRTUAL TABLE%') LIMIT 1").fetchone():_deny()
    metadata=db.execute("SELECT id,owner_id,project_id,logical_name,physical_name FROM sd_tables ORDER BY id").fetchmany(_MAX_TABLES+1)
    if len(metadata)>_MAX_TABLES:_deny()
    physical=set();row_count=0
    for tid,owner,project,logical,name in metadata:
        if not all(type(v) is str and v for v in (tid,owner,project,logical,name)):_deny()
        expected="pm_"+hashlib.sha256((owner+"\0"+project+"\0"+logical).encode("utf-8")).hexdigest()[:28]
        if (name!=expected or not _PHYSICAL.fullmatch(name) or name in physical or name not in tables):_deny()
        columns={r[1] for r in db.execute('PRAGMA table_info("'+name+'")')}
        declared={r[0] for r in db.execute("SELECT name FROM sd_columns WHERE table_id=?",(tid,))}
        if "__pm_row_id" not in columns or not declared or columns!=declared|{"__pm_row_id"}:_deny()
        physical.add(name)
        row_count+=db.execute('SELECT COUNT(*) FROM "'+name+'"').fetchone()[0]
    # Do not silently adopt a foreign table inside a file with the right
    # name. Original service uses eight metadata tables and pm_* tables.
    if tables-_REQUIRED-physical-{"sqlite_sequence","sqlite_stat1","sqlite_stat4"}:_deny()
    counts={name:db.execute("SELECT COUNT(*) FROM "+name).fetchone()[0]
            for name in sorted(_REQUIRED)}
    return {"native_tables":len(physical),"native_rows":row_count,"metadata_counts":counts}


@contextmanager
def verified_original_structured_data(*,backup:Path,stage:Path,expected_manifest_sha256:str,
                                      old_environment,candidate_environment):
    """Yield a query-only original source and redacted receipt, or None.

    Both roots must be the same externally pinned V3 snapshot/stage. The
    original source remains immutable; consumers must not retain the
    connection. No active runtime, no secret output, no writer creation.
    """
    try:
        index=_pinned_backup_records(backup=backup,manifest_sha256=expected_manifest_sha256)
        if not verify_upgrade_stage(backup,stage,expected_manifest_sha256=expected_manifest_sha256)["ok"]:_deny()
        paths=_paths(old_environment,candidate_environment,backup,stage,index)
        if paths is None:
            yield None,{"state":"implicit_default_absent","native_tables":0,"native_rows":0,
                        "runtime_admission_verified":False,"live_cutover_authorized":False}
            return
        src,dst,pin,logical=paths
        with closing(sqlite3.connect(src.as_uri()+"?mode=ro&immutable=1",uri=True)) as a, \
             closing(sqlite3.connect(dst.as_uri()+"?mode=ro&immutable=1",uri=True)) as b:
            for db in (a,b):
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
            report=_schema(a)
            if report!=_schema(b):_deny()
            receipt={"state":"verified_native_snapshot_and_stage","physical_sha256":pin,
                     "logical_sha256":logical,**report,"runtime_admission_verified":False,
                     "live_cutover_authorized":False}
            yield a,receipt
            if _schema(a)!=report or _schema(b)!=report or _fingerprint(src)[0]!=pin or _fingerprint(dst)[0]!=pin:_deny()
    except Exception:
        _deny()


def audit_original_structured_data_backup(**kwargs):
    with verified_original_structured_data(**kwargs) as (_,receipt):
        return receipt

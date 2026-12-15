"""Manifest-bound read-only verification of the original native Structured Data DB.

This is a ninth-store migration preview, not authorization to activate the
existing eight-store runtime. Never whitelist an unknown SQLite by filename.
The existing complete inventory gate remains fail-closed until the private
derivative and runtime consume this independently verified native store.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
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


@dataclass(frozen=True)
class VerifiedNativeStructuredSource:
    """One host-owned pair of original snapshot/stage handles.

    The staged FD is also the only admitted source of the private byte
    copy. This is not a full runtime mount or a signed generation.
    """
    backup_store:object
    stage_store:object
    owner_pid:int
    schema_report:dict

    def prove_physical_unchanged(self):
        """FD/path proof safe for the original SDK's synchronous worker."""
        if self.owner_pid!=os.getpid():_deny()
        for store in (self.backup_store,self.stage_store):
            _assert_pinned_store(store)

    def prove_unchanged(self):
        # SQLite handles remain owned by the opening Core thread. The
        # service lease can use the physical proof in SDK worker threads;
        # immutable native schema is checked on the owning thread.
        self.prove_physical_unchanged()
        for store in (self.backup_store,self.stage_store):
            if _schema(store.connection)!=self.schema_report:_deny()
        self.prove_physical_unchanged()


def _assert_pinned_store(store):
    # Reuse the exact original Core mount/derivative identity and digest
    # vocabulary. Never let a verified name stand in for the kernel inode.
    from v10_original_stage_sqlite_core_mount import _identity
    from v10_original_eight_db_private_derivative import _fd_sha256
    path=store.path
    st=os.fstat(store.fd)
    identity=(st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,
              st.st_size,st.st_ctime_ns,st.st_mtime_ns)
    if (path.resolve(strict=True)!=path or identity!=store.identity
        or _identity(path)!=store.identity
        or any(path.with_name(path.name+suffix).exists()
               or path.with_name(path.name+suffix).is_symlink()
               for suffix in ("-wal","-shm","-journal"))
        or _fd_sha256(store.fd,store.identity[5])!=store.physical_sha256
        or _identity(path)!=store.identity):_deny()
    st=os.fstat(store.fd)
    if (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,
        st.st_size,st.st_ctime_ns,st.st_mtime_ns)!=store.identity:_deny()


@contextmanager
def _open_pinned_native_store(path,relative,pin):
    from v10_original_stage_sqlite_core_mount import _identity,_ImmutableStore
    ident=_identity(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    db=None
    try:
        # SQLite opens its own handle. Check the original pathname and
        # exact held descriptor before and after the read-only open.
        from v10_original_eight_db_private_derivative import _fd_sha256
        st=os.fstat(fd)
        if ((st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,
             st.st_size,st.st_ctime_ns,st.st_mtime_ns)!=ident
            or _identity(path)!=ident or _fd_sha256(fd,ident[5])!=pin):_deny()
        db=sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        count=db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        if type(count) is not int or count<1:_deny()
        item=_ImmutableStore("structured_data",path,relative,pin,ident,fd,db,count)
        _assert_pinned_store(item)
        yield item
    finally:
        try:
            if db is not None:db.close()
        finally:
            os.close(fd)


@contextmanager
def mount_verified_original_structured_data(*,backup:Path,stage:Path,expected_manifest_sha256:str,
                                            old_environment,candidate_environment):
    """Hold verified ninth-store snapshot and stage FDs for host-only use.

    Absent implicit default is distinct from a malformed or missing explicit
    store. No original writer or activation authority is created.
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
        relative=dst.relative_to(stage/"data").as_posix()
        with _open_pinned_native_store(src,relative,pin) as a, \
             _open_pinned_native_store(dst,relative,pin) as b:
            if a.identity[:2]==b.identity[:2]:_deny()
            report=_schema(a.connection)
            if report!=_schema(b.connection):_deny()
            mounted=VerifiedNativeStructuredSource(a,b,os.getpid(),report)
            mounted.prove_unchanged()
            receipt={"state":"verified_native_snapshot_and_stage","physical_sha256":pin,
                     "logical_sha256":logical,**report,"runtime_admission_verified":False,
                     "live_cutover_authorized":False}
            try:
                yield mounted,receipt
            finally:
                mounted.prove_unchanged()
    except Exception:
        _deny()


@contextmanager
def verified_original_structured_data(**kwargs):
    """Compatibility query-only projection of the same pinned source mount."""
    with mount_verified_original_structured_data(**kwargs) as (mounted,receipt):
        yield (None if mounted is None else mounted.backup_store.connection),receipt


def audit_original_structured_data_backup(**kwargs):
    with verified_original_structured_data(**kwargs) as (_,receipt):
        return receipt


@contextmanager
def mount_offline_staged_original_structured_data(*,offline_install_parameters,
                                                  explicit_development_opt_in=False):
    """Only a genuine ninth-stage HMAC transaction can enter this mount.

    Does not change the existing eight-store boot/activation path. No
    caller-provided database path, precomputed receipt or source override.
    """
    from v10_original_complete_offline_install_workflow import (
        verify_original_v10_complete_offline_install,
    )
    from v10_external_config_audit import read_private_env_values
    try:
        if (explicit_development_opt_in is not True
            or type(offline_install_parameters) is not dict
            or offline_install_parameters.get("mode")!="upgrade"
            or offline_install_parameters.get("native_ninth_staging_only") is not True):_deny()
        p=dict(offline_install_parameters)
        evidence=verify_original_v10_complete_offline_install(**p)
        if (evidence.get("original_native_ninth_stage_verified") is not True
            or evidence.get("original_9_service_and_unknown_secrets_verified") is not False
            or evidence.get("native_ninth_runtime_admission_verified") is not False
            or evidence.get("automatic_delivery_allowed") is not False
            or evidence.get("production_ready") is not False):_deny()
        stage=p["workspace"]/p["job_id"]/"candidate-v10"
        with mount_verified_original_structured_data(
            backup=p["original_backup"],stage=stage,
            expected_manifest_sha256=p["pinned_manifest_sha256"],
            old_environment=read_private_env_values(p["old_environment"]),
            candidate_environment=read_private_env_values(p["candidate_environment"]),
        ) as (mount,receipt):
            if mount is None or evidence["structured_data_backup_receipt"]!=receipt:_deny()
            yield mount,receipt
            if verify_original_v10_complete_offline_install(**p)!=evidence:_deny()
    except Exception:
        _deny()

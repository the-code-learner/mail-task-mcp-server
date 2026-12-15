"""Actual immutable SQLite handles for all EIGHT original migrated v9 stores.

This is a trusted Core-only, PREPRODUCTION source bootstrap, not a producer,
model tool, host deployment or owner transfer. Opens the real original
DATA+CODE candidate's EIGHT SQLite databases as readonly, immutable,
snapshot-pinned SQLite handles in the SAME process as the Core/Runner.

All paths are resolved solely from the independent v9 V3 backup manifest
plus private original/candidate configuration, never from an HTTP/MCP/guest
provided filename, and only after FIRST-PARTY complete offline installation
has been independently reverified. A host whose v9 source writers remain
live cannot use this to authorize cutover. External or unstable WAL
sidecars are refused instead of masking uncheckpointed historical rows.

This is NOT YET a fully mounted production Core: original eight-service
HTTPS/JWT/MCP ASGI read-only app remains separately constructed. Do not
misrepresent these real Core-owned stage SQLite handles as its FileStore,
Scheduler, Mail Accounts, Knowledge, Analytics or SMTP service instances.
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
from typing import Any
from urllib.parse import quote

from v10_external_config_audit import read_private_env_values
from v10_original_complete_offline_install_workflow import (
    verify_original_v10_complete_offline_install,
)
from v10_strict_four_store_preflight import (
    _resolve,_pinned_backup_records,_require_record,
)

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX_DB=512*1024*1024
_PATH_KEYS={
    "files":"FILE_STORE_DB_PATH",
    "scheduler":"SCHEDULER_DB_PATH",
    "analytics":"EMAIL_ANALYTICS_DB_PATH",
    "mail_accounts":"MAIL_ACCOUNTS_DB_PATH",
    "knowledge":"CONTEXT_DB_PATH",
    "mailbox_cache":"MAILBOX_CACHE_DB_PATH",
}
_FIXED={
    "contacts":"contacts-v984.db",
    "tracking_approvals":"tracking-approvals-v990.db",
}
_NAMES=tuple(_PATH_KEYS)+tuple(_FIXED)


class V10OriginalStageDataMountDenied(RuntimeError):
    """Fixed redacted refusal: no paths, mail content or secrets."""


def _deny()->None:
    raise V10OriginalStageDataMountDenied(
        "original v10 staged Core SQLite source mount denied"
    )


def _identity(path:Path)->tuple[int,...]:
    s=path.lstat()
    if (
        path.is_symlink() or not stat.S_ISREG(s.st_mode)
        or s.st_uid!=os.geteuid() or s.st_nlink!=1
        # Original v9 SQLite file modes are preserved *exactly* by V3
        # backup (0o644 is common). Deny group/world WRITE, but original
        # read bits are safe under the independently guarded owner-private
        # 0700 v10 staging root. Never chmod or rewrite legacy bytes.
        or stat.S_IMODE(s.st_mode)&0o022
        or not 512<=s.st_size<=_MAX_DB
    ):
        _deny()
    return (
        s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,
        s.st_size,s.st_ctime_ns,s.st_mtime_ns,
    )


@dataclass
class _ImmutableStore:
    """One exact original source inode, pinned kernel FD and readonly SQLite."""
    name:str
    path:Path
    relative:str
    physical_sha256:str
    identity:tuple[int,...]
    fd:int
    connection:sqlite3.Connection
    table_count:int


class OriginalV10MountedEightSQLiteSource:
    """One-use read-only Core source mount; never constructs mutating stores."""

    def __init__(self,stores:dict[str,_ImmutableStore],stage:Path,backup:Path):
        self._stores=stores
        self._stage=stage
        self._backup=backup
        self._owner_pid=os.getpid()
        self._closed=False

    @property
    def names(self)->tuple[str,...]:
        return tuple(self._stores)

    @property
    def open(self)->bool:
        return not self._closed

    def _active(self)->None:
        if self._closed or os.getpid()!=self._owner_pid or len(self._stores)!=8:
            _deny()

    def audit_by_core(self)->dict[str,Any]:
        """Actual reads of all eight SQL schemas; no plaintext is returned."""
        self._active()
        try:
            tables=0
            for name in _NAMES:
                store=self._stores[name]
                if (
                    not store.path.is_relative_to(self._stage/"data")
                    or _identity(store.path)!=store.identity
                    or len(store.physical_sha256)!=64
                    or os.fstat(store.fd).st_ino!=store.identity[1]
                    or os.fstat(store.fd).st_dev!=store.identity[0]
                    or os.fstat(store.fd).st_nlink!=1
                    or any(
                        store.path.with_name(store.path.name+suffix).exists()
                        or store.path.with_name(store.path.name+suffix).is_symlink()
                        for suffix in ("-wal","-shm","-journal")
                    )
                ):
                    _deny()
                actual=store.connection.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                ).fetchone()[0]
                if type(actual) is not int or actual!=store.table_count or actual<=0:
                    _deny()
                if store.connection.execute("PRAGMA query_only").fetchone()[0]!=1:
                    _deny()
                tables+=actual
            scheduler=self._stores["scheduler"].connection
            old_jobs=scheduler.execute(
                "SELECT COUNT(*) FROM jobs WHERE action_type='scheduled_email_send'"
            ).fetchone()[0]
            if type(old_jobs) is not int or old_jobs<0:
                _deny()
            return {
                "kind":"postmaster.v10.preproduction.original-eight-real-core-sqlite-mount.v1",
                "actual_migrated_sqlite_connections_open":8,
                "original_sqlite_schema_tables_opened":tables,
                "original_source_scheduler_email_rows_readonly_observed":old_jobs,
                "source_paths_derived_only_from_original_private_config":True,
                "sqlite_query_only_and_immutable":True,
                "actual_sqlite_opened_in_same_core_process":True,
                "original_v9_backup_and_rollback_unchanged":True,
                "core_application_services_bound_to_these_connections":False,
                "original_mail_sender_or_scheduler_worker_started":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except Exception:
            _deny()

    def close(self)->None:
        if self._closed:
            return
        self._closed=True
        for item in self._stores.values():
            try:
                item.connection.close()
            finally:
                os.close(item.fd)
        self._stores.clear()

    def __enter__(self):
        self._active()
        return self

    def __exit__(self,exc_type,exc,tb)->None:
        self.close()


def open_original_migrated_eight_sqlite_in_core(
    *,offline_install_parameters:dict[str,Any],
    explicit_readonly_core_opt_in:bool=False,
)->OriginalV10MountedEightSQLiteSource:
    """Legacy eight-store boot never consumes a ninth staging receipt."""
    return _open_original_eight_source_subset(
        offline_install_parameters=offline_install_parameters,
        explicit_readonly_core_opt_in=explicit_readonly_core_opt_in,
        ninth_stage_only=False,
    )


def _open_original_eight_source_subset(
    *,offline_install_parameters:dict[str,Any],
    explicit_readonly_core_opt_in:bool=False,ninth_stage_only:bool=False,
)->OriginalV10MountedEightSQLiteSource:
    """Physically open the original, fully verified upgrade stage in Core.

    A readback of *actual* source DATA+CODE, HMAC secrets, original 8-DB
    schemas, 9-service semantics, original SMTP WAL holds and rollback
    MUST succeed before any file descriptor is offered to a Core host.
    Fresh install intentionally has no v9 source to mount.
    """
    stores={}
    try:
        if (
            explicit_readonly_core_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(offline_install_parameters,dict)
            or offline_install_parameters.get("mode")!="upgrade"
            or type(ninth_stage_only) is not bool
            or offline_install_parameters.get("native_ninth_staging_only",False) is not ninth_stage_only
            or any(os.getenv(k) for k in (
                "SMTP_HOST","IMAP_HOST","MAIL_EMAIL","MAIL_PASSWORD",
                "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
            ))
        ):
            _deny()
        verified=verify_original_v10_complete_offline_install(
            **offline_install_parameters
        )
        if (
            verified.get("original_full_v9_data_code_restore_verified") is not True
            or verified.get("original_9_service_and_unknown_secrets_verified") is not (not ninth_stage_only)
            or (ninth_stage_only and (
                verified.get("original_native_ninth_stage_verified") is not True
                or verified.get("native_ninth_runtime_admission_verified") is not False
            ))
            or verified.get("original_external_config_and_crypto_verified") is not True
            or verified.get("automatic_delivery_allowed") is not False
            or verified.get("production_ready") is not False
            or verified.get("live_cutover_authorized") is not False
        ):
            _deny()
        workspace=offline_install_parameters["workspace"]
        job=offline_install_parameters["job_id"]
        backup=offline_install_parameters["original_backup"]
        pin=offline_install_parameters["pinned_manifest_sha256"]
        stage=workspace/job/"candidate-v10"
        if (
            not isinstance(workspace,Path) or not isinstance(backup,Path)
            or not isinstance(stage,Path) or stage.is_symlink()
            or (stage/"data").is_symlink()
            or stage.resolve(strict=True)!=stage
            or stage.lstat().st_uid!=os.geteuid()
            or stat.S_IMODE(stage.lstat().st_mode)!=0o700
            or backup.is_relative_to(stage) or stage.is_relative_to(backup)
            or type(pin) is not str or _SHA.fullmatch(pin) is None
        ):
            _deny()
        old=read_private_env_values(offline_install_parameters["old_environment"])
        new=read_private_env_values(offline_install_parameters["candidate_environment"])
        index=_pinned_backup_records(backup=backup,manifest_sha256=pin)
        candidate={}
        for name,key in _PATH_KEYS.items():
            source,path,relative=_resolve(
                key=key,old=old,new=new,backup=backup,stage=stage,
            )
            source_sha=_require_record(
                index=index,relative=relative,kind="sqlite",
            )
            candidate[name]=(source,path,relative,source_sha)
        for name,relative in _FIXED.items():
            source=backup/"data"/relative
            path=stage/"data"/relative
            source_sha=_require_record(
                index=index,relative=relative,kind="sqlite",
            )
            candidate[name]=(source,path,relative,source_sha)
        if (
            len(candidate)!=8
            or len({relative for _,_,relative,_ in candidate.values()})!=8
            or any(path==source or path==backup for source,path,_,_ in candidate.values())
        ):
            _deny()
        for name in _NAMES:
            source,path,relative,source_sha=candidate[name]
            if (
                not path.is_relative_to(stage/"data")
                or path.resolve(strict=True)!=path
                or source.resolve(strict=True)!=source
                or path.stat().st_ino==source.stat().st_ino
                and path.stat().st_dev==source.stat().st_dev
            ):
                _deny()
            ident=_identity(path)
            if any(
                path.with_name(path.name+suffix).exists()
                or path.with_name(path.name+suffix).is_symlink()
                for suffix in ("-wal","-shm","-journal")
            ):
                _deny()
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                a=os.fstat(fd)
                if (a.st_dev,a.st_ino)!=(ident[0],ident[1]):
                    _deny()
                digest=hashlib.sha256()
                while chunk:=os.read(fd,1024*1024):
                    digest.update(chunk)
                if _identity(path)!=ident or digest.hexdigest()!=source_sha:
                    _deny()
                uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
                conn=sqlite3.connect(uri,uri=True,timeout=10)
                try:
                    conn.execute("PRAGMA query_only=ON")
                    conn.execute("PRAGMA trusted_schema=OFF")
                    conn.execute("BEGIN")
                    if conn.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                        _deny()
                    table_count=conn.execute(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                    ).fetchone()[0]
                    if not isinstance(table_count,int) or table_count<1:
                        _deny()
                    stores[name]=_ImmutableStore(
                        name,path,relative,source_sha,ident,fd,conn,table_count,
                    )
                    fd=-1
                finally:
                    if fd>=0:
                        conn.close()
            finally:
                if fd>=0:
                    os.close(fd)
        mounted=OriginalV10MountedEightSQLiteSource(stores,stage,backup)
        report=mounted.audit_by_core()
        if (
            report["actual_migrated_sqlite_connections_open"]!=8
            or report["original_sqlite_schema_tables_opened"]<8
        ):
            _deny()
        return mounted
    except Exception:
        for item in stores.values():
            try:
                item.connection.close()
            finally:
                os.close(item.fd)
        _deny()


class OriginalV10MountedNineSQLiteSource:
    """Separate host-only source type; never satisfies legacy runtime admission."""
    def __init__(self,eight,native):
        self._eight=eight
        self._native=native
        self._owner_pid=os.getpid()
        self._closed=False
        self._stage=eight._stage
        self._backup=eight._backup
        self._stores={**eight._stores,"structured_data":native.stage_store}

    @property
    def names(self):
        return tuple(self._stores)

    @property
    def open(self):
        return not self._closed and self._eight.open

    def audit_by_core(self):
        if (self._closed or self._owner_pid!=os.getpid() or not self._eight.open
            or set(self._stores)!=set(_NAMES)|{"structured_data"}
            or len({s.relative for s in self._stores.values()})!=9
            or len({s.identity[:2] for s in self._stores.values()})!=9
            or any(self._stores[n] is not self._eight._stores[n] for n in _NAMES)
            or self._stores["structured_data"] is not self._native.stage_store):_deny()
        self._eight.audit_by_core()
        self._native.prove_unchanged()
        return {"actual_migrated_sqlite_connections_open":9,
                "original_native_structured_data_schema_verified":True,
                "legacy_eight_store_runtime_admission_verified":False,
                "live_cutover_authorized":False}


@contextmanager
def open_original_migrated_nine_sqlite_in_core(*,offline_install_parameters,
                                               explicit_readonly_core_opt_in=False):
    """Hold the exact eight plus native ninth source handles as one custody set.

    The ninth stage has its own explicit authenticated installer receipt.
    No legacy eight-store object is returned to the caller.
    """
    from v10_original_structured_data_backup import mount_offline_staged_original_structured_data
    if explicit_readonly_core_opt_in is not True:_deny()
    with mount_offline_staged_original_structured_data(
        offline_install_parameters=offline_install_parameters,explicit_development_opt_in=True,
    ) as (native,receipt):
        eight=_open_original_eight_source_subset(
            offline_install_parameters=offline_install_parameters,
            explicit_readonly_core_opt_in=True,ninth_stage_only=True,
        )
        mounted=OriginalV10MountedNineSQLiteSource(eight,native)
        try:
            mounted.audit_by_core()
            yield mounted
        finally:
            try:mounted.audit_by_core()
            finally:
                mounted._closed=True
                eight.close()
                mounted._stores.clear()

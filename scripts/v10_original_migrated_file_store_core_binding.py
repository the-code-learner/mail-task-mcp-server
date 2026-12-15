"""REAL first-party Core FileStore over signed v9 migrated DATA, READ ONLY.

This is the first actual application-service connection to v10 candidate
DATA: the existing first-party FileStore, SDK MCP tool and browser can read
the genuinely staged original FileStore SQLite and content-addressed blobs.
Every DB path comes from the VERIFIED original V3 DATA+CODE backup and
private environment; no Guest, HTTP, MCP or signed JWT chooses a path.

A first-party FileStore constructor would create tables, upload directories,
reap temp files and perform GC on the original stage. This *subclass* NEVER
calls it: SQLite is reopened immutable+query_only; every write method is
denied before creating a temporary blob/connection. No automatic mail,
Portainer, real user v9 data or network. A signed Core session still owns
the authorization of every list/get/download; the app retains the original
eight-service preproduction readiness and its first-party ingress fence.

The other seven Core services are NOT yet rebound to staged source data.
Do not mistake this for an operable production deployment.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import stat
import threading
from typing import Any
from urllib.parse import quote

from postmaster.file_store import FileStore,FileStoreError
from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection
from postmaster.core_v10_live_readiness import CoreV10LiveFileMcpReadiness
from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from v10_external_config_audit import read_private_env_values
from v10_strict_four_store_preflight import _resolve
from v10_original_migrated_contacts_approvals_core_binding import (
    OriginalV10MigratedContactsApprovalBinding,
)
from v10_original_migrated_mail_account_core_binding import (
    OriginalV10MigratedMailAccountsMetadataBinding,
)
from v10_original_migrated_scheduler_core_binding import (
    OriginalV10MigratedSchedulerReadOnlyBinding,
)
from v10_original_migrated_mailbox_analytics_core_binding import (
    OriginalV10MigratedMailAndTrackingBinding,
)
from v10_original_stage_sqlite_core_mount import (
    OriginalV10MountedEightSQLiteSource,OriginalV10MountedNineSQLiteSource,_identity,
)

_MAX_ORIGINAL_FILES=100000
_MAX_HASH_BYTES=512*1024*1024


class V10OriginalMountedFileStoreDenied(FileStoreError):
    """Fixed redacted source/permission failure. Never include a path."""


def _deny()->None:
    raise V10OriginalMountedFileStoreDenied(
        "original migrated Core FileStore read-only binding denied"
    )


class OriginalV10MigratedCoreReadOnlyFileStore(FileStore):
    """FIRST PARTY FileStore methods on original stage, no mutating init."""

    def __init__(
        self,*,mount:OriginalV10MountedEightSQLiteSource,
        offline_install_parameters:dict[str,Any],
        host_system_settings:SystemSettingsV10|None,
        explicit_development_opt_in:bool=False,
        explicit_readonly_generation_proof:bool=False,
        explicit_native_ninth_by_host:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or type(explicit_native_ninth_by_host) is not bool
            or not isinstance(mount,OriginalV10MountedNineSQLiteSource if explicit_native_ninth_by_host
                              else OriginalV10MountedEightSQLiteSource)
            or not mount.open or os.geteuid()==0 or os.name!="posix"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(offline_install_parameters,dict)
            or type(explicit_readonly_generation_proof) is not bool
            or (explicit_readonly_generation_proof and host_system_settings is not None)
            or (not explicit_readonly_generation_proof and not isinstance(host_system_settings,SystemSettingsV10))
            or offline_install_parameters.get("mode")!="upgrade"
            or offline_install_parameters.get("native_ninth_staging_only",False) is not explicit_native_ninth_by_host
        ):
            _deny()
        # The physical mount reopens/validates ALL original DATA+CODE
        # and complete source/rollback/held SMTP WAL before the host
        # creates this narrower first-party FileStore service.
        try:
            proof=mount.audit_by_core()
            if proof["actual_migrated_sqlite_connections_open"]!=(9 if explicit_native_ninth_by_host else 8):
                _deny()
            original=mount._stores["files"]
            backup=mount._backup
            stage=mount._stage
            old=read_private_env_values(offline_install_parameters["old_environment"])
            new=read_private_env_values(offline_install_parameters["candidate_environment"])
            _,actual_root,root_relative=_resolve(
                key="FILE_STORE_ROOT",old=old,new=new,
                backup=backup,stage=stage,
            )
            if (
                actual_root!=stage/"data"/root_relative
                or actual_root==original.path
                or actual_root.is_symlink() or actual_root.resolve(strict=True)!=actual_root
                or not actual_root.is_dir()
                or actual_root.stat().st_uid!=os.geteuid()
                or not actual_root.is_relative_to(stage/"data")
            ):
                _deny()
            blob_root=actual_root/"blobs"
            if (
                blob_root.is_symlink() or not blob_root.is_dir()
                or blob_root.resolve(strict=True)!=blob_root
                or blob_root.stat().st_uid!=os.geteuid()
            ):
                _deny()
            # This must be the exact same first-party source file that
            # was independently verified as V3 backup "files" store.
            self.db_path=str(original.path)
            self.root=actual_root
            self.blob_root=blob_root
            self.incoming_root=blob_root/".incoming"
            if self.incoming_root.exists() and (
                self.incoming_root.is_symlink()
                or not self.incoming_root.is_dir()
                or any(self.incoming_root.iterdir())
            ):
                _deny()
            self._source=original
            self._mount=mount
            self._native_ninth_by_host=explicit_native_ninth_by_host
            self._owner_pid=os.getpid()
            self._lock=threading.RLock()
            self._settings=host_system_settings
            self._proof_only=explicit_readonly_generation_proof
            self._explicit_limits={
                "FILE_STORE_MAX_BYTES":16*1024*1024,
                "FILE_STORE_MAX_TOTAL_BYTES":512*1024*1024,
                "FILE_STORE_MAX_FILES":_MAX_ORIGINAL_FILES,
                "FILE_STORE_TEXT_MAX_CHARS":200000,
            }
            self.prove_migrated_original_source()
        except Exception:
            _deny()

    def _checked_file(self)->None:
        if (
            os.getpid()!=self._owner_pid or not self._mount.open
            or self._source is not self._mount._stores.get("files")
        ):
            _deny()
        src=self._source
        try:
            if (
                _identity(src.path)!=src.identity
                or (os.fstat(src.fd).st_dev,os.fstat(src.fd).st_ino)!=(
                    src.identity[0],src.identity[1]
                )
                or any(
                    src.path.with_name(src.path.name+s).exists()
                    or src.path.with_name(src.path.name+s).is_symlink()
                    for s in ("-wal","-shm","-journal")
                )
            ):
                _deny()
        except (OSError,ValueError):
            _deny()

    def _conn(self,*,read_only:bool=False)->sqlite3.Connection:
        if read_only is not True:
            _deny()
        self._checked_file()
        try:
            uri="file:"+quote(self.db_path,safe="/")+"?mode=ro&immutable=1"
            con=sqlite3.connect(
                uri,uri=True,timeout=4,factory=OwnedSQLiteConnection,
            )
            try:
                con.row_factory=sqlite3.Row
                con.execute("PRAGMA query_only=ON")
                con.execute("PRAGMA trusted_schema=OFF")
                return con
            except BaseException:
                con.close()
                raise
        except sqlite3.Error:
            _deny()

    def prove_migrated_original_source(self)->dict[str,Any]:
        """Source-backed, bounded actual FileStore DB plus full blob check.

        No original file IDs, names, owner names or blob bytes in receipt.
        Pin every metadata row rather than just counting files. The
        authenticated Core gateway still controls what each actor sees.
        """
        try:
            self._checked_file()
            with closing(self._conn(read_only=True)) as db:
                tables={r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )}
                if not {
                    "stored_files","file_store_reservations","file_store_pending_gc",
                }<=tables:
                    _deny()
                if any(db.execute(
                    "SELECT EXISTS(SELECT 1 FROM "+table+")"
                ).fetchone()[0] for table in (
                    "file_store_reservations","file_store_pending_gc",
                )):
                    _deny()
                count=db.execute("SELECT COUNT(*) FROM stored_files").fetchone()[0]
                if type(count) is not int or count>_MAX_ORIGINAL_FILES:
                    _deny()
                rows=db.execute(
                    "SELECT id,owner_id,project_id,sha256,size_bytes,"
                    "filename,media_type,tags_json FROM stored_files ORDER BY id"
                )
                digest=hashlib.sha256(
                    b"postmaster.v10.preproduction.original-migrated-core-files.v1\0"
                )
                records=0
                for row in rows:
                    fid,owner,project,blob,size,name,mime,tags=row
                    if (
                        type(fid) is not str or not fid
                        or type(owner) is not str or not owner
                        or project is not None and type(project) is not str
                        or type(blob) is not str or len(blob)!=64
                        or any(ch not in "0123456789abcdef" for ch in blob)
                        or type(size) is not int or not 0<=size<=_MAX_HASH_BYTES
                    ):
                        _deny()
                    # Real first-party FileStore byte verifier uses O_NOFOLLOW
                    # and SHA256 streaming, never the untrusted MIME field.
                    path=self._blob_path(blob)
                    if (
                        path.parent.is_symlink() or self.blob_root.is_symlink()
                        or path.is_symlink() or not path.is_file()
                    ):
                        _deny()
                    self._verify_blob(path,blob,size)
                    for value in (fid,owner,project or "",blob,str(size),name,mime,tags):
                        if type(value) is not str:
                            _deny()
                        encoded=value.encode("utf-8")
                        digest.update(len(encoded).to_bytes(4,"big")+encoded)
                    records+=1
                if records!=count:
                    _deny()
                actual_hash=hashlib.sha256()
                fd=os.open(self.db_path,os.O_RDONLY|os.O_NOFOLLOW)
                try:
                    while data:=os.read(fd,1024*1024):
                        actual_hash.update(data)
                    if (
                        actual_hash.hexdigest()!=self._source.physical_sha256
                        or _identity(self._source.path)!=self._source.identity
                    ):
                        _deny()
                finally:
                    os.close(fd)
            digest.update(bytes.fromhex(actual_hash.hexdigest()))
            return {
                "kind":"postmaster.v10.preproduction.actual-original-file-service.v1",
                "actual_original_migrated_file_store_rows":count,
                "all_original_blobs_sha256_reverified":True,
                "actual_first_party_file_store_bound_to_migrated_database":True,
                "original_file_store_mutations_disabled":True,
                "original_mcp_authenticated_owner_scope_required":True,
                "original_file_metadata_integrity_sha256":digest.hexdigest(),
                "all_other_core_services_bound_to_migrated_stage":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except Exception:
            _deny()

    # Override every inherited mutator. The original source DATA inode
    # never gets FileStore.__init__(), GC, uploads, delete or a new WAL.
    def save_stream(self,*args,**kwargs):_deny()
    def save_bytes(self,*args,**kwargs):_deny()
    def save_base64(self,*args,**kwargs):_deny()
    def save_text(self,*args,**kwargs):_deny()
    def update_metadata(self,*args,**kwargs):_deny()
    def delete(self,*args,**kwargs):_deny()
    def _secure_blob_path(self,*args,**kwargs):_deny()
    def _reap_stale_upload_temps(self,*args,**kwargs):_deny()
    def _recover_pending_gc(self,*args,**kwargs):_deny()
    def _finalize_pending_gc(self,*args,**kwargs):_deny()

    def status(self)->dict[str,Any]:
        # Never leak the owner's private staging or backup paths through
        # FileStore browser status or MCP response. All original quota
        # fields stay compatible with first-party Core Settings WebGUI.
        if self._proof_only:
            _deny()
        self.prove_migrated_original_source()
        result=super().status()
        result["db_path"]="verified-original-migrated-readonly"
        result["root"]="verified-original-migrated-readonly"
        result["read_only"]=True
        result["upload_allowed"]=False
        result["delete_allowed"]=False
        result["production_ready"]=False
        return result


class OriginalV10MigratedCoreFileReadiness(CoreV10LiveFileMcpReadiness):
    """The ORIGINAL actual Core policy, now pinned to migrated files."""

    def __init__(self,*,mounted_file_store:OriginalV10MigratedCoreReadOnlyFileStore,
                 verified_mail_read_model_by_host:OriginalV10MigratedMailAndTrackingBinding|None=None,
                 verified_scheduler_by_host:OriginalV10MigratedSchedulerReadOnlyBinding|None=None,
                 verified_mail_accounts_by_host:OriginalV10MigratedMailAccountsMetadataBinding|None=None,
                 verified_contacts_approvals_by_host:OriginalV10MigratedContactsApprovalBinding|None=None,
                 **core_kwargs):
        if not isinstance(mounted_file_store,OriginalV10MigratedCoreReadOnlyFileStore):
            _deny()
        if (
            verified_mail_read_model_by_host is not None
            and (
                not isinstance(
                    verified_mail_read_model_by_host,
                    OriginalV10MigratedMailAndTrackingBinding,
                )
                or verified_mail_read_model_by_host._mount is not mounted_file_store._mount
            )
        ):
            _deny()
        if (
            verified_scheduler_by_host is not None
            and (
                not isinstance(
                    verified_scheduler_by_host,
                    OriginalV10MigratedSchedulerReadOnlyBinding,
                )
                or verified_scheduler_by_host._mount is not mounted_file_store._mount
            )
        ):
            _deny()
        if (
            verified_mail_accounts_by_host is not None
            and (
                not isinstance(
                    verified_mail_accounts_by_host,
                    OriginalV10MigratedMailAccountsMetadataBinding,
                )
                or verified_mail_accounts_by_host._mount is not mounted_file_store._mount
            )
        ):
            _deny()
        if (
            verified_contacts_approvals_by_host is not None
            and (
                not isinstance(
                    verified_contacts_approvals_by_host,
                    OriginalV10MigratedContactsApprovalBinding,
                )
                or verified_contacts_approvals_by_host._mount is not mounted_file_store._mount
            )
        ):
            _deny()
        self._original_contacts_approvals=verified_contacts_approvals_by_host
        if verified_contacts_approvals_by_host is not None:
            verified_contacts_approvals_by_host.verify_by_host()
        self._original_mail_accounts=verified_mail_accounts_by_host
        if verified_mail_accounts_by_host is not None:
            verified_mail_accounts_by_host.verify_by_host()
        self._original_scheduler=verified_scheduler_by_host
        if verified_scheduler_by_host is not None:
            verified_scheduler_by_host.verify_by_host()
        self._original_mail_read_model=verified_mail_read_model_by_host
        if verified_mail_read_model_by_host is not None:
            verified_mail_read_model_by_host.verify_by_host()
        self._original_source_store=mounted_file_store
        initial=mounted_file_store.prove_migrated_original_source()
        # Source file ID and owner are derived only from source-bounded
        # original SQLite rows, never from an HTTP/MCP argument.
        with closing(mounted_file_store._conn(read_only=True)) as db:
            row=db.execute(
                "SELECT id,sha256,owner_id FROM stored_files ORDER BY id LIMIT 1"
            ).fetchone()
        super().__init__(
            file_store=mounted_file_store,
            expected_file_id=row[0] if row is not None else None,
            expected_file_sha256=row[1] if row is not None else None,
            expected_file_owner_id=row[2] if row is not None else None,
            expected_original_file_count=initial[
                "actual_original_migrated_file_store_rows"
            ],
            explicit_development_opt_in=True,**core_kwargs,
        )
        self._initial_source=initial

    def _actual_files(self)->str:
        try:
            current=self._original_source_store.prove_migrated_original_source()
            if current!=self._initial_source:
                _deny()
            if self._original_mail_read_model is not None:
                self._original_mail_read_model.verify_by_host()
            if self._original_scheduler is not None:
                self._original_scheduler.verify_by_host()
            if self._original_mail_accounts is not None:
                self._original_mail_accounts.verify_by_host()
            if self._original_contacts_approvals is not None:
                self._original_contacts_approvals.verify_by_host()
            return current["original_file_metadata_integrity_sha256"]
        except Exception:
            _deny()


def create_original_migrated_file_signed_core_app(
    *,mounted_file_store:OriginalV10MigratedCoreReadOnlyFileStore,
    access_bridge, signed_gateway,public_host:str,
    signed_access_assertion_by_host:str,
    verified_broker_by_host=None,
    verified_knowledge_by_host=None,
    verified_operational_by_host=None,
    verified_mail_read_model_by_host:OriginalV10MigratedMailAndTrackingBinding|None=None,
    verified_scheduler_by_host:OriginalV10MigratedSchedulerReadOnlyBinding|None=None,
    verified_mail_accounts_by_host:OriginalV10MigratedMailAccountsMetadataBinding|None=None,
    verified_contacts_approvals_by_host:OriginalV10MigratedContactsApprovalBinding|None=None,
    explicit_development_opt_in:bool=False,
):
    """Real first-party MCP SDK/ASGI route over original migrated v9 files.

    Caller must provide real original authenticated Core JWT+authority and
    all seven other live-readiness sources; never import test fixtures here.
    """
    if explicit_development_opt_in is not True:
        _deny()
    policy=OriginalV10MigratedCoreFileReadiness(
        mounted_file_store=mounted_file_store,
        access_bridge=access_bridge,gateway=signed_gateway,
        public_host=public_host,
        signed_access_assertion_by_host=signed_access_assertion_by_host,
        verified_broker_by_host=verified_broker_by_host,
        verified_knowledge_by_host=verified_knowledge_by_host,
        verified_operational_by_host=verified_operational_by_host,
        verified_mail_read_model_by_host=verified_mail_read_model_by_host,
        verified_scheduler_by_host=verified_scheduler_by_host,
        verified_mail_accounts_by_host=verified_mail_accounts_by_host,
        verified_contacts_approvals_by_host=verified_contacts_approvals_by_host,
    )
    app=create_v10_core_files_app(
        signed_gateway=signed_gateway,access_bridge=access_bridge,
        file_store=mounted_file_store,public_host=public_host,
        verified_readiness_by_host=policy,
        explicit_development_opt_in=True,
    )
    app.state.v10_migrated_original_file_store_source=mounted_file_store
    app.state.v10_migrated_original_mail_read_model=verified_mail_read_model_by_host
    app.state.v10_migrated_original_scheduler=verified_scheduler_by_host
    app.state.v10_migrated_original_mail_accounts=verified_mail_accounts_by_host
    app.state.v10_migrated_original_contacts_approvals=verified_contacts_approvals_by_host
    return app

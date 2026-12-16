"""First ACTUAL writable first-party FileStore on isolated v9→v10 private DATA.

This is a nondeployable, signed-source preproduction INTEGRATION bootstrap.
Unlike original staged read-only services, it runs the original first-party
FileStore constructor, WAL and CRUD on the PRIVATE EIGHT-SQLITE derivative
and PRIVATE StoredFile blob derivative only; no v9 source/backup/rollback
writer is ever opened. Optional first-party authenticated Core WebUI/MCP
app reuses the real v10 signed JWT permission-gated factory.

The initial source/clone parity manifests cease to be re-verifiable after
the FIRST normal FileStore write. There is deliberately NO generic restart,
production promotion, SMTP/IMAP/network, plugin host import, Portainer,
tenant remapping, or data owner migration authorization here. A separately
versioned transaction-generation recovery controller is a release blocker.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any

from postmaster.file_store import FileStore
from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.core_v10_file_app_factory import create_v10_core_files_app
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from postmaster.plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway

from v10_original_mutable_generation_recovery import (
    OriginalV10CleanGeneration,
)
from v10_original_eight_db_private_derivative import (
    _locked_root,_regular_private,_runtime_source_rows,_verify_clones,
)
from v10_original_file_blobs_private_derivative import (
    OriginalV10MigratedCoreReadOnlyFileStore,
    _blob_inventory,_verify_blob_clone_tree,_MANIFEST_LIMIT,
    verify_private_original_file_blobs,verify_nine_initial_blob_lineage_under_core_lock,
)


class OriginalV10WorkingFileRuntimeDenied(RuntimeError):
    """Fixed refusal; no account, path, key, file name or contents."""


def _deny()->None:
    raise OriginalV10WorkingFileRuntimeDenied(
        "source-migrated writable first-party FileStore runtime refused"
    )


class _NonRestartablePrivateLease:
    def __init__(self,stack:ExitStack):
        self.stack=stack
        self.owner_pid=os.getpid()
        self.active=True

    def assert_active(self)->None:
        if not self.active or self.owner_pid!=os.getpid():
            _deny()

    def close(self)->None:
        if self.active:
            self.active=False
            self.stack.close()


class OriginalV10WorkingPrivateFileStore(FileStore):
    """Original first-party implementation with a live kernel owner lease."""

    def __init__(
        self,*,db_path:str,root:str,settings:SystemSettingsV10,
        lease:_NonRestartablePrivateLease,
    ):
        self._v10_lease=lease
        super().__init__(db_path=db_path,root=root,settings=settings)

    def _conn(self,*,read_only:bool=False)->sqlite3.Connection:
        self._v10_lease.assert_active()
        return super()._conn(read_only=read_only)

    def save_stream(self,*args,**kwargs):
        # FileStore stages upload bytes before its first SQL transaction.
        # Deny immediately if the Core-owned kernel lease was closed.
        self._v10_lease.assert_active()
        return super().save_stream(*args,**kwargs)

    def update_metadata(self,*args,**kwargs):
        self._v10_lease.assert_active()
        return super().update_metadata(*args,**kwargs)

    def delete(self,*args,**kwargs):
        self._v10_lease.assert_active()
        return super().delete(*args,**kwargs)


@dataclass
class OriginalV10FirstWorkingFileRuntime:
    """One-use host-owned private DATA; optional existing signed MCP/WebUI."""

    store: OriginalV10WorkingPrivateFileStore
    source: OriginalV10MigratedCoreReadOnlyFileStore
    lease: _NonRestartablePrivateLease
    settings: SystemSettingsV10
    original_frozen_stored_file_count:int
    owner_pid:int
    recovered_clean_generation:OriginalV10CleanGeneration|None=None
    native_initial_manifests:tuple[tuple[Path,str],...]|None=None

    def _active(self)->None:
        self.lease.assert_active()
        if self.owner_pid!=os.getpid():
            _deny()
        if self.source._native_ninth_by_host:
            from v10_original_mutable_generation_recovery import _pinned_private_file
            import hashlib
            if (self.native_initial_manifests is None or len(self.native_initial_manifests)!=2
                or any(hashlib.sha256(_pinned_private_file(
                    path,minimum=50,maximum=64*1024 if index==0 else _MANIFEST_LIMIT
                )).hexdigest()!=pin for index,(path,pin) in enumerate(self.native_initial_manifests))):_deny()

    def assemble_signed_files_core_app(
        self,*,signed_gateway:CoreSignedWitAccessGateway,
        access_bridge:CoreAccessSessionBridge,public_host:str,
        explicit_development_opt_in:bool=False,
    ):
        """Actual first-party JWT/CSRF-scoped MCP SDK + WebUI, NOT deployable."""
        self._active()
        if explicit_development_opt_in is not True:
            _deny()
        if (
            not isinstance(signed_gateway,CoreSignedWitAccessGateway)
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or signed_gateway._files is None
            or signed_gateway._files._store is not self.store
            or signed_gateway._bridge is not access_bridge
        ):
            _deny()
        return create_v10_core_files_app(
            signed_gateway=signed_gateway,
            access_bridge=access_bridge,file_store=self.store,
            public_host=public_host,
            explicit_development_opt_in=True,
        )

    def host_status(self)->dict[str,Any]:
        """Actual first-party private copy can mutate; NEVER production READY."""
        self._active()
        with self.store._conn(read_only=True) as db:
            if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                _deny()
            count=db.execute("SELECT COUNT(*) FROM stored_files").fetchone()[0]
            if type(count) is not int or count<0:
                _deny()
        return {
            "kind":"postmaster.v10.preproduction.first-working-private-file-service.v1",
            "original_first_party_file_store_writable_on_private_copy":True,
            "original_first_party_file_store_readback_rows":count,
            "original_file_rows_at_handoff":self.original_frozen_stored_file_count,
            "signed_core_mcp_webui_app_factory_available":True,
            "original_v9_source_and_rollback_remain_readonly":True,
            "private_mutations_revoke_initial_source_sha_parity":True,
            "fully_recoverable_writable_restart_controller":False,
            "original_clean_shutdown_generation_restored":
                self.recovered_clean_generation is not None,
            "other_seven_first_party_services_writable":False,
            "migrated_credentials_activated":False,
            "mail_sending_or_plugin_execution_enabled":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    def close(self)->None:
        self.lease.close()

    def __enter__(self):
        self._active()
        return self

    def __exit__(self,typ,value,traceback)->None:
        self.close()


def open_first_working_original_v10_file_service(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    blob_derivative_parameters:dict[str,Any],
    settings:SystemSettingsV10,
    recovered_clean_generation_by_host:OriginalV10CleanGeneration|None=None,
    explicit_development_opt_in:bool=False,
)->OriginalV10FirstWorkingFileRuntime:
    """One-process, one-use writable Core FileStore over SOURCE-VERIFIED copies."""
    stack=ExitStack()
    try:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
            or not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
            or source._proof_only
            or source._owner_pid!=os.getpid()
            or not source._mount.open
            or type(blob_derivative_parameters) is not dict
            or blob_derivative_parameters.get("store") is not source
            or not isinstance(settings,SystemSettingsV10)
            or (
                recovered_clean_generation_by_host is not None
                and (
                    not isinstance(recovered_clean_generation_by_host,
                                   OriginalV10CleanGeneration)
                    or recovered_clean_generation_by_host.source is not source
                )
            )
        ):
            _deny()
        # First use still demands BOTH exact initial HMAC parity receipts.
        # After legitimate source-migrated writes the initial raw hashes
        # cannot match; only an independently SHA-pinned, signed CLEAN
        # generation permits a second first-party mutating constructor.
        ninth=source._native_ninth_by_host
        readback=None
        if recovered_clean_generation_by_host is None:
            readback=verify_private_original_file_blobs(
                **blob_derivative_parameters,
            )
            if (
                readback.get("source_and_cloned_file_blob_sha256_verified") is not True
                or readback.get("all_stored_file_references_physically_preserved") is not True
                or readback.get("original_nine_db_private_derivative_manifest_bound" if ninth
                                else "original_eight_db_private_derivative_manifest_bound") is not True
                or readback.get("production_ready") is not False
                or readback.get("live_cutover_authorized") is not False
            ):
                _deny()
        db=blob_derivative_parameters["database_derivative_parameters"]
        candidate=blob_derivative_parameters["candidate_name"]
        root_db=db["root"]
        root_blobs=blob_derivative_parameters["root"]
        if (
            db["candidate_name"]!=candidate
            or root_db.parent!=root_blobs.parent
            or root_db==root_blobs
            or source._mount is not db["mount"]
            or source._mount._stage.is_relative_to(root_db)
            or source._mount._stage.is_relative_to(root_blobs)
            or (
                recovered_clean_generation_by_host is not None
                and (
                    recovered_clean_generation_by_host.db_root!=root_db
                    or recovered_clean_generation_by_host.blob_root!=root_blobs
                    or recovered_clean_generation_by_host.candidate!=candidate
                )
            )
        ):
            _deny()
        # Acquire both OS locks in a stable order and retain until shutdown.
        # Neither the original v9 source nor its staged copy is locked for
        # writing; these are brand-new private copy root directories.
        for root in sorted((root_db,root_blobs),key=lambda path:str(path)):
            stack.enter_context(_locked_root(root,exclusive=True))
        _runtime_source_rows(source._mount)
        initial_manifests=None
        if ninth:
            from v10_original_nine_db_private_derivative import verify_nine_initial_lineage_under_core_lock
            db_pin=verify_nine_initial_lineage_under_core_lock(**db)
            blob_pin=verify_nine_initial_blob_lineage_under_core_lock(
                **blob_derivative_parameters,verified_db_manifest_sha256=db_pin,
            )
            initial_manifests=((root_db/candidate/"manifest.json",db_pin),
                               (root_blobs/candidate/"manifest.json",blob_pin))
            if recovered_clean_generation_by_host is not None:
                if (recovered_clean_generation_by_host.host_head_guard is None
                    or recovered_clean_generation_by_host.payload["first_copy_hmac_manifest_sha256"]
                       !={"db":db_pin,"blobs":blob_pin}):_deny()
        db_records={}
        for name,item in source._mount._stores.items():
            db_records[name]={
                "relative":item.relative,
                "bytes":item.identity[5],
                "source_sha256":item.physical_sha256,
                "source_identity":list(item.identity),
                "tables":item.table_count,
            }
        db_hash={name:item.physical_sha256
                 for name,item in source._mount._stores.items()}
        original_proof,blobs=_blob_inventory(source)
        if recovered_clean_generation_by_host is None:
            _verify_clones(root_db/candidate,db_records,db_hash,native_ninth=ninth)
            _verify_blob_clone_tree(
                root_blobs/candidate/"blobs",blobs["blobs"],
            )
        else:
            # At the critical host constructor boundary the original signed
            # generation is RE-READ under BOTH kernel locks, and immediately
            # spent before any SQL schema migration or cache GC can mutate it.
            recovered_clean_generation_by_host.spend_by_host_before_mutation()
        files=source._mount._stores["files"]
        db_path=root_db/candidate/"data"/files.relative
        data_root=root_blobs/candidate
        _regular_private(db_path,directory=False)
        _regular_private(data_root,directory=True)
        _regular_private(data_root/"blobs",directory=True)
        # Settings must be independent of original DATA, the signed
        # original stage and the two sealed private copies. They must
        # already be constructed by trusted Core host and are never
        # created in a guest/HTTP/MCP-provided path here.
        if (
            Path(settings.db_path).is_relative_to(source._mount._stage)
            or Path(settings.db_path).is_relative_to(source._mount._backup)
            or Path(settings.db_path).is_relative_to(root_db)
            or Path(settings.db_path).is_relative_to(root_blobs)
            or not Path(settings.db_path).is_relative_to(root_db.parent)
            or Path(settings.db_path).is_symlink()
        ):
            _deny()
        lease=_NonRestartablePrivateLease(stack)
        store=OriginalV10WorkingPrivateFileStore(
            db_path=str(db_path),root=str(data_root),
            settings=settings,lease=lease,
        )
        result=OriginalV10FirstWorkingFileRuntime(
            store=store,source=source,lease=lease,settings=settings,
            original_frozen_stored_file_count=
                original_proof["actual_original_migrated_file_store_rows"],
            owner_pid=os.getpid(),
            recovered_clean_generation=recovered_clean_generation_by_host,
            native_initial_manifests=initial_manifests,
        )
        state=result.host_status()
        expected_rows=(
            result.original_frozen_stored_file_count
            if recovered_clean_generation_by_host is None else
            recovered_clean_generation_by_host.payload["rows"]["files"]
        )
        if state["original_first_party_file_store_readback_rows"]!=expected_rows:
            _deny()
        return result
    except BaseException:
        stack.close()
        _deny()

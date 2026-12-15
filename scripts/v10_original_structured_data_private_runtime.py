"""One-use private native Structured Data handoff from the verified v9 backup.

Reuses the original derivative FD-copy and private-root primitives. This
is a development-only service lease, not a signed generation, daemon,
migration activation or permission to write original source data.
"""
from __future__ import annotations

from contextlib import contextmanager,closing
import os
from pathlib import Path
import sqlite3

from postmaster.core_mcp_structured_data_v10 import PrivateStructuredData
from v10_original_db_secret_inventory_gate import preview_original_native_inventory_with_structured_data
from v10_original_structured_data_backup import (
    verified_original_structured_data,OriginalStructuredDataDenied,_KEY,_DEFAULT,_schema,
)
from v10_state_path_audit import _parse_legacy_path
from v10_original_stage_sqlite_core_mount import _identity,_ImmutableStore
from v10_original_eight_db_private_derivative import (
    _locked_root,_regular_private,_one_off_copy_fd,_fd_sha256,_file_sha256,_sync_dir,
)


def _deny():
    raise OriginalStructuredDataDenied("private native structured data handoff refused") from None


@contextmanager
def open_verified_original_structured_data_private(*,backup:Path,stage:Path,
        expected_manifest_sha256:str,old_environment,candidate_environment,
        private_root:Path,lease_by_host,explicit_development_opt_in=False):
    """Hold an exclusive private-root lease while the original service runs.

    Existing source paths and original manifest are host-selected, never
    MCP arguments. The source remains read-only. The target is a one-use
    byte copy; there is no resume, auto-deletion or publication. The
    original runtime's eight-store admission continues to deny the ninth.
    """
    if (explicit_development_opt_in is not True or os.name!="posix" or os.geteuid()==0
        or not callable(lease_by_host) or lease_by_host() is not True
        or any(not isinstance(p,Path) or not p.is_absolute() for p in (backup,stage,private_root))):
        _deny()
    if (private_root.resolve(strict=True)!=private_root
        or any(private_root.is_relative_to(p) or p.is_relative_to(private_root)
               for p in (backup,stage))):
        _deny()
    _regular_private(private_root,directory=True)
    identity=(private_root.stat().st_dev,private_root.stat().st_ino)
    params=dict(backup=backup,stage=stage,expected_manifest_sha256=expected_manifest_sha256,
                old_environment=old_environment,candidate_environment=candidate_environment)
    with _locked_root(private_root,exclusive=True):
        if any(private_root.iterdir()):_deny()
        inventory=preview_original_native_inventory_with_structured_data(
            **params,explicit_development_opt_in=True)
        if (inventory["original_sqlite_databases_classified"]!=9
            or inventory["native_ninth_runtime_admission_verified"] is not False):_deny()
        with verified_original_structured_data(**params) as (source,receipt):
            if source is None or inventory["structured_data_backup_receipt"]!=receipt:_deny()
            scope,relative=_parse_legacy_path(old_environment.get(_KEY,_DEFAULT))
            if scope!="data":_deny()
            path=stage/"data"/relative
            pin=_identity(path)
            fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            target=private_root/"structured-data.db"
            try:
                def pinned_source():
                    st=os.fstat(fd)
                    return (_identity(path)==pin and (st.st_dev,st.st_ino)==pin[:2]
                        and st.st_size==pin[5] and _fd_sha256(fd,pin[5])==receipt["physical_sha256"])
                if not pinned_source():_deny()
                item=_ImmutableStore("structured_data",path,relative,receipt["physical_sha256"],
                    pin,fd,source,source.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0])
                _one_off_copy_fd(item,target)
                _sync_dir(private_root)
                if _file_sha256(target)!=receipt["physical_sha256"] or not pinned_source():_deny()
                with closing(sqlite3.connect(target.as_uri()+"?mode=ro&immutable=1",uri=True)) as clone:
                    clone.execute("PRAGMA query_only=ON")
                    clone.execute("PRAGMA trusted_schema=OFF")
                    if _schema(clone)!=_schema(source):_deny()
                alive=True
                def lease():
                    try:
                        _regular_private(private_root,directory=True)
                        st=private_root.stat()
                        return (alive and (st.st_dev,st.st_ino)==identity
                                and lease_by_host() is True)
                    except Exception:
                        return False
                service=PrivateStructuredData(target,lease_by_host=lease,
                    explicit_private_development=True)
                handoff={"source_manifest_sha256":expected_manifest_sha256,
                    "initial_physical_sha256":receipt["physical_sha256"],
                    "native_tables":receipt["native_tables"],"native_rows":receipt["native_rows"],
                    "private_copy_initial_parity_verified":True,
                    "signed_generation_integrated":False,"live_cutover_authorized":False}
                try:
                    yield service,handoff
                finally:
                    alive=False
                    if not pinned_source():_deny()
            finally:
                os.close(fd)

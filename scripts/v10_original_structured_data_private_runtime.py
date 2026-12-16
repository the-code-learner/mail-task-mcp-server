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
    mount_verified_original_structured_data,mount_offline_staged_original_structured_data,
    OriginalStructuredDataDenied,_schema,
)
from v10_original_eight_db_private_derivative import (
    _locked_root,_regular_private,_one_off_copy_fd,_file_sha256,_sync_dir,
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
    params=dict(backup=backup,stage=stage,expected_manifest_sha256=expected_manifest_sha256,
                old_environment=old_environment,candidate_environment=candidate_environment)
    @contextmanager
    def open_mount():
        inventory=preview_original_native_inventory_with_structured_data(
            **params,explicit_development_opt_in=True)
        if (inventory["original_sqlite_databases_classified"]!=9
            or inventory["native_ninth_runtime_admission_verified"] is not False):_deny()
        with mount_verified_original_structured_data(**params) as (mounted,receipt):
            if mounted is None or inventory["structured_data_backup_receipt"]!=receipt:_deny()
            yield mounted,receipt
    with _open_private_from_mount(
        backup=backup,stage=stage,expected_manifest_sha256=expected_manifest_sha256,
        private_root=private_root,lease_by_host=lease_by_host,open_mount=open_mount,
        signed_offline_stage=False,explicit_development_opt_in=explicit_development_opt_in,
    ) as result:
        yield result


@contextmanager
def open_offline_staged_original_structured_data_private(*,offline_install_parameters,
        private_root:Path,lease_by_host,explicit_development_opt_in=False):
    """Same private service, now bound to the genuine signed offline stage."""
    if (explicit_development_opt_in is not True or type(offline_install_parameters) is not dict
        or offline_install_parameters.get("native_ninth_staging_only") is not True
        or offline_install_parameters.get("mode")!="upgrade"):_deny()
    p=dict(offline_install_parameters)
    workspace=p["workspace"]
    if not isinstance(workspace,Path) or not workspace.is_absolute():_deny()
    from v10_offline_transactional_candidate_controller import _validated_job_name
    stage=workspace/_validated_job_name(p["job_id"])/"candidate-v10"
    # This additional development-only copy must be inside the private
    # transaction workspace but outside the original stage/rollback job.
    if (not isinstance(private_root,Path) or private_root.parent!=workspace
        or private_root==workspace/p["job_id"]):_deny()
    def open_mount():
        return mount_offline_staged_original_structured_data(
            offline_install_parameters=p,explicit_development_opt_in=True)
    with _open_private_from_mount(
        backup=p["original_backup"],stage=stage,expected_manifest_sha256=p["pinned_manifest_sha256"],
        private_root=private_root,lease_by_host=lease_by_host,open_mount=open_mount,
        signed_offline_stage=True,explicit_development_opt_in=True,
    ) as result:
        yield result


@contextmanager
def _open_private_from_mount(*,backup,stage,expected_manifest_sha256,private_root,
        lease_by_host,open_mount,signed_offline_stage,explicit_development_opt_in):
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
    with _locked_root(private_root,exclusive=True):
        if any(private_root.iterdir()):_deny()
        with open_mount() as (mounted,receipt):
            if mounted is None:_deny()
            target=private_root/"structured-data.db"
            mounted.prove_unchanged()
            _one_off_copy_fd(mounted.stage_store,target)
            _sync_dir(private_root)
            if _file_sha256(target)!=receipt["physical_sha256"]:_deny()
            mounted.prove_unchanged()
            with closing(sqlite3.connect(target.as_uri()+"?mode=ro&immutable=1",uri=True)) as clone:
                clone.execute("PRAGMA query_only=ON")
                clone.execute("PRAGMA trusted_schema=OFF")
                if _schema(clone)!=mounted.schema_report:_deny()
            alive=True
            def lease():
                try:
                    _regular_private(private_root,directory=True)
                    st=private_root.stat()
                    if not (alive and (st.st_dev,st.st_ino)==identity
                            and lease_by_host() is True):
                        return False
                    # Keep source custody live while the private service
                    # handles an operation, not merely at copy/exit.
                    mounted.prove_physical_unchanged()
                    return True
                except Exception:
                    return False
            service=PrivateStructuredData(target,lease_by_host=lease,
                explicit_private_development=True)
            handoff={"source_manifest_sha256":expected_manifest_sha256,
                "initial_physical_sha256":receipt["physical_sha256"],
                "native_tables":receipt["native_tables"],"native_rows":receipt["native_rows"],
                "private_copy_initial_parity_verified":True,
                "same_verified_stage_fd_used_for_private_copy":True,
                "source_mount_rechecked_during_private_lease":True,
                "signed_generation_integrated":False,"live_cutover_authorized":False}
            if signed_offline_stage:
                handoff["original_signed_offline_stage_verified"]=True
            try:
                yield service,handoff
            finally:
                alive=False

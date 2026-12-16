"""One atomic nine-store derivative from the actual signed offline installer.

Reuses the original canonical private SQLite root, kernel lock, copy and
readback primitives. This is staging-only: neither the legacy runtime nor
the external clean-generation HEAD may consume this initial receipt yet.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import secrets
import socket

from v10_original_stage_sqlite_core_mount import open_original_migrated_nine_sqlite_in_core
from v10_original_eight_db_private_derivative import (
    _canonical,_regular_private,_locked_root,_sync_dir,_write_once,_read_manifest,
    _records_from_source_stores,_verify_clones,_one_off_copy_fd,_deny,_NAME,_ROOT_NAME,
)
from v10_original_mutable_generation_recovery import _db_inventory_for_stores

_KIND="postmaster.v10.preproduction.original-nine-private-derivative.v1"
_DOMAIN=b"postmaster.v10.original-nine-private-derivative.v1\0"


def _admit(p,root,candidate,key,explicit):
    if (explicit is not True or os.name!="posix" or os.geteuid()==0
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or type(p) is not dict or p.get("native_ninth_staging_only") is not True
        or p.get("mode")!="upgrade" or type(key) is not bytes or len(key)<32
        or any(type(p.get(k)) is bytes and hmac.compare_digest(key,p[k])
               for k in ("admission_host_key","no_send_host_key","adoption_host_key"))
        or not isinstance(root,Path) or not root.is_absolute()
        or root!=p.get("workspace")/_ROOT_NAME or root.resolve(strict=True)!=root
        or type(candidate) is not str or _NAME.fullmatch(candidate) is None):_deny()
    _regular_private(root,directory=True)
    _regular_private(root.parent,directory=True)


def _payload(p,mount,records):
    return {"kind":_KIND,"source_manifest_sha256":p["pinned_manifest_sha256"],
            "original_nine_stores":records,
            "initial_derived_sha256":{n:r["source_sha256"] for n,r in records.items()},
            "original_native_schema":mount._native.schema_report,
            "original_stage_source_untouched":True,
            "signed_generation_integrated":False,"live_cutover_authorized":False}


def _sign(key,payload):
    return hmac.new(key,_DOMAIN+_canonical(payload),hashlib.sha256).hexdigest()


def _records(mount):
    mount.audit_by_core()
    return _records_from_source_stores(mount._stores,mount._stage)


def _readback_locked(p,mount,root,candidate,key):
    if {x.name for x in root.iterdir()}!={candidate}:_deny()
    target=root/candidate
    _regular_private(target,directory=True)
    if {x.name for x in target.iterdir()}!={"data","manifest.json"}:_deny()
    records=_records(mount)
    expected=_payload(p,mount,records)
    receipt=_read_manifest(target/"manifest.json")
    if (receipt["payload"]!=expected or type(receipt["mac"]) is not str
        or not hmac.compare_digest(receipt["mac"],_sign(key,expected))):_deny()
    _verify_clones(target,records,expected["initial_derived_sha256"],native_ninth=True)
    # Same SQLite inventory used by the original clean generation, now
    # explicitly aware of native structured schema and rows.
    dbs,sql=_db_inventory_for_stores(mount._stores,target/"data",native_ninth=True)
    if set(dbs)!=set(records) or records!=_records(mount):_deny()
    return {"actual_first_party_original_sqlite_copies_verified":9,
            "derivative_manifest_host_hmac_verified":True,
            "native_structured_rows":sql["rows"]["structured_data"],
            "native_structured_tables":sql["rows"]["structured_data_tables"],
            "shared_generation_inventory_verified":True,
            "signed_generation_integrated":False,"live_cutover_authorized":False}


def derive_private_original_nine_sqlite(*,offline_install_parameters,root:Path,
        candidate_name:str,host_key:bytes,explicit_development_opt_in=False):
    try:
        p=offline_install_parameters
        _admit(p,root,candidate_name,host_key,explicit_development_opt_in)
        with open_original_migrated_nine_sqlite_in_core(
            offline_install_parameters=p,explicit_readonly_core_opt_in=True,
        ) as mount, _locked_root(root,exclusive=True):
            if any(root.iterdir()):_deny()
            records=_records(mount)
            pending=root/(candidate_name+".partial-"+secrets.token_hex(12))
            pending.mkdir(mode=0o700)
            data=pending/"data"
            data.mkdir(mode=0o700)
            for name,item in sorted(mount._stores.items()):
                if _one_off_copy_fd(item,data/item.relative)!=records[name]["source_sha256"]:_deny()
            expected=_payload(p,mount,records)
            _verify_clones(pending,records,expected["initial_derived_sha256"],native_ninth=True)
            if records!=_records(mount):_deny()
            _write_once(pending/"manifest.json",
                        _canonical({"payload":expected,"mac":_sign(host_key,expected)})+b"\n")
            for parent,_,_ in os.walk(data,topdown=False,followlinks=False):_sync_dir(Path(parent))
            _sync_dir(pending)
            os.rename(pending,root/candidate_name)
            _sync_dir(root)
            return _readback_locked(p,mount,root,candidate_name,host_key)
    except Exception:
        _deny()


def verify_private_original_nine_sqlite(*,offline_install_parameters,root:Path,
        candidate_name:str,host_key:bytes,explicit_development_opt_in=False):
    try:
        p=offline_install_parameters
        _admit(p,root,candidate_name,host_key,explicit_development_opt_in)
        with open_original_migrated_nine_sqlite_in_core(
            offline_install_parameters=p,explicit_readonly_core_opt_in=True,
        ) as mount, _locked_root(root,exclusive=False):
            return _readback_locked(p,mount,root,candidate_name,host_key)
    except Exception:
        _deny()


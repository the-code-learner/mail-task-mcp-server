"""Sealed inert preservation of original v9 DATA files not owned by eight DBs/Files.

Original v9 DATA+CODE, backup, encrypted mail account keys, scheduled mail
WAL, eight private SQLite derivative and first-party StoredFile blob copy
remain independently source-pinned and unmodified. NO executable plugin
source, credential access, mail/IMAP/network or public MCP route.

Every remaining V3-manifest regular file is AES-256-GCM encrypted in 1-MiB
independently authenticated chunks under a domain-separated host-only key.
The original file type is NOT interpreted; secrets, deployment settings,
unknown project files and any dormant plugin-owned data remain sealed in
a separately owned 0700 vault. Symlink/empty-dir/xattr metadata is retained
only as HMAC-protected inert manifest records, NEVER materialized as links.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from v10_original_eight_db_private_derivative import (
    _locked_root,_regular_private,_sync_dir,_write_once,_canonical,
)
from v10_original_file_blobs_private_derivative import (
    verify_private_original_file_blobs,
    OriginalV10MigratedCoreReadOnlyFileStore,
)
from v10_state_transition import _validate_backup
from v10_strict_four_store_preflight import _pinned_backup_records

_MAGIC=b"PMV10OD1"
_ROOT_NAME="candidate-derived-v10-opaque"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_NAME=re.compile(r"candidate-[a-z][a-z0-9-]{0,40}\Z")
_CHUNK=1024*1024
_MAX_FILE=1024*1024*1024
_MAX_TOTAL=8*1024*1024*1024
_MAX_FILES=32768
_MAX_MANIFEST=32*1024*1024


class OriginalV10OpaqueDataVaultDenied(RuntimeError):
    """Fixed refusal; private legacy filenames and key contents never logged."""


def _deny()->None:
    raise OriginalV10OpaqueDataVaultDenied(
        "original v9 residual state sealed private v10 vault denied"
    )


def _key(host_key:bytes)->bytes:
    return hmac.new(
        host_key,b"postmaster.v10.preproduction.opaque-AES256GCM-key.v1",
        hashlib.sha256,
    ).digest()


def _relative(value:str)->PurePosixPath:
    if type(value) is not str or len(value)>1024:
        _deny()
    p=PurePosixPath(value)
    if (
        p.is_absolute() or not p.parts or len(p.parts)>32
        or any(part in ("",".","..") for part in p.parts)
        or str(p)!=value
    ):
        _deny()
    return p


def _identity(path:Path)->tuple[int,...]:
    info=path.lstat()
    return (
        info.st_dev,info.st_ino,info.st_uid,info.st_mode,
        info.st_nlink,info.st_size,info.st_ctime_ns,info.st_mtime_ns,
    )


def _regular_source(path:Path,root:Path,record:dict)->tuple[int,...]:
    # The pinned V3 backup record calls length "bytes"; the independently
    # authenticated inert private inventory calls the same value "size".
    # Never allow both inconsistent aliases to mask changed source bytes.
    length=record.get("bytes",record.get("size"))
    if (
        "bytes" in record and "size" in record
        and record["bytes"]!=record["size"]
    ):
        _deny()
    if (
        path.is_symlink() or not path.is_relative_to(root)
        or path.resolve(strict=True)!=path
        or not stat.S_ISREG(path.lstat().st_mode)
        or path.lstat().st_uid!=os.geteuid()
        or path.lstat().st_nlink!=1
        or stat.S_IMODE(path.lstat().st_mode)&0o022
        or type(length) is not int
        or not 0<=length<=_MAX_FILE
        or path.lstat().st_size!=length
        or type(record.get("sha256")) is not str
        or _SHA.fullmatch(record["sha256"]) is None
        or stat.S_IMODE(path.lstat().st_mode)!=record.get("mode")
    ):
        _deny()
    return _identity(path)


def _source_hash(path:Path,root:Path,record:dict)->tuple[int,...]:
    before=_regular_source(path,root,record)
    length=record.get("bytes",record.get("size"))
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if _identity(path)!=before or os.fstat(fd).st_ino!=before[1]:
            _deny()
        digest=hashlib.sha256()
        pos=0
        while pos<length:
            raw=os.pread(fd,min(_CHUNK,length-pos),pos)
            if not raw:
                _deny()
            digest.update(raw)
            pos+=len(raw)
        if os.pread(fd,1,pos) or digest.hexdigest()!=record["sha256"]:
            _deny()
        if _identity(path)!=before:
            _deny()
    finally:
        os.close(fd)
    return before


def _inventory(store:OriginalV10MigratedCoreReadOnlyFileStore,db_parameters:dict)->dict:
    mount=store._mount
    if not mount.open or mount._owner_pid!=os.getpid():
        _deny()
    backup=mount._backup
    stage=mount._stage
    stage_data=stage/"data"
    pin=db_parameters["offline_install_parameters"]["pinned_manifest_sha256"]
    manifest=_validate_backup(backup,pin)
    records=_pinned_backup_records(backup=backup,manifest_sha256=pin)
    excluded_dbs={item.relative for item in mount._stores.values()}
    if len(excluded_dbs)!=8:
        _deny()
    blob_rel=store.blob_root.relative_to(stage_data).as_posix()
    _relative(blob_rel)
    files={}
    symlinks={}
    total=0
    for relative,record in sorted(records.items()):
        rel=_relative(relative)
        if relative in excluded_dbs:
            if record["kind"]!="sqlite":
                _deny()
            continue
        if relative==blob_rel or relative.startswith(blob_rel+"/"):
            # First-party original file-content must be represented by
            # the independently authenticated StoredFile blob derivative.
            continue
        kind=record.get("kind")
        source=stage_data.joinpath(*rel.parts)
        if kind=="symlink":
            if not source.is_symlink():
                _deny()
            target=source.resolve(strict=True)
            if not target.is_relative_to(stage_data):
                _deny()
            symlinks[relative]={
                "target":record["link_target"],
                "source_sha256":record["sha256"],
            }
            continue
        if kind not in ("file","sqlite"):
            _deny()
        ident=_source_hash(source,stage_data,record)
        files[relative]={
            "kind":kind,
            "size":record["bytes"],
            "sha256":record["sha256"],
            "mode":record["mode"],
            "source_identity":list(ident),
        }
        total+=record["bytes"]
        if len(files)+len(symlinks)>_MAX_FILES or total>_MAX_TOTAL:
            _deny()
    directories=[
        x for x in manifest["backup_directories"] if x.get("scope")=="data"
    ]
    user_xattrs=[
        x for x in manifest["backup_user_xattrs"] if x.get("scope")=="data"
    ]
    return {
        "files":files,
        "symlinks":symlinks,
        "original_empty_directory_and_modes":directories,
        "original_user_extended_metadata_sha256":user_xattrs,
        "raw_file_count":len(files),
        "inert_symlink_count":len(symlinks),
        "raw_bytes":total,
        "source_manifest_sha256":pin,
    }


def _context(*,blob_derivative_parameters:dict[str,Any],
             root:Path,candidate_name:str,host_key:bytes,
             explicit_development_opt_in:bool)->tuple[dict,dict,bytes]:
    try:
        if (
            explicit_development_opt_in is not True
            or not isinstance(blob_derivative_parameters,dict)
            or not isinstance(root,Path) or not root.is_absolute()
            or root.name!=_ROOT_NAME or root.is_symlink()
            or type(candidate_name) is not str
            or _NAME.fullmatch(candidate_name) is None
            or type(host_key) is not bytes or len(host_key)<32
        ):
            _deny()
        blob_receipt=verify_private_original_file_blobs(
            **blob_derivative_parameters,
        )
        if (
            blob_receipt.get("original_eight_db_private_derivative_manifest_bound") is not True
            or blob_receipt.get("production_ready") is not False
            or blob_receipt.get("live_cutover_authorized") is not False
        ):
            _deny()
        db=blob_derivative_parameters["database_derivative_parameters"]
        store=blob_derivative_parameters["store"]
        if (
            not isinstance(store,OriginalV10MigratedCoreReadOnlyFileStore)
            or blob_derivative_parameters["candidate_name"]!=candidate_name
            or db["candidate_name"]!=candidate_name
            or root.parent!=db["root"].parent
            or root.resolve(strict=True)!=root
            or any(
                type(other) is bytes and hmac.compare_digest(host_key,other)
                for other in (
                    blob_derivative_parameters["host_key"],
                    db["host_key"],
                    db["offline_install_parameters"].get("admission_host_key"),
                    db["offline_install_parameters"].get("no_send_host_key"),
                    db["offline_install_parameters"].get("adoption_host_key"),
                    db["preview_parameters"].get("host_evidence_key"),
                )
            )
        ):
            _deny()
        _regular_private(root,directory=True)
        _regular_private(root.parent,directory=True)
        linked={}
        for name,location in (
            ("db",db["root"]/candidate_name/"manifest.json"),
            ("blobs",blob_derivative_parameters["root"]/candidate_name/"manifest.json"),
        ):
            _regular_private(location,directory=False)
            raw=location.read_bytes()
            if not 30<=len(raw)<=32*1024*1024:
                _deny()
            linked[name+"_manifest_sha256"]=hashlib.sha256(raw).hexdigest()
        records=_inventory(store,db)
        return linked,records,_key(host_key)
    except BaseException:
        _deny()


def _envelope_path(root:Path,relative:str)->Path:
    return root/(hashlib.sha256(relative.encode("utf-8")).hexdigest()+".sealed")


def _aad(pin:str,relative:str,counter:int)->bytes:
    return (
        b"postmaster.v10.opaque-v9-file.v1\x00"
        +bytes.fromhex(pin)+relative.encode("utf-8")+b"\x00"
        +counter.to_bytes(4,"big")
    )


def _copy_encrypted(src:Path,dst:Path,record:dict,key:bytes,pin:str,rel:str,root:Path)->None:
    original=_source_hash(src,root,record)
    prefix=secrets.token_bytes(8)
    # Domain separate each file even if two random nonce prefixes collide.
    per_file=hmac.new(
        key,b"postmaster.v10.opaque-per-file.v1\x00"+rel.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    cipher=AESGCM(per_file)
    in_fd=os.open(str(src),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if _identity(src)!=original or os.fstat(in_fd).st_ino!=original[1]:
            _deny()
        output_fd=os.open(
            str(dst),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,
        )
        with os.fdopen(output_fd,"wb",closefd=True) as output:
            output.write(_MAGIC+prefix)
            pos=0
            counter=0
            digest=hashlib.sha256()
            while pos<record["size"]:
                raw=os.pread(in_fd,min(_CHUNK,record["size"]-pos),pos)
                if not raw:
                    _deny()
                output.write(cipher.encrypt(
                    prefix+counter.to_bytes(4,"big"),raw,
                    _aad(pin,rel,counter),
                ))
                digest.update(raw)
                pos+=len(raw)
                counter+=1
            output.flush()
            os.fsync(output.fileno())
            if digest.hexdigest()!=record["sha256"]:
                _deny()
        if _identity(src)!=original or _source_hash(src,root,record)!=original:
            _deny()
    finally:
        os.close(in_fd)


def _verify_encrypted(path:Path,record:dict,key:bytes,pin:str,rel:str)->None:
    _regular_private(path,directory=False)
    count=(record["size"]+_CHUNK-1)//_CHUNK
    expected=16+record["size"]+count*16
    if path.lstat().st_size!=expected:
        _deny()
    # Domain separate each file even if two random nonce prefixes collide.
    per_file=hmac.new(
        key,b"postmaster.v10.opaque-per-file.v1\x00"+rel.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    cipher=AESGCM(per_file)
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        header=os.pread(fd,16,0)
        if len(header)!=16 or header[:8]!=_MAGIC:
            _deny()
        nonce=header[8:]
        pos=16
        produced=0
        digest=hashlib.sha256()
        for counter in range(count):
            length=min(_CHUNK,record["size"]-produced)
            blob=os.pread(fd,length+16,pos)
            if len(blob)!=length+16:
                _deny()
            raw=cipher.decrypt(
                nonce+counter.to_bytes(4,"big"),blob,
                _aad(pin,rel,counter),
            )
            if len(raw)!=length:
                _deny()
            digest.update(raw)
            produced+=length
            pos+=length+16
        if os.pread(fd,1,pos) or digest.hexdigest()!=record["sha256"]:
            _deny()
    finally:
        os.close(fd)


def _read_manifest(path:Path)->dict:
    _regular_private(path,directory=False)
    if not 50<=path.lstat().st_size<=_MAX_MANIFEST:
        _deny()
    def unique(pairs):
        obj={}
        for key,value in pairs:
            if key in obj:
                _deny()
            obj[key]=value
        return obj
    parsed=json.loads(path.read_bytes(),object_pairs_hook=unique)
    if type(parsed) is not dict or set(parsed)!={"payload","mac"}:
        _deny()
    return parsed


def derive_original_v9_opaque_data_vault(
    *,blob_derivative_parameters:dict[str,Any],root:Path,
    candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->dict:
    """Create ONE inert encrypted private legacy-data vault, no credential use."""
    try:
        linked,source,key=_context(
            blob_derivative_parameters=blob_derivative_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
            explicit_development_opt_in=explicit_development_opt_in,
        )
        store=blob_derivative_parameters["store"]
        with _locked_root(root,exclusive=True):
            if any(root.iterdir()):
                _deny()
            pending=root/(candidate_name+".partial-"+secrets.token_hex(12))
            pending.mkdir(mode=0o700)
            encrypted=pending/"sealed"
            encrypted.mkdir(mode=0o700)
            source_root=store._mount._stage/"data"
            for rel,record in sorted(source["files"].items()):
                src=source_root.joinpath(*_relative(rel).parts)
                dst=_envelope_path(encrypted,rel)
                _copy_encrypted(
                    src,dst,record,key,source["source_manifest_sha256"],
                    rel,source_root,
                )
            if source!=_inventory(store,blob_derivative_parameters["database_derivative_parameters"]):
                _deny()
            payload={
                "kind":"postmaster.v10.preproduction.original-opaque-sealed-data.v1",
                **linked,**source,
                "original_v9_credentials_never_decrypted_or_authorized":True,
                "original_legacy_symlinks_only_inert_metadata":True,
                "raw_secrets_or_files_visible_to_plugins":False,
                "v10_writable_or_smtp_service_enabled":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
            mac=hmac.new(host_key,_canonical(payload),hashlib.sha256).hexdigest()
            _write_once(
                pending/"manifest.json",
                _canonical({"payload":payload,"mac":mac})+b"\n",
            )
            _sync_dir(encrypted)
            _sync_dir(pending)
            os.rename(str(pending),str(root/candidate_name))
            _sync_dir(root)
        return verify_original_v9_opaque_data_vault(
            blob_derivative_parameters=blob_derivative_parameters,
            root=root,candidate_name=candidate_name,
            host_key=host_key,explicit_development_opt_in=True,
        )
    except BaseException:
        _deny()


def verify_original_v9_opaque_data_vault(
    *,blob_derivative_parameters:dict[str,Any],root:Path,
    candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->dict:
    """Reopen full original source and decrypt EACH inert vault ciphertext in RAM."""
    try:
        linked,source,key=_context(
            blob_derivative_parameters=blob_derivative_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
            explicit_development_opt_in=explicit_development_opt_in,
        )
        with _locked_root(root,exclusive=False):
            if sorted(x.name for x in root.iterdir())!=[candidate_name]:
                _deny()
            candidate=root/candidate_name
            _regular_private(candidate,directory=True)
            if sorted(x.name for x in candidate.iterdir())!=["manifest.json","sealed"]:
                _deny()
            parsed=_read_manifest(candidate/"manifest.json")
            payload=parsed["payload"]
            mac=parsed["mac"]
            expected={
                "kind","db_manifest_sha256","blobs_manifest_sha256",
                *source.keys(),
                "original_v9_credentials_never_decrypted_or_authorized",
                "original_legacy_symlinks_only_inert_metadata",
                "raw_secrets_or_files_visible_to_plugins",
                "v10_writable_or_smtp_service_enabled",
                "production_ready","live_cutover_authorized",
            }
            if (
                type(payload) is not dict
                or type(mac) is not str or _SHA.fullmatch(mac) is None
                or not hmac.compare_digest(
                    mac,hmac.new(host_key,_canonical(payload),hashlib.sha256).hexdigest(),
                )
                or set(payload)!=expected
                or payload.get("kind")!=
                   "postmaster.v10.preproduction.original-opaque-sealed-data.v1"
                or any(payload.get(k)!=v for k,v in {**linked,**source}.items())
                or payload.get("original_v9_credentials_never_decrypted_or_authorized") is not True
                or payload.get("original_legacy_symlinks_only_inert_metadata") is not True
                or any(payload.get(k) is not False for k in (
                    "raw_secrets_or_files_visible_to_plugins",
                    "v10_writable_or_smtp_service_enabled",
                    "production_ready","live_cutover_authorized",
                ))
            ):
                _deny()
            folder=candidate/"sealed"
            _regular_private(folder,directory=True)
            expected_names={
                _envelope_path(folder,rel).name for rel in source["files"]
            }
            if set(x.name for x in folder.iterdir())!=expected_names:
                _deny()
            for rel,record in source["files"].items():
                _verify_encrypted(
                    _envelope_path(folder,rel),record,key,
                    source["source_manifest_sha256"],rel,
                )
            if source!=_inventory(
                blob_derivative_parameters["store"],
                blob_derivative_parameters["database_derivative_parameters"],
            ):
                _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-opaque-sealed-data-readback.v1",
            "source_pinned_original_remaining_data_files":source["raw_file_count"],
            "original_remaining_data_bytes_verified":source["raw_bytes"],
            "inert_original_symlink_metadata_records":source["inert_symlink_count"],
            "original_directory_and_user_xattr_evidence_preserved":True,
            "residual_original_secret_bytes_encrypted_at_rest":True,
            "authenticated_aes256gcm_chunk_readback_verified":True,
            "bound_to_original_private_eight_sqlite_and_file_blobs":True,
            "original_v9_source_and_rollback_unchanged":True,
            "original_credentials_loaded_or_decrypted_for_use":False,
            "original_v9_legacy_plugin_data_auto_executed":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()

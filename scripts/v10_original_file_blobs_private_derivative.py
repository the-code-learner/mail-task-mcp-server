"""Original v9 first-party StoredFile blobs -> independent private v10 copy.

CI-only, signed source-backed, no sending, no guest resource writes.
Companion to the independently HMAC-sealed EIGHT SQLite working copy.
The legacy FileStore DB/source, stored-file raw bytes, v9 DATA+CODE,
independent rollback and original SMTP WAL are NEVER mutated. The copied
blobs are not exposed as MCP or an activated FileStore writable service.

Copy all valid digest-addressed original blobs (including orphan digests),
not just the rows visible to the first-party API. A source tree with
unexpected files is QUARANTINED, never silently dropped.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any

from v10_original_eight_db_private_derivative import (
    _locked_root,_regular_private,_sync_dir,_write_once,_canonical,
    verify_private_original_eight_sqlite,
)
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)

_ROOT_NAME="candidate-derived-v10-blobs"
_PREFIX=re.compile(r"[a-f0-9]{2}\Z")
_SUFFIX=re.compile(r"[a-f0-9]{62}\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_NAME=re.compile(r"candidate-[a-z][a-z0-9-]{0,40}\Z")
_SIZE_LIMIT=512*1024*1024
_TOTAL_LIMIT=8*1024*1024*1024
_MAX_BLOBS=100000
_MANIFEST_LIMIT=48*1024*1024


class OriginalV10FileBlobDerivativeDenied(RuntimeError):
    """Fixed refusal: no original file IDs, paths, bytes, secrets or keys."""


def _deny()->None:
    raise OriginalV10FileBlobDerivativeDenied(
        "original signed v10 private StoredFile blob derivative refused"
    )


def _blob_sha_from_fd(fd:int,size:int)->str:
    if type(size) is not int or not 0<=size<=_SIZE_LIMIT:
        _deny()
    digest=hashlib.sha256()
    pos=0
    while pos<size:
        piece=os.pread(fd,min(1024*1024,size-pos),pos)
        if not piece:
            _deny()
        digest.update(piece)
        pos+=len(piece)
    if os.pread(fd,1,pos):
        _deny()
    return digest.hexdigest()


def _source_blob(path:Path,digest:str,*,owner_uid:int)->dict:
    if type(digest) is not str or _SHA.fullmatch(digest) is None:
        _deny()
    if path.name!=digest[2:] or path.parent.name!=digest[:2]:
        _deny()
    parent=path.parent.lstat()
    original=path.lstat()
    if (
        path.is_symlink() or path.parent.is_symlink()
        or not stat.S_ISREG(original.st_mode)
        or not stat.S_ISDIR(parent.st_mode)
        or original.st_uid!=owner_uid or parent.st_uid!=owner_uid
        or original.st_nlink!=1
        or (stat.S_IMODE(original.st_mode)&0o022)!=0
        or (stat.S_IMODE(parent.st_mode)&0o022)!=0
        or not 0<=original.st_size<=_SIZE_LIMIT
    ):
        _deny()
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if (
            os.fstat(fd).st_dev!=original.st_dev
            or os.fstat(fd).st_ino!=original.st_ino
            or _blob_sha_from_fd(fd,original.st_size)!=digest
            or path.lstat()!=original
        ):
            _deny()
    finally:
        os.close(fd)
    return {
        "size":original.st_size,
        "source_identity":[
            original.st_dev,original.st_ino,original.st_uid,
            original.st_mode,original.st_nlink,original.st_size,
            original.st_ctime_ns,original.st_mtime_ns,
        ],
    }


def _blob_inventory(store:OriginalV10MigratedCoreReadOnlyFileStore)->tuple[dict,dict]:
    proof=store.prove_migrated_original_source()
    if (
        proof.get("actual_first_party_file_store_bound_to_migrated_database") is not True
        or proof.get("all_original_blobs_sha256_reverified") is not True
        or proof.get("original_file_store_mutations_disabled") is not True
        or proof.get("production_ready") is not False
    ):
        _deny()
    uid=os.geteuid()
    entries={}
    source_root=store.blob_root
    if (
        source_root.is_symlink() or not source_root.is_dir()
        or source_root.lstat().st_uid!=uid
        or not source_root.is_relative_to(store._mount._stage/"data")
    ):
        _deny()
    total=0
    for prefix in sorted(source_root.iterdir()):
        if prefix.name==".incoming":
            if prefix.is_symlink() or not prefix.is_dir() or any(prefix.iterdir()):
                _deny()
            continue
        if _PREFIX.fullmatch(prefix.name) is None or prefix.is_symlink() or not prefix.is_dir():
            _deny()
        if prefix.lstat().st_uid!=uid or (stat.S_IMODE(prefix.lstat().st_mode)&0o022):
            _deny()
        for file in sorted(prefix.iterdir()):
            if _SUFFIX.fullmatch(file.name) is None:
                _deny()
            sha=prefix.name+file.name
            row=_source_blob(file,sha,owner_uid=uid)
            entries[sha]=row
            total+=row["size"]
            if len(entries)>_MAX_BLOBS or total>_TOTAL_LIMIT:
                _deny()
    with closing(store._conn(read_only=True)) as db:
        rows=db.execute(
            "SELECT sha256,size_bytes FROM stored_files ORDER BY sha256"
        ).fetchall()
    referenced={}
    for sha,size in rows:
        if (
            type(sha) is not str or _SHA.fullmatch(sha) is None
            or type(size) is not int or sha not in entries
            or entries[sha]["size"]!=size
            or sha in referenced and referenced[sha]!=size
        ):
            _deny()
        referenced[sha]=size
    if len(rows)!=proof["actual_original_migrated_file_store_rows"]:
        _deny()
    return proof,{
        "blobs":entries,
        "metadata_rows":len(rows),
        "referenced_blobs":len(referenced),
        "orphan_blobs":len(entries)-len(referenced),
        "source_file_metadata_integrity_sha256":
            proof["original_file_metadata_integrity_sha256"],
        "total_blob_bytes":total,
    }


def _host_source(
    *,store:OriginalV10MigratedCoreReadOnlyFileStore,
    database_derivative_parameters:dict[str,Any],
    root:Path,candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool,
)->tuple[dict,dict]:
    try:
        if (
            explicit_development_opt_in is not True
            or not isinstance(store,OriginalV10MigratedCoreReadOnlyFileStore)
            or not isinstance(database_derivative_parameters,dict)
            or store._owner_pid!=os.getpid() or not store._mount.open
            or not isinstance(root,Path) or not root.is_absolute()
            or root.name!=_ROOT_NAME or root.is_symlink()
            or type(candidate_name) is not str or _NAME.fullmatch(candidate_name) is None
            or type(host_key) is not bytes or len(host_key)<32
            or type(database_derivative_parameters.get("host_key")) is not bytes
            or not isinstance(database_derivative_parameters.get("offline_install_parameters"),dict)
            or not isinstance(database_derivative_parameters.get("preview_parameters"),dict)
            or any(
                type(other) is bytes and hmac.compare_digest(host_key,other)
                for other in (
                    database_derivative_parameters["host_key"],
                    database_derivative_parameters["offline_install_parameters"].get("admission_host_key"),
                    database_derivative_parameters["offline_install_parameters"].get("no_send_host_key"),
                    database_derivative_parameters["offline_install_parameters"].get("adoption_host_key"),
                    database_derivative_parameters["preview_parameters"].get("host_evidence_key"),
                )
            )
            or database_derivative_parameters.get("mount") is not store._mount
            or database_derivative_parameters.get("candidate_name")!=candidate_name
            or not isinstance(database_derivative_parameters.get("root"),Path)
            or root.parent!=database_derivative_parameters["root"].parent
            or root.resolve(strict=True)!=root
        ):
            _deny()
        # Independently reverify the whole signed original nine-service
        # source, eight private SQLite copies and their first HMAC baseline.
        ninth=store._native_ninth_by_host
        if ninth:
            from v10_original_nine_db_private_derivative import verify_private_original_nine_sqlite
            eight=verify_private_original_nine_sqlite(**database_derivative_parameters)
        else:
            eight=verify_private_original_eight_sqlite(**database_derivative_parameters)
        if (
            eight.get("actual_first_party_original_sqlite_copies_verified")!=(9 if ninth else 8)
            or (ninth and eight.get("signed_original_archive_bound") is not True)
            or eight.get("production_ready") is not False
            or eight.get("live_cutover_authorized") is not False
        ):
            _deny()
        _regular_private(root,directory=True)
        _regular_private(root.parent,directory=True)
        db_manifest=(
            database_derivative_parameters["root"]/candidate_name/"manifest.json"
        )
        _regular_private(db_manifest,directory=False)
        db_raw=db_manifest.read_bytes()
        if not 30<=len(db_raw)<=64*1024:
            _deny()
        db_hash=hashlib.sha256(db_raw).hexdigest()
        proof,source=_blob_inventory(store)
        return {
            ("nine_db_manifest_sha256" if ninth else "eight_db_manifest_sha256"):db_hash,
            "original_file_store_first_party_proof_sha256":
                source["source_file_metadata_integrity_sha256"],
        },source
    except BaseException:
        _deny()


def _copy_blob(src:Path,dst:Path,digest:str,record:dict)->None:
    _source_blob(src,digest,owner_uid=os.geteuid())
    dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    _regular_private(dst.parent,directory=True)
    read_fd=os.open(str(src),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        write_fd=os.open(str(dst),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(write_fd,"wb",closefd=True) as output:
            hasher=hashlib.sha256()
            pos=0
            while pos<record["size"]:
                chunk=os.pread(read_fd,min(1024*1024,record["size"]-pos),pos)
                if not chunk:
                    _deny()
                output.write(chunk)
                hasher.update(chunk)
                pos+=len(chunk)
            output.flush()
            os.fsync(output.fileno())
            if hasher.hexdigest()!=digest:
                _deny()
        if _source_blob(src,digest,owner_uid=os.geteuid())!=record:
            _deny()
    finally:
        os.close(read_fd)


def _verify_blob_clone_tree(tree:Path,records:dict)->None:
    _regular_private(tree,directory=True)
    seen=set()
    for prefix in sorted(tree.iterdir()):
        if prefix.is_symlink() or _PREFIX.fullmatch(prefix.name) is None:
            _deny()
        _regular_private(prefix,directory=True)
        for file in sorted(prefix.iterdir()):
            sha=prefix.name+file.name
            if _SUFFIX.fullmatch(file.name) is None or sha not in records:
                _deny()
            _regular_private(file,directory=False)
            row=records[sha]
            if file.lstat().st_size!=row["size"]:
                _deny()
            fd=os.open(str(file),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                if _blob_sha_from_fd(fd,row["size"])!=sha:
                    _deny()
            finally:
                os.close(fd)
            seen.add(sha)
    if seen!=set(records):
        _deny()


def _read_manifest(path:Path)->dict:
    _regular_private(path,directory=False)
    if not 50<=path.lstat().st_size<=_MANIFEST_LIMIT:
        _deny()
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                _deny()
            result[key]=value
        return result
    doc=json.loads(path.read_bytes(),object_pairs_hook=unique)
    if type(doc) is not dict or set(doc)!={"payload","mac"}:
        _deny()
    return doc


def _initial_blob_payload(context,source):
    return {
        "kind":"postmaster.v10.preproduction.original-file-blobs-derivative.v1",
        **context,
        **source,
        "original_file_store_source_untouched":True,
        "source_v9_rollback_unmodified":True,
        "new_file_upload_or_download_mcp_tools_enabled":False,
        "smtp_or_imap_network_enabled":False,
        "full_v10_writable_runtime_authorized":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def verify_nine_initial_blob_lineage_under_core_lock(*,store,root,candidate_name,
        host_key,database_derivative_parameters,explicit_development_opt_in=False,
        verified_db_manifest_sha256):
    """Authenticate original blob lineage under both private writer locks."""
    from v10_original_mutable_generation_recovery import _pinned_private_file,_unique_pairs
    try:
        db=database_derivative_parameters
        if (explicit_development_opt_in is not True
            or not isinstance(store,OriginalV10MigratedCoreReadOnlyFileStore)
            or not store._native_ninth_by_host or not store._mount.open
            or db.get("mount") is not store._mount
            or db.get("candidate_name")!=candidate_name
            or type(candidate_name) is not str or _NAME.fullmatch(candidate_name) is None
            or root!=db["root"].parent/_ROOT_NAME
            or type(host_key) is not bytes or len(host_key)<32
            or type(verified_db_manifest_sha256) is not str
            or _SHA.fullmatch(verified_db_manifest_sha256) is None
            or any(type(key) is bytes and hmac.compare_digest(host_key,key)
                   for key in (db.get("host_key"),
                               db["offline_install_parameters"].get("admission_host_key"),
                               db["offline_install_parameters"].get("no_send_host_key"),
                               db["offline_install_parameters"].get("adoption_host_key"),
                               db["preview_parameters"].get("host_evidence_key")))):
            _deny()
        if {p.name for p in root.iterdir()}!={candidate_name}:_deny()
        candidate=root/candidate_name
        _regular_private(candidate,directory=True)
        if {p.name for p in candidate.iterdir()}!={"blobs","manifest.json"}:_deny()
        _,source=_blob_inventory(store)
        expected=_initial_blob_payload({
            "nine_db_manifest_sha256":verified_db_manifest_sha256,
            "original_file_store_first_party_proof_sha256":
                source["source_file_metadata_integrity_sha256"],
        },source)
        raw=_pinned_private_file(candidate/"manifest.json",minimum=50,maximum=_MANIFEST_LIMIT)
        doc=json.loads(raw,object_pairs_hook=_unique_pairs,parse_constant=lambda value:_deny())
        if (type(doc) is not dict or set(doc)!={"payload","mac"}
            or doc["payload"]!=expected or type(doc["mac"]) is not str
            or not hmac.compare_digest(doc["mac"],
                hmac.new(host_key,_canonical(expected),hashlib.sha256).hexdigest())):_deny()
        return hashlib.sha256(raw).hexdigest()
    except Exception:
        _deny()


def derive_private_original_file_blobs(
    *,store:OriginalV10MigratedCoreReadOnlyFileStore,
    database_derivative_parameters:dict[str,Any],
    root:Path,candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->dict:
    """One-use signed original first-party blobs -> inert private clone."""
    try:
        context,source=_host_source(
            store=store,database_derivative_parameters=database_derivative_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
            explicit_development_opt_in=explicit_development_opt_in,
        )
        with _locked_root(root,exclusive=True):
            if any(root.iterdir()):
                _deny()
            pending=root/(candidate_name+".partial-"+secrets.token_hex(12))
            pending.mkdir(mode=0o700)
            target=pending/"blobs"
            target.mkdir(mode=0o700)
            for sha,row in sorted(source["blobs"].items()):
                src=store._blob_path(sha)
                dst=target/sha[:2]/sha[2:]
                _copy_blob(src,dst,sha,row)
            _verify_blob_clone_tree(target,source["blobs"])
            if _blob_inventory(store)[1]!=source:
                _deny()
            payload=_initial_blob_payload(context,source)
            mac=hmac.new(host_key,_canonical(payload),hashlib.sha256).hexdigest()
            _write_once(
                pending/"manifest.json",
                _canonical({"payload":payload,"mac":mac})+b"\n",
            )
            for parent,dirs,_ in os.walk(target,topdown=False,followlinks=False):
                _sync_dir(Path(parent))
            _sync_dir(pending)
            os.rename(str(pending),str(root/candidate_name))
            _sync_dir(root)
        return verify_private_original_file_blobs(
            store=store,database_derivative_parameters=database_derivative_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
            explicit_development_opt_in=True,
        )
    except BaseException:
        _deny()


def verify_private_original_file_blobs(
    *,store:OriginalV10MigratedCoreReadOnlyFileStore,
    database_derivative_parameters:dict[str,Any],
    root:Path,candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->dict:
    """Independent source and private HMAC/blob re-open with zero mail tools."""
    try:
        context,source=_host_source(
            store=store,database_derivative_parameters=database_derivative_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
            explicit_development_opt_in=explicit_development_opt_in,
        )
        with _locked_root(root,exclusive=False):
            if sorted(x.name for x in root.iterdir())!=[candidate_name]:
                _deny()
            candidate=root/candidate_name
            _regular_private(candidate,directory=True)
            if sorted(x.name for x in candidate.iterdir())!=["blobs","manifest.json"]:
                _deny()
            parsed=_read_manifest(candidate/"manifest.json")
            payload=parsed["payload"]
            mac=parsed["mac"]
            if (
                type(payload) is not dict
                or type(mac) is not str or _SHA.fullmatch(mac) is None
                or not hmac.compare_digest(
                    mac,hmac.new(host_key,_canonical(payload),hashlib.sha256).hexdigest()
                )
                or set(payload)!={
                    "kind",("nine_db_manifest_sha256" if store._native_ninth_by_host else "eight_db_manifest_sha256"),
                    "original_file_store_first_party_proof_sha256",
                    "blobs","metadata_rows","referenced_blobs","orphan_blobs",
                    "source_file_metadata_integrity_sha256","total_blob_bytes",
                    "original_file_store_source_untouched",
                    "source_v9_rollback_unmodified",
                    "new_file_upload_or_download_mcp_tools_enabled",
                    "smtp_or_imap_network_enabled",
                    "full_v10_writable_runtime_authorized",
                    "production_ready","live_cutover_authorized",
                }
                or payload.get("kind")!=
                   "postmaster.v10.preproduction.original-file-blobs-derivative.v1"
                or payload.get("nine_db_manifest_sha256" if store._native_ninth_by_host else "eight_db_manifest_sha256")!=
                   context["nine_db_manifest_sha256" if store._native_ninth_by_host else "eight_db_manifest_sha256"]
                or payload.get("original_file_store_first_party_proof_sha256")!=
                   context["original_file_store_first_party_proof_sha256"]
                or any(payload.get(k)!=source[k] for k in source)
                or payload.get("original_file_store_source_untouched") is not True
                or payload.get("source_v9_rollback_unmodified") is not True
                or any(payload.get(k) is not False for k in (
                    "new_file_upload_or_download_mcp_tools_enabled",
                    "smtp_or_imap_network_enabled",
                    "full_v10_writable_runtime_authorized",
                    "production_ready","live_cutover_authorized",
                ))
            ):
                _deny()
            _verify_blob_clone_tree(candidate/"blobs",source["blobs"])
            if _blob_inventory(store)[1]!=source:
                _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-file-blobs-private-readback.v1",
            "original_first_party_file_rows_verified":source["metadata_rows"],
            "physically_independent_original_blob_copies_verified":len(source["blobs"]),
            "original_source_orphan_blobs_preserved":source["orphan_blobs"],
            "original_file_store_data_and_rollback_unchanged":True,
            "source_and_cloned_file_blob_sha256_verified":True,
            "all_stored_file_references_physically_preserved":True,
            "first_party_original_file_metadata_hmac_sealed":True,
            ("original_nine_db_private_derivative_manifest_bound" if store._native_ninth_by_host
             else "original_eight_db_private_derivative_manifest_bound"):True,
            "new_file_upload_or_download_mcp_tools_enabled":False,
            "smtp_or_imap_network_enabled":False,
            "full_v10_writable_runtime_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()

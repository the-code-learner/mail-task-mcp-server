"""Create independently writable eight-DB candidate copies from a signed v9 stage.

ONE SHOT: nonroot networkless CI-only host proof of an isolated working data
copy, NOT a runnable v10 daemon, schema migrator, live v9 cutover, scheduler,
mail sender or plugin permission. All original v9 DATA+CODE, independent
rollback and signed offline staged source SQLite files remain untouched.

Refuse unsafe paths, symlinks, source drift, WAL sidecars, second writers,
partial crashed candidates, signature changes and ambiguous readback.
Copy bytes only from pinned kernel FDs using pread, not SQLite backup/attach
or a mutating first-party constructor. Sealed baseline is immutable and
writes to the derivative deliberately revoke its initial parity receipt
until a later, separately authorized writable runtime takes ownership.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import socket
from contextlib import contextmanager
import sqlite3
import stat
import sys
from typing import Any
from urllib.parse import quote

from v10_original_stage_sqlite_core_mount import (
    OriginalV10MountedEightSQLiteSource, _identity, _NAMES,
)
from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)

_NAME=re.compile(r"candidate-[a-z][a-z0-9-]{0,40}\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_ROOT_NAME="candidate-derived-v10-sqlite"
_CHUNK=1024*1024
_MAX_MANIFEST=64*1024


class OriginalV10EightDBDerivativeDenied(RuntimeError):
    """Fixed redacted refusal, never output keys, paths, mail or data."""


def _deny()->None:
    raise OriginalV10EightDBDerivativeDenied(
        "original source-pinned v10 private SQLite derivative refused"
    )


def _canonical(value:dict)->bytes:
    return json.dumps(
        value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _regular_private(path:Path,*,directory:bool)->None:
    st=path.lstat()
    if (
        path.is_symlink() or st.st_uid!=os.geteuid()
        or (not directory and st.st_nlink!=1)
        or not (stat.S_ISDIR(st.st_mode) if directory
                else stat.S_ISREG(st.st_mode))
        or stat.S_IMODE(st.st_mode)!=(0o700 if directory else 0o600)
    ):
        _deny()


@contextmanager
def _locked_root(root:Path,*,exclusive:bool):
    """Kernel flock is mandatory; no two host PIDs may derive concurrently."""
    fd=os.open(str(root),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        _regular_private(root,directory=True)
        fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        if os.fstat(fd).st_ino!=root.lstat().st_ino:
            _deny()
        yield
    except (OSError,BlockingIOError):
        _deny()
    finally:
        os.close(fd)


def _sync_dir(path:Path)->None:
    fd=os.open(str(path),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_once(path:Path,raw:bytes)->None:
    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=True) as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        _deny()


def _read_manifest(path:Path)->dict:
    _regular_private(path,directory=False)
    if not 30<=path.stat().st_size<=_MAX_MANIFEST:
        _deny()
    data=path.read_bytes()

    def unique(pairs):
        out={}
        for key,value in pairs:
            if key in out:
                _deny()
            out[key]=value
        return out

    parsed=json.loads(data,object_pairs_hook=unique)
    if type(parsed) is not dict or set(parsed)!={"payload","mac"}:
        _deny()
    return parsed


def _fd_sha256(fd:int,expected_size:int)->str:
    if type(expected_size) is not int or not 512<=expected_size<=512*1024*1024:
        _deny()
    digest=hashlib.sha256()
    pos=0
    while pos<expected_size:
        block=os.pread(fd,min(_CHUNK,expected_size-pos),pos)
        if not block:
            _deny()
        digest.update(block)
        pos+=len(block)
    if os.pread(fd,1,pos):
        _deny()
    return digest.hexdigest()


def _byte_identity(s:os.stat_result)->tuple[int,...]:
    """Stable inode/content metadata: an O_RDONLY read may update atime.

    Linux relatime/tmpfs can change st_atime_ns on the very FIRST read of a
    newly copied file. atime does not attest contents or inode provenance;
    treating that benign event as tampering made real isolated migrations
    fail nondeterministically. Preserve every content-sensitive check.
    """
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,
            s.st_size,s.st_ctime_ns,s.st_mtime_ns)


def _file_sha256(path:Path)->str:
    stat_before=path.lstat()
    _regular_private(path,directory=False)
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if _byte_identity(os.fstat(fd))!=_byte_identity(stat_before):
            _deny()
        result=_fd_sha256(fd,stat_before.st_size)
        if (
            _byte_identity(path.lstat())!=_byte_identity(stat_before)
            or _byte_identity(os.fstat(fd))!=_byte_identity(stat_before)
        ):
            _deny()
        return result
    finally:
        os.close(fd)


def _source_rows(mount:OriginalV10MountedEightSQLiteSource)->dict:
    if (
        not isinstance(mount,OriginalV10MountedEightSQLiteSource)
        or not mount.open or mount._owner_pid!=os.getpid()
        or set(mount._stores)!=set(_NAMES)
        or mount.audit_by_core()["actual_migrated_sqlite_connections_open"]!=8
    ):
        _deny()
    return _records_from_source_stores(mount._stores,mount._stage)


def _runtime_source_rows(mount)->dict:
    # Only the separate verified nine mount can opt into this branch.
    from v10_original_stage_sqlite_core_mount import OriginalV10MountedNineSQLiteSource
    if isinstance(mount,OriginalV10MountedNineSQLiteSource):
        if mount.audit_by_core()["actual_migrated_sqlite_connections_open"]!=9:_deny()
        return _records_from_source_stores(mount._stores,mount._stage)
    return _source_rows(mount)


def _records_from_source_stores(stores,stage)->dict:
    records={}
    for name,item in sorted(stores.items()):
        relative=PurePosixPath(item.relative)
        if (
            not item.path.is_relative_to(stage/"data")
            or relative.is_absolute() or ".." in relative.parts
            or "." in relative.parts or len(relative.parts)>5
            or str(relative)!=item.relative or item.path.is_symlink()
            or _identity(item.path)!=item.identity
            or os.fstat(item.fd).st_ino!=item.identity[1]
            or os.fstat(item.fd).st_dev!=item.identity[0]
            or any(
                item.path.with_name(item.path.name+suffix).exists()
                or item.path.with_name(item.path.name+suffix).is_symlink()
                for suffix in ("-wal","-shm","-journal")
            )
            or _fd_sha256(item.fd,item.identity[5])!=item.physical_sha256
        ):
            _deny()
        records[name]={
            "relative":item.relative,
            "source_sha256":item.physical_sha256,
            "source_identity":list(item.identity),
            "bytes":item.identity[5],
            "tables":item.table_count,
        }
    return records


def _host_admit(
    *,mount:OriginalV10MountedEightSQLiteSource,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    root:Path,candidate_name:str,
    host_key:bytes,explicit_development_opt_in:bool,
)->dict:
    if (
        explicit_development_opt_in is not True
        or os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or os.path.exists("/var/run/docker.sock")
        or os.path.exists("/data")
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
        or not isinstance(mount,OriginalV10MountedEightSQLiteSource)
        or not isinstance(preview_parameters,dict)
        or not isinstance(offline_install_parameters,dict)
        or offline_install_parameters.get("mode")!="upgrade"
        or type(host_key) is not bytes or len(host_key)<32
        or any(
            type(other) is bytes and hmac.compare_digest(host_key,other)
            for other in (
                offline_install_parameters.get("admission_host_key"),
                offline_install_parameters.get("no_send_host_key"),
                offline_install_parameters.get("adoption_host_key"),
                preview_parameters.get("host_evidence_key"),
            )
        )
        or type(candidate_name) is not str or _NAME.fullmatch(candidate_name) is None
        or not isinstance(root,Path) or not root.is_absolute()
        or root.name!=_ROOT_NAME or root.is_symlink()
    ):
        _deny()
    workspace=offline_install_parameters.get("workspace")
    job=offline_install_parameters.get("job_id")
    backup=offline_install_parameters.get("original_backup")
    if (
        not isinstance(workspace,Path) or not workspace.is_absolute()
        or type(job) is not str or not re.fullmatch(r"[a-zA-Z0-9_-]{1,96}",job)
        or not isinstance(backup,Path) or not backup.is_absolute()
        or root.parent!=workspace
        or mount._stage!=workspace/job/"candidate-v10"
        or mount._backup!=backup
        or root.is_relative_to(mount._stage)
        or mount._stage.is_relative_to(root)
        or root.is_relative_to(backup)
        or backup.is_relative_to(root)
        or root.resolve(strict=True)!=root
    ):
        _deny()
    _regular_private(root,directory=True)
    _regular_private(workspace,directory=True)
    proof=verify_original_v10_complete_install_bound_to_signed_preview(
        preview_parameters=preview_parameters,
        offline_install_parameters=offline_install_parameters,
    )
    if (
        proof.get("full_first_party_offline_transaction_reverified") is not True
        or proof.get("signed_oci_archive_and_compose_verified") is not True
        or proof.get("install_mode")!="upgrade"
        or proof.get("production_ready") is not False
        or proof.get("live_cutover_authorized") is not False
        or proof.get("source_writers_realtime_fenced") is not False
    ):
        _deny()
    return proof


def _verify_clone_file(path:Path,source:dict,*,expected_hash:str)->None:
    _regular_private(path,directory=False)
    if (
        path.stat().st_size!=source["bytes"]
        or _file_sha256(path)!=expected_hash
        or any(path.with_name(path.name+suffix).exists() for suffix in (
            "-wal","-shm","-journal"
        ))
    ):
        _deny()
    uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
    connection=sqlite3.connect(uri,uri=True,timeout=0.25)
    try:
        # SQLite immutable=1 does NOT imply query_only=ON on all builds.
        # Set it explicitly before any SQL query, without touching bytes.
        connection.execute("PRAGMA query_only=ON")
        if connection.execute("PRAGMA query_only").fetchone()[0]!=1:
            _deny()
    finally:
        connection.close()


def _verify_clones(directory:Path,records:dict,hashes:dict,*,native_ninth=False)->None:
    if type(native_ninth) is not bool:_deny()
    names=set(_NAMES)|({"structured_data"} if native_ninth else set())
    data=directory/"data"
    _regular_private(data,directory=True)
    expected={PurePosixPath(x["relative"]) for x in records.values()}
    if len(expected)!=len(names) or set(records)!=names or set(hashes)!=names:
        _deny()
    for name,record in records.items():
        relative=PurePosixPath(record["relative"])
        path=data.joinpath(*relative.parts)
        _verify_clone_file(path,record,expected_hash=hashes[name])
        uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
        db=sqlite3.connect(uri,uri=True,timeout=0.25)
        try:
            db.execute("PRAGMA query_only=ON")
            if name=="structured_data":
                db.execute("PRAGMA trusted_schema=OFF")
                from v10_original_structured_data_backup import _schema
                _schema(db)
            if (
                db.execute("PRAGMA query_only").fetchone()[0]!=1
                or db.execute("PRAGMA quick_check").fetchone()[0]!="ok"
                or db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
                   !=record["tables"]
            ):
                _deny()
        finally:
            db.close()
    # No hidden extra SQLite or secret files in derived writable tree.
    found=set()
    for parent,dirs,files in os.walk(data,followlinks=False):
        for d in dirs:
            _regular_private(Path(parent)/d,directory=True)
        for f in files:
            fp=Path(parent)/f
            _regular_private(fp,directory=False)
            found.add(PurePosixPath(fp.relative_to(data).as_posix()))
    if found!=expected:
        _deny()


def _one_off_copy_fd(item,target:Path)->str:
    target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    _regular_private(target.parent,directory=True)
    fd=os.open(str(target),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    digest=hashlib.sha256()
    try:
        with os.fdopen(fd,"wb",closefd=True) as output:
            total=item.identity[5]
            offset=0
            while offset<total:
                block=os.pread(item.fd,min(_CHUNK,total-offset),offset)
                if not block:
                    _deny()
                output.write(block)
                digest.update(block)
                offset+=len(block)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        _deny()
    if digest.hexdigest()!=item.physical_sha256:
        _deny()
    return digest.hexdigest()


def _baseline(
    *,mount:OriginalV10MountedEightSQLiteSource,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    root:Path,candidate_name:str,host_key:bytes,
)->tuple[dict,dict]:
    proof=_host_admit(
        mount=mount,preview_parameters=preview_parameters,
        offline_install_parameters=offline_install_parameters,
        root=root,candidate_name=candidate_name,host_key=host_key,
        explicit_development_opt_in=True,
    )
    source=_source_rows(mount)
    return proof,source


def derive_private_original_eight_sqlite(
    *,mount:OriginalV10MountedEightSQLiteSource,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    root:Path,candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->dict:
    """One-use signed source byte copies; NEVER a production writable daemon."""
    phase="host-admission-and-source"
    try:
        if explicit_development_opt_in is not True:
            _deny()
        proof,source=_baseline(
            mount=mount,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
        )
        phase="exclusive-root-lock"
        with _locked_root(root,exclusive=True):
            # One derivative per root. An abandoned crash-partial is a hard
            # quarantine, not an invitation to erase/overwrite/retry.
            if any(root.iterdir()):
                _deny()
            pending=root/(candidate_name+".partial-"+secrets.token_hex(12))
            pending.mkdir(mode=0o700)
            data=pending/"data"
            data.mkdir(mode=0o700)
            hashes={}
            phase="copy-pinned-eight-sqlite"
            for name in sorted(_NAMES):
                item=mount._stores[name]
                relative=PurePosixPath(item.relative)
                target=data.joinpath(*relative.parts)
                hashes[name]=_one_off_copy_fd(item,target)
            phase="first-readback-eight-sqlite"
            _verify_clones(pending,source,hashes)
            # Nested configured source DB paths need durable directories.
            for parent,dirs,_ in os.walk(data,topdown=False,followlinks=False):
                _sync_dir(Path(parent))
            phase="original-source-repin"
            if source!=_source_rows(mount):
                _deny()
            payload={
                "kind":"postmaster.v10.preproduction.original-eight-private-derivative.v1",
                "source_manifest_sha256":offline_install_parameters["pinned_manifest_sha256"],
                "source_signed_commit":proof["pinned_source_commit"],
                "original_eight_stores":source,
                "initial_derived_sha256":hashes,
                "original_stage_source_untouched":True,
                "original_v9_backup_and_rollback_untouched":True,
                "smtp_or_imap_network_enabled":False,
                "original_sender_or_scheduler_worker_started":False,
                "migrated_credentials_decrypted":False,
                "full_v10_writable_runtime_authorized":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
            phase="hmac-sign-derivative"
            mac=hmac.new(host_key,_canonical(payload),hashlib.sha256).hexdigest()
            _write_once(
                pending/"manifest.json",
                _canonical({"payload":payload,"mac":mac})+b"\n",
            )
            _sync_dir(data)
            _sync_dir(pending)
            phase="atomic-publish"
            os.rename(str(pending),str(root/candidate_name))
            _sync_dir(root)
        phase="independent-derivative-readback"
        return verify_private_original_eight_sqlite(
            mount=mount,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
            explicit_development_opt_in=True,
        )
    except BaseException as exc:
        # Only bounded reviewed stage identifiers and a class, never an
        # old file, recipient, path, key or exception message in CI logs.
        if (
            os.geteuid()==65532
            and os.environ.get("POSTMASTER_V10_DEV_ONLY")=="1"
            and os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1"
        ):
            print("original private SQLite derivative denied phase="+phase+
                  " type="+type(exc).__name__,file=sys.stderr,flush=True)
        _deny()


def verify_private_original_eight_sqlite(
    *,mount:OriginalV10MountedEightSQLiteSource,
    preview_parameters:dict[str,Any],
    offline_install_parameters:dict[str,Any],
    root:Path,candidate_name:str,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->dict:
    """Independent authenticated physical readback, not a status shortcut."""
    try:
        if explicit_development_opt_in is not True:
            _deny()
        proof,source=_baseline(
            mount=mount,preview_parameters=preview_parameters,
            offline_install_parameters=offline_install_parameters,
            root=root,candidate_name=candidate_name,host_key=host_key,
        )
        with _locked_root(root,exclusive=False):
            if sorted(p.name for p in root.iterdir())!=[candidate_name]:
                _deny()
            directory=root/candidate_name
            _regular_private(directory,directory=True)
            if sorted(p.name for p in directory.iterdir())!=["data","manifest.json"]:
                _deny()
            parsed=_read_manifest(directory/"manifest.json")
            payload=parsed["payload"]
            mac=parsed["mac"]
            if (
                type(payload) is not dict
                or type(mac) is not str or _SHA.fullmatch(mac) is None
                or not hmac.compare_digest(
                    mac,hmac.new(host_key,_canonical(payload),hashlib.sha256).hexdigest()
                )
                or payload.get("kind")!=
                   "postmaster.v10.preproduction.original-eight-private-derivative.v1"
                or payload.get("source_manifest_sha256")!=
                   offline_install_parameters["pinned_manifest_sha256"]
                or payload.get("source_signed_commit")!=proof["pinned_source_commit"]
                or set(payload)!={
                    "kind","source_manifest_sha256","source_signed_commit",
                    "original_eight_stores","initial_derived_sha256",
                    "original_stage_source_untouched",
                    "original_v9_backup_and_rollback_untouched",
                    "smtp_or_imap_network_enabled",
                    "original_sender_or_scheduler_worker_started",
                    "migrated_credentials_decrypted",
                    "full_v10_writable_runtime_authorized",
                    "production_ready","live_cutover_authorized",
                }
                or payload.get("original_eight_stores")!=source
                or payload.get("original_stage_source_untouched") is not True
                or payload.get("original_v9_backup_and_rollback_untouched") is not True
                or type(payload.get("initial_derived_sha256")) is not dict
                or set(payload["initial_derived_sha256"])!=set(_NAMES)
                or any(payload.get(k) is not False for k in (
                    "smtp_or_imap_network_enabled",
                    "original_sender_or_scheduler_worker_started",
                    "migrated_credentials_decrypted",
                    "full_v10_writable_runtime_authorized",
                    "production_ready","live_cutover_authorized",
                ))
            ):
                _deny()
            hashes=payload["initial_derived_sha256"]
            if any(
                type(x) is not str or _SHA.fullmatch(x) is None
                or x!=source[n]["source_sha256"]
                for n,x in hashes.items()
            ):
                _deny()
            _verify_clones(directory,source,hashes)
            if source!=_source_rows(mount):
                _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-eight-private-derivative-readback.v1",
            "actual_first_party_original_sqlite_copies_verified":8,
            "original_migrated_source_snapshot_preserved":True,
            "independent_original_v9_backup_untouched":True,
            "derived_sqlite_private_and_independent_from_source":True,
            "all_derived_databases_physically_identical_at_initial_handoff":True,
            "derivative_manifest_host_hmac_verified":True,
            "initial_writable_sqlite_files_present":True,
            "initial_clone_was_not_executed_as_live_v10_service":True,
            "strict_original_owner_mapping_or_plugin_migration_complete":False,
            "smtp_or_imap_network_enabled":False,
            "automatic_mail_or_plugin_execution":False,
            "full_v10_writable_runtime_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()

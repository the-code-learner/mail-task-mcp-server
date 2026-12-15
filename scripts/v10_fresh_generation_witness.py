"""Independent host-HMAC clean generation HEAD for TRUE source-free v10 Core.

No v9 data, no synthetic old backup, no database mutation during witness
verification. The caller must PIN the latest SHA-256 head independently:
HMAC evidence inside the working workspace alone does NOT defeat rollback.

The Core keeps an exclusive kernel flock on its fresh root across all writes,
TLS/SDK drain and final signed witness publication. New PID verifies both
external head SHA and exact bytes/SQLite WAL sidecars/blobs BEFORE it opens
any of the original first-party SQLite constructors. Crash, missing head,
tamper, unexpected sidecar or data after a failed generation deny restart.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime,timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

_DOMAIN=b"postmaster.v10.first-fresh-external-host-head.v1\0"
_SCHEMA="postmaster.v10.preproduction.first-fresh-clean-generation-head.v1"
_ROOT_PREFIX="fresh-first-party-native-core-"
_HEAD_PREFIX="candidate-fresh-independent-head-"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_COMMIT=re.compile(r"[a-f0-9]{40}\Z")
_JOB=re.compile(r"[a-z][a-z0-9-]{0,39}\Z")
_COMPONENT=re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_MAX_FILES=4096
_MAX_BYTES=512*1024*1024
_MAX_HEAD_BYTES=512*1024
_MAX_GENERATION=128
_REQUIRED_DB={
    "files.db","knowledge.db","scheduler.db",
    "mail_accounts.db","email_analytics.db",
    "mailbox_cache.db","contacts.db","tracking_approvals.db","structured-data.db",
}
_REQUIRED_KEYS={"mail_accounts.key","email_analytics.key"}


class V10FreshHeadDenied(PermissionError):
    """Fixed refusal; never disclose filenames, account data or HMAC keys."""


def _deny()->None:
    raise V10FreshHeadDenied(
        "independently witnessed first-install Core clean generation denied"
    )


def _json(obj:Any)->bytes:
    try:
        raw=json.dumps(
            obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),
            allow_nan=False,
        ).encode("ascii")
        if not 50<=len(raw)<=_MAX_HEAD_BYTES:
            _deny()
        return raw
    except (TypeError,ValueError,UnicodeError,OverflowError,RecursionError):
        _deny()


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for k,v in pairs:
        if k in result:
            _deny()
        result[k]=v
    return result


def _entry(i:int)->str:
    if type(i) is not int or not 1<=i<=_MAX_GENERATION:
        _deny()
    return f"fresh-head-{i:08d}.json"


def _root_guard(root:Path,witness:Path,key:bytes)->None:
    try:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
            or not isinstance(root,Path) or not root.is_absolute()
            or not isinstance(witness,Path) or not witness.is_absolute()
            or not root.name.startswith(_ROOT_PREFIX)
            or not _JOB.fullmatch(root.name[len(_ROOT_PREFIX):])
            or witness!=root.parent/(
                _HEAD_PREFIX+root.name[len(_ROOT_PREFIX):]
            )
            or root.is_symlink() or witness.is_symlink()
            or root.resolve(strict=True)!=root
            or type(key) is not bytes or len(key)<32 or len(key)>128
            or stat.S_IMODE(root.lstat().st_mode)!=0o700
            or root.lstat().st_uid!=os.geteuid()
            or not stat.S_ISDIR(root.lstat().st_mode)
            or root.parent.is_symlink()
            or root.parent.resolve(strict=True)!=root.parent
            or root.parent.stat().st_uid!=os.geteuid()
        ):
            _deny()
    except (OSError,ValueError,TypeError):
        _deny()


def _safe_file_hash(path:Path)->tuple[int,str]:
    fd=-1
    try:
        before=path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid!=os.geteuid()
            or stat.S_IMODE(before.st_mode)!=0o600
            or before.st_nlink!=1
            or not 0<=before.st_size<=_MAX_BYTES
        ):
            _deny()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|
                   os.O_CLOEXEC|os.O_NONBLOCK)
        opened=os.fstat(fd)
        fields=lambda x:(
            x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_nlink,
            x.st_size,x.st_mtime_ns,x.st_ctime_ns,
        )
        if fields(opened)!=fields(before):
            _deny()
        digest=hashlib.sha256()
        total=0
        while data:=os.read(fd,min(1024*1024,opened.st_size-total+1)):
            total+=len(data)
            if total>opened.st_size:
                _deny()
            digest.update(data)
        if (
            total!=opened.st_size
            or fields(os.fstat(fd))!=fields(before)
            or fields(path.lstat())!=fields(before)
        ):
            _deny()
        return total,digest.hexdigest()
    except (OSError,TypeError,ValueError):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _tree(root:Path)->list[list[str|int]]:
    """Full exact physical first-party tree; no sqlite3 opens or checkpoints.

    Includes EVERY sidecar and blob, all directories and metadata needed
    to prevent selective omission. Upload staging must be empty at seal.
    """
    try:
        names=sorted(x.name for x in root.iterdir())
        if set(names)-{
            "files",*_REQUIRED_DB,*_REQUIRED_KEYS,
            *[db+"-wal" for db in _REQUIRED_DB],
            *[db+"-shm" for db in _REQUIRED_DB],
        }:
            _deny()
        if (
            not (_REQUIRED_DB|_REQUIRED_KEYS).issubset(names)
            or "files" not in names
        ):
            _deny()
        output=[]
        stack=[(root,"")]
        while stack:
            folder,relative=stack.pop()
            s=folder.lstat()
            if (
                not stat.S_ISDIR(s.st_mode)
                or stat.S_IMODE(s.st_mode)!=0o700
                or s.st_uid!=os.geteuid()
                or folder.is_symlink()
                or folder.resolve(strict=True)!=folder
            ):
                _deny()
            output.append(["d",relative,0,""])
            children=sorted(folder.iterdir(),key=lambda x:x.name)
            if len(children)+len(output)>_MAX_FILES:
                _deny()
            for item in reversed(children):
                name=item.name
                rel=f"{relative}/{name}" if relative else name
                if _COMPONENT.fullmatch(name) is None or name in (".",".."):
                    _deny()
                is_db=(
                    relative=="" and (
                        name in _REQUIRED_DB
                        or name in _REQUIRED_KEYS
                        or any(name==db+"-wal" or name==db+"-shm"
                               for db in _REQUIRED_DB)
                    )
                )
                is_blobs=(
                    rel in ("files","files/blobs","files/blobs/.incoming")
                    or rel.startswith("files/blobs/")
                )
                if not (is_db or is_blobs):
                    _deny()
                st=item.lstat()
                if stat.S_ISDIR(st.st_mode):
                    if is_db or rel=="files.db":
                        _deny()
                    # Empty staging may exist; any pending temp is an
                    # unsealed upload and must not be signed as clean.
                    if relative=="files/blobs/.incoming" and children:
                        _deny()
                    stack.append((item,rel))
                elif stat.S_ISREG(st.st_mode):
                    if not is_db and not rel.startswith("files/blobs/"):
                        _deny()
                    if rel.startswith("files/blobs/.incoming/"):
                        _deny()
                    size,digest=_safe_file_hash(item)
                    output.append(["f",rel,size,digest])
                else:
                    _deny()
        output.sort(key=lambda x:(x[1],x[0]))
        if len(output)>_MAX_FILES:
            _deny()
        return output
    except (OSError,ValueError,TypeError):
        _deny()


def _witness_file(witness:Path,i:int)->Path:
    return witness/_entry(i)


def _ensure_witness_root(witness:Path)->None:
    try:
        s=witness.lstat()
        if (
            witness.is_symlink() or witness.resolve(strict=True)!=witness
            or not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o700
        ):
            _deny()
    except (OSError,ValueError,TypeError):
        _deny()


def _read_receipts(
    *,witness:Path,key:bytes,expected_sha:str,commit:str,
    archive_sha:str,generation:int,
)->tuple[dict,str]:
    if (
        type(expected_sha) is not str or _SHA.fullmatch(expected_sha) is None
        or type(commit) is not str or _COMMIT.fullmatch(commit) is None
        or type(archive_sha) is not str or _SHA.fullmatch(archive_sha) is None
        or type(generation) is not int
        or not 1<=generation<=_MAX_GENERATION
    ):
        _deny()
    _ensure_witness_root(witness)
    if sorted(x.name for x in witness.iterdir())!=[
        _entry(n) for n in range(1,generation+1)
    ]:
        _deny()
    previous=None
    last=None
    last_sha=None
    for i in range(1,generation+1):
        path=_witness_file(witness,i)
        raw=_read_private_receipt(path)
        doc=json.loads(raw,object_pairs_hook=_unique_pairs,
                       parse_constant=lambda value:_deny())
        if type(doc) is not dict or set(doc)!={"body","mac"}:
            _deny()
        body,mac=doc["body"],doc["mac"]
        if (
            type(body) is not dict
            or set(body)!={
                "schema","source_commit","archive_sha256","generation",
                "previous_head_sha256","private_tree","tree_sha256",
                "sealed_clean_utc","automatic_provider_execution_enabled",
                "production_ready","live_cutover_authorized",
            }
            or body["schema"]!=_SCHEMA or body["source_commit"]!=commit
            or body["archive_sha256"]!=archive_sha
            or body["generation"]!=i
            or body["previous_head_sha256"]!=previous
            or body["automatic_provider_execution_enabled"] is not False
            or body["production_ready"] is not False
            or body["live_cutover_authorized"] is not False
            or type(body["private_tree"]) is not list
            or len(body["private_tree"])>_MAX_FILES
            or type(body["tree_sha256"]) is not str
            or _SHA.fullmatch(body["tree_sha256"]) is None
            or hashlib.sha256(_json(body["private_tree"])).hexdigest()
               !=body["tree_sha256"]
            or type(mac) is not str or _SHA.fullmatch(mac) is None
            or not hmac.compare_digest(
                hmac.new(key,_DOMAIN+_json(body),hashlib.sha256).hexdigest(),
                mac,
            )
        ):
            _deny()
        previous=hashlib.sha256(raw).hexdigest()
        last=body
        last_sha=previous
    if not hmac.compare_digest(last_sha,expected_sha):
        _deny()
    return last,last_sha


def _read_private_receipt(path:Path)->bytes:
    fd=-1
    try:
        s=path.lstat()
        if (
            path.is_symlink() or not stat.S_ISREG(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o600
            or s.st_nlink!=1
            or not 100<=s.st_size<=_MAX_HEAD_BYTES
        ):
            _deny()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|
                   os.O_CLOEXEC|os.O_NONBLOCK)
        before=os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_size)!=(
            s.st_dev,s.st_ino,s.st_size
        ):
            _deny()
        raw=b""
        while len(raw)<=_MAX_HEAD_BYTES:
            if not (chunk:=os.read(fd,min(8192,_MAX_HEAD_BYTES+1-len(raw)))):
                break
            raw+=chunk
        after=os.fstat(fd)
        if (
            len(raw)!=s.st_size
            or (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,
                after.st_ctime_ns)!=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,
                                     s.st_ctime_ns)
        ):
            _deny()
        return raw
    except (OSError,ValueError,TypeError):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _sync(directory:Path)->None:
    fd=os.open(str(directory),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class FreshCleanHostHead:
    """Verified AFTER independently host-pinned SHA and BEFORE any DB open."""
    generation:int
    head_sha256:str
    tree_sha256:str
    root:Path
    witness_root:Path
    owner_pid:int


def verify_fresh_clean_host_head_before_any_sql_by_host(
    *,root:Path,witness_root:Path,host_key:bytes,
    externally_pinned_head_sha256:str,
    expected_source_commit:str,expected_archive_sha256:str,
    expected_generation:int,
    verified_exclusive_root_fd:int,
)->FreshCleanHostHead:
    """Strictly readonly, one trusted external SHA pin + full binary snapshot."""
    try:
        _root_guard(root,witness_root,host_key)
        st=os.fstat(verified_exclusive_root_fd)
        current=root.lstat()
        if (
            not stat.S_ISDIR(st.st_mode)
            or (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino)
            or st.st_uid!=os.geteuid()
            or stat.S_IMODE(st.st_mode)!=0o700
        ):
            _deny()
        last,sha=_read_receipts(
            witness=witness_root,key=host_key,
            expected_sha=externally_pinned_head_sha256,
            commit=expected_source_commit,
            archive_sha=expected_archive_sha256,
            generation=expected_generation,
        )
        snapshot=_tree(root)
        if snapshot!=last["private_tree"]:
            _deny()
        digest=hashlib.sha256(_json(snapshot)).hexdigest()
        if not hmac.compare_digest(digest,last["tree_sha256"]):
            _deny()
        return FreshCleanHostHead(
            generation=expected_generation,head_sha256=sha,
            tree_sha256=digest,root=root,witness_root=witness_root,
            owner_pid=os.getpid(),
        )
    except BaseException:
        _deny()


def _recheck_no_pending_first_party_uploads(core:Any)->None:
    try:
        with core.files.store._conn(read_only=True) as db:
            if (
                db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                or db.execute("SELECT COUNT(*) FROM file_store_reservations")
                   .fetchone()[0]!=0
                or db.execute("SELECT COUNT(*) FROM file_store_pending_gc")
                   .fetchone()[0]!=0
            ):
                _deny()
        staging=core.files.store.incoming_root
        if any(staging.iterdir()):
            _deny()
        account_status=core.mail_native.audit_empty_source_free_by_host()
        if (
            type(account_status["native_email_accounts"]) is not int
            or not 0<=account_status["native_email_accounts"]<=128
            or account_status["fresh_signed_owner_dormant_only"] is not True
            or account_status[
                "fresh_signed_owner_accounts_approved_without_transport"
            ] is not True
            or account_status["native_email_campaigns"]!=0
            or account_status[
                "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite"
            ] is not True
            or account_status["native_legacy_SMTP_retry_or_transport_authorized"]
               is not False
            or any(account_status[k]!=0 for k in (
                "native_delivery_reliability_attempts",
                "native_recipient_suppressions",
                "native_bounce_and_conversation_events",
            ))
            or account_status["native_email_deliveries"]!=0
            or account_status["native_email_tracking_events"]!=0
            or account_status["original_first_party_eight_native_store_schemas_bound"]
                is not True
            or any(account_status[k]!=0 for k in (
                "native_email_cached_mailboxes",
                "native_email_cached_messages",
                "native_contacts",
                "native_tracking_approvals",
            ))
        ):
            _deny()
        core.structured_data_audit_by_host()
        for store in (
            core.knowledge.knowledge,core.projects.scheduler,
        ):
            method=(
                store._conn if hasattr(store,"_conn") else store._connect
            )
            with method(read_only=True) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
    except BaseException:
        _deny()


def seal_fresh_clean_host_head_under_core_lock_by_host(
    *,core:Any,host_key:bytes,expected_source_commit:str,
    expected_archive_sha256:str,verified_no_further_sdk_writes:bool,
    verified_runner_still_healthy:bool,
)->dict[str,Any]:
    """Append independent signed head only AFTER SDK drain, BEFORE lock drop.

    Writes NO SQLite. If any final byte, WAL, blob or directory changes
    during the seal, refuses and leaves a suspected result for review.
    """
    try:
        if (
            verified_no_further_sdk_writes is not True
            or verified_runner_still_healthy is not True
            or core._closed or core.owner_pid!=os.getpid()
            or type(host_key) is not bytes or len(host_key)<32
            or type(expected_source_commit) is not str
            or _COMMIT.fullmatch(expected_source_commit) is None
            or type(expected_archive_sha256) is not str
            or _SHA.fullmatch(expected_archive_sha256) is None
        ):
            _deny()
        core._active()
        root=core.private_root
        witness=core.witness_root
        _root_guard(root,witness,host_key)
        previous=core.recovered_head
        if previous is None:
            if witness.exists() or witness.is_symlink():
                _deny()
            generation=1
            prev_sha=None
        else:
            if (
                not isinstance(previous,FreshCleanHostHead)
                or previous.root!=root
                or previous.witness_root!=witness
                or previous.owner_pid!=os.getpid()
                or previous.generation>=_MAX_GENERATION
            ):
                _deny()
            last,_=_read_receipts(
                witness=witness,key=host_key,
                expected_sha=previous.head_sha256,
                commit=expected_source_commit,
                archive_sha=expected_archive_sha256,
                generation=previous.generation,
            )
            if last["tree_sha256"]!=previous.tree_sha256:
                # The previous generation is pinned independently. Its
                # former state is allowed to change in the *current* new
                # generation, but its HMAC chain cannot be rewritten.
                _deny()
            generation=previous.generation+1
            prev_sha=previous.head_sha256
        _recheck_no_pending_first_party_uploads(core)
        snapshot=_tree(root)
        if previous is None:
            witness.mkdir(mode=0o700)
            _sync(witness.parent)
        _ensure_witness_root(witness)
        if sorted(p.name for p in witness.iterdir())!=[
            _entry(i) for i in range(1,generation)
        ]:
            _deny()
        body={
            "schema":_SCHEMA,
            "source_commit":expected_source_commit,
            "archive_sha256":expected_archive_sha256,
            "generation":generation,
            "previous_head_sha256":prev_sha,
            "private_tree":snapshot,
            "tree_sha256":hashlib.sha256(_json(snapshot)).hexdigest(),
            "sealed_clean_utc":datetime.now(timezone.utc).isoformat(),
            "automatic_provider_execution_enabled":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
        raw=_json({
            "body":body,
            "mac":hmac.new(host_key,_DOMAIN+_json(body),
                           hashlib.sha256).hexdigest(),
        })
        dest=_witness_file(witness,generation)
        fd=os.open(str(dest),os.O_CREAT|os.O_EXCL|os.O_WRONLY|
                   os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
        try:
            if os.write(fd,raw)!=len(raw):
                _deny()
            os.fsync(fd)
        finally:
            os.close(fd)
        _sync(witness)
        if snapshot!=_tree(root):
            _deny()
        head=hashlib.sha256(raw).hexdigest()
        last,_=_read_receipts(
            witness=witness,key=host_key,expected_sha=head,
            commit=expected_source_commit,
            archive_sha=expected_archive_sha256,generation=generation,
        )
        if last["tree_sha256"]!=body["tree_sha256"]:
            _deny()
        return {
            "kind":_SCHEMA,
            "clean_signed_fresh_generation":generation,
            "trusted_external_head_sha256_for_next_process":head,
            "entire_first_party_SQLite_WAL_and_blobs_bound":True,
            "independent_external_head_pin_mandatory_for_restart":True,
            "automatic_restart_or_mail_replay":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=(
    "FreshCleanHostHead",
    "V10FreshHeadDenied",
    "verify_fresh_clean_host_head_before_any_sql_by_host",
    "seal_fresh_clean_host_head_under_core_lock_by_host",
)

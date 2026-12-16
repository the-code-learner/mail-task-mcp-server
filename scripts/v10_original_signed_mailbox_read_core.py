"""Fourth original v9→v10 Core domain: offline cached mailbox READS only.

Reuses the canonical v9 MailboxCacheStore query implementation on the SAME
private source-migrated writable-generation kernel lease as
FileStore/Knowledge/Scheduler. Never create an IMAP client, network synchronizer,
provider credential, SMTP sender, HTML renderer or background thread.

An authorized Access JWT principal+tenant does NOT automatically own an
original account ID. The trusted HOST must first approve the exact pair
against a separately signed source-bound one-shot private account map.
An MCP account selector can only narrow an independently signed host grant.
No mailbox authorization comes from MCP arguments.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any

from postmaster.mailbox_cache_v963 import MailboxCacheStore
from v10_original_eight_db_private_derivative import (
    _file_sha256,_regular_private,_runtime_source_rows,_sync_dir,
)
from v10_original_signed_project_owner_adoption import (
    _fingerprint,_canonical,_private_path,_read_pinned,_unique_pairs,
)
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)
from v10_original_first_working_file_runtime import (
    OriginalV10FirstWorkingFileRuntime,
)

_DOMAIN=b"postmaster.v10.original-mailbox-account-adoption.v1\x00"
_NAME="approved-original-mailbox-accounts.json"
_MAX=32768
_ID=re.compile(r"[A-Za-z0-9._:@/+%-]{1,128}\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")


class OriginalV10MailboxCoreDenied(PermissionError):
    """Fixed refusal; never disclose account, original email, JWT or path."""


def _deny()->None:
    raise OriginalV10MailboxCoreDenied(
        "source-migrated original cached mailbox Core access denied"
    )


def _host_bound(source,root:Path,host_key:bytes,explicit:bool)->None:
    if (
        explicit is not True or os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or type(host_key) is not bytes or len(host_key)<32
        or not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
        or not isinstance(root,Path) or not root.is_absolute()
        or root!=source._mount._stage.parents[1]/"candidate-mailbox-account-adoption"
        or root.is_symlink() or root.is_relative_to(source._mount._stage)
        or root.is_relative_to(source._mount._backup)
        or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
    ):
        _deny()
    if source._mount.audit_by_core()["actual_migrated_sqlite_connections_open"]!=(9 if source._native_ninth_by_host else 8):
        _deny()
    source.prove_migrated_original_source()


def _source_account_inventory(source:OriginalV10MigratedCoreReadOnlyFileStore)->frozenset[str]:
    """Original v9 AccountStore identity is authoritative, NEVER MCP input.

    Query only the already immutable, read-only original source SQLite
    connection. Do not decrypt a v9 credential, start IMAP or reveal
    account identifiers in errors or tool schemas.
    """
    try:
        mount=source._mount
        source.prove_migrated_original_source()
        if (
            not mount.open or mount._owner_pid!=os.getpid()
            or "mail_accounts" not in mount._stores
        ):
            _deny()
        actual=mount._stores["mail_accounts"].connection.execute(
            "SELECT id FROM mail_accounts"
        ).fetchall()
        found=frozenset(str(item[0]) for item in actual)
        if (
            len(found)!=len(actual) or not found
            or any(_ID.fullmatch(value) is None for value in found)
        ):
            _deny()
        return found
    except BaseException:
        _deny()


def _require_original_accounts(
    source:OriginalV10MigratedCoreReadOnlyFileStore,bindings:dict[tuple[str,str],tuple[str,...]],
)->None:
    actual=_source_account_inventory(source)
    if not {a for accounts in bindings.values() for a in accounts}.issubset(actual):
        _deny()


def _entries(bindings:list,*,multi_account=False)->dict[tuple[str,str],tuple[str,...]]:
    if type(bindings) is not list or not 1<=len(bindings)<=128:
        _deny()
    result={}
    assigned=set()
    for entry in bindings:
        if (
            type(entry) is not dict
            or set(entry)!={"signed_principal","signed_tenant","account_id"}
            or any(type(v) is not str or _ID.fullmatch(v) is None
                   for v in entry.values())
        ):
            _deny()
        identity=(entry["signed_principal"],entry["signed_tenant"])
        account=entry["account_id"]
        # Legacy v1 admits one account per signed session identity.
        # v2 permits multiple distinct accounts per identity, never an
        # implicit grant to another identity or duplicate account.
        if (identity in result and not multi_account) or account in assigned:
            _deny()
        result.setdefault(identity,[]).append(account)
        assigned.add(account)
    return {identity:tuple(sorted(accounts)) for identity,accounts in result.items()}


@dataclass
class OriginalV10ApprovedMailboxAccounts:
    source:OriginalV10MigratedCoreReadOnlyFileStore
    path:Path
    fd:int
    signed_sha256:str
    source_fingerprint:str
    bindings:dict[tuple[str,str],tuple[str,...]]
    owner_pid:int
    closed:bool=False

    def assert_active(self)->None:
        try:
            if self.closed or self.owner_pid!=os.getpid():
                _deny()
            if _fingerprint(self.source)!=self.source_fingerprint:
                _deny()
            if (
                hashlib.sha256(_read_pinned(self.fd,self.path)).hexdigest()
                !=self.signed_sha256
            ):
                _deny()
        except BaseException:
            _deny()

    def accounts(self,principal:str,tenant:str)->tuple[str,...]:
        self.assert_active()
        if type(principal) is not str or type(tenant) is not str:
            _deny()
        value=self.bindings.get((principal,tenant))
        if not value:_deny()
        return value

    def resolve(self,principal:str,tenant:str,account_id:str|None=None)->str:
        accounts=self.accounts(principal,tenant)
        if account_id is None:
            if len(accounts)!=1:_deny()
            return accounts[0]
        if type(account_id) is not str or account_id not in accounts:_deny()
        return account_id

    def close(self)->None:
        if not self.closed:
            self.closed=True
            os.close(self.fd)


def load_original_v10_mailbox_accounts_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,host_key:bytes,explicit_development_opt_in:bool=False,
)->OriginalV10ApprovedMailboxAccounts:
    """Load pinned host-signed source-only mapping; never accept MCP input."""
    fd=-1
    try:
        _host_bound(source,root,host_key,explicit_development_opt_in)
        path=root/_NAME
        _private_path(path)
        if sorted(p.name for p in root.iterdir())!=[_NAME]:
            _deny()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        raw=_read_pinned(fd,path)
        parsed=json.loads(raw,object_pairs_hook=_unique_pairs,
                          parse_constant=lambda value:_deny())
        if type(parsed) is not dict or set(parsed)!={"payload","mac"}:
            _deny()
        payload=parsed["payload"]
        mac=parsed["mac"]
        if (
            type(payload) is not dict
            or set(payload)!={"schema","source_fingerprint","bindings"}
            or payload["schema"] not in (
                "postmaster.v10.original-mailbox-approval.v1",
                "postmaster.v10.original-mailbox-approval.v2",
            )
            or payload["source_fingerprint"]!=_fingerprint(source)
            or type(mac) is not str or _SHA.fullmatch(mac) is None
            or not hmac.compare_digest(
                mac,hmac.new(host_key,_DOMAIN+_canonical(payload),
                             hashlib.sha256).hexdigest()
            )
        ):
            _deny()
        entries=_entries(payload["bindings"],multi_account=(
            payload["schema"]=="postmaster.v10.original-mailbox-approval.v2"
        ))
        _require_original_accounts(source,entries)
        result=OriginalV10ApprovedMailboxAccounts(
            source=source,path=path,fd=fd,
            signed_sha256=hashlib.sha256(raw).hexdigest(),
            source_fingerprint=payload["source_fingerprint"],
            bindings=entries,owner_pid=os.getpid(),
        )
        result.assert_active()
        return result
    except BaseException:
        if fd>=0:
            os.close(fd)
        _deny()


def approve_original_v10_mailbox_accounts_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,host_key:bytes,bindings:list[dict[str,str]],
    explicit_development_opt_in:bool=False,multi_account_by_host:bool=False,
)->OriginalV10ApprovedMailboxAccounts:
    """Host alone authorizes exact signed identity and original account pairs."""
    try:
        _host_bound(source,root,host_key,explicit_development_opt_in)
        if type(multi_account_by_host) is not bool:_deny()
        _require_original_accounts(source,_entries(bindings,multi_account=multi_account_by_host))
        if root.exists() or root.is_symlink():
            _deny()
        root.mkdir(mode=0o700)
        path=root/_NAME
        payload={
            "schema":"postmaster.v10.original-mailbox-approval.v2" if multi_account_by_host
                else "postmaster.v10.original-mailbox-approval.v1",
            "source_fingerprint":_fingerprint(source),
            "bindings":bindings,
        }
        mac=hmac.new(host_key,_DOMAIN+_canonical(payload),hashlib.sha256).hexdigest()
        raw=_canonical({"payload":payload,"mac":mac})
        if not 60<=len(raw)<=_MAX:
            _deny()
        fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            if os.write(fd,raw)!=len(raw):
                _deny()
            os.fsync(fd)
        finally:
            os.close(fd)
        _sync_dir(root)
        _sync_dir(root.parent)
        return load_original_v10_mailbox_accounts_by_host(
            source=source,root=root,host_key=host_key,
            explicit_development_opt_in=True,
        )
    except BaseException:
        _deny()


class _PrivateOriginalMailboxReader(MailboxCacheStore):
    """Exactly first-party cached mailbox read methods, NO write connection."""

    def __init__(self,db_path:str,*,lease)->None:
        self._v10_lease=lease
        super().__init__(db_path=db_path)

    def _connect(self,*,read_only:bool=False)->sqlite3.Connection:
        self._v10_lease.assert_active()
        if read_only is not True:
            _deny()
        return super()._connect(read_only=True)

    def _init_db(self)->None:
        # The original MailboxCacheStore constructor normally creates its
        # schema+INSERT OR REPLACE version; this reader NEVER mutates that
        # source-migrated original SQLite clone or changes cached UIDVALIDITY.
        with self._connect(read_only=True) as db:
            if (
                db.execute("PRAGMA query_only").fetchone()[0]!=1
                or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
            ):
                _deny()
            actual={row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if not {
                "mailbox_cache_messages","mailbox_cache_mailboxes",
                "mailbox_cache_state","mailbox_cache_remote_resources",
            }.issubset(actual):
                _deny()


@dataclass
class OriginalV10ReadOnlyMailboxCore:
    reader:_PrivateOriginalMailboxReader
    file_runtime:OriginalV10FirstWorkingFileRuntime
    source_rows:int
    owner_pid:int

    def host_status(self)->dict[str,Any]:
        try:
            self.file_runtime._active()
            if self.owner_pid!=os.getpid():
                _deny()
            with self.reader._connect(read_only=True) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
                now=db.execute(
                    "SELECT COUNT(*) FROM mailbox_cache_messages"
                ).fetchone()[0]
            if type(now) is not int or now<self.source_rows:
                _deny()
            return {
                "kind":"postmaster.v10.preproduction.original-offline-mailbox-reader.v1",
                "actual_first_party_original_mailbox_cache_reader":True,
                "original_cached_messages_before_v10_writes":self.source_rows,
                "private_cached_messages_now":now,
                "original_legacy_account_mapping_automatic":False,
                "cached_read_only_no_IMAP_SMTP_provider_network":True,
                "same_kernel_lifetime_as_writable_files_knowledge_scheduler":True,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            _deny()


def attach_original_v10_readonly_mailbox_core(
    *,file_runtime:OriginalV10FirstWorkingFileRuntime,
    explicit_development_opt_in:bool=False,
)->OriginalV10ReadOnlyMailboxCore:
    """Four first-party original SQL domains, still only THREE writable."""
    try:
        if (
            explicit_development_opt_in is not True or os.name!="posix"
            or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(file_runtime,OriginalV10FirstWorkingFileRuntime)
        ):
            _deny()
        file_runtime._active()
        source=file_runtime.source
        mount=source._mount
        _runtime_source_rows(source)
        stage=mount._stage
        workspace=stage.parents[1]
        db_root=workspace/"candidate-derived-v10-sqlite"
        file_rel=mount._stores["files"].relative
        sql_root=db_root/file_runtime.store.root.name/"data"
        path=sql_root/mount._stores["mailbox_cache"].relative
        original=mount._stores["mailbox_cache"]
        if (
            str(file_runtime.store.db_path)!=str(sql_root/file_rel)
            or path==original.path
            or path.is_symlink()
            or path.resolve(strict=True)!=path
            or (path.stat().st_dev,path.stat().st_ino)==
               (original.identity[0],original.identity[1])
            or not path.is_relative_to(sql_root)
        ):
            _deny()
        _regular_private(sql_root,directory=True)
        _regular_private(path,directory=False)
        recovered=file_runtime.recovered_clean_generation
        if recovered is None:
            if (
                path.stat().st_size!=original.identity[5]
                or _file_sha256(path)!=original.physical_sha256
            ):
                _deny()
        elif not recovered.spent:
            _deny()
        historical=original.connection.execute(
            "SELECT COUNT(*) FROM mailbox_cache_messages"
        ).fetchone()[0]
        if type(historical) is not int or historical<0:
            _deny()
        reader=_PrivateOriginalMailboxReader(str(path),lease=file_runtime.lease)
        working=OriginalV10ReadOnlyMailboxCore(
            reader=reader,file_runtime=file_runtime,
            source_rows=historical,owner_pid=os.getpid(),
        )
        if recovered is None:
            if working.host_status()["private_cached_messages_now"]!=historical:
                _deny()
        else:
            if (
                working.host_status()["private_cached_messages_now"]!=
                recovered.payload["rows"].get("mailbox_cache",historical)
            ):
                _deny()
        return working
    except BaseException:
        _deny()

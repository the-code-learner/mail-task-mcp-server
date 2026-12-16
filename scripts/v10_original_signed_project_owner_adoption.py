"""Host-approved, source-bound v9 owner/project adoption for the unified v10 Core.

No network/MCP/HTTP callable signs or changes this file. The owner signs one
explicit, one-to-one mapping on the PRIVATE v10 workspace before Core boot.
The original nine-service DATA and all original IDs remain unchanged.
A forged, deleted or replaced approval invalidates the entire running Core.
This is PREPRODUCTION only; no unattended migration/cutover is authorized.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)

_ID = re.compile(r"[A-Za-z0-9._:@/-]{1,128}\Z")
_NAME = "approved-original-owner-projects.json"
_DOMAIN = b"postmaster.v10.original-owner-adoption.v1\x00"
_MAX = 32768


class OriginalV10OwnerAdoptionDenied(PermissionError):
    """Fixed diagnostic without personal source identifiers or secret bytes."""


def _deny() -> None:
    raise OriginalV10OwnerAdoptionDenied(
        "v10 owner-approved original project adoption refused"
    )


def _canonical(obj: dict) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _fingerprint(source: OriginalV10MigratedCoreReadOnlyFileStore) -> str:
    mount=source._mount
    if (
        source._owner_pid!=os.getpid() or not mount.open
        or mount._owner_pid!=os.getpid()
        or len(mount._stores)!=(9 if source._native_ninth_by_host else 8)
    ):
        _deny()
    data={
        "stage":str(mount._stage),
        "stores":[{
            "name":name,
            "relative":mount._stores[name].relative,
            "sha256":mount._stores[name].physical_sha256,
        } for name in sorted(mount._stores)],
    }
    return hashlib.sha256(_canonical(data)).hexdigest()


def _validate_entries(entries: list) -> dict[tuple[str,str],tuple[str,str]]:
    if type(entries) is not list or not 1<=len(entries)<=128:
        _deny()
    result={}
    targets=set()
    for entry in entries:
        if type(entry) is not dict or set(entry)!={
            "signed_principal","signed_tenant","original_owner","original_project"
        }:
            _deny()
        if any(
            type(v) is not str or _ID.fullmatch(v) is None
            for v in entry.values()
        ):
            _deny()
        signed=(entry["signed_principal"],entry["signed_tenant"])
        original=(entry["original_owner"],entry["original_project"])
        if signed in result or original in targets:
            _deny()
        result[signed]=original
        targets.add(original)
    return result


def _admit_root(source,root:Path,host_key:bytes,explicit:bool)->None:
    if (
        explicit is not True or os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
        or type(host_key) is not bytes or len(host_key)<32
        or not isinstance(root,Path) or not root.is_absolute()
        or root!=source._mount._stage.parents[1]/"candidate-owner-adoption"
        or root.is_symlink() or root.is_relative_to(source._mount._stage)
        or root.is_relative_to(source._mount._backup)
        or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
    ):
        _deny()
    if source._mount.audit_by_core().get("actual_migrated_sqlite_connections_open")!=(9 if source._native_ninth_by_host else 8):
        _deny()
    source.prove_migrated_original_source()


def _private_path(path:Path)->os.stat_result:
    root=path.parent
    d=root.lstat()
    s=path.lstat()
    if (
        not stat.S_ISDIR(d.st_mode) or stat.S_IMODE(d.st_mode)!=0o700
        or d.st_uid!=os.geteuid() or d.st_nlink<2
        or not stat.S_ISREG(s.st_mode) or stat.S_IMODE(s.st_mode)!=0o600
        or s.st_uid!=os.geteuid() or s.st_nlink!=1
        or not 60<=s.st_size<=_MAX
        or path.is_symlink() or root.is_symlink()
    ):
        _deny()
    return s


def _stable_stat(value:os.stat_result)->tuple[int,...]:
    # Access-time alone may change during a valid O_RDONLY/pread; it does
    # not attest content identity and must NOT trigger false quarantine.
    return (value.st_dev,value.st_ino,value.st_uid,value.st_mode,
            value.st_nlink,value.st_size,value.st_ctime_ns,value.st_mtime_ns)


def _read_pinned(fd:int,path:Path)->bytes:
    before=_private_path(path)
    f=os.fstat(fd)
    if _stable_stat(f)!=_stable_stat(before):
        _deny()
    raw=os.pread(fd,before.st_size+1,0)
    after=_private_path(path)
    if (
        len(raw)!=before.st_size
        or _stable_stat(after)!=_stable_stat(before)
        or _stable_stat(os.fstat(fd))!=_stable_stat(f)
    ):
        _deny()
    return raw


def _unique_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


@dataclass
class OriginalV10ApprovedOwnerAdoption:
    source:OriginalV10MigratedCoreReadOnlyFileStore
    path:Path
    fd:int
    signed_sha256:str
    source_fingerprint:str
    bindings:dict[tuple[str,str],tuple[str,str]]
    owner_pid:int
    closed:bool=False

    def assert_active(self)->None:
        if self.closed or self.owner_pid!=os.getpid():
            _deny()
        if _fingerprint(self.source)!=self.source_fingerprint:
            _deny()
        if hashlib.sha256(_read_pinned(self.fd,self.path)).hexdigest()!=self.signed_sha256:
            _deny()

    def resolve(self,principal:str,tenant:str)->tuple[str,str]|None:
        self.assert_active()
        if type(principal) is not str or type(tenant) is not str:
            _deny()
        return self.bindings.get((principal,tenant))

    def close(self)->None:
        if not self.closed:
            self.closed=True
            os.close(self.fd)


def approve_original_v10_owner_projects_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,host_key:bytes,bindings:list[dict[str,str]],
    explicit_development_opt_in:bool=False,
)->OriginalV10ApprovedOwnerAdoption:
    """ONE SHOT trusted host signing; never called from a model/WebUI/plugin."""
    _admit_root(source,root,host_key,explicit_development_opt_in)
    entries=_validate_entries(bindings)
    scheduler=source._mount._stores["scheduler"].connection
    for original_owner,original_project in entries.values():
        valid=scheduler.execute(
            "SELECT 1 FROM projects p JOIN owners o ON o.id=p.owner_id "
            "WHERE p.id=? AND p.owner_id=? AND p.active=1",
            (original_project,original_owner),
        ).fetchone()
        if valid is None:
            _deny()
    if root.exists() or root.is_symlink():
        _deny()
    root.mkdir(mode=0o700)
    path=root/_NAME
    payload={
        "schema":"postmaster.v10.original-owner-adoption.v1",
        "source_fingerprint":_fingerprint(source),
        "bindings":bindings,
    }
    mac=hmac.new(host_key,_DOMAIN+_canonical(payload),hashlib.sha256).hexdigest()
    raw=_canonical({"payload":payload,"mac":mac})
    if len(raw)>_MAX:
        _deny()
    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        if os.write(fd,raw)!=len(raw):
            _deny()
        os.fsync(fd)
    finally:
        os.close(fd)
    directory_fd=os.open(str(root),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return load_original_v10_owner_projects_by_host(
        source=source,root=root,host_key=host_key,
        explicit_development_opt_in=True,
    )


def load_original_v10_owner_projects_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,host_key:bytes,
    explicit_development_opt_in:bool=False,
)->OriginalV10ApprovedOwnerAdoption:
    """Pin one exact owner-approved private inode for the Core lifetime."""
    _admit_root(source,root,host_key,explicit_development_opt_in)
    path=root/_NAME
    fd=-1
    try:
        _private_path(path)
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        raw=_read_pinned(fd,path)
        parsed=json.loads(raw,object_pairs_hook=_unique_pairs,
                          parse_constant=lambda x:_deny())
        if type(parsed) is not dict or set(parsed)!={"payload","mac"}:
            _deny()
        payload=parsed["payload"]
        mac=parsed["mac"]
        if (
            type(payload) is not dict
            or set(payload)!={"schema","source_fingerprint","bindings"}
            or payload["schema"]!="postmaster.v10.original-owner-adoption.v1"
            or payload["source_fingerprint"]!=_fingerprint(source)
            or type(mac) is not str or not re.fullmatch(r"[a-f0-9]{64}",mac)
            or not hmac.compare_digest(
                mac,hmac.new(host_key,_DOMAIN+_canonical(payload),
                             hashlib.sha256).hexdigest())
        ):
            _deny()
        entries=_validate_entries(payload["bindings"])
        scheduler=source._mount._stores["scheduler"].connection
        for owner,project in entries.values():
            if scheduler.execute(
                "SELECT 1 FROM projects WHERE id=? AND owner_id=? AND active=1",
                (project,owner),
            ).fetchone() is None:
                _deny()
        result=OriginalV10ApprovedOwnerAdoption(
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

"""Host-owned, independently located append-only original v9-upgrade HEAD journal.

Preproduction Linux-only. The trusted host supplies an independent HMAC key
and a private directory OUTSIDE the signed install workspace. Directory flock
is held from BEFORE first-party SQLite opens through the final signed HMAC
Core HEAD publication. Never accept a guest-provided latest generation.

This is a durable on-host continuity witness, NOT proof against a privileged
host administrator restoring both journal and key from an old snapshot.
Production still requires a trusted external monotonic publisher/attestor.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any,TYPE_CHECKING
if TYPE_CHECKING:
    from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient

_DOMAIN=b"postmaster.v10.original.host-outside-head.v1\0"
_SCHEMA="postmaster.v10.preproduction.host-outside-original-head.v1"
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_COMMIT=re.compile(r"[0-9a-f]{40}\Z")
_ENTRY=re.compile(r"host-head-([0-9]{8})\.json\Z")
_LIMIT=128


def _trusted_remote_type_by_host(remote:Any)->bool:
    """Optional dependency is imported only for external trust use.

    The established self-contained ORIGINAL Linux HMAC journal CI and
    fresh-install file admission must remain fully offline/stdlib-only.
    """
    from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient
    return isinstance(remote,V10TrustedRemoteHeadClient)


class V10OutsideOriginalHeadDenied(PermissionError):
    """Fixed redacted refusal, never reveal original paths or HMAC keys."""


def _deny()->None:
    raise V10OutsideOriginalHeadDenied(
        "trusted outside original generation HEAD admission denied"
    )


def _encode(obj:Any)->bytes:
    try:
        raw=json.dumps(
            obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),
            allow_nan=False,
        ).encode("ascii")
        if not 2<=len(raw)<=8192:
            _deny()
        return raw
    except (ValueError,TypeError,UnicodeError,OverflowError,RecursionError):
        _deny()


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for name,value in pairs:
        if name in result:
            _deny()
        result[name]=value
    return result


def _entry(index:int)->str:
    if type(index) is not int or not 1<=index<=_LIMIT:
        _deny()
    return f"host-head-{index:08d}.json"


class OriginalOutsideHostHead:
    """Exclusive trusted host anchor lease, with no Core SQLite access."""

    def __init__(
        self,*,anchor_root:Path,private_core_root:Path,
        expected_source_commit:str,expected_archive_sha256:str,
        host_key:bytes,
        remote_monotonic_client_by_host:V10TrustedRemoteHeadClient|None=None,
    )->None:
        self._fd=-1
        self._closed=False
        self._owner=os.getpid()
        self.root=anchor_root
        self.private_root=private_core_root
        self.source_commit=expected_source_commit
        self.archive_sha256=expected_archive_sha256
        self._key=host_key
        self._remote=remote_monotonic_client_by_host
        try:
            if (
                os.name!="posix" or os.geteuid()!=65532
                or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
                or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
                or not isinstance(anchor_root,Path)
                or not anchor_root.is_absolute()
                or not anchor_root.name.startswith("v10-outside-original-head-")
                or not isinstance(private_core_root,Path)
                or not private_core_root.is_absolute()
                or type(host_key) is not bytes
                or not 32<=len(host_key)<=128
                or (
                    remote_monotonic_client_by_host is not None
                    and not _trusted_remote_type_by_host(
                        remote_monotonic_client_by_host
                    )
                )
                or type(expected_source_commit) is not str
                or _COMMIT.fullmatch(expected_source_commit) is None
                or type(expected_archive_sha256) is not str
                or _SHA.fullmatch(expected_archive_sha256) is None
                or anchor_root==private_core_root
                or anchor_root==private_core_root.parent
                # Two isolated siblings directly under /tmp are the
                # actual original signed-v9-upgrade layout. Reject only
                # true containment: outside journal INSIDE Core root,
                # not the innocuous shared trusted /tmp parent.
                or private_core_root in anchor_root.parents
                or anchor_root in private_core_root.parents
                or anchor_root in private_core_root.parent.parents
                or not private_core_root.parent.is_dir()
                or private_core_root.parent.is_symlink()
                or not anchor_root.is_dir() or anchor_root.is_symlink()
                or anchor_root.parent.is_symlink()
                or anchor_root.resolve(strict=True)!=anchor_root
                or anchor_root.parent.resolve(strict=True)!=anchor_root.parent
            ):
                _deny()
            st=anchor_root.lstat()
            if (
                not stat.S_ISDIR(st.st_mode)
                or st.st_uid!=os.geteuid()
                or stat.S_IMODE(st.st_mode)!=0o700
            ):
                _deny()
            self._fd=os.open(
                str(anchor_root),
                os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
            )
            fcntl.flock(self._fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self._identity=(st.st_dev,st.st_ino)
            self._active()
            local_prior=self.prior()
            if self._remote is not None:
                # A replay of both local signed HEAD and local HMAC key
                # is no longer sufficient: the independent separately
                # signed remote CAS generation must agree BEFORE Core boot.
                self._remote.assert_prior(local_prior)
        except BaseException:
            self.close()
            _deny()

    def _active(self)->None:
        if self._closed or self._owner!=os.getpid() or self._fd<0:
            _deny()
        try:
            fd=os.fstat(self._fd)
            st=self.root.lstat()
            if (
                not stat.S_ISDIR(fd.st_mode)
                or not stat.S_ISDIR(st.st_mode)
                or (fd.st_dev,fd.st_ino)!=(st.st_dev,st.st_ino)
                or (fd.st_dev,fd.st_ino)!=self._identity
                or fd.st_uid!=os.geteuid()
                or st.st_uid!=os.geteuid()
                or stat.S_IMODE(st.st_mode)!=0o700
                or stat.S_IMODE(fd.st_mode)!=0o700
                or self.root.is_symlink()
            ):
                _deny()
        except (OSError,ValueError,TypeError):
            _deny()

    def _read_entry(self,path:Path)->dict[str,Any]:
        fd=-1
        try:
            before=path.lstat()
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid!=os.geteuid()
                or stat.S_IMODE(before.st_mode)!=0o600
                or before.st_nlink!=1
                or not 100<=before.st_size<=8192
            ):
                _deny()
            fd=os.open(
                str(path),os.O_RDONLY|os.O_NOFOLLOW|
                os.O_CLOEXEC|os.O_NONBLOCK,
            )
            opened=os.fstat(fd)
            fields=lambda s:(
                s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,
                s.st_size,s.st_ctime_ns,s.st_mtime_ns,
            )
            if fields(before)!=fields(opened):
                _deny()
            raw=b""
            while chunk:=os.read(fd,min(4096,8193-len(raw))):
                raw+=chunk
                if len(raw)>8192:
                    _deny()
            if (
                len(raw)!=before.st_size
                or fields(os.fstat(fd))!=fields(before)
                or fields(path.lstat())!=fields(before)
            ):
                _deny()
            obj=json.loads(raw,object_pairs_hook=_unique_pairs)
            if (
                type(obj) is not dict or set(obj)!={"body","mac"}
                or type(obj["body"]) is not dict
                or type(obj["mac"]) is not str
                or not hmac.compare_digest(
                    hmac.new(
                        self._key,_DOMAIN+_encode(obj["body"]),
                        hashlib.sha256,
                    ).hexdigest(),
                    obj["mac"],
                )
                or _encode(obj)!=raw
            ):
                _deny()
            return obj["body"]
        except (OSError,TypeError,ValueError,UnicodeError,OverflowError):
            _deny()
        finally:
            if fd>=0:
                os.close(fd)

    def prior(self)->tuple[int,str]|None:
        """Verify the COMPLETE chain while host-directory flock is retained."""
        self._active()
        try:
            names=sorted(p.name for p in self.root.iterdir())
            if len(names)>_LIMIT:
                _deny()
            previous_sha=None
            for index,name in enumerate(names,1):
                if (
                    name!=_entry(index)
                    or _ENTRY.fullmatch(name) is None
                ):
                    _deny()
                body=self._read_entry(self.root/name)
                if (
                    set(body)!={
                        "schema","source_commit","archive_sha256",
                        "private_core_root","generation",
                        "previous_head_sha256","current_head_sha256",
                        "production_ready","live_cutover_authorized",
                    }
                    or body["schema"]!=_SCHEMA
                    or body["source_commit"]!=self.source_commit
                    or body["archive_sha256"]!=self.archive_sha256
                    or body["private_core_root"]!=str(self.private_root)
                    or type(body["generation"]) is not int
                    or body["generation"]!=index
                    or body["previous_head_sha256"]!=previous_sha
                    or type(body["current_head_sha256"]) is not str
                    or _SHA.fullmatch(body["current_head_sha256"]) is None
                    or body["production_ready"] is not False
                    or body["live_cutover_authorized"] is not False
                ):
                    _deny()
                previous_sha=body["current_head_sha256"]
            return (len(names),previous_sha) if names else None
        except (OSError,ValueError,TypeError):
            _deny()

    def publish(
        self,*,generation:int,head_sha256:str,
        expected_previous_head_sha256:str|None,
    )->dict[str,Any]:
        """One irrevocable append, only after clean Core HMAC HEAD sealing.

        The trusted Core keeps its independent Linux writer lock during
        publication. Torn files and unsealed state remain quarantined.
        """
        self._active()
        prior=self.prior()
        try:
            if (
                type(generation) is not int
                or not 1<=generation<=_LIMIT
                or type(head_sha256) is not str
                or _SHA.fullmatch(head_sha256) is None
                or (
                    expected_previous_head_sha256 is not None
                    and (
                        type(expected_previous_head_sha256) is not str
                        or _SHA.fullmatch(expected_previous_head_sha256) is None
                    )
                )
                or (
                    prior is None and (
                        generation!=1 or expected_previous_head_sha256 is not None
                    )
                )
                or (
                    prior is not None and (
                        generation!=prior[0]+1
                        or expected_previous_head_sha256!=prior[1]
                    )
                )
            ):
                _deny()
            body={
                "schema":_SCHEMA,
                "source_commit":self.source_commit,
                "archive_sha256":self.archive_sha256,
                "private_core_root":str(self.private_root),
                "generation":generation,
                "previous_head_sha256":expected_previous_head_sha256,
                "current_head_sha256":head_sha256,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
            raw=_encode({
                "body":body,
                "mac":hmac.new(
                    self._key,_DOMAIN+_encode(body),hashlib.sha256,
                ).hexdigest(),
            })
            path=self.root/_entry(generation)
            fd=os.open(
                str(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY|
                os.O_NOFOLLOW|os.O_CLOEXEC,0o600,
            )
            try:
                if os.write(fd,raw)!=len(raw):
                    _deny()
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(self._fd)
            if self.prior()!=(generation,head_sha256):
                _deny()
            remote_committed=False
            if self._remote is not None:
                # Deliberately AFTER the local fsync and while the source
                # Core still owns both native writer kernel locks. A
                # dropped remote reply leaves this host quarantined:
                # never retry an uncertain CAS or report clean stop.
                remote=self._remote.publish(
                    generation=generation,head_sha256=head_sha256,
                    expected_previous_head_sha256=(
                        expected_previous_head_sha256
                    ),
                )
                if (
                    remote.get(
                        "independent_signed_remote_monotonic_HEAD_committed"
                    ) is not True
                    or remote.get("trusted_external_generation")!=generation
                    or remote.get("trusted_external_head_sha256")
                        !=head_sha256
                ):
                    _deny()
                remote_committed=True
            return {
                "independent_signed_remote_monotonic_HEAD_committed":remote_committed,
                "external_host_append_only_head_published":True,
                "trusted_host_anchor_generation":generation,
                "trusted_host_anchor_head_sha256":head_sha256,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            _deny()

    def close(self)->None:
        if self._fd>=0:
            try:
                os.close(self._fd)
            finally:
                self._fd=-1
        self._closed=True


__all__=("V10OutsideOriginalHeadDenied","OriginalOutsideHostHead")

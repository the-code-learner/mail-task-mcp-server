"""Read-only admission witness for separately persisted first-party identity state.

Only an already consumed, owner-signed native first boot and a genuinely
clean original Core generation can publish one outside-profile receipt.
No SQLite connection, database repair, restart or production authority.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from v10_offline_handoff_cli import _private_bytes, _require_ci
from v10_owner_file_first_party_runtime_profile import _identity
from v10_fresh_external_head_anchor import FreshOutsideHostHead
from v10_original_external_head_anchor import OriginalOutsideHostHead

_SCHEMA="postmaster.v10.preproduction.first-party-profile-clean.v1"
_DOMAIN=b"postmaster.v10.first-party-profile-clean.v1\0"
_NAMES=("authority.db","first-party-bootstrap.consumed","reviewed-wit.db","settings.db")
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_DB=256*1024*1024


class V10ProfileCleanStateDenied(PermissionError):
    """Fixed diagnostic. Never disclose a database, key or path."""


def _deny():
    raise V10ProfileCleanStateDenied("v10 private first-party clean state refused")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _stat(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,
            s.st_size,s.st_ctime_ns,s.st_mtime_ns)


@contextmanager
def _locked(root,expected):
    fd=-1
    try:
        if _identity(root)!=expected:
            _deny()
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        st=os.fstat(fd)
        if (st.st_dev,st.st_ino)!=expected or _identity(root)!=expected:
            _deny()
        yield fd
        if _identity(root)!=expected or _identity(root)!=(os.fstat(fd).st_dev,os.fstat(fd).st_ino):
            _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _inventory(root,dirfd,*,sync):
    """Exact raw bytes; reject live WAL/SHM, alias, FIFO or unexpected entry.

    Atime is deliberately not a byte-sensitive identity field. No SQLite
    checkpoint or connection is opened to turn an uncertain state clean.
    """
    before=_stat(os.fstat(dirfd))
    if sorted(os.listdir(dirfd))!=list(_NAMES):
        _deny()
    result={}
    for name in _NAMES:
        fd=-1
        try:
            path=root/name
            st=os.stat(name,dir_fd=dirfd,follow_symlinks=False)
            limit=64 if name=="first-party-bootstrap.consumed" else _MAX_DB
            if (
                not stat.S_ISREG(st.st_mode) or st.st_uid!=65532
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1
                or not 1<=st.st_size<=limit
                or (name=="first-party-bootstrap.consumed" and st.st_size!=64)
                or (name.endswith(".db") and st.st_size<512)
            ):
                _deny()
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                       dir_fd=dirfd)
            if _stat(os.fstat(fd))!=_stat(st) or _stat(path.lstat())!=_stat(st):
                _deny()
            if sync:
                os.fsync(fd)
            digest=hashlib.sha256()
            count=0
            while chunk:=os.read(fd,min(1024*1024,limit+1-count)):
                count+=len(chunk)
                if count>limit:
                    _deny()
                digest.update(chunk)
            if (
                count!=st.st_size or _stat(os.fstat(fd))!=_stat(st)
                or _stat(os.stat(name,dir_fd=dirfd,follow_symlinks=False))!=_stat(st)
                or _stat(path.lstat())!=_stat(st)
            ):
                _deny()
            result[name]={"identity":list(_stat(st)),"sha256":digest.hexdigest()}
        finally:
            if fd>=0:
                os.close(fd)
    if (
        sorted(os.listdir(dirfd))!=list(_NAMES)
        or _stat(os.fstat(dirfd))!=before or _stat(root.lstat())!=before
        or len({tuple(row["identity"][:2]) for row in result.values()})!=len(_NAMES)
    ):
        _deny()
    if sync:
        os.fsync(dirfd)
    return result


@contextmanager
def _outside(native,args,claim):
    stage=args["offline_install_parameters"]
    mode=args["mode"]
    if mode=="fresh":
        anchor_type=FreshOutsideHostHead
        core_root=stage["workspace"]/("fresh-first-party-native-core-"+stage["job_id"])
    elif mode=="upgrade":
        anchor_type=OriginalOutsideHostHead
        core_root=stage["workspace"]
    else:
        _deny()
    runner=native.runner_args()
    anchor=anchor_type(
        anchor_root=runner["external_anchor_root"],private_core_root=core_root,
        expected_source_commit=args["expected_source_commit"],
        expected_archive_sha256=claim["original_signed_archive_sha256"],
        host_key=runner["external_anchor_host_key"],
    )
    try:
        yield anchor
    finally:
        anchor.close()


def _receipt_bytes(*,profile,claim,signed,marker,generation,head,files):
    if (
        type(generation) is not int or generation!=1
        or type(head) is not str or _SHA.fullmatch(head) is None
        or files["first-party-bootstrap.consumed"]["sha256"]!=
            _sha(_sha(_canonical(claim)).encode("ascii"))
    ):
        _deny()
    body={
        "schema":_SCHEMA,"mode":claim["mode"],"source_commit":claim["source_commit"],
        "installation_hmac_sha256":claim["original_handoff_receipt_hmac_sha256"],
        "owner_claim_sha256":_sha(_canonical(claim)),
        "owner_approval_sha256":_sha(signed),"consumption_sha256":_sha(marker),
        "generation":generation,"core_head_sha256":head,"profile_files":files,
        "production_ready":False,"live_cutover_authorized":False,
    }
    key=profile._keys["profile-state"]
    if type(key) is not bytes or len(key)!=32:
        _deny()
    mac=hmac.new(key,_DOMAIN+_canonical(body),hashlib.sha256).hexdigest()
    raw=_canonical({"body":body,"mac":mac})
    if len(raw)>8192:
        _deny()
    return raw


def _witness(*,profile,native,args,claim,signed,marker,ledger_root,ledger_identity,
             generation,head,expected_receipt_sha256=None,seal=False):
    """Hold the actual outside-HEAD lease and both pinned private dir FDs."""
    try:
        _require_ci()
        install=claim["original_handoff_receipt_hmac_sha256"]
        if (
            _SHA.fullmatch(install) is None or type(head) is not str
            or _SHA.fullmatch(head) is None or type(generation) is not int
            or generation!=1
            or (not seal and (type(expected_receipt_sha256) is not str
                             or _SHA.fullmatch(expected_receipt_sha256) is None))
            or (seal and expected_receipt_sha256 is not None)
        ):
            _deny()
        name=install+".profile-clean.json"
        path=ledger_root/name
        with _outside(native,args,claim) as anchor:
            if anchor.prior()!=(generation,head):
                _deny()
            with _locked(ledger_root,ledger_identity[:2]) as ledger_fd:
                with _locked(profile._state,profile._identity) as state_fd:
                    if not hmac.compare_digest(
                        _private_bytes(str(ledger_root/(install+".consumed.json")),limit=4096),
                        marker,
                    ):
                        _deny()
                    files=_inventory(profile._state,state_fd,sync=seal)
                    raw=_receipt_bytes(profile=profile,claim=claim,signed=signed,
                                       marker=marker,generation=generation,head=head,files=files)
                    if files!=_inventory(profile._state,state_fd,sync=False):
                        _deny()
                    if seal:
                        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                                   0o600,dir_fd=ledger_fd)
                        try:
                            with os.fdopen(fd,"wb",closefd=False) as out:
                                out.write(raw)
                                out.flush()
                                os.fsync(fd)
                            os.fsync(ledger_fd)
                        finally:
                            os.close(fd)
                        # Never remove a partial or published witness.
                    stored=_private_bytes(str(path),limit=8192)
                    if (
                        not hmac.compare_digest(stored,raw)
                        or (not seal and not hmac.compare_digest(_sha(stored),expected_receipt_sha256))
                        or anchor.prior()!=(generation,head)
                        or files!=_inventory(profile._state,state_fd,sync=False)
                        or not hmac.compare_digest(
                            _private_bytes(str(ledger_root/(install+".consumed.json")),limit=4096),
                            marker,
                        )
                    ):
                        _deny()
                    return {
                        "first_party_profile_clean_state_verified":True,
                        "first_party_profile_clean_receipt_sha256":_sha(stored),
                        "trusted_independent_host_generation_head_sha256":head,
                        "clean_signed_generation":generation,
                        "profile_database_count":3,
                        "automatic_recovery_authorized":False,
                        "production_ready":False,"live_cutover_authorized":False,
                    }
    except BaseException:
        _deny()


def seal_first_party_clean_profile_by_host(**parameters):
    return _witness(**parameters,seal=True)


def verify_first_party_clean_profile_by_host(**parameters):
    return _witness(**parameters,seal=False)

"""Pin first-party migrated mail restart witness to ONE private Linux inode.

This primitive is deliberately stdlib-only: no SMTP, scheduler, broker,
third-party plugin, DB connection, production token or network access.
An original owner HMAC cannot compensate for reading a stale/replaced file.
Use this ONLY after the complete original source/rollback/adoption review.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from typing import Any,Collection

_MAX_BYTES=4096
_DENIED="original migrated SMTP restart witness physical admission denied"


class V10OriginalMailWitnessPinDenied(RuntimeError):
    """Fixed redacted refusal: no paths, IDs, plaintext or HMACs."""


def _deny()->None:
    raise V10OriginalMailWitnessPinDenied(_DENIED)


def _identity(item:os.stat_result)->tuple[int,...]:
    return (
        item.st_dev,item.st_ino,item.st_mode,item.st_uid,item.st_gid,
        item.st_nlink,item.st_size,item.st_mtime_ns,item.st_ctime_ns,
    )


def _safe(item:os.stat_result)->bool:
    return (
        stat.S_ISREG(item.st_mode)
        and item.st_uid==os.geteuid()
        and stat.S_IMODE(item.st_mode)==0o600
        and item.st_nlink==1
        and 1<=item.st_size<=_MAX_BYTES
    )


def read_pinned_original_mail_witness(
    path:Path,owner_key:bytes,*,version:str,
    required_fields:Collection[str],
)->dict[str,Any]:
    """Fail closed on inode changes *before, during or after* HMAC read.

    O_NOFOLLOW blocks last-component symlink substitution; O_NONBLOCK
    prevents a swapped FIFO from hanging startup. A simultaneous inode
    rename or content rewrite fails pre/post lstat/fstat identity checks.
    HMAC binds exactly the original version + canonical private JSON.
    This is no no-new-writer host lock: continuous external writers and
    supervisor restarts still require independent deployment fences.
    """
    fd=None
    try:
        if (
            os.name!="posix" or not hasattr(os,"O_NOFOLLOW")
            or not isinstance(path,Path) or not path.is_absolute()
            or type(owner_key) is not bytes or len(owner_key)!=32
            or type(version) is not str
            or not version.startswith("postmaster.v10.")
            or len(version)>160
            or not isinstance(required_fields,(tuple,frozenset))
            or not 1<=len(required_fields)<=64
            or any(type(x) is not str or len(x)>90 for x in required_fields)
            or len(set(required_fields))!=len(required_fields)
        ):
            _deny()
        parent=path.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid!=os.geteuid()
            or stat.S_IMODE(parent.st_mode)!=0o700
        ):
            _deny()
        before=path.lstat()
        if not _safe(before):
            _deny()
        fd=os.open(
            path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,
        )
        opened=os.fstat(fd)
        if not _safe(opened) or _identity(before)!=_identity(opened):
            _deny()
        with os.fdopen(fd,"rb") as stream:
            fd=None
            raw=stream.read(_MAX_BYTES+1)
            closed=os.fstat(stream.fileno())
        if (
            len(raw)!=before.st_size
            or _identity(closed)!=_identity(opened)
            or _identity(path.lstat())!=_identity(opened)
        ):
            _deny()

        def no_duplicate_keys(pairs:list[tuple[str,Any]])->dict:
            result={}
            for key,value in pairs:
                if key in result:
                    _deny()
                result[key]=value
            return result
        data=json.loads(raw,object_pairs_hook=no_duplicate_keys)
        if type(data) is not dict or set(data)!=set(required_fields)|{"hmac_sha256"}:
            _deny()
        provided=data.pop("hmac_sha256")
        if (
            type(provided) is not str
            or len(provided)!=64
            or any(ch not in "0123456789abcdef" for ch in provided)
        ):
            _deny()
        message=(version+"\0"+json.dumps(
            data,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        )).encode("ascii")
        expected=hmac.new(owner_key,message,hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided,expected):
            _deny()
        return data
    except (OSError,ValueError,TypeError,UnicodeError,OverflowError,RecursionError):
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


__all__=("V10OriginalMailWitnessPinDenied","read_pinned_original_mail_witness")

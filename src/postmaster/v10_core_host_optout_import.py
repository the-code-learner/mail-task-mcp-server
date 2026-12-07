"""Secure original-host-only import of explicitly documented local opt-outs.

No agent, plugin, MCP, IMAP or SMTP permission is implied. The plaintext
administrative source stays outside old and new persisted Core snapshots.
Only encrypted append-only evidence is written to the private Broker.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from .v10_core_suppression_registry import (
    _EVIDENCE_REF,_SOURCES,_normalized_addresses,
    NativeV10SuppressionDenied,
)

_ACCOUNT=re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_MAX_BYTES=16384


class NativeV10HostOptOutImportDenied(PermissionError):
    """No trusted local human opt-out evidence file may be imported."""


def load_private_optouts(path:Path,*,expected_uid:int)->dict[str,Any]:
    """Prevalidate owner-private exact JSON BEFORE native Core construction."""
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or type(expected_uid) is not int or expected_uid<=0
        or os.name!="posix" or os.geteuid()!=expected_uid
    ):
        raise NativeV10HostOptOutImportDenied(
            "exact nonroot original host and absolute local evidence required"
        )
    node=path
    while node!=node.parent:
        if node.is_symlink():
            raise NativeV10HostOptOutImportDenied(
                "symlink in original host private evidence path"
            )
        node=node.parent
    try:
        folder=path.parent.lstat()
        if (
            not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid!=expected_uid
            or stat.S_IMODE(folder.st_mode)&0o077
        ):
            raise NativeV10HostOptOutImportDenied(
                "local opt-out evidence parent must remain owner-private"
            )
        fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            s=os.fstat(fd)
            if (
                not stat.S_ISREG(s.st_mode)
                or s.st_nlink!=1
                or s.st_uid!=expected_uid
                or stat.S_IMODE(s.st_mode)&0o077
                or not 2<=s.st_size<=_MAX_BYTES
            ):
                raise NativeV10HostOptOutImportDenied(
                    "local opt-out source must be a single-link private 0600 file"
                )
            raw=os.read(fd,s.st_size+1)
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeV10HostOptOutImportDenied(
            "owner-private local opt-out input cannot be opened"
        ) from exc
    if len(raw)!=s.st_size:
        raise NativeV10HostOptOutImportDenied(
            "local evidence file changed during private read"
        )

    def no_duplicate_keys(pairs:list[tuple[str,Any]])->dict:
        value={}
        for key,item in pairs:
            if key in value:
                raise NativeV10HostOptOutImportDenied(
                    "duplicate or ambiguous local opt-out evidence field"
                )
            value[key]=item
        return value

    try:
        payload=json.loads(
            raw.decode("utf-8"),object_pairs_hook=no_duplicate_keys,
        )
    except (ValueError,UnicodeDecodeError) as exc:
        raise NativeV10HostOptOutImportDenied(
            "invalid private UTF-8 local opt-out evidence document"
        ) from exc
    if (
        not isinstance(payload,dict)
        or set(payload)!={
            "account_id","blocked_emails","source_kind","evidence_ref",
        }
        or not isinstance(payload["account_id"],str)
        or not _ACCOUNT.fullmatch(payload["account_id"])
        or not isinstance(payload["source_kind"],str)
        or payload["source_kind"] not in _SOURCES
        or not isinstance(payload["evidence_ref"],str)
        or not _EVIDENCE_REF.fullmatch(payload["evidence_ref"])
    ):
        raise NativeV10HostOptOutImportDenied(
            "exact host opt-out evidence schema required"
        )
    try:
        addresses=_normalized_addresses(
            payload["blocked_emails"],maximum=100,
        )
    except NativeV10SuppressionDenied as exc:
        raise NativeV10HostOptOutImportDenied(
            "invalid explicit host opt-out addresses"
        ) from exc
    return {
        "account_id":payload["account_id"],
        "blocked_emails":addresses,
        "source_kind":payload["source_kind"],
        "evidence_ref":payload["evidence_ref"],
    }


__all__=["load_private_optouts","NativeV10HostOptOutImportDenied"]

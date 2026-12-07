"""Secure LOCAL host operator-only import of explicit native outbound policy.

Not an MCP method, not a plugin/grant, not a delivery authorization.
The operator independently verifies a complete 0600 JSON policy file and
current Core user/project identity. Rules never enter process arguments,
workflow logs, stdout on failures or the MCP tools/list.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any

from .v10_core_recipient_policy import (
    _rules,NativeV10RecipientPolicyDenied,
)


class NativeV10HostPolicyImportDenied(PermissionError):
    """No authenticated owner-local policy file can be admitted."""


def load_private_policy(path:Path,*,expected_uid:int)->dict[str,Any]:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or type(expected_uid) is not int or expected_uid<=0
        or os.name!="posix" or os.geteuid()!=expected_uid
    ):
        raise NativeV10HostPolicyImportDenied(
            "exact nonroot local owner and absolute policy file required"
        )
    node=path
    while node!=node.parent:
        if node.is_symlink():
            raise NativeV10HostPolicyImportDenied(
                "symlink in trusted Core host policy path"
            )
        node=node.parent
    parent=path.parent
    try:
        s=parent.lstat()
        if (
            not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=expected_uid
            or stat.S_IMODE(s.st_mode)&0o077
        ):
            raise NativeV10HostPolicyImportDenied(
                "policy file parent must be owner-private"
            )
        fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            s=os.fstat(fd)
            if (
                not stat.S_ISREG(s.st_mode)
                or s.st_nlink!=1
                or s.st_uid!=expected_uid
                or stat.S_IMODE(s.st_mode)&0o077
                or s.st_size<2 or s.st_size>16384
            ):
                raise NativeV10HostPolicyImportDenied(
                    "private policy 0600 file inode invalid"
                )
            raw=os.read(fd,s.st_size+1)
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeV10HostPolicyImportDenied(
            "unable to securely open local host policy file"
        ) from exc
    if len(raw)!=s.st_size:
        raise NativeV10HostPolicyImportDenied(
            "operator file changed during private read"
        )

    def reject_duplicate_keys(pairs:list[tuple[str,Any]])->dict:
        obj={}
        for key,value in pairs:
            if key in obj:
                raise NativeV10HostPolicyImportDenied(
                    "ambiguous duplicate JSON host policy field"
                )
            obj[key]=value
        return obj

    try:
        value=json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
    except (ValueError,UnicodeDecodeError) as exc:
        raise NativeV10HostPolicyImportDenied(
            "host policy must contain valid unambiguous UTF-8 JSON"
        ) from exc
    fields=frozenset({
        "account_id","allow_emails","allow_domains","deny_emails",
    })
    if (
        not isinstance(value,dict) or set(value)!=fields
        or not isinstance(value["account_id"],str)
        or any(not isinstance(value[k],list)
               for k in ("allow_emails","allow_domains","deny_emails"))
    ):
        raise NativeV10HostPolicyImportDenied(
            "exact full host recipient policy JSON schema required"
        )
    # Validate semantic recipient/domain/length rules BEFORE any
    # Core Broker constructor or SQLite DDL is allowed. Merely checking
    # valid JSON is not enough: wildcard domains and injected headers
    # could previously fail only after opening a new authority DB.
    try:
        _rules(
            allow_emails=value["allow_emails"],
            allow_domains=value["allow_domains"],
            deny_emails=value["deny_emails"],
        )
    except NativeV10RecipientPolicyDenied as exc:
        raise NativeV10HostPolicyImportDenied(
            "invalid private host recipient rules"
        ) from exc
    return value


__all__=["load_private_policy","NativeV10HostPolicyImportDenied"]

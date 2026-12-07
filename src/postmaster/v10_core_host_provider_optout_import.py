"""Host-only owner-confirmed offline third-party suppression evidence import.

This file is NOT a live provider connector, trusted webhook, unsubscribe
completeness claim, MCP tool or SMTP/IMAP API. Operator-supplied export
is an unverified claim until an independent connector/source signature
and complete provider reconciliation are separately implemented.

A complete, bounded private JSON export is read from an owner-only
0600 single-link inode outside the OLD data tree and NEW Core snapshot.
Only exact SHA-bound independent event proofs are appended in Core
private Fernet/HMAC through one atomic generation-CAS transaction.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from .v10_core_mail_drafts import _ADDRESS

_MAX_BYTES=262144
_MAX_EVENTS=2000
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{7,127}\Z")
_ACCOUNT=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_PROVIDER=re.compile(r"[a-z][a-z0-9_.-]{1,63}\Z")
_EVENT_TIME=re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_KINDS={
    "unsubscribe":"provider_unsubscribe",
    "spam_complaint":"provider_spam_complaint",
    "hard_bounce":"provider_hard_bounce",
}


class NativeV10ProviderOptOutImportDenied(PermissionError):
    """No untrusted provider claim may mutate Core suppression history."""


def _private_bytes(path:Path,expected_uid:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or type(expected_uid) is not int or expected_uid<=0
        or os.name!="posix" or os.geteuid()!=expected_uid
    ):
        raise NativeV10ProviderOptOutImportDenied(
            "original nonroot operator with absolute provider export file required"
        )
    node=path
    while node!=node.parent:
        if node.is_symlink():
            raise NativeV10ProviderOptOutImportDenied(
                "symlink in original private provider export path"
            )
        node=node.parent
    try:
        folder=path.parent.lstat()
        if (
            not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid!=expected_uid
            or stat.S_IMODE(folder.st_mode)&0o077
        ):
            raise NativeV10ProviderOptOutImportDenied(
                "provider export directory must be original operator-private 0700"
            )
        fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid!=expected_uid or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)&0o077
                or not 2<=before.st_size<=_MAX_BYTES
            ):
                raise NativeV10ProviderOptOutImportDenied(
                    "provider export must be one 0600 regular file under size cap"
                )
            raw=os.read(fd,before.st_size+1)
            after=os.fstat(fd)
            if (
                len(raw)!=before.st_size
                or (before.st_dev,before.st_ino,before.st_size,
                    before.st_mtime_ns,before.st_ctime_ns)!=
                   (after.st_dev,after.st_ino,after.st_size,
                    after.st_mtime_ns,after.st_ctime_ns)
            ):
                raise NativeV10ProviderOptOutImportDenied(
                    "private provider source modified during exact inode read"
                )
            return raw
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeV10ProviderOptOutImportDenied(
            "private original provider source inode unavailable"
        ) from exc


def _no_duplicate_keys(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            raise NativeV10ProviderOptOutImportDenied(
                "duplicate private provider export keys not allowed"
            )
        result[key]=value
    return result


def load_private_provider_export(
    path:Path,*,expected_uid:int,
    actor_id:str,project_id:str,
)->dict[str,Any]:
    raw=_private_bytes(path,expected_uid)
    try:
        payload=json.loads(
            raw.decode("utf-8"),object_pairs_hook=_no_duplicate_keys,
        )
    except (UnicodeDecodeError,ValueError) as exc:
        raise NativeV10ProviderOptOutImportDenied(
            "invalid private UTF-8 provider export"
        ) from exc
    if (
        not isinstance(payload,dict)
        or set(payload)!={
            "format","actor_id","project_id","account_id",
            "provider_id","export_id","events",
        }
        or type(payload["format"]) is not int or payload["format"]!=1
        or not isinstance(actor_id,str) or not actor_id
        or not isinstance(project_id,str) or not project_id
        or payload["actor_id"]!=actor_id
        or payload["project_id"]!=project_id
        or not isinstance(payload["account_id"],str)
        or not _ACCOUNT.fullmatch(payload["account_id"])
        or not isinstance(payload["provider_id"],str)
        or not _PROVIDER.fullmatch(payload["provider_id"])
        or not isinstance(payload["export_id"],str)
        or not _ID.fullmatch(payload["export_id"])
        or not isinstance(payload["events"],list)
        or not 1<=len(payload["events"])<=_MAX_EVENTS
    ):
        raise NativeV10ProviderOptOutImportDenied(
            "exact owner/project/sender and bounded provider deny-only source required"
        )
    source_sha=hashlib.sha256(raw).hexdigest()
    proof_rows=[]
    seen_event_ids=set()
    for event in payload["events"]:
        if not isinstance(event,dict) or set(event)!={
            "event_id","recipient","kind","event_at",
        }:
            raise NativeV10ProviderOptOutImportDenied(
                "incomplete external provider event evidence"
            )
        event_id=event["event_id"]
        address=event["recipient"]
        kind=event["kind"]
        observed=event["event_at"]
        if (
            not isinstance(event_id,str) or not _ID.fullmatch(event_id)
            or event_id in seen_event_ids
            or not isinstance(address,str)
            or not _ADDRESS.fullmatch(address)
            or not isinstance(kind,str) or kind not in _KINDS
            or not isinstance(observed,str)
            or len(observed)>40
            or not _EVENT_TIME.fullmatch(observed)
        ):
            raise NativeV10ProviderOptOutImportDenied(
                "invalid, duplicate or untrusted provider suppression event"
            )
        seen_event_ids.add(event_id)
        try:
            parsed=datetime.fromisoformat(
                observed.replace("Z","+00:00")
            )
            if (
                parsed.utcoffset() is None
                or not 1970<=parsed.year<=2100
            ):
                raise ValueError("provider timestamp must be timezone aware")
            stamp=parsed.astimezone(timezone.utc).isoformat()
        except ValueError as exc:
            raise NativeV10ProviderOptOutImportDenied(
                "provider suppression event timestamp invalid"
            ) from exc
        identity={
            "actor_id":actor_id,
            "project_id":project_id,
            "account_id":payload["account_id"],
            "provider_id":payload["provider_id"],
            "export_id":payload["export_id"],
            "export_sha256":source_sha,
            "event_id":event_id,
            "recipient":address.casefold(),
            "kind":kind,
            "event_at_utc":stamp,
        }
        exact=json.dumps(
            identity,sort_keys=True,ensure_ascii=False,
            separators=(",",":"),
        ).encode("utf-8")
        proof_rows.append({
            "address":address.casefold(),
            "source_kind":_KINDS[kind],
            "evidence_ref":"provider-v1-"+hashlib.sha256(exact).hexdigest(),
        })
    # Source content, names, original PII and provider event timestamps
    # MUST NOT appear in stdout/MCP/plugin output; the caller receives
    # only a PRIVATE argument object consumed immediately by Core.
    return {
        "account_id":payload["account_id"],
        "evidence":proof_rows,
        "provider_export_sha256":source_sha,
    }


__all__=[
    "load_private_provider_export","NativeV10ProviderOptOutImportDenied",
]

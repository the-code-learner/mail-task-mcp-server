"""Externally SHA-pinned, private owner checkpoint for *all* signed feed heads.

Distinct from the private Core data and snapshots. An operator must retain
the returned SHA-256 independently (different device/remote immutable
storage). The checkpoint can prove a snapshot has NOT dropped an earlier
signed source; it DOES NOT prove actual remote SaaS provider completeness
or authenticate external API credentials.

No MCP, network, provider API, IMAP or SMTP.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from .v10_core_mail_drafts import _bytes
from .v10_core_host_provider_optout_import import _no_duplicate_keys
from .v10_core_signed_provider_ledger import NativeV10SignedProviderLedger

_FORMAT=1
_SEMANTICS="original-v10-signed-provider-externally-pinned-head-v1"
_HEAD_DOMAIN=b"original-owner-external-provider-head-v1"
_SCOPE_DOMAIN=b"original-owner-external-provider-scope-v1"
_ACTOR_DOMAIN=b"original-owner-external-provider-actor-v1"
_HEX=re.compile(r"[0-9a-f]{64}\Z")
_MAX_HEADS=256
_MAX_BYTES=128*1024


class NativeV10SignedProviderHeadDenied(PermissionError):
    """External head pin missing, stale, forged or unavailable."""


def _head_row(ledger:NativeV10SignedProviderLedger,tag:dict)->dict:
    return {
        "scope_hmac":ledger._drafts._review_hmac(
            _SCOPE_DOMAIN,_bytes({
                "owner_id":ledger._caller.principal_id,
                "tenant_id":ledger._caller.tenant_id,
                "account_id":tag["account_id"],
                "provider_id":tag["provider_id"],
                "feed_id":tag["feed_id"],
            }),
        ),
        "sequence":tag["sequence"],
        "source_sha256":tag["source_sha256"],
        "receipt_hmac":tag["receipt_hmac"],
    }


def _body_for_verified_core(
    ledger:NativeV10SignedProviderLedger,db,
)->dict:
    all_verified=ledger._verify_all_in_tx(db)
    tags=all_verified["tags"]
    if not tags or len(tags)>_MAX_HEADS:
        raise NativeV10SignedProviderHeadDenied(
            "complete nonempty signed source set required; no truncation"
        )
    heads=sorted(
        (_head_row(ledger,tag) for tag in tags),
        key=lambda row:row["scope_hmac"],
    )
    if len({x["scope_hmac"] for x in heads})!=len(heads):
        raise NativeV10SignedProviderHeadDenied(
            "ambiguous signed source account or provider identity"
        )
    return {
        "format":_FORMAT,
        "semantics":_SEMANTICS,
        "actor_scope_hmac":ledger._drafts._review_hmac(
            _ACTOR_DOMAIN,_bytes({
                "owner_id":ledger._caller.principal_id,
                "tenant_id":ledger._caller.tenant_id,
            }),
        ),
        "heads":heads,
    }


def _sealed_for_core(
    ledger:NativeV10SignedProviderLedger,db,
)->dict:
    body=_body_for_verified_core(ledger,db)
    return {
        **body,
        "seal_hmac":ledger._drafts._review_hmac(
            _HEAD_DOMAIN,_bytes(body),
        ),
    }


def _private_folder(file:Path,expected_uid:int)->None:
    if (
        not isinstance(file,Path)
        or not file.is_absolute() or file.name in {"",".",".."}
        or os.name!="posix" or os.geteuid()!=expected_uid
        or type(expected_uid) is not int or expected_uid<=0
    ):
        raise NativeV10SignedProviderHeadDenied(
            "absolute owner-private checkpoint and nonroot original UID required"
        )
    node=file
    while node!=node.parent:
        if node.is_symlink():
            raise NativeV10SignedProviderHeadDenied(
                "symlinks prohibited in provider head checkpoint path"
            )
        node=node.parent
    try:
        info=file.parent.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=expected_uid
            or stat.S_IMODE(info.st_mode)&0o077
        ):
            raise NativeV10SignedProviderHeadDenied(
                "checkpoint parent must be exact owner private 0700 directory"
            )
    except OSError as exc:
        raise NativeV10SignedProviderHeadDenied(
            "checkpoint private parent inaccessible"
        ) from exc


def _read_pinned(
    file:Path,*,expected_uid:int,pinned_sha256:str,
)->dict:
    _private_folder(file,expected_uid)
    if not isinstance(pinned_sha256,str) or not _HEX.fullmatch(pinned_sha256):
        raise NativeV10SignedProviderHeadDenied(
            "independently retained external checkpoint SHA-256 required"
        )
    try:
        fd=os.open(str(file),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid!=expected_uid
                or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)&0o077
                or not 2<=before.st_size<=_MAX_BYTES
            ):
                raise NativeV10SignedProviderHeadDenied(
                    "external checkpoint must be owner-only single-link regular file"
                )
            raw=os.read(fd,before.st_size+1)
            after=os.fstat(fd)
            if (
                len(raw)!=before.st_size
                or (before.st_dev,before.st_ino,before.st_size,
                    before.st_mtime_ns,before.st_ctime_ns)!=(
                    after.st_dev,after.st_ino,after.st_size,
                    after.st_mtime_ns,after.st_ctime_ns
                )
            ):
                raise NativeV10SignedProviderHeadDenied(
                    "external provider head changed during read"
                )
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeV10SignedProviderHeadDenied(
            "owner-private external checkpoint unavailable"
        ) from exc
    if not hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(),pinned_sha256,
    ):
        raise NativeV10SignedProviderHeadDenied(
            "external checkpoint differs from independent SHA-256 pin"
        )
    try:
        doc=json.loads(
            raw.decode("utf-8"),object_pairs_hook=_no_duplicate_keys,
        )
        if (
            not isinstance(doc,dict)
            or set(doc)!={
                "format","semantics","actor_scope_hmac","heads","seal_hmac",
            }
            or type(doc["format"]) is not int
            or doc["format"]!=_FORMAT
            or doc["semantics"]!=_SEMANTICS
            or not isinstance(doc["heads"],list)
            or not 1<=len(doc["heads"])<=_MAX_HEADS
            or any(
                not isinstance(row,dict)
                or set(row)!={"scope_hmac","sequence","source_sha256","receipt_hmac"}
                or not all(
                    isinstance(row[key],str) and _HEX.fullmatch(row[key])
                    for key in ("scope_hmac","source_sha256","receipt_hmac")
                )
                or type(row["sequence"]) is not int
                or not 1<=row["sequence"]<=2000
                for row in doc["heads"]
            )
            or any(
                not isinstance(doc[key],str)
                or not _HEX.fullmatch(doc[key])
                for key in ("actor_scope_hmac","seal_hmac")
            )
            or doc["heads"]!=sorted(
                doc["heads"],key=lambda row:row["scope_hmac"],
            )
            or len({x["scope_hmac"] for x in doc["heads"]})!=len(doc["heads"])
            or raw!=_bytes(doc)+b"\n"
        ):
            raise ValueError("invalid pinned checkpoint schema or canonical shape")
    except (UnicodeDecodeError,ValueError,TypeError) as exc:
        raise NativeV10SignedProviderHeadDenied(
            "external provider witness format invalid"
        ) from exc
    return doc


def _verify_in_tx(
    ledger:NativeV10SignedProviderLedger,db,doc:dict,*,exact:bool,
)->dict:
    if (
        not isinstance(doc,dict)
        or set(doc)!={
            "format","semantics","actor_scope_hmac","heads","seal_hmac",
        }
        or doc["format"]!=_FORMAT
        or doc["semantics"]!=_SEMANTICS
        or not isinstance(doc["seal_hmac"],str)
        or not _HEX.fullmatch(doc["seal_hmac"])
    ):
        raise NativeV10SignedProviderHeadDenied(
            "unrecognized externally pinned Core source head"
        )
    body={key:doc[key] for key in (
        "format","semantics","actor_scope_hmac","heads",
    )}
    if not hmac.compare_digest(
        ledger._drafts._review_hmac(_HEAD_DOMAIN,_bytes(body)),
        doc["seal_hmac"],
    ):
        raise NativeV10SignedProviderHeadDenied(
            "original Core key does not authenticate independently pinned head"
        )
    current=_body_for_verified_core(ledger,db)
    if doc["actor_scope_hmac"]!=current["actor_scope_hmac"]:
        raise NativeV10SignedProviderHeadDenied(
            "external checkpoint belongs to another original actor or project"
        )
    current_map={h["scope_hmac"]:h for h in current["heads"]}
    for witnessed in doc["heads"]:
        active=current_map.get(witnessed["scope_hmac"])
        if active is None or active["sequence"]<witnessed["sequence"]:
            raise NativeV10SignedProviderHeadDenied(
                "external witness ahead of recovered source: rollback denied"
            )
        if active["sequence"]==witnessed["sequence"]:
            if (
                active["source_sha256"]!=witnessed["source_sha256"]
                or active["receipt_hmac"]!=witnessed["receipt_hmac"]
            ):
                raise NativeV10SignedProviderHeadDenied(
                    "source at witnessed revision no longer matches independent pin"
                )
        else:
            # Compare the exact *historic* witness row, not merely
            # sequence>=. This rejects a fork, untrusted new signer or
            # a parallel alternative source with enough new events.
            # The signed ledger itself re-verifies ALL source HMAC and
            # Ed25519 signatures before any comparison.
            historic=db.execute(
                "SELECT source_sha256,receipt_hmac FROM "
                "v10_core_signed_provider_batches "
                "WHERE owner_id=? AND tenant_id=? AND sequence=?",
                (
                    ledger._caller.principal_id,
                    ledger._caller.tenant_id,
                    witnessed["sequence"],
                ),
            ).fetchall()
            valid_historical=False
            for record in historic:
                if (
                    hmac.compare_digest(
                        record["source_sha256"],witnessed["source_sha256"],
                    )
                    and hmac.compare_digest(
                        record["receipt_hmac"],witnessed["receipt_hmac"],
                    )
                ):
                    valid_historical=True
                    break
            if not valid_historical:
                raise NativeV10SignedProviderHeadDenied(
                    "independently pinned signed history missing"
                )
    is_current=(current["heads"]==doc["heads"])
    if exact and not is_current:
        raise NativeV10SignedProviderHeadDenied(
            "stale checkpoint cannot authorize a further source import"
        )
    return {
        "ok":True,"external_sha_pin_verified":True,
        "all_pinned_heads_preserved":True,
        "signed_heads_in_checkpoint":len(doc["heads"]),
        "current_signed_heads":len(current["heads"]),
        "checkpoint_equals_current_head":is_current,
        "checkpoint_lags_current_head":not is_current,
        "external_provider_optouts_reconciled":False,
        "approved_to_send":False,"smtp_send_possible":False,
        "live_cutover_authorized":False,
    }


def _host_export(
    ledger:NativeV10SignedProviderLedger,*,destination:Path,
    expected_uid:int,authorized_operator:str,operator_confirmed:bool,
)->dict:
    ledger._drafts._reader._require_local_instance_mail_operator()
    if (
        operator_confirmed is not True
        or authorized_operator!=ledger._caller.principal_id
    ):
        raise NativeV10SignedProviderHeadDenied(
            "host owner confirmation required for independent source witness"
        )
    _private_folder(destination,expected_uid)
    with ledger._broker._lock,ledger._broker._connect() as db:
        db.execute("BEGIN")
        sealed=_sealed_for_core(ledger,db)
        raw=_bytes(sealed)+b"\n"
    if len(raw)>_MAX_BYTES:
        raise NativeV10SignedProviderHeadDenied(
            "external complete checkpoint exceeded bounded file size"
        )
    # O_EXCL = append-only filenames, never overwrite a prior
    # externally retained head or its SHA-256. Freeze/reconcile all
    # Core source writers externally while capturing a checkpoint.
    try:
        fd=os.open(
            str(destination),
            os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),
            0o600,
        )
    except OSError as exc:
        raise NativeV10SignedProviderHeadDenied(
            "external head destination must not already exist"
        ) from exc
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _read_pinned(
            destination,expected_uid=expected_uid,
            pinned_sha256=hashlib.sha256(raw).hexdigest(),
        )
        return {
            "ok":True,
            "external_head_sha256":hashlib.sha256(raw).hexdigest(),
            "signed_feed_heads":len(sealed["heads"]),
            "independent_pin_must_be_retained_outside_core_and_backup":True,
            "written_once_no_overwrite":True,
            "live_provider_api_verified":False,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }
    except Exception:
        # Keep a partial checkpoint inode for forensic inspection;
        # never claim a successful pin if the file was incomplete.
        raise NativeV10SignedProviderHeadDenied(
            "external head export failed; checkpoint must not be trusted"
        )


def _host_verify(
    ledger:NativeV10SignedProviderLedger,*,file:Path,
    pinned_sha256:str,expected_uid:int,
)->dict:
    ledger._drafts._reader._require_local_instance_mail_operator()
    doc=_read_pinned(
        file,expected_uid=expected_uid,pinned_sha256=pinned_sha256,
    )
    with ledger._broker._lock,ledger._broker._connect() as db:
        db.execute("BEGIN")
        return _verify_in_tx(ledger,db,doc,exact=False)


__all__=[
    "NativeV10SignedProviderHeadDenied",
    "_read_pinned","_verify_in_tx","_host_export","_host_verify",
]

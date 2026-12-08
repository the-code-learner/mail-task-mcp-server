"""Independent pinned private HTTPS adapter source-head witness.

The source itself remains an unverified external adapter claim. A SHA-pinned
snapshot OUTSIDE the Core/private backup can, however, detect even a valid
earlier rollback of its encrypted page journal. All comparisons are against
the original Core key and exact historical SHA + HMAC receipt inside SQLite.
No plugin, MCP, SMTP, provider API or automatic remote storage is included.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat

from .v10_core_mail_drafts import _bytes
from .v10_core_host_provider_optout_import import _no_duplicate_keys
from .v10_core_signed_provider_witness import _private_folder
from .v10_core_https_source_journal import NativeV10HttpsSourceJournal

_HEAD_DOMAIN=b"v10-core-https-adapter-external-head-v1"
_ACTOR_DOMAIN=b"v10-core-https-adapter-head-actor-v1"
_SCOPE_DOMAIN=b"v10-core-https-adapter-head-scope-v1"
_MAX_BYTES=1048576
_HEX=set("0123456789abcdef")


class NativeV10HttpsSourceHeadDenied(PermissionError):
    """External HTTPS source checkpoint cannot be authenticated."""


def _hex(value:object)->bool:
    return type(value) is str and len(value)==64 and set(value)<=_HEX


def _actor_scope(journal:NativeV10HttpsSourceJournal)->str:
    return journal._drafts._review_hmac(_ACTOR_DOMAIN,_bytes({
        "owner_id":journal._caller.principal_id,
        "project_id":journal._caller.tenant_id,
    }))


def _verified_heads(journal:NativeV10HttpsSourceJournal,db:sqlite3.Connection)->dict:
    journal._verify_all_in_tx(db)
    rows=db.execute(
        "SELECT * FROM v10_core_https_adapter_sources "
        "WHERE owner_id=? AND tenant_id=? "
        "ORDER BY account_id,provider_id,feed_id,sequence",
        (journal._caller.principal_id,journal._caller.tenant_id),
    ).fetchall()
    heads={}
    for row in rows:
        scope=journal._drafts._review_hmac(_SCOPE_DOMAIN,_bytes({
            "owner_id":row["owner_id"],"tenant_id":row["tenant_id"],
            "account_id":row["account_id"],"provider_id":row["provider_id"],
            "feed_id":row["feed_id"],
        }))
        heads[scope]={
            "scope_hmac":scope,"sequence":row["sequence"],
            "source_sha256":row["source_sha256"],
            "receipt_hmac":row["receipt_hmac"],
        }
    return {
        "format":1,
        "semantics":"original_https_adapter_heads_not_provider_completeness",
        "actor_scope_hmac":_actor_scope(journal),
        "heads":sorted(heads.values(),key=lambda row:row["scope_hmac"]),
    }


def _sealed(journal:NativeV10HttpsSourceJournal,db:sqlite3.Connection)->dict:
    body=_verified_heads(journal,db)
    # The empty original Core is itself a signed genesis state. Without
    # a pinned ZERO-source checkpoint an older complete rollback could
    # masquerade as an entirely new installation and bypass the head floor.
    return {
        **body,
        "seal_hmac":journal._drafts._review_hmac(_HEAD_DOMAIN,_bytes(body)),
    }


def _validate_document(doc:dict)->dict:
    if (
        type(doc) is not dict
        or set(doc)!={"format","semantics","actor_scope_hmac","heads","seal_hmac"}
        or type(doc["format"]) is not int or doc["format"]!=1
        or doc["semantics"]!="original_https_adapter_heads_not_provider_completeness"
        or not _hex(doc["actor_scope_hmac"]) or not _hex(doc["seal_hmac"])
        or type(doc["heads"]) is not list
        or not 0<=len(doc["heads"])<=2000
        or any(
            type(row) is not dict
            or set(row)!={"scope_hmac","sequence","source_sha256","receipt_hmac"}
            or not all(_hex(row[k]) for k in (
                "scope_hmac","source_sha256","receipt_hmac"
            ))
            or type(row["sequence"]) is not int
            or not 1<=row["sequence"]<=2000
            for row in doc["heads"]
        )
        or doc["heads"]!=sorted(doc["heads"],key=lambda row:row["scope_hmac"])
        or len({row["scope_hmac"] for row in doc["heads"]})!=len(doc["heads"])
    ):
        raise NativeV10HttpsSourceHeadDenied("invalid independent HTTPS head document")
    return doc


def _verify_in_tx(
    journal:NativeV10HttpsSourceJournal,db:sqlite3.Connection,
    doc:dict,*,exact:bool,
)->dict:
    _validate_document(doc)
    body={name:doc[name] for name in (
        "format","semantics","actor_scope_hmac","heads"
    )}
    if not hmac.compare_digest(
        journal._drafts._review_hmac(_HEAD_DOMAIN,_bytes(body)),
        doc["seal_hmac"],
    ):
        raise NativeV10HttpsSourceHeadDenied("HTTPS head was not sealed by original Core")
    current=_verified_heads(journal,db)
    if doc["actor_scope_hmac"]!=current["actor_scope_hmac"]:
        raise NativeV10HttpsSourceHeadDenied("external HTTPS head is for a different original owner")
    current_map={h["scope_hmac"]:h for h in current["heads"]}
    for pin in doc["heads"]:
        head=current_map.get(pin["scope_hmac"])
        if head is None or head["sequence"]<pin["sequence"]:
            raise NativeV10HttpsSourceHeadDenied("original HTTPS source rolled behind external head")
        # Never accept a different branch with the same or higher sequence:
        # check the exact sealed historical receipt at pinned sequence.
        history=db.execute(
            "SELECT source_sha256,receipt_hmac FROM v10_core_https_adapter_sources "
            "WHERE owner_id=? AND tenant_id=? AND sequence=?",
            (
                journal._caller.principal_id,
                journal._caller.tenant_id,
                pin["sequence"],
            ),
        ).fetchall()
        if not any(
            hmac.compare_digest(row["source_sha256"],pin["source_sha256"])
            and hmac.compare_digest(row["receipt_hmac"],pin["receipt_hmac"])
            for row in history
        ):
            raise NativeV10HttpsSourceHeadDenied(
                "pinned historical source head cannot be independently recovered"
            )
    equal=current["heads"]==doc["heads"]
    if exact and not equal:
        raise NativeV10HttpsSourceHeadDenied(
            "stale external HTTPS checkpoint cannot authorize next append"
        )
    return {
        "ok":True,"external_sha_pin_verified":True,
        "all_pinned_https_heads_preserved":True,
        "pinned_heads":len(doc["heads"]),
        "current_heads":len(current["heads"]),
        "checkpoint_equals_current_head":equal,
        "source_provider_completeness_unverified":True,
        "external_provider_optouts_reconciled":False,
        "approved_to_send":False,"smtp_send_possible":False,
        "live_cutover_authorized":False,
    }


def _private_target(journal:NativeV10HttpsSourceJournal,file:Path,expected_uid:int)->None:
    try:
        _private_folder(file,expected_uid)
        # A witness located inside the same private Core root can be
        # rolled back together and must never be treated as independent.
        private=journal._broker._path.parent.resolve()
        if file.resolve().is_relative_to(private):
            raise NativeV10HttpsSourceHeadDenied(
                "independent original head must be outside native Core data"
            )
    except (OSError,ValueError) as exc:
        raise NativeV10HttpsSourceHeadDenied("private external witness location invalid") from exc


def _read_pinned(
    journal:NativeV10HttpsSourceJournal,*,file:Path,
    expected_uid:int,pinned_sha256:str,
)->dict:
    _private_target(journal,file,expected_uid)
    if not _hex(pinned_sha256):
        raise NativeV10HttpsSourceHeadDenied("external independent SHA256 pin required")
    try:
        fd=os.open(str(file),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid!=expected_uid or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)&0o077
                or not 2<=before.st_size<=_MAX_BYTES
            ):
                raise NativeV10HttpsSourceHeadDenied(
                    "external head must be single-link 0600 regular file"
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
                raise NativeV10HttpsSourceHeadDenied(
                    "external head changed during read"
                )
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeV10HttpsSourceHeadDenied(
            "independently pinned HTTPS source head inaccessible"
        ) from exc
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),pinned_sha256):
        raise NativeV10HttpsSourceHeadDenied("external HTTPS SHA256 pin mismatch")
    try:
        doc=json.loads(raw.decode("utf-8"),object_pairs_hook=_no_duplicate_keys)
        _validate_document(doc)
        if raw!=_bytes(doc)+b"\n":
            raise ValueError("noncanonical source head")
    except (ValueError,TypeError,UnicodeDecodeError) as exc:
        raise NativeV10HttpsSourceHeadDenied("invalid external HTTPS head format") from exc
    return doc


def export_by_host(
    journal:NativeV10HttpsSourceJournal,*,destination:Path,
    expected_uid:int,authorized_operator:str,operator_confirmed:bool,
)->dict:
    journal._drafts._reader._require_local_instance_mail_operator()
    if (
        operator_confirmed is not True
        or authorized_operator!=journal._caller.principal_id
    ):
        raise NativeV10HttpsSourceHeadDenied("original owner must confirm export")
    _private_target(journal,destination,expected_uid)
    with journal._broker._lock,journal._broker._connect() as db:
        db.execute("BEGIN")
        sealed=_sealed(journal,db)
        raw=_bytes(sealed)+b"\n"
    if len(raw)>_MAX_BYTES:
        raise NativeV10HttpsSourceHeadDenied("independent head snapshot too large")
    try:
        fd=os.open(str(destination),
            os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),
            0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        pin=hashlib.sha256(raw).hexdigest()
        _read_pinned(journal,file=destination,expected_uid=expected_uid,
                     pinned_sha256=pin)
    except (OSError,ValueError) as exc:
        raise NativeV10HttpsSourceHeadDenied(
            "one-time independent HTTPS head export failed"
        ) from exc
    return {
        "ok":True,"external_head_sha256":pin,
        "pinned_heads":len(sealed["heads"]),
        "independent_sha_must_be_retained_outside_core_backup":True,
        "no_provider_api_or_completeness_proven":True,
        "approved_to_send":False,"smtp_send_possible":False,
        "live_cutover_authorized":False,
    }


def verify_by_host(
    journal:NativeV10HttpsSourceJournal,*,file:Path,
    expected_uid:int,pinned_sha256:str,
)->dict:
    journal._drafts._reader._require_local_instance_mail_operator()
    doc=_read_pinned(journal,file=file,expected_uid=expected_uid,
                     pinned_sha256=pinned_sha256)
    with journal._broker._lock,journal._broker._connect() as db:
        db.execute("BEGIN")
        return _verify_in_tx(journal,db,doc,exact=False)


__all__=[
    "NativeV10HttpsSourceHeadDenied",
    "_read_pinned","_verify_in_tx","export_by_host","verify_by_host",
]

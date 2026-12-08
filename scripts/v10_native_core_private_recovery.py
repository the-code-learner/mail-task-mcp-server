#!/usr/bin/env python3
"""Lossless OFFLINE snapshot + copy-only restore of private native v10 Core state.

This protects NEW v10 state that did not exist in v9: permission Broker,
authority/access ledger, encrypted native drafts AND their distinct Fernet
key, original v9 SMTP non-replay quarantine, and other private Core files.

No live v9 volume, Docker/Portainer stack, SMTP worker or plugin may be
started here. Refuse an existing destination, unpinned recovery, live
writers, insecure owners/modes, unsafe symlinks/ACLs and key/ciphertext loss.
The operator MUST independently freeze all native Core writers and retain
the manifest SHA-256 OUTSIDE the backup tree. The flag is an assertion
only; it does not stop or lock a real process.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from datetime import datetime

from v10_migration_safety import (
    MigrationSafetyError,inventory,_directory_inventory,
    _xattr_inventory,_logical_source_invariant,_backup_sqlite,
    _copy_user_xattrs,
)
from v10_signed_archive_offline_proof import (
    OfflineSignedArchiveDenied,verify_signed_archive_offline,
)
from v10_publisher_external_rollback_head import (
    OriginalPublisherHeadDenied,verify_publisher_head,
)

_MANIFEST="postmaster-v10-private-core-snapshot.json"
_FORMAT=1
_KEY="v10-mail-drafts-fernet.key"
_DB="authority.sqlite"
_SUFFIXES=("-wal","-shm","-journal")
_DIGEST="0123456789abcdef"
_LOCAL_ADDRESS=re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}\Z"
)
_LOCAL_PROOF=re.compile(r"[A-Za-z0-9_.:@/-]{8,128}\Z")
_LOCAL_SOURCES=frozenset({
    "explicit_opt_out","manual_do_not_contact",
    "legacy_v9_suppress_event","legacy_v9_active_suppression",
    "provider_unsubscribe","provider_spam_complaint",
    "provider_hard_bounce",
})


class NativeV10PrivateBackupDenied(PermissionError):
    """The native v10 security/draft/anti-replay state is not recoverable."""


def _validate_sealed_optout_document(payload:object)->None:
    """Offline independent v1/v2 proof-preserving private backup admission.

    Do not import a live v9 mail store, Core drafts or an MCP server in
    the recovery utility: it must work with a stopped native process,
    the original nonroot key and a standalone read-only SQLite copy.
    """
    if not isinstance(payload,dict) or set(payload)!={
        "format","semantics","original_v9_optout_import_complete","items",
    }:
        raise NativeV10PrivateBackupDenied("sealed opt-out schema unrecognized")
    version=payload["format"]
    if (
        type(version) is not int or version not in (1,2)
        or payload["original_v9_optout_import_complete"] is not False
        or payload["semantics"]!=(
            "append_only_local_blocks_no_resubscribe" if version==1
            else "append_only_local_multi_proof_no_resubscribe"
        )
        or not isinstance(payload["items"],list)
        or not 1<=len(payload["items"])<=2000
    ):
        raise NativeV10PrivateBackupDenied("sealed opt-out version or bounds invalid")
    identities=set()
    addresses=set()
    previous_key=None
    for item in payload["items"]:
        if not isinstance(item,dict) or set(item)!={
            "address","source_kind","evidence_ref",
        }:
            raise NativeV10PrivateBackupDenied("sealed opt-out proof shape invalid")
        address=item["address"]
        source=item["source_kind"]
        proof=item["evidence_ref"]
        if (
            not isinstance(address,str)
            or not _LOCAL_ADDRESS.fullmatch(address)
            or address!=address.casefold()
            or not isinstance(source,str) or source not in _LOCAL_SOURCES
            or not isinstance(proof,str) or not _LOCAL_PROOF.fullmatch(proof)
        ):
            raise NativeV10PrivateBackupDenied(
                "sealed opt-out proof values invalid"
            )
        identity=(address,source,proof)
        if (
            identity in identities or
            (version==1 and address in addresses) or
            (previous_key is not None and identity<=previous_key)
        ):
            raise NativeV10PrivateBackupDenied(
                "sealed opt-out proof duplicated or not sorted"
            )
        identities.add(identity)
        addresses.add(address)
        previous_key=identity


def _validate_original_v9_contact_archive(payload:object,source_sha:str)->tuple[int,int]:
    """Independently verify original-v9 global contact preferences OFFLINE.

    Saved/ignored are organizational statuses, NOT unsubscribe, consent,
    SMTP permission or a new direct-message targeting preference.
    """
    if (
        not isinstance(payload,dict)
        or set(payload)!={
            "format","semantics","original_v9_scope","source_sha256","items",
        }
        or type(payload["format"]) is not int or payload["format"]!=1
        or payload["semantics"]!=
            "original_v9_contacts_are_organizational_not_send_permission"
        or payload["original_v9_scope"]!="instance_global"
        or payload["source_sha256"]!=source_sha
        or not isinstance(payload["items"],list)
        or len(payload["items"])>2000
    ):
        raise NativeV10PrivateBackupDenied("sealed legacy ContactBook format invalid")
    previous=None
    saved=0
    ignored=0
    for row in payload["items"]:
        if not isinstance(row,dict) or set(row)!={
            "email","name","note","source_account_id","owner_id",
            "project_id","status","created_at","updated_at",
        }:
            raise NativeV10PrivateBackupDenied("original contact evidence incomplete")
        email=row["email"]
        status=row["status"]
        if (
            not isinstance(email,str)
            or not _LOCAL_ADDRESS.fullmatch(email)
            or email!=email.casefold()
            or (previous is not None and email<=previous)
            or status not in {"saved","ignored"}
        ):
            raise NativeV10PrivateBackupDenied("original ContactBook identity invalid")
        previous=email
        for key,maxlen,no_control in (
            ("name",200,False),("note",2000,False),
            ("source_account_id",128,True),("owner_id",128,True),
            ("project_id",128,True),("created_at",100,True),
            ("updated_at",100,True),
        ):
            value=row[key]
            if (
                not isinstance(value,str) or len(value)>maxlen
                or "\x00" in value or "\r" in value
                or (no_control and any(
                    ord(char)<32 or ord(char)==127 for char in value
                ))
            ):
                raise NativeV10PrivateBackupDenied(
                    "original contact metadata invalid"
                )
        saved+=status=="saved"
        ignored+=status=="ignored"
    return saved,ignored


def _verify_signed_adapter_batches(
    db:sqlite3.Connection,cipher:Fernet,private_review_key:bytes,
    tables:set[str],
)->None:
    """Independently verify entire signed feed, all deny proofs, and cursor.

    Import NONE of the live Core, plugin or provider adapter modules.
    A detached private snapshot must authenticate the same signatures,
    original owner/account, per-batch content, chain HMAC, cursor and
    sender evidence as the running Core. Older v10 snapshots without
    this table remain valid UNLESS signed-source proofs survive without
    their signing records.
    """
    def canonical(value:dict)->bytes:
        return json.dumps(
            value,sort_keys=True,ensure_ascii=False,separators=(",",":"),
        ).encode("utf-8")
    def tag(domain:bytes,value:dict)->str:
        return hmac.new(
            private_review_key,
            b"postmaster-v10-review-v1\x00"+domain+b"\x00"
            +canonical(value),
            hashlib.sha256,
        ).hexdigest()
    proof_prefix="provider-signed-v1-"
    local_proofs={}
    if "v10_core_local_optouts" in tables:
        for owner,tenant,account,ciphertext in db.execute(
            "SELECT owner_id,tenant_id,account_id,entries_ciphertext "
            "FROM v10_core_local_optouts"
        ):
            try:
                payload=json.loads(cipher.decrypt(bytes(ciphertext)))
            except (InvalidToken,UnicodeDecodeError,ValueError,TypeError) as exc:
                raise NativeV10PrivateBackupDenied(
                    "sealed private signed-source optout proof unavailable"
                ) from exc
            for entry in payload["items"]:
                if entry["evidence_ref"].startswith(proof_prefix):
                    local_proofs.setdefault((owner,tenant,account),set()).add((
                        entry["address"],entry["source_kind"],
                        entry["evidence_ref"],
                    ))
    if "v10_core_signed_provider_batches" not in tables:
        if local_proofs:
            raise NativeV10PrivateBackupDenied(
                "signed sender optout proof exists without signed batch ledger"
            )
        return
    cols=(
        "owner_id","tenant_id","account_id","provider_id","feed_id",
        "sequence","source_sha256","previous_source_sha256",
        "cursor_before","cursor_after","public_key_hex",
        "entries_ciphertext","entries_hmac","receipt_hmac","created_unix",
    )
    batches=db.execute(
        "SELECT "+",".join(cols)+" FROM v10_core_signed_provider_batches "
        "ORDER BY owner_id,tenant_id,account_id,provider_id,feed_id,sequence"
    ).fetchall()
    groups={}
    signed_proofs={}
    seen_all_ids={}
    for entry in batches:
        row=dict(zip(cols,entry))
        owner=row["owner_id"]
        tenant=row["tenant_id"]
        account=row["account_id"]
        provider=row["provider_id"]
        feed=row["feed_id"]
        sequence=row["sequence"]
        source=row["source_sha256"]
        prior_source=row["previous_source_sha256"]
        public=row["public_key_hex"]
        if (
            not all(isinstance(v,str) and v for v in (
                owner,tenant,account,provider,feed,
            ))
            or type(sequence) is not int or not 1<=sequence<=2000
            or type(row["created_unix"]) is not int or row["created_unix"]<0
            or not isinstance(public,str)
            or not re.fullmatch(r"[a-f0-9]{64}",public)
            or not isinstance(source,str)
            or not re.fullmatch(r"[a-f0-9]{64}",source)
        ):
            raise NativeV10PrivateBackupDenied(
                "signed adapter source private record identity invalid"
            )
        scope=(owner,tenant,account,provider,feed)
        previous=groups.get(scope)
        if (
            sequence!=((previous["sequence"]+1) if previous else 1)
            or prior_source!=(
                previous["source_sha256"] if previous else ""
            )
            or row["cursor_before"]!=(
                previous["cursor_after"] if previous else ""
            )
            or (previous and previous["public_key_hex"]!=public)
        ):
            raise NativeV10PrivateBackupDenied(
                "signed provider missing batch, cursor or signer drift"
            )
        try:
            plaintext=cipher.decrypt(bytes(row["entries_ciphertext"]))
            doc=json.loads(plaintext)
            if (
                not isinstance(doc,dict)
                or set(doc)!={"payload","signature_hex"}
                or canonical(doc)!=plaintext
            ):
                raise ValueError("signed source was not canonical")
            payload=doc["payload"]
            signature=doc["signature_hex"]
            if (
                not isinstance(payload,dict)
                or set(payload)!={
                    "format","actor_id","project_id","account_id",
                    "provider_id","feed_id","sequence",
                    "previous_source_sha256","cursor_before",
                    "cursor_after","events",
                }
                or type(payload["format"]) is not int or payload["format"]!=1
                or payload["actor_id"]!=owner
                or payload["project_id"]!=tenant
                or payload["account_id"]!=account
                or payload["provider_id"]!=provider
                or payload["feed_id"]!=feed
                or type(payload["sequence"]) is not int
                or payload["sequence"]!=sequence
                or payload["previous_source_sha256"]!=prior_source
                or payload["cursor_before"]!=row["cursor_before"]
                or payload["cursor_after"]!=row["cursor_after"]
                or not isinstance(payload["cursor_after"],str)
                or not re.fullmatch(r"[A-Za-z0-9_.:@/-]{1,128}",
                                    payload["cursor_after"])
                or not isinstance(payload["cursor_before"],str)
                or (
                    payload["cursor_before"]!=""
                    and not re.fullmatch(r"[A-Za-z0-9_.:@/-]{1,128}",
                                         payload["cursor_before"])
                )
                or payload["cursor_before"]==payload["cursor_after"]
                or (sequence==1 and (
                    prior_source!="" or payload["cursor_before"]!=""
                ))
                or not isinstance(signature,str)
                or not re.fullmatch(r"[a-f0-9]{128}",signature)
                or not isinstance(payload["events"],list)
                or not 1<=len(payload["events"])<=2000
                or hashlib.sha256(canonical(payload)).hexdigest()!=source
            ):
                raise ValueError("signed source schema or scope mismatch")
            Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(public)
            ).verify(
                bytes.fromhex(signature),
                b"postmaster-v10-owner-pinned-provider-feed-v1\x00"
                +canonical(payload),
            )
            proofs=signed_proofs.setdefault((owner,tenant,account),set())
            seen_events=set()
            entire_source_ids=seen_all_ids.setdefault(scope,set())
            kinds={
                "unsubscribe":"provider_unsubscribe",
                "spam_complaint":"provider_spam_complaint",
                "hard_bounce":"provider_hard_bounce",
            }
            for event in payload["events"]:
                if (
                    not isinstance(event,dict)
                    or set(event)!={
                        "event_id","recipient","kind","event_at",
                    }
                    or not isinstance(event["event_id"],str)
                    or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9_.:@-]{7,127}",
                        event["event_id"],
                    )
                    or event["event_id"] in seen_events
                    or not isinstance(event["recipient"],str)
                    or not _LOCAL_ADDRESS.fullmatch(event["recipient"])
                    or event["recipient"]!=event["recipient"].casefold()
                    or not isinstance(event["kind"],str)
                    or event["kind"] not in kinds
                    or not isinstance(event["event_at"],str)
                    or not re.fullmatch(
                        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
                        r"(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
                        event["event_at"],
                    )
                ):
                    raise ValueError("signed source event malformed")
                if event["event_id"] in entire_source_ids:
                    raise ValueError("signed source event ID replayed across batches")
                seen_events.add(event["event_id"])
                entire_source_ids.add(event["event_id"])
                instant=datetime.fromisoformat(
                    event["event_at"].replace("Z","+00:00")
                )
                if (
                    instant.utcoffset() is None
                    or not 1970<=instant.year<=2100
                ):
                    raise ValueError("signed source invalid event time")
                identity={
                    "actor_id":owner,"project_id":tenant,
                    "account_id":account,"provider_id":provider,
                    "feed_id":feed,"sequence":sequence,
                    "source_sha256":source,"event":event,
                }
                proof=(
                    event["recipient"],kinds[event["kind"]],
                    proof_prefix+hashlib.sha256(
                        canonical(identity)
                    ).hexdigest(),
                )
                if proof in proofs:
                    raise ValueError("signed event proof replayed")
                proofs.add(proof)
            expected_entries=tag(
                b"original-owner-signed-provider-source-v1",{
                    "owner_id":owner,"tenant_id":tenant,
                    "account_id":account,"provider_id":provider,
                    "feed_id":feed,"sequence":sequence,
                    "source_sha256":source,
                    "previous_source_sha256":prior_source,
                    "cursor_before":row["cursor_before"],
                    "cursor_after":row["cursor_after"],
                    "public_key_hex":public,
                    "created_unix":row["created_unix"],
                    "content_sha256":hashlib.sha256(plaintext).hexdigest(),
                },
            )
            if (
                not isinstance(row["entries_hmac"],str)
                or not hmac.compare_digest(
                    expected_entries,row["entries_hmac"]
                )
            ):
                raise ValueError("signed source HMAC mismatch")
            expected_receipt=tag(
                b"original-owner-signed-provider-receipt-v1",{
                    "owner_id":owner,"tenant_id":tenant,
                    "account_id":account,"provider_id":provider,
                    "feed_id":feed,"sequence":sequence,
                    "source_sha256":source,
                    "previous_source_sha256":prior_source,
                    "cursor_before":row["cursor_before"],
                    "cursor_after":row["cursor_after"],
                    "public_key_hex":public,
                    "entries_hmac":row["entries_hmac"],
                    "previous_receipt_hmac":(
                        previous["receipt_hmac"] if previous else ""
                    ),
                },
            )
            if (
                not isinstance(row["receipt_hmac"],str)
                or not hmac.compare_digest(
                    expected_receipt,row["receipt_hmac"]
                )
            ):
                raise ValueError("signed adapter receipt HMAC mismatch")
        except (
            InvalidSignature,InvalidToken,TypeError,ValueError,
            KeyError,UnicodeDecodeError,
        ) as exc:
            raise NativeV10PrivateBackupDenied(
                "independent signed adapter HMAC/Ed25519 chain recovery failed"
            ) from exc
        groups[scope]=row
    if local_proofs!=signed_proofs:
        raise NativeV10PrivateBackupDenied(
            "signed external source and preserved original recipient proofs disagree"
        )


def _verify_original_v9_history_pages(
    db:sqlite3.Connection,cipher:Fernet,private_review_key:bytes,
)->None:
    """Independent offline original global v9 source page + manifest proof.

    This script intentionally does NOT import the v9 mail runtime or
    v10 Core classes, start IMAP, send SMTP or write any old SQLite.
    """
    sources=db.execute(
        "SELECT owner_id,tenant_id,source_sha256,generation,"
        "page_count,total_rows,source_row_count,event_row_count,"
        "active_count,suppress_event_count,unsuppress_event_count,manifest_hmac "
        "FROM v10_core_original_suppression_manifests"
    ).fetchall()
    reason_set={"unsubscribe","hard_bounce","repeated_soft_bounce","manual"}
    all_scopes=set()
    authenticated_sources={}
    for entry in sources:
        (
            owner,tenant,source_sha,generation,page_count,
            total,source_count,event_count,active_count,
            suppress_count,unsuppress_count,manifest_hmac,
        )=entry
        if (
            not isinstance(owner,str) or not owner
            or not isinstance(tenant,str) or not tenant
            or not isinstance(source_sha,str)
            or not re.fullmatch(r"[a-f0-9]{64}",source_sha)
            or type(generation) is not int or generation<1
            or type(page_count) is not int or not 1<=page_count<=201
        ):
            raise NativeV10PrivateBackupDenied(
                "original archived suppression source identity invalid"
            )
        scope=(owner,tenant,source_sha)
        if scope in all_scopes:
            raise NativeV10PrivateBackupDenied(
                "duplicate original archived suppression source"
            )
        all_scopes.add(scope)
        authenticated_sources[scope]={
            "archive_generation":generation,
            "manifest_hmac":manifest_hmac,
        }
        pages=db.execute(
            "SELECT generation,page_index,entries_ciphertext,entries_hmac,"
            "row_count FROM v10_core_original_suppression_pages "
            "WHERE owner_id=? AND tenant_id=? AND source_sha256=? "
            "ORDER BY page_index",
            scope,
        ).fetchall()
        if len(pages)!=page_count:
            raise NativeV10PrivateBackupDenied(
                "original history page missing from private snapshot"
            )
        counts={k:0 for k in (
            "total","sources","events","active","suppressed","unsuppressed",
        )}
        tags=[]
        previous_recipient=None
        previous_event_id=0
        events_started=False
        for index,(revision,pageno,ciphertext,tag,row_count) in enumerate(pages):
            if revision!=generation or pageno!=index:
                raise NativeV10PrivateBackupDenied(
                    "original history page index/generation mismatch"
                )
            try:
                plaintext=cipher.decrypt(bytes(ciphertext))
                payload=json.loads(plaintext)
                if (
                    not isinstance(payload,dict)
                    or set(payload)!={
                        "format","semantics","source_sha256",
                        "page_index","items",
                    }
                    or type(payload["format"]) is not int
                    or payload["format"]!=1
                    or payload["semantics"]!=
                        "original_v9_global_suppression_archive_only_not_preflight"
                    or payload["source_sha256"]!=source_sha
                    or payload["page_index"]!=index
                    or not isinstance(payload["items"],list)
                    or not (
                        1<=len(payload["items"])<=250
                        or (index==0 and page_count==1 and not payload["items"])
                    )
                    or type(row_count) is not int
                    or row_count!=len(payload["items"])
                    or json.dumps(
                        payload,sort_keys=True,ensure_ascii=False,
                        separators=(",",":"),
                    ).encode("utf-8")!=plaintext
                ):
                    raise NativeV10PrivateBackupDenied(
                        "original encrypted history page noncanonical"
                    )
                envelope=json.dumps(
                    {
                        "owner_id":owner,"tenant_id":tenant,
                        "source_sha256":source_sha,"generation":generation,
                        "page_index":index,
                        "content_sha256":hashlib.sha256(plaintext).hexdigest(),
                    },sort_keys=True,ensure_ascii=False,
                    separators=(",",":"),
                ).encode("utf-8")
                expected=hmac.new(
                    private_review_key,
                    b"postmaster-v10-review-v1\x00"
                    +b"original-v9-suppression-page-v1\x00"+envelope,
                    hashlib.sha256,
                ).hexdigest()
                if not isinstance(tag,str) or not hmac.compare_digest(expected,tag):
                    raise NativeV10PrivateBackupDenied(
                        "original history page keyed proof invalid"
                    )
                for item in payload["items"]:
                    if not isinstance(item,dict) or set(item)!={"kind","record"}:
                        raise NativeV10PrivateBackupDenied(
                            "original history source record malformed"
                        )
                    kind=item["kind"]
                    row=item["record"]
                    if not isinstance(row,dict):
                        raise NativeV10PrivateBackupDenied(
                            "original historical record body invalid"
                        )
                    if kind=="recipient_suppressions":
                        if set(row)!={
                            "recipient","active","reason","source",
                            "soft_bounce_count","related_delivery_id",
                            "created_at","updated_at",
                        } or events_started:
                            raise NativeV10PrivateBackupDenied(
                                "original suppression source order/shape invalid"
                            )
                    elif kind=="suppression_events":
                        if set(row)!={
                            "id","recipient","action","reason","source",
                            "related_delivery_id","created_at",
                        }:
                            raise NativeV10PrivateBackupDenied(
                                "original event source shape invalid"
                            )
                        events_started=True
                    else:
                        raise NativeV10PrivateBackupDenied(
                            "unknown original global history kind"
                        )
                    address=row["recipient"]
                    if (
                        not isinstance(address,str)
                        or not _LOCAL_ADDRESS.fullmatch(address)
                        or address!=address.casefold()
                    ):
                        raise NativeV10PrivateBackupDenied(
                            "invalid sealed original historical recipient"
                        )
                    for k,n,empty in (
                        ("reason",100,kind=="suppression_events"),
                        ("source",128,kind=="suppression_events"),
                        ("related_delivery_id",240,True),
                        ("created_at",100,False),
                    ):
                        v=row[k]
                        if (
                            not isinstance(v,str) or len(v)>n
                            or (not empty and not v)
                            or any(ord(char)<32 or ord(char)==127 for char in v)
                        ):
                            raise NativeV10PrivateBackupDenied(
                                "invalid sealed original historical metadata"
                            )
                    if kind=="recipient_suppressions":
                        for k in ("updated_at",):
                            v=row[k]
                            if (
                                not isinstance(v,str) or not v or len(v)>100
                                or any(ord(char)<32 or ord(char)==127 for char in v)
                            ):
                                raise NativeV10PrivateBackupDenied(
                                    "invalid original current suppression timestamp"
                                )
                        if (
                            type(row["active"]) is not int
                            or row["active"] not in (0,1)
                            or type(row["soft_bounce_count"]) is not int
                            or row["soft_bounce_count"]<0
                            or row["reason"] not in reason_set
                            or (
                                previous_recipient is not None
                                and address<=previous_recipient
                            )
                        ):
                            raise NativeV10PrivateBackupDenied(
                                "original current suppression item invalid"
                            )
                        previous_recipient=address
                        counts["sources"]+=1
                        counts["active"]+=row["active"]
                    else:
                        event_id=row["id"]
                        if (
                            type(event_id) is not int
                            or event_id<=previous_event_id
                            or row["action"] not in {"suppress","unsuppress"}
                            or (
                                row["action"]=="suppress"
                                and row["reason"] not in reason_set
                            )
                        ):
                            raise NativeV10PrivateBackupDenied(
                                "original historical event invalid"
                            )
                        previous_event_id=event_id
                        counts["events"]+=1
                        counts["suppressed"]+=row["action"]=="suppress"
                        counts["unsuppressed"]+=row["action"]=="unsuppress"
                    counts["total"]+=1
                tags.append(tag)
            except (InvalidToken,TypeError,ValueError,KeyError,
                    UnicodeDecodeError) as exc:
                raise NativeV10PrivateBackupDenied(
                    "original encrypted global history unavailable"
                ) from exc
        actual={
            "total":total,"sources":source_count,"events":event_count,
            "active":active_count,"suppressed":suppress_count,
            "unsuppressed":unsuppress_count,
        }
        if counts!=actual or counts["total"]>50000:
            raise NativeV10PrivateBackupDenied(
                "original historical global source manifest counts corrupted"
            )
        envelope=json.dumps({
            "owner_id":owner,"tenant_id":tenant,
            "source_sha256":source_sha,"generation":generation,
            "counts":counts,"page_tags":tags,
        },sort_keys=True,ensure_ascii=False,
        separators=(",",":")).encode("utf-8")
        expected_manifest=hmac.new(
            private_review_key,
            b"postmaster-v10-review-v1\x00"
            +b"original-v9-suppression-manifest-v1\x00"+envelope,
            hashlib.sha256,
        ).hexdigest()
        if not isinstance(manifest_hmac,str) or not hmac.compare_digest(
            manifest_hmac,expected_manifest,
        ):
            raise NativeV10PrivateBackupDenied(
                "original global historical manifest HMAC mismatch"
            )
    # A complete immutable snapshot cannot contain a page with no
    # matching keyed source manifest.
    orphans=db.execute(
        "SELECT 1 FROM v10_core_original_suppression_pages p "
        "LEFT JOIN v10_core_original_suppression_manifests m "
        "ON m.owner_id=p.owner_id AND m.tenant_id=p.tenant_id "
        "AND m.source_sha256=p.source_sha256 "
        "WHERE m.source_sha256 IS NULL LIMIT 1"
    ).fetchone()
    if orphans:
        raise NativeV10PrivateBackupDenied(
            "orphaned original suppression page in Core private backup"
        )
    # Newer ORIGINAL Core supports append-only sender deny bindings
    # without changing older v10 archive backup format/manifest.
    present={
        str(x[0]) for x in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }
    if "v10_core_original_suppression_bindings" in present:
        bindings=db.execute(
            "SELECT owner_id,tenant_id,account_id,source_sha256,"
            "archive_generation,archive_manifest_hmac,generation,binding_hmac "
            "FROM v10_core_original_suppression_bindings "
            "ORDER BY owner_id,tenant_id,account_id,generation"
        ).fetchall()
        generations={}
        for (
            owner,tenant,account,source_sha,archive_gen,source_tag,
            generation,binding_tag,
        ) in bindings:
            if (
                not all(isinstance(v,str) and v for v in (owner,tenant,account))
                or not isinstance(source_sha,str)
                or not re.fullmatch(r"[a-f0-9]{64}",source_sha)
                or type(archive_gen) is not int or archive_gen<1
                or type(generation) is not int or generation<1
                or not isinstance(source_tag,str)
                or not isinstance(binding_tag,str)
            ):
                raise NativeV10PrivateBackupDenied(
                    "historical sender guard identity invalid"
                )
            source=authenticated_sources.get((owner,tenant,source_sha))
            if (
                source is None
                or source["archive_generation"]!=archive_gen
                or not hmac.compare_digest(source["manifest_hmac"],source_tag)
            ):
                raise NativeV10PrivateBackupDenied(
                    "historical sender guard references absent original pages"
                )
            scope=(owner,tenant,account)
            next_expected=generations.get(scope,0)+1
            if generation!=next_expected:
                raise NativeV10PrivateBackupDenied(
                    "historical sender guard append-only generation gap"
                )
            generations[scope]=generation
            envelope=json.dumps(
                {
                    "owner_id":owner,"tenant_id":tenant,
                    "account_id":account,"source_sha256":source_sha,
                    "archive_generation":archive_gen,
                    "archive_manifest_hmac":source_tag,
                    "generation":generation,
                },sort_keys=True,ensure_ascii=False,
                separators=(",",":"),
            ).encode("utf-8")
            expected=hmac.new(
                private_review_key,
                b"postmaster-v10-review-v1\x00"
                +b"original-v9-suppression-account-binding-v1\x00"
                +envelope,hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected,binding_tag):
                raise NativeV10PrivateBackupDenied(
                    "historical sender binding scope/HMAC damaged"
                )


def _inside(path:Path,root:Path)->bool:
    return path==root or root in path.parents


def _owned_private_dir(root:Path)->None:
    if not isinstance(root,Path) or not root.is_absolute():
        raise NativeV10PrivateBackupDenied("absolute owner-private path required")
    if os.name!="posix" or os.geteuid()==0:
        raise NativeV10PrivateBackupDenied("unprivileged exact Core owner required")
    p=root
    while p!=p.parent:
        if p.is_symlink():
            raise NativeV10PrivateBackupDenied("symlinked private path rejected")
        p=p.parent
    try:
        s=root.lstat()
    except OSError as exc:
        raise NativeV10PrivateBackupDenied(
            "private Core directory not accessible"
        ) from exc
    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode)&0o077
    ):
        raise NativeV10PrivateBackupDenied(
            "owner-private 0700 Core directory required"
        )


def _new_root(destination:Path,*,protected:tuple[Path,...])->Path:
    if not isinstance(destination,Path) or not destination.is_absolute():
        raise NativeV10PrivateBackupDenied("absolute disjoint new target required")
    if destination.exists() or destination.is_symlink():
        raise NativeV10PrivateBackupDenied(
            "old/new private Core backup target must NEVER be overwritten"
        )
    for original in protected:
        src=original.resolve(strict=True)
        dst=destination.resolve(strict=False)
        if _inside(dst,src) or _inside(src,dst):
            raise NativeV10PrivateBackupDenied(
                "Core state source and new destination overlap"
            )
    _owned_private_dir(destination.parent)
    destination.mkdir(mode=0o700)
    return destination


def _scopes(root:Path)->dict[str,Path]:
    return {"core":root}


def _exact_fingerprint(root:Path)->tuple:
    roots=_scopes(root)
    return (
        inventory(roots)[0],
        _directory_inventory(roots),
        _xattr_inventory(roots),
    )


def _verify_original_signed_package_backup(
    db:sqlite3.Connection,tables:set[str],root:Path,
)->int:
    """Independent stopped-Core archive SHA/audit proof across ALL projects.

    The native Core can read one current tenant; a full private Core backup
    must preserve and verify EVERY tenant. This offline reader deliberately
    imports neither the signed installer nor any private publisher key,
    WIT/Runner/SMTP code. It proves stored SHA+SQL lifecycle consistency,
    NOT that a publisher is currently trusted or kernel admitted.
    """
    required={"v10_signed_packages","v10_signed_package_audit"}
    found=required & tables
    if not found:
        return 0
    if found!=required:
        raise NativeV10PrivateBackupDenied(
            "original Core signed package archive schema incomplete"
        )
    rows=db.execute(
        """SELECT tenant_id,installation_id,plugin_id,artifact_sha256,
                  package_sha256,LENGTH(package_bytes),
                  generation,revision,status,publisher_id,publisher_key_id,
                  publisher_trust_revision,plugin_version
           FROM v10_signed_packages ORDER BY tenant_id,installation_id
           LIMIT 4097"""
    ).fetchall()
    # The original native boot enforces 64 per tenant and an 8 MiB limit
    # per ZIP. Unlike native MCP this offline snapshot covers EVERY project.
    if len(rows)>4096:
        raise NativeV10PrivateBackupDenied(
            "signed package archive exceeds bounded offline backup scope"
        )
    per_tenant={}
    globally_reserved=set()
    trust=None
    if rows:
        # EXACT owner-private public root file travels inside the same
        # Core-native private copy-first snapshot as original signed
        # archives. Never trust a ZIP-supplied key or open a remote URL.
        trust_path=root/"publisher-trust.sqlite"
        if trust_path.is_symlink() or not trust_path.is_file():
            raise NativeV10PrivateBackupDenied(
                "signed Core archive lacks private publisher proof in snapshot"
            )
        details=trust_path.lstat()
        if (
            details.st_uid!=os.geteuid()
            or stat.S_IMODE(details.st_mode)&0o077
            or details.st_nlink!=1
        ):
            raise NativeV10PrivateBackupDenied(
                "private historical publisher roots have insecure owner or access"
            )
        trust=sqlite3.connect(
            "file:"+quote(str(trust_path),safe="/")+"?mode=ro",
            uri=True,timeout=5,
        )
        trust.execute("PRAGMA query_only=ON")
        if trust.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            raise NativeV10PrivateBackupDenied(
                "original Ed25519 public publisher trust database inconsistent"
            )
        tables_trust={str(x[0]) for x in trust.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        # Legacy native v10 private snapshots may predate the new
        # provenance-only historical table but still preserve the exact
        # ORIGINAL active public key, its initial trust audit and revision.
        # Read it as legacy provenance WITHOUT any schema write or grant.
        # Once the historical table exists, missing rows MUST fail closed:
        # otherwise deleting a previously witnessed public key could be
        # disguised as a harmless old schema migration.
        if not {"v10_publisher_trust_audit","v10_publisher_trust"}.issubset(
            tables_trust
        ):
            raise NativeV10PrivateBackupDenied(
                "original public publisher signature history not recoverable"
            )
        old_trust_without_archive=(
            "v10_publisher_historical_keys" not in tables_trust
        )
    try:
        for (
            tenant,installation,plugin,artifact_sha,package_sha,package_length,
            generation,revision,status,publisher,key_id,original_trust_revision,
            plugin_version,
        ) in rows:
            per_tenant[tenant]=per_tenant.get(tenant,0)+1
            if (
                not isinstance(tenant,str) or not tenant
                or per_tenant[tenant]>64
                or not isinstance(installation,str) or not installation
                or installation in globally_reserved
                or not isinstance(plugin,str) or not plugin
                or not isinstance(artifact_sha,str) or len(artifact_sha)!=64
                or not isinstance(package_sha,str) or len(package_sha)!=64
                or type(package_length) is not int
                or not 1<=package_length<=8*1024*1024
                or type(generation) is not int or generation<=0
                or type(revision) is not int or revision<=0
                or status not in ("staged","failed","active","disabled")
            ):
                raise NativeV10PrivateBackupDenied(
                    "original signed package state cannot be losslessly preserved"
                )
            globally_reserved.add(installation)
            packed=db.execute(
                """SELECT package_bytes FROM v10_signed_packages
                   WHERE tenant_id=? AND installation_id=?""",
                (tenant,installation),
            ).fetchone()
            if (
                packed is None or type(packed[0]) is not bytes
                or len(packed[0])!=package_length
                or hashlib.sha256(packed[0]).hexdigest()!=package_sha
            ):
                raise NativeV10PrivateBackupDenied(
                    "signed Core private package archive SHA proof unavailable"
                )
            audit=db.execute(
                """SELECT tenant_id,installation_id,plugin_id,
                          artifact_sha256,package_sha256,generation,event
                   FROM v10_signed_package_audit
                   WHERE tenant_id=? AND installation_id=?
                   ORDER BY id DESC LIMIT 1""",
                (tenant,installation),
            ).fetchone()
            if (
                audit is None or audit[:6] != (
                    tenant,installation,plugin,artifact_sha,package_sha,generation,
                )
            ):
                raise NativeV10PrivateBackupDenied(
                    "signed Core private package original audit missing or mismatched"
                )
            event=audit[6]
            identity=db.execute(
                """SELECT tenant_id,plugin_id,artifact_sha256,generation,enabled
                   FROM v10_plugin_installations
                   WHERE installation_id=?""",
                (installation,),
            ).fetchone()
            if status=="staged":
                if (
                    event!="stage" or generation!=1 or revision!=1
                    or identity is not None
                ):
                    raise NativeV10PrivateBackupDenied(
                        "staged signed Core package cannot be preactivated"
                    )
            elif status=="failed":
                if event!="failed" or (identity is not None and identity[4]==1):
                    raise NativeV10PrivateBackupDenied(
                        "failed signed Core package retains active installation"
                    )
            elif status=="active":
                if (
                    event!="promote" or identity!=(
                        tenant,plugin,artifact_sha,generation,1,
                    )
                ):
                    raise NativeV10PrivateBackupDenied(
                        "active package missing exact original Core installation"
                    )
            elif (
                event!="worker_failed"
                or identity is not None and identity[4]==1
            ):
                raise NativeV10PrivateBackupDenied(
                    "disabled package cannot retain enabled Core installation"
                )
            # Revocation must erase CURRENT trust, not rewrite historical
            # Ed25519 provenance. Historical public keys + their original
            # trust events are read-only proof, NEVER activation authority.
            if old_trust_without_archive:
                # A revocation deletes this CURRENT row; previously
                # revoked unsigned-backup history is NEVER reconstructed.
                provenance=trust.execute(
                    """SELECT public_key,allowed_plugins FROM
                       v10_publisher_trust
                       WHERE publisher_id=? AND key_id=? AND revision=?""",
                    (publisher,key_id,original_trust_revision),
                ).fetchone()
            else:
                provenance=trust.execute(
                    """SELECT public_key,allowed_plugins FROM
                       v10_publisher_historical_keys
                       WHERE publisher_id=? AND key_id=? AND revision=?""",
                    (publisher,key_id,original_trust_revision),
                ).fetchone()
            approved=trust.execute(
                """SELECT event,publisher_id,key_id,allowed_plugins
                   FROM v10_publisher_trust_audit WHERE id=?""",
                (original_trust_revision,),
            ).fetchone()
            if (
                provenance is None or approved is None
                or approved[:3]!=("trust",publisher,key_id)
                or provenance[1]!=approved[3]
                or type(provenance[0]) is not bytes
                or hashlib.sha256(provenance[0]).hexdigest()!=key_id
            ):
                raise NativeV10PrivateBackupDenied(
                    "original signed publisher historical public proof missing"
                )
            try:
                permitted=json.loads(provenance[1])
                if (
                    type(permitted) is not list
                    or plugin not in permitted
                    or permitted!=sorted(set(permitted))
                    or json.dumps(
                        permitted,separators=(",",":"),ensure_ascii=True,
                    )!=provenance[1]
                ):
                    raise ValueError("signed publisher original plugin allowlist invalid")
                verify_signed_archive_offline(
                    packed[0],installation_id=installation,plugin_id=plugin,
                    plugin_version=plugin_version,publisher_id=publisher,
                    publisher_key_id=key_id,artifact_sha256=artifact_sha,
                    package_sha256=package_sha,public_key=provenance[0],
                )
            except (OfflineSignedArchiveDenied,ValueError,TypeError) as exc:
                raise NativeV10PrivateBackupDenied(
                    "original signed Core ZIP provenance or WIT metadata invalid"
                ) from exc
    finally:
        if trust is not None:
            trust.close()
    # If the package row vanished while its original audit remained,
    # neither a restored file nor a new manifest may falsely attest
    # that the signed history is complete.
    orphan=db.execute(
        """SELECT 1 FROM v10_signed_package_audit a
           LEFT JOIN v10_signed_packages p
             ON p.tenant_id=a.tenant_id
            AND p.installation_id=a.installation_id
           WHERE p.installation_id IS NULL LIMIT 1"""
    ).fetchone()
    if orphan is not None:
        raise NativeV10PrivateBackupDenied(
            "orphan signed package event cannot be omitted from private recovery"
        )
    return len(rows)


def _complete_native_state(root:Path)->dict:
    _owned_private_dir(root)
    try:
        # Validate ALL native Core state files, not only those known today.
        # Unknown new files are kept, but dangerous inode types/modes are
        # rejected rather than silently omitted from the snapshot.
        for folder,dirs,files in os.walk(
            root,followlinks=False,
            onerror=lambda e: (_ for _ in ()).throw(
                NativeV10PrivateBackupDenied(
                    "private Core state could not be enumerated"
                )
            ),
        ):
            for name in (*dirs,*files):
                path=Path(folder)/name
                s=path.lstat()
                if (
                    s.st_uid!=os.geteuid()
                    or stat.S_IMODE(s.st_mode)&0o077
                    or not (stat.S_ISDIR(s.st_mode)
                            or stat.S_ISREG(s.st_mode))
                    or (stat.S_ISREG(s.st_mode) and s.st_nlink!=1)
                ):
                    raise NativeV10PrivateBackupDenied(
                        "private Core tree contains unsafe inode, owner or mode"
                    )
        database=root/_DB
        if not database.is_file() or database.is_symlink():
            raise NativeV10PrivateBackupDenied(
                "original native Core authority/Broker SQLite is missing"
            )
        # The ORIGINAL source is opened in mode=ro (not immutable=1):
        # uncheckpointed committed WAL must be included, not dropped.
        uri="file:"+quote(str(database),safe="/")+"?mode=ro"
        with sqlite3.connect(uri,uri=True,timeout=5) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise NativeV10PrivateBackupDenied(
                    "native Core Broker SQLite integrity check failed"
                )
            tables={str(x[0]) for x in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if "plugin_grants" not in tables:
                raise NativeV10PrivateBackupDenied(
                    "native Core Broker security schema missing"
                )
            # Verify the *entire* original signed package journal in the
            # private copy before declaring an offline snapshot usable.
            # A staged plugin is never approval or execution authority.
            _verify_original_signed_package_backup(db,tables,root)
            records=[]
            if "v10_core_mail_drafts" in tables:
                records=db.execute(
                    "SELECT payload_ciphertext,payload_sha256 "
                    "FROM v10_core_mail_drafts"
                ).fetchall()
            # Validate every existing *sealed* v10 recipient and opt-out
            # policy in the offline backup, not only draft ciphertext.
            # The HMAC format differs: local opt-outs bind the original
            # owner/project/account/revision to prevent cross-scope swaps.
            sealed={}
            for table,columns in (
                ("v10_core_recipient_policy","rules_ciphertext,rules_hmac"),
                ("v10_core_local_optouts","entries_ciphertext,entries_hmac"),
            ):
                if table in tables:
                    sealed[table]=db.execute(
                        "SELECT owner_id,tenant_id,account_id,generation,"
                        +columns+" FROM "+table
                    ).fetchall()
                else:
                    sealed[table]=[]
            contact_records=[]
            if "v10_core_original_contacts_snapshots" in tables:
                contact_records=db.execute(
                    "SELECT owner_id,tenant_id,source_sha256,generation,"
                    "entries_ciphertext,entries_hmac,saved_count,"
                    "ignored_count FROM v10_core_original_contacts_snapshots"
                ).fetchall()
            have_original_history=(
                "v10_core_original_suppression_manifests" in tables
                or "v10_core_original_suppression_pages" in tables
                or "v10_core_original_suppression_bindings" in tables
            )
            if have_original_history and not {
                "v10_core_original_suppression_manifests",
                "v10_core_original_suppression_pages",
            }.issubset(tables):
                raise NativeV10PrivateBackupDenied(
                    "sealed historical source tables incomplete"
                )
            signed_batch_rows=(
                db.execute(
                    "SELECT COUNT(*) FROM v10_core_signed_provider_batches"
                ).fetchone()[0]
                if "v10_core_signed_provider_batches" in tables else 0
            )
            archived_history_rows=(
                db.execute(
                    "SELECT COUNT(*) FROM v10_core_original_suppression_manifests"
                ).fetchone()[0]+db.execute(
                    "SELECT COUNT(*) FROM v10_core_original_suppression_pages"
                ).fetchone()[0]
                +(db.execute(
                    "SELECT COUNT(*) FROM v10_core_original_suppression_bindings"
                ).fetchone()[0]
                  if "v10_core_original_suppression_bindings" in tables else 0)
            ) if have_original_history else 0
            key_file=root/_KEY
            if (records or any(sealed.values()) or contact_records
                or archived_history_rows or signed_batch_rows) and (
                not key_file.is_file() or key_file.is_symlink()
            ):
                raise NativeV10PrivateBackupDenied(
                    "original native encrypted drafts key missing"
                )
            if key_file.exists():
                raw=key_file.read_bytes()
                if len(raw)!=44:
                    raise NativeV10PrivateBackupDenied(
                        "original Core key material has invalid size"
                    )
                try:
                    cipher=Fernet(raw)
                except (ValueError,TypeError) as exc:
                    raise NativeV10PrivateBackupDenied(
                        "original Core draft key invalid"
                    ) from exc
                for ciphertext,digest in records:
                    try:
                        content=cipher.decrypt(bytes(ciphertext))
                    except (InvalidToken,TypeError,ValueError) as exc:
                        raise NativeV10PrivateBackupDenied(
                            "cannot recover all encrypted original Core drafts"
                        ) from exc
                    if not hmac.compare_digest(
                        hashlib.sha256(content).hexdigest(),
                        str(digest),
                    ):
                        raise NativeV10PrivateBackupDenied(
                            "native draft SHA/ciphertext integrity mismatch"
                        )
                private_review_key=hmac.new(
                    raw,b"postmaster-v10-private-review-key-v1",
                    hashlib.sha256,
                ).digest()
                # Every archived global contact snapshot is a separate
                # Fernet/HMAC protected original-v9 artifact, including if
                # zero mail drafts, recipients and opt-outs exist.
                for (owner,tenant,source_sha,generation,ciphertext,tag,
                     saved_count,ignored_count) in contact_records:
                    if (
                        not isinstance(owner,str) or not owner
                        or not isinstance(tenant,str) or not tenant
                        or not isinstance(source_sha,str)
                        or not re.fullmatch(r"[a-f0-9]{64}",source_sha)
                        or type(generation) is not int or generation<1
                        or type(saved_count) is not int or saved_count<0
                        or type(ignored_count) is not int or ignored_count<0
                    ):
                        raise NativeV10PrivateBackupDenied(
                            "original archived ContactBook identity invalid"
                        )
                    try:
                        plaintext=cipher.decrypt(bytes(ciphertext))
                        payload=json.loads(plaintext)
                        actual_saved,actual_ignored=(
                            _validate_original_v9_contact_archive(
                                payload,source_sha,
                            )
                        )
                        expected_plain=json.dumps(
                            payload,sort_keys=True,ensure_ascii=False,
                            separators=(",",":"),
                        ).encode("utf-8")
                        if (
                            expected_plain!=plaintext
                            or (actual_saved,actual_ignored)!=(
                                saved_count,ignored_count,
                            )
                        ):
                            raise ValueError("original sealed contacts noncanonical")
                        envelope=json.dumps(
                            {
                                "owner_id":owner,"tenant_id":tenant,
                                "source_sha256":source_sha,
                                "generation":generation,
                                "content_sha256":hashlib.sha256(plaintext).hexdigest(),
                            },sort_keys=True,ensure_ascii=False,
                            separators=(",",":"),
                        ).encode("utf-8")
                        expected_tag=hmac.new(
                            private_review_key,
                            b"postmaster-v10-review-v1\x00"
                            +b"original-v9-contacts-v984-v1\x00"+envelope,
                            hashlib.sha256,
                        ).hexdigest()
                        if not isinstance(tag,str) or not hmac.compare_digest(
                            expected_tag,tag,
                        ):
                            raise ValueError("original contacts HMAC mismatch")
                    except (InvalidToken,TypeError,ValueError,KeyError,
                            UnicodeDecodeError) as exc:
                        raise NativeV10PrivateBackupDenied(
                            "original ContactBook archive corrupted"
                        ) from exc
                if have_original_history:
                    _verify_original_v9_history_pages(
                        db,cipher,private_review_key,
                    )
                for table,domain in (
                    ("v10_core_recipient_policy",b"explicit-recipient-policy-v1"),
                    ("v10_core_local_optouts",b"explicit-optout-register-v1"),
                ):
                    for owner,tenant,account,generation,ciphertext,tag in sealed[table]:
                        if (
                            not isinstance(owner,str) or not owner
                            or not isinstance(tenant,str) or not tenant
                            or not isinstance(account,str) or not account
                            or type(generation) is not int or generation<1
                        ):
                            raise NativeV10PrivateBackupDenied(
                                "invalid original private policy identity"
                            )
                        try:
                            plaintext=cipher.decrypt(bytes(ciphertext))
                            payload=json.loads(plaintext)
                            if not isinstance(payload,dict):
                                raise ValueError("unrecognized sealed rule document")
                            if table=="v10_core_local_optouts":
                                _validate_sealed_optout_document(payload)
                            elif type(payload.get("format")) is not int or payload["format"]!=1:
                                raise ValueError("unrecognized recipient policy format")
                            normalized=json.dumps(
                                payload,sort_keys=True,ensure_ascii=False,
                                separators=(",",":"),
                            ).encode("utf-8")
                            if normalized!=plaintext:
                                raise ValueError("noncanonical sealed policy")
                        except (InvalidToken,TypeError,ValueError,UnicodeDecodeError) as exc:
                            raise NativeV10PrivateBackupDenied(
                                "native sealed policy ciphertext invalid"
                            ) from exc
                        if table=="v10_core_local_optouts":
                            envelope=json.dumps(
                                {
                                    "owner_id":owner,"tenant_id":tenant,
                                    "account_id":account,"generation":generation,
                                    "content_sha256":hashlib.sha256(plaintext).hexdigest(),
                                },
                                sort_keys=True,ensure_ascii=False,
                                separators=(",",":"),
                            ).encode("utf-8")
                            data=envelope
                        else:
                            data=plaintext
                        expected=hmac.new(
                            private_review_key,
                            b"postmaster-v10-review-v1\x00"+domain+b"\x00"+data,
                            hashlib.sha256,
                        ).hexdigest()
                        if not isinstance(tag,str) or not hmac.compare_digest(expected,tag):
                            raise NativeV10PrivateBackupDenied(
                                "native sealed recipient/opt-out policy HMAC mismatch"
                            )
                _verify_signed_adapter_batches(
                    db,cipher,private_review_key,tables,
                )
            if "v10_original_smtp_quarantine" in tables:
                changed=db.execute(
                    "SELECT COUNT(*) FROM v10_original_smtp_quarantine "
                    "WHERE dispatch_state != 'QUARANTINED_NEVER_EXECUTE'"
                ).fetchone()[0]
                if changed:
                    raise NativeV10PrivateBackupDenied(
                        "original v9 SMTP safety quarantine must never dispatch"
                    )
            return {
                "core_private_broker_verified":True,
                "encrypted_native_drafts_verified":len(records),
                "legacy_smtp_quarantine_inert":True,
            }
    except (sqlite3.Error,OSError,TypeError,ValueError,
            MigrationSafetyError) as exc:
        raise NativeV10PrivateBackupDenied(
            "native private Core state failed offline verification"
        ) from exc


def _copy_core_files(source:Path,target:Path,source_records:list[dict])->None:
    target.mkdir(mode=0o700,exist_ok=True)
    for folder,dirs,_ in os.walk(source,followlinks=False):
        relative=Path(folder).relative_to(source)
        for name in dirs:
            (target/relative/name).mkdir(mode=0o700)
    for record in source_records:
        if record["kind"]=="sqlite_sidecar":
            # SQLite official online backup includes committed WAL data.
            # Its sidecars must NOT be blindly copied from the old mount.
            continue
        if record["kind"] not in ("sqlite","file"):
            raise NativeV10PrivateBackupDenied(
                "native Core symlinks and special inodes are forbidden"
            )
        original=source/record["path"]
        candidate=target/record["path"]
        candidate.parent.mkdir(parents=True,exist_ok=True)
        if record["kind"]=="sqlite":
            _backup_sqlite(original,candidate)
        else:
            shutil.copy2(original,candidate,follow_symlinks=False)
        _copy_user_xattrs(original,candidate)
    # Exact modes are restored after writing (a 0400 directory would
    # prevent traversal during the safe write stage otherwise).
    original_dirs=_directory_inventory(_scopes(source))
    for entry in sorted(
        original_dirs,key=lambda x:x["path"].count("/"),reverse=True,
    ):
        original=source/entry["path"]
        dest=target/entry["path"]
        dest.chmod(entry["mode"])
        _copy_user_xattrs(original,dest)
    _copy_user_xattrs(source,target)
    target.chmod(stat.S_IMODE(source.stat().st_mode))


def _manifest_bytes(manifest:dict)->bytes:
    return (
        json.dumps(manifest,sort_keys=True,ensure_ascii=False,
                   separators=(",",":"))+"\n"
    ).encode("utf-8")


def _pin(path:Path)->str:
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_independent_provider_head(
    root:Path,*,external_file:Path,pinned_sha256:str,
)->dict:
    """Offline independent anti-rollback floor, no live Core import.

    Every original signed source and local proof is already independently
    validated by _complete_native_state before reaching this function.
    This checks a *separate* owner-retained HEAD, pinned by SHA-256 from
    outside both old v9 and new native Core snapshots, against complete
    original private Core restored rows. Valid current state may be
    newer but can never fall below a witnessed signed feed event.
    """
    if (
        not isinstance(external_file,Path)
        or not external_file.is_absolute()
        or not isinstance(pinned_sha256,str)
        or not re.fullmatch(r"[a-f0-9]{64}",pinned_sha256)
    ):
        raise NativeV10PrivateBackupDenied(
            "independently retained external signed source SHA-256 pin required"
        )
    if external_file==root or root in external_file.parents:
        raise NativeV10PrivateBackupDenied(
            "provider witness must live outside native private Core"
        )
    node=external_file
    while node!=node.parent:
        if node.is_symlink():
            raise NativeV10PrivateBackupDenied(
                "external private witness may not be a symlink"
            )
        node=node.parent
    try:
        folder=external_file.parent.lstat()
        if (
            not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid!=os.geteuid()
            or stat.S_IMODE(folder.st_mode)&0o077
            or os.geteuid()==0
        ):
            raise NativeV10PrivateBackupDenied(
                "external witness must have private 0700 nonroot original owner"
            )
        fd=os.open(str(external_file),
                   os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid!=os.geteuid()
                or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)&0o077
                or not 2<=before.st_size<=131072
            ):
                raise NativeV10PrivateBackupDenied(
                    "external head is not a private 0600 regular file"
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
                raise NativeV10PrivateBackupDenied(
                    "external signed source changed during exact read"
                )
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeV10PrivateBackupDenied(
            "independent original private signed source witness inaccessible"
        ) from exc
    if not hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(),pinned_sha256,
    ):
        raise NativeV10PrivateBackupDenied(
            "external source witness has different independently retained SHA"
        )
    try:
        def unique_keys(pairs):
            obj={}
            for key,val in pairs:
                if key in obj:
                    raise ValueError("duplicate external source field")
                obj[key]=val
            return obj
        document=json.loads(
            raw.decode("utf-8"),object_pairs_hook=unique_keys,
        )
        if (
            not isinstance(document,dict)
            or set(document)!={
                "format","semantics","actor_scope_hmac","heads","seal_hmac"
            }
            or type(document["format"]) is not int
            or document["format"]!=1
            or document["semantics"]!=
                "original-v10-signed-provider-externally-pinned-head-v1"
            or not isinstance(document["heads"],list)
            or not 1<=len(document["heads"])<=256
            or any(
                not isinstance(entry,dict)
                or set(entry)!={
                    "scope_hmac","sequence","source_sha256","receipt_hmac"
                }
                or type(entry["sequence"]) is not int
                or not 1<=entry["sequence"]<=2000
                or any(
                    not isinstance(entry[key],str)
                    or not re.fullmatch(r"[a-f0-9]{64}",entry[key])
                    for key in ("scope_hmac","source_sha256","receipt_hmac")
                )
                for entry in document["heads"]
            )
            or document["heads"]!=sorted(
                document["heads"],key=lambda x:x["scope_hmac"]
            )
            or len({
                e["scope_hmac"] for e in document["heads"]
            })!=len(document["heads"])
            or any(
                not isinstance(document[key],str)
                or not re.fullmatch(r"[a-f0-9]{64}",document[key])
                for key in ("seal_hmac","actor_scope_hmac")
            )
        ):
            raise ValueError("external provider head unsupported")
        canonical=lambda obj:json.dumps(
            obj,sort_keys=True,ensure_ascii=False,
            separators=(",",":"),
        ).encode("utf-8")
        if raw!=canonical(document)+b"\n":
            raise ValueError("external provider head not canonical")
        key=(root/_KEY).read_bytes()
        if len(key)!=44:
            raise ValueError("original native Core key unavailable")
        private_review_key=hmac.new(
            key,b"postmaster-v10-private-review-key-v1",
            hashlib.sha256,
        ).digest()
        def tag(domain:bytes,obj:dict)->str:
            return hmac.new(
                private_review_key,
                b"postmaster-v10-review-v1\x00"+domain+b"\x00"
                +canonical(obj),
                hashlib.sha256,
            ).hexdigest()
        body={key:document[key] for key in (
            "format","semantics","actor_scope_hmac","heads"
        )}
        if not hmac.compare_digest(
            tag(b"original-owner-external-provider-head-v1",body),
            document["seal_hmac"],
        ):
            raise ValueError("original Core key cannot verify external pin")
        uri="file:"+quote(str(root/_DB),safe="/")+"?mode=ro"
        with sqlite3.connect(uri,uri=True,timeout=5) as db:
            rows=db.execute(
                "SELECT owner_id,tenant_id,account_id,provider_id,feed_id,"
                "sequence,source_sha256,receipt_hmac "
                "FROM v10_core_signed_provider_batches"
            ).fetchall()
        current={}
        historic={}
        for owner,tenant,account,provider,feed,sequence,source,receipt in rows:
            scope=tag(b"original-owner-external-provider-scope-v1",{
                "owner_id":owner,"tenant_id":tenant,"account_id":account,
                "provider_id":provider,"feed_id":feed,
            })
            item={
                "scope_hmac":scope,"sequence":sequence,
                "source_sha256":source,"receipt_hmac":receipt,
            }
            key=(scope,sequence)
            if key in historic:
                raise ValueError("duplicate original signed adapter head")
            historic[key]=item
            if scope not in current or sequence>current[scope]["sequence"]:
                current[scope]=item
        if not current:
            raise ValueError("restored private Core has no witnessed source")
        # A private snapshot may host several original actor/project
        # scopes. A valid witness seals ONE scope; recover its actor ID
        # only from already authenticated source chain records.
        scoped=[]
        for owner,tenant,*_ in {
            (row[0],row[1]) for row in rows
        }:
            if hmac.compare_digest(
                tag(b"original-owner-external-provider-actor-v1",{
                    "owner_id":owner,"tenant_id":tenant,
                }),
                document["actor_scope_hmac"],
            ):
                scoped.append((owner,tenant))
        if len(scoped)!=1:
            raise ValueError("original external owner/project scope missing")
        owner,tenant=scoped[0]
        all_scopes={
            tag(b"original-owner-external-provider-scope-v1",{
                "owner_id":o,"tenant_id":t,"account_id":account,
                "provider_id":provider,"feed_id":feed,
            })
            for o,t,account,provider,feed,seq,source,receipt in rows
            if o==owner and t==tenant
        }
        for item in document["heads"]:
            scope=item["scope_hmac"]
            if scope not in all_scopes:
                raise ValueError("witnessed signed feed missing from snapshot")
            observed=historic.get((scope,item["sequence"]))
            if observed!=item:
                raise ValueError("private backup rolled back behind independent source head")
        selected={key:value for key,value in current.items()
                  if key in all_scopes}
        exact=sorted(
            selected.values(),key=lambda x:x["scope_hmac"],
        )==document["heads"]
        return {
            "ok":True,"external_source_pin_verified":True,
            "all_signed_provider_heads_at_or_above_external_pin":True,
            "checkpoint_equals_current_head":exact,
            "checkpoint_lags_current_head":not exact,
            "independently_witnessed_head_count":len(document["heads"]),
            "live_cutover_authorized":False,
        }
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error) as exc:
        raise NativeV10PrivateBackupDenied(
            "independently pinned signed source is missing, forged or ahead of restored state"
        ) from exc


def _verify_independent_publisher_head(
    root:Path, *,external_file:Path|None,pinned_sha256:str|None,
    forbidden_roots:tuple[Path,...]=(),
)->bool:
    """Optional original stopped-Core external publisher anti-rollback floor.

    This explicit owner independently retained witness is never fetched
    from the backed-up volume. The original Core and separate publisher
    public trust SQLite are first independently integrity checked by
    _complete_native_state. No plugin grants or mail dispatch.
    """
    if (external_file is None)!=(pinned_sha256 is None):
        raise NativeV10PrivateBackupDenied(
            "independent original publisher witness requires BOTH file and SHA"
        )
    if external_file is None:
        return False
    try:
        verify_publisher_head(
            source_core=root,head_file=external_file,
            pinned_sha256=pinned_sha256,
            forbidden_roots=forbidden_roots,
        )
    except (OriginalPublisherHeadDenied,sqlite3.Error,OSError,ValueError) as exc:
        raise NativeV10PrivateBackupDenied(
            "original publisher trust rolled behind external owner pin"
        ) from exc
    return True


def create_private_snapshot(
    *,source_core:Path,destination:Path,stopped_confirmed:bool,
    provider_head_file:Path|None=None,
    provider_head_sha256:str|None=None,
    publisher_head_file:Path|None=None,
    publisher_head_sha256:str|None=None,
)->dict:
    if stopped_confirmed is not True:
        raise NativeV10PrivateBackupDenied(
            "stop ALL native Core writers before private snapshot"
        )
    source_proof=_complete_native_state(source_core)
    _verify_independent_publisher_head(
        source_core,external_file=publisher_head_file,
        pinned_sha256=publisher_head_sha256,
        forbidden_roots=(destination,),
    )
    if (provider_head_file is None)!=(provider_head_sha256 is None):
        raise NativeV10PrivateBackupDenied(
            "independent source witness file and pinned SHA must be supplied together"
        )
    if provider_head_file is not None:
        _verify_independent_provider_head(
            source_core,external_file=provider_head_file,
            pinned_sha256=provider_head_sha256,
        )
    source_records,source_dirs,source_attrs=_exact_fingerprint(source_core)
    if provider_head_file is not None and (
        provider_head_file==destination
        or destination in provider_head_file.parents
    ):
        raise NativeV10PrivateBackupDenied(
            "external source witness cannot be saved inside Core backup"
        )
    dest=_new_root(destination,protected=(source_core,))
    try:
        copied=dest/"private_core"
        _copy_core_files(source_core,copied,source_records)
        observed,dirs,attrs=_exact_fingerprint(copied)
        _logical_source_invariant(source_records,observed)
        if dirs!=source_dirs or attrs!=source_attrs:
            raise NativeV10PrivateBackupDenied(
                "native private Core mode/xattr/directory data lost"
            )
        copied_proof=_complete_native_state(copied)
        _verify_independent_publisher_head(
            copied,external_file=publisher_head_file,
            pinned_sha256=publisher_head_sha256,
            forbidden_roots=(source_core,destination),
        )
        if provider_head_file is not None:
            _verify_independent_provider_head(
                copied,external_file=provider_head_file,
                pinned_sha256=provider_head_sha256,
            )
        if copied_proof!=source_proof:
            raise NativeV10PrivateBackupDenied(
                "restored Core draft/key/SMTP receipts not equivalent"
            )
        # Re-read complete original private state AFTER copying to
        # detect any concurrent writer. A CLI bool does not freeze
        # other processes; source change means NO successful receipt.
        after,after_dirs,after_attrs=_exact_fingerprint(source_core)
        _verify_independent_publisher_head(
            source_core,external_file=publisher_head_file,
            pinned_sha256=publisher_head_sha256,
            forbidden_roots=(destination,),
        )
        _logical_source_invariant(source_records,after)
        if after_dirs!=source_dirs or after_attrs!=source_attrs:
            raise NativeV10PrivateBackupDenied(
                "original native Core changed during offline backup"
            )
        manifest={
            "format_version":_FORMAT,
            "state":"OFFLINE_NATIVE_V10_PRIVATE_CORE_SNAPSHOT",
            "source_writers_stopped_asserted":True,
            "live_cutover_authorized":False,
            "source_inventory":source_records,
            "backed_up_inventory":observed,
            "source_directories":source_dirs,
            "private_directories":dirs,
            "source_user_xattrs":source_attrs,
            "private_user_xattrs":attrs,
            "private_state_proof":copied_proof,
        }
        m=dest/_MANIFEST
        with m.open("xb") as stream:
            stream.write(_manifest_bytes(manifest))
            stream.flush()
            os.fsync(stream.fileno())
        m.chmod(0o600)
        digest=_pin(m)
        verified=verify_private_snapshot(
            dest,pinned_manifest_sha256=digest,
            provider_head_file=provider_head_file,
            provider_head_sha256=provider_head_sha256,
            publisher_head_file=publisher_head_file,
            publisher_head_sha256=publisher_head_sha256,
        )
        return {
            "ok":True,"offline_writers_stopped_asserted":True,
            "private_core_verified":verified["private_core_verified"],
            "encrypted_drafts_verified":verified["encrypted_drafts_verified"],
            "manifest_sha256":digest,
            "separate_external_manifest_pin_required":True,
            "external_signed_provider_head_verified":
                provider_head_file is not None,
            "external_publisher_rollback_head_verified":
                publisher_head_file is not None,
            "original_core_untouched":True,
            "live_cutover_authorized":False,
        }
    except Exception as exc:
        # Keep forensic destination on failure; it is NEVER active.
        raise NativeV10PrivateBackupDenied(
            "native Core snapshot incomplete; do not activate partial backup"
        ) from exc


def verify_private_snapshot(
    snapshot:Path,*,pinned_manifest_sha256:str,
    provider_head_file:Path|None=None,
    provider_head_sha256:str|None=None,
    publisher_head_file:Path|None=None,
    publisher_head_sha256:str|None=None,
)->dict:
    _owned_private_dir(snapshot)
    if (
        not isinstance(pinned_manifest_sha256,str)
        or len(pinned_manifest_sha256)!=64
        or any(c not in _DIGEST for c in pinned_manifest_sha256)
    ):
        raise NativeV10PrivateBackupDenied(
            "externally retained complete Core manifest SHA256 required"
        )
    manifest_path=snapshot/_MANIFEST
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise NativeV10PrivateBackupDenied("original private Core manifest missing")
    info=manifest_path.lstat()
    if (
        info.st_uid!=os.geteuid()
        or stat.S_IMODE(info.st_mode)&0o077
        or info.st_nlink!=1
        or info.st_size>1024*1024*16
    ):
        raise NativeV10PrivateBackupDenied(
            "unsafe private Core snapshot manifest access"
        )
    if not hmac.compare_digest(_pin(manifest_path),pinned_manifest_sha256):
        raise NativeV10PrivateBackupDenied(
            "externally pinned Core manifest differs from snapshot"
        )
    try:
        manifest=json.loads(manifest_path.read_text(encoding="utf-8"))
    except (UnicodeError,ValueError,OSError) as exc:
        raise NativeV10PrivateBackupDenied(
            "invalid private Core source inventory"
        ) from exc
    if (
        not isinstance(manifest,dict)
        or manifest.get("format_version")!=_FORMAT
        or manifest.get("state")!="OFFLINE_NATIVE_V10_PRIVATE_CORE_SNAPSHOT"
        or manifest.get("live_cutover_authorized") is not False
        or manifest.get("source_writers_stopped_asserted") is not True
    ):
        raise NativeV10PrivateBackupDenied(
            "unrecognized original private Core backup revision"
        )
    data=snapshot/"private_core"
    if provider_head_file is not None and (
        provider_head_file==snapshot or snapshot in provider_head_file.parents
    ):
        raise NativeV10PrivateBackupDenied(
            "external provider witness cannot reside inside its own snapshot"
        )
    current,dirs,attrs=_exact_fingerprint(data)
    if (
        current!=manifest.get("backed_up_inventory")
        or dirs!=manifest.get("private_directories")
        or attrs!=manifest.get("private_user_xattrs")
        or manifest.get("source_directories")!=dirs
        or manifest.get("source_user_xattrs")!=attrs
    ):
        raise NativeV10PrivateBackupDenied(
            "native Core private snapshot bytes, modes or xattrs differ"
        )
    _logical_source_invariant(manifest["source_inventory"],current)
    proof=_complete_native_state(data)
    _verify_independent_publisher_head(
        data,external_file=publisher_head_file,
        pinned_sha256=publisher_head_sha256,
        forbidden_roots=(snapshot,),
    )
    if (provider_head_file is None)!=(provider_head_sha256 is None):
        raise NativeV10PrivateBackupDenied(
            "external signed provider witness requires file AND SHA pin"
        )
    if provider_head_file is not None:
        _verify_independent_provider_head(
            data,external_file=provider_head_file,
            pinned_sha256=provider_head_sha256,
        )
    if proof!=manifest.get("private_state_proof"):
        raise NativeV10PrivateBackupDenied(
            "native Core encrypted draft/anti-send proof differs"
        )
    return {
        "ok":True,"private_core_verified":True,
        "encrypted_drafts_verified":proof["encrypted_native_drafts_verified"],
        "legacy_smtp_quarantine_inert":True,
        "external_signed_provider_head_verified":
            provider_head_file is not None,
        "manifest_sha256":pinned_manifest_sha256,
        "external_publisher_rollback_head_verified":
            publisher_head_file is not None,
        "live_cutover_authorized":False,
    }


def restore_private_core_copy(
    *,snapshot:Path,pinned_manifest_sha256:str,
    destination:Path,
    provider_head_file:Path|None=None,
    provider_head_sha256:str|None=None,
    publisher_head_file:Path|None=None,
    publisher_head_sha256:str|None=None,
)->dict:
    verified=verify_private_snapshot(
        snapshot,pinned_manifest_sha256=pinned_manifest_sha256,
        provider_head_file=provider_head_file,
        provider_head_sha256=provider_head_sha256,
        publisher_head_file=publisher_head_file,
        publisher_head_sha256=publisher_head_sha256,
    )
    dest=_new_root(destination,protected=(snapshot,))
    try:
        source=snapshot/"private_core"
        _copy_core_files(source,dest,_exact_fingerprint(source)[0])
        source_state=_exact_fingerprint(source)
        recovered=_exact_fingerprint(dest)
        _logical_source_invariant(source_state[0],recovered[0])
        if recovered[1:]!=source_state[1:]:
            raise NativeV10PrivateBackupDenied(
                "restored native Core filesystem metadata differs"
            )
        if _complete_native_state(dest)!=_complete_native_state(source):
            raise NativeV10PrivateBackupDenied(
                "restored native draft/key/SMTP state not equivalent"
            )
        _verify_independent_publisher_head(
            dest,external_file=publisher_head_file,
            pinned_sha256=publisher_head_sha256,
            forbidden_roots=(snapshot,),
        )
        if provider_head_file is not None:
            _verify_independent_provider_head(
                dest,external_file=provider_head_file,
                pinned_sha256=provider_head_sha256,
            )
        # The original snapshot stays pinned and unmodified even after
        # the recovery copy is prepared for a future Core instance.
        verify_private_snapshot(
            snapshot,pinned_manifest_sha256=pinned_manifest_sha256,
            provider_head_file=provider_head_file,
            provider_head_sha256=provider_head_sha256,
            publisher_head_file=publisher_head_file,
            publisher_head_sha256=publisher_head_sha256,
        )
        return {
            "ok":True,"restored_to_new_separate_core_directory":True,
            "restored_encrypted_drafts":verified["encrypted_drafts_verified"],
            "original_v9_smtp_quarantine_still_inert":True,
            "snapshot_unchanged":True,
            "external_signed_provider_head_verified":
                provider_head_file is not None,
            "external_publisher_rollback_head_verified":
                publisher_head_file is not None,
            "new_owner_identity_preserved":True,
            "live_cutover_authorized":False,
        }
    except Exception as exc:
        raise NativeV10PrivateBackupDenied(
            "native private Core restore incomplete; never use partial target"
        ) from exc


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline-snapshot",action="store_true")
    mode.add_argument("--verify-snapshot",action="store_true")
    mode.add_argument("--copy-only-restore",action="store_true")
    parser.add_argument("--source-core",type=Path)
    parser.add_argument("--snapshot",type=Path)
    parser.add_argument("--destination",type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--stopped-confirmed",action="store_true")
    parser.add_argument("--provider-head-file",type=Path)
    parser.add_argument("--provider-head-sha256")
    parser.add_argument("--publisher-head-file",type=Path)
    parser.add_argument("--pinned-publisher-head-sha256")
    args=parser.parse_args(argv)
    try:
        if args.offline_snapshot:
            result=create_private_snapshot(
                source_core=args.source_core,destination=args.destination,
                stopped_confirmed=args.stopped_confirmed,
                provider_head_file=args.provider_head_file,
                provider_head_sha256=args.provider_head_sha256,
                publisher_head_file=args.publisher_head_file,
                publisher_head_sha256=args.pinned_publisher_head_sha256,
            )
        elif args.verify_snapshot:
            result=verify_private_snapshot(
                args.snapshot,pinned_manifest_sha256=args.manifest_sha256,
                provider_head_file=args.provider_head_file,
                provider_head_sha256=args.provider_head_sha256,
                publisher_head_file=args.publisher_head_file,
                publisher_head_sha256=args.pinned_publisher_head_sha256,
            )
        else:
            result=restore_private_core_copy(
                snapshot=args.snapshot,
                pinned_manifest_sha256=args.manifest_sha256,
                destination=args.destination,
                provider_head_file=args.provider_head_file,
                provider_head_sha256=args.provider_head_sha256,
                publisher_head_file=args.publisher_head_file,
                publisher_head_sha256=args.pinned_publisher_head_sha256,
            )
        print(json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "detail":"private Core state not safely backed up or restored",
            "live_cutover_authorized":False,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    raise SystemExit(main())


__all__=[
    "create_private_snapshot","verify_private_snapshot",
    "restore_private_core_copy","NativeV10PrivateBackupDenied",
]

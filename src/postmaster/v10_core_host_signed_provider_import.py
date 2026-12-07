"""Offline owner-pinned Ed25519 provider-adapter SIGNED deny-only feed input.

A separately pinned owner-approved signing key verifies an external
adapter's provenance; it NEVER claims authentication to a real SaaS
provider or complete provider API cursor coverage. NO network/SMTP.

The source and its public key are owner-private separate files outside
old v9 data/backup, old rollback and new v10 Core state. Both are read
with O_NOFOLLOW and the same exact nonroot owner, *before* Core boot.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .v10_core_host_provider_optout_import import (
    _private_bytes,_no_duplicate_keys,_ID,_ACCOUNT,_PROVIDER,
    _EVENT_TIME,_KINDS,NativeV10ProviderOptOutImportDenied,
)
from .v10_core_mail_drafts import _ADDRESS,_bytes

_SOURCE_DOMAIN=b"postmaster-v10-owner-pinned-provider-feed-v1\x00"
_HEX=re.compile(r"[0-9a-f]{64}\Z")
_SIGNATURE=re.compile(r"[0-9a-f]{128}\Z")
_CURSOR=re.compile(r"[A-Za-z0-9_.:@/-]{1,128}\Z")
_MAX_SIGNED_BYTES=262144


class NativeV10SignedProviderImportDenied(PermissionError):
    """Untrusted/corrupt or unauthorized signed external feed refused."""


def _signed_payload(
    doc:Any,*,actor:str,tenant:str,
)->dict:
    if (
        not isinstance(doc,dict)
        or set(doc)!={
            "format","actor_id","project_id","account_id","provider_id",
            "feed_id","sequence","previous_source_sha256",
            "cursor_before","cursor_after","events",
        }
        or type(doc["format"]) is not int or doc["format"]!=1
        or doc["actor_id"]!=actor or doc["project_id"]!=tenant
        or not isinstance(doc["account_id"],str)
        or not _ACCOUNT.fullmatch(doc["account_id"])
        or not isinstance(doc["provider_id"],str)
        or not _PROVIDER.fullmatch(doc["provider_id"])
        or not isinstance(doc["feed_id"],str)
        or not _ID.fullmatch(doc["feed_id"])
        or type(doc["sequence"]) is not int
        or not 1<=doc["sequence"]<=2000
        or not isinstance(doc["previous_source_sha256"],str)
        or (
            doc["previous_source_sha256"]!=""
            and not _HEX.fullmatch(doc["previous_source_sha256"])
        )
        or not isinstance(doc["cursor_before"],str)
        or not isinstance(doc["cursor_after"],str)
        or not _CURSOR.fullmatch(doc["cursor_after"])
        or (doc["cursor_before"]!="" and not _CURSOR.fullmatch(doc["cursor_before"]))
        or doc["cursor_before"]==doc["cursor_after"]
        or not isinstance(doc["events"],list)
        or not 1<=len(doc["events"])<=2000
    ):
        raise NativeV10SignedProviderImportDenied(
            "exact owner/project/sender, feed sequence, bounded cursors and events required"
        )
    seen=set()
    for event in doc["events"]:
        if (
            not isinstance(event,dict)
            or set(event)!={"event_id","recipient","kind","event_at"}
            or not isinstance(event["event_id"],str)
            or not _ID.fullmatch(event["event_id"])
            or event["event_id"] in seen
            or not isinstance(event["recipient"],str)
            or not _ADDRESS.fullmatch(event["recipient"])
            or event["recipient"]!=event["recipient"].casefold()
            or event["kind"] not in _KINDS
            or not isinstance(event["event_at"],str)
            or len(event["event_at"])>40
            or not _EVENT_TIME.fullmatch(event["event_at"])
        ):
            raise NativeV10SignedProviderImportDenied(
                "invalid signed provider deny-only event shape or duplicate ID"
            )
        # Store only syntactically valid, UTC-aware event instants.
        from datetime import datetime,timezone
        try:
            timestamp=datetime.fromisoformat(
                event["event_at"].replace("Z","+00:00")
            )
            if (
                timestamp.utcoffset() is None
                or not 1970<=timestamp.year<=2100
            ):
                raise ValueError("invalid original signed time")
        except ValueError as exc:
            raise NativeV10SignedProviderImportDenied(
                "signed provider timestamp invalid"
            ) from exc
        seen.add(event["event_id"])
    if (
        doc["sequence"]==1
        and (doc["previous_source_sha256"]!="" or doc["cursor_before"]!="")
    ):
        raise NativeV10SignedProviderImportDenied(
            "first signed provider batch must start at empty cursor and predecessor"
        )
    return doc


def _proofs(payload:dict)->list[dict]:
    """Deterministic independent per-event private deny-only commitments."""
    source_sha=hashlib.sha256(_bytes(payload)).hexdigest()
    result=[]
    for event in payload["events"]:
        identity={
            "actor_id":payload["actor_id"],
            "project_id":payload["project_id"],
            "account_id":payload["account_id"],
            "provider_id":payload["provider_id"],
            "feed_id":payload["feed_id"],
            "sequence":payload["sequence"],
            "source_sha256":source_sha,
            "event":event,
        }
        result.append({
            "address":event["recipient"],
            "source_kind":_KINDS[event["kind"]],
            "evidence_ref":"provider-signed-v1-"+hashlib.sha256(
                _bytes(identity),
            ).hexdigest(),
        })
    return result


def verify_signed_provider_document(
    doc:Any,*,public_key_hex:str,actor:str,tenant:str,
)->dict:
    """Pure signature validation, no identity inferred from signer alone."""
    if (
        not isinstance(doc,dict)
        or set(doc)!={"payload","signature_hex"}
        or not isinstance(public_key_hex,str)
        or not _HEX.fullmatch(public_key_hex)
        or not isinstance(doc["signature_hex"],str)
        or not _SIGNATURE.fullmatch(doc["signature_hex"])
    ):
        raise NativeV10SignedProviderImportDenied(
            "pinned Ed25519 public key and signature required"
        )
    payload=_signed_payload(doc["payload"],actor=actor,tenant=tenant)
    try:
        Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(public_key_hex),
        ).verify(
            bytes.fromhex(doc["signature_hex"]),
            _SOURCE_DOMAIN+_bytes(payload),
        )
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise NativeV10SignedProviderImportDenied(
            "external adapter signature does not match owner-pinned signer"
        ) from exc
    return {
        "payload":payload,
        "public_key_hex":public_key_hex,
        "signature_hex":doc["signature_hex"],
        "source_sha256":hashlib.sha256(_bytes(payload)).hexdigest(),
        "evidence":_proofs(payload),
    }


def load_signed_provider_batch(
    *,source_file:Path,public_key_file:Path,expected_uid:int,
    actor_id:str,project_id:str,
)->dict:
    if (
        not isinstance(source_file,Path)
        or not isinstance(public_key_file,Path)
        or source_file==public_key_file
    ):
        raise NativeV10SignedProviderImportDenied(
            "source and pinned adapter public key must be independent private files"
        )
    source=_private_bytes(source_file,expected_uid)
    key_source=_private_bytes(public_key_file,expected_uid)
    if len(source)>_MAX_SIGNED_BYTES:
        raise NativeV10SignedProviderImportDenied(
            "signed external feed exceeds bounded source size"
        )
    try:
        key_text=key_source.decode("ascii").strip()
        raw_public=base64.b64decode(key_text,validate=True)
        if len(raw_public)!=32:
            raise ValueError("invalid Ed25519 key size")
        document=json.loads(
            source.decode("utf-8"),object_pairs_hook=_no_duplicate_keys,
        )
    except (ValueError,UnicodeDecodeError) as exc:
        raise NativeV10SignedProviderImportDenied(
            "invalid private signed adapter document or pinned key"
        ) from exc
    return verify_signed_provider_document(
        document,public_key_hex=raw_public.hex(),
        actor=actor_id,tenant=project_id,
    )


__all__=[
    "load_signed_provider_batch","verify_signed_provider_document",
    "NativeV10SignedProviderImportDenied",
]

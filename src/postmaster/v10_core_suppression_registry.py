"""Host-only append-only local opt-out evidence for native OSS v10.

This is NOT a complete unsubscribe/consent service. A missing registry
denies local clearance; an empty historic v9 Sent/ContactBook/tracking
record NEVER establishes opt-in or opt-out completion. No SMTP exists.

Only an explicitly confirmed, exact original host actor can append
evidence. Neither MCP tools nor plugins can add, erase or view entries.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from typing import Any,Callable

from cryptography.fernet import InvalidToken
from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import NativeV10MailDrafts,_ADDRESS,_DRAFT,_bytes

_MAX_ENTRIES=2000
_MAX_APPEND=100
_EVIDENCE_REF=re.compile(r"[A-Za-z0-9_.:@/-]{8,128}\Z")
_SOURCES=frozenset({"explicit_opt_out","manual_do_not_contact"})
_LEGACY_SOURCES=frozenset({
    "legacy_v9_suppress_event","legacy_v9_active_suppression",
})
_PROVIDER_SOURCES=frozenset({
    "provider_unsubscribe","provider_spam_complaint",
    "provider_hard_bounce",
})
_ALL_SOURCES=_SOURCES|_LEGACY_SOURCES|_PROVIDER_SOURCES
_HMAC_DOMAIN=b"explicit-optout-register-v1"


class NativeV10SuppressionDenied(PermissionError):
    """Private opt-out evidence cannot be authenticated or accessed."""


def _normalized_addresses(values:Any,*,maximum:int)->list[str]:
    if not isinstance(values,list) or not 1<=len(values)<=maximum:
        raise NativeV10SuppressionDenied("bounded nonempty opt-out addresses required")
    result=set()
    for value in values:
        if not isinstance(value,str) or not _ADDRESS.fullmatch(value):
            raise NativeV10SuppressionDenied("invalid explicit opt-out email address")
        result.add(value.casefold())
    return sorted(result)


def _canonical(items:Any,*,format_version:int=2)->dict:
    """Strict v1 read + v2 multi-proof write; NEVER discard historic proof.

    v1 held ONE independently authenticated reason per blocked address.
    v2 holds multiple independently authenticated (address,kind,ref)
    tuples without changing any SQLite column, Fernet key or HMAC
    scope/revision binding. Old v1 ciphertext is retained until a real
    host append; no implicit rewriting on boot, restart or read.
    """
    if (
        type(format_version) is not int
        or format_version not in (1,2)
        or not isinstance(items,list)
        or not 1<=len(items)<=_MAX_ENTRIES
    ):
        raise NativeV10SuppressionDenied("invalid private opt-out inventory")
    normalized=[]
    seen_proofs=set()
    seen_addresses=set()
    for entry in items:
        if not isinstance(entry,dict) or set(entry)!={
            "address","source_kind","evidence_ref",
        }:
            raise NativeV10SuppressionDenied("invalid private opt-out evidence")
        address=entry["address"]
        source=entry["source_kind"]
        proof=entry["evidence_ref"]
        if (
            not isinstance(address,str)
            or not _ADDRESS.fullmatch(address)
            or address!=address.casefold()
            or not isinstance(source,str) or source not in _ALL_SOURCES
            or not isinstance(proof,str) or not _EVIDENCE_REF.fullmatch(proof)
        ):
            raise NativeV10SuppressionDenied("invalid opt-out evidence provenance")
        identity=(address,source,proof)
        if identity in seen_proofs or (format_version==1 and address in seen_addresses):
            raise NativeV10SuppressionDenied(
                "duplicate opt-out evidence in authenticated original document"
            )
        seen_proofs.add(identity)
        seen_addresses.add(address)
        normalized.append({
            "address":address,
            "source_kind":source,
            "evidence_ref":proof,
        })
    return {
        "format":format_version,
        "semantics":(
            "append_only_local_blocks_no_resubscribe"
            if format_version==1 else
            "append_only_local_multi_proof_no_resubscribe"
        ),
        "original_v9_optout_import_complete":False,
        "items":sorted(
            normalized,key=lambda item:(
                item["address"],item["source_kind"],item["evidence_ref"]
            ),
        ),
    }


class NativeV10SuppressionRegistry:
    """Encrypted, monotonically increasing local blocks per actor/project/sender."""

    def __init__(
        self,*,broker:PermissionBroker,drafts:NativeV10MailDrafts,
        caller:TrustedCaller,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(caller,TrustedCaller)
            or drafts._caller!=caller or drafts._broker is not broker
        ):
            raise NativeV10SuppressionDenied("trusted Core suppression owner required")
        self._broker=broker
        self._drafts=drafts
        self._caller=caller
        # Older development v10 states have no original-v9 source
        # bindings; this is attached only by the exact original Core
        # after all sealed original sources have been validated.
        self._historical_archive=None
        # The original host alone can attach the separately
        # HMAC-verified signed adapter source chain. NEVER a guest
        # owner-grant or tool invocation.
        self._signed_provider=None
        self._check()
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_local_optouts (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    generation INTEGER NOT NULL CHECK(generation>=1),
                    entries_ciphertext BLOB NOT NULL,
                    entries_hmac TEXT NOT NULL,
                    updated_unix INTEGER NOT NULL,
                    PRIMARY KEY(owner_id,tenant_id,account_id)
                );
            """)
            for row in db.execute("SELECT * FROM v10_core_local_optouts"):
                self._validated_row(row)

    def attach_original_history(self,archive:object)->None:
        """One-time exact Core injection; never a plugin/MCP setter."""
        from .v10_core_original_suppression_pages import (
            NativeV10OriginalSuppressionPageArchive,
        )
        if (
            self._historical_archive is not None
            or not isinstance(archive,NativeV10OriginalSuppressionPageArchive)
            or archive._registry is not self
            or archive._broker is not self._broker
            or archive._drafts is not self._drafts
            or archive._caller!=self._caller
        ):
            raise NativeV10SuppressionDenied(
                "original global history guard cannot be replaced or delegated"
            )
        self._historical_archive=archive

    def attach_signed_provider(self,ledger:object)->None:
        from .v10_core_signed_provider_ledger import NativeV10SignedProviderLedger
        if (
            self._signed_provider is not None
            or not isinstance(ledger,NativeV10SignedProviderLedger)
            or ledger._registry is not self
            or ledger._drafts is not self._drafts
            or ledger._broker is not self._broker
            or ledger._caller!=self._caller
        ):
            raise NativeV10SuppressionDenied(
                "signed provider receipts cannot be delegated or replaced"
            )
        self._signed_provider=ledger

    def _check(self)->None:
        self._drafts._check()

    def _tag(
        self,*,owner_id:str,tenant_id:str,account_id:str,
        generation:int,plaintext:bytes,
    )->str:
        # Bind the original key-authenticated evidence to its Core actor,
        # project group, original sending account AND monotonic revision.
        # A copied ciphertext+HMAC from another account cannot be admitted.
        envelope=_bytes({
            "owner_id":owner_id,"tenant_id":tenant_id,
            "account_id":account_id,"generation":generation,
            "content_sha256":hashlib.sha256(plaintext).hexdigest(),
        })
        return self._drafts._review_hmac(_HMAC_DOMAIN,envelope)

    def _validated_row(self,row:sqlite3.Row)->dict:
        if (
            type(row["generation"]) is not int or row["generation"]<1
            or not all(isinstance(row[k],str) and row[k]
                       for k in ("owner_id","tenant_id","account_id"))
        ):
            raise NativeV10SuppressionDenied("invalid local opt-out identity or generation")
        try:
            plaintext=self._drafts._cipher.decrypt(bytes(row["entries_ciphertext"]))
            expected=self._tag(
                owner_id=row["owner_id"],tenant_id=row["tenant_id"],
                account_id=row["account_id"],generation=row["generation"],
                plaintext=plaintext,
            )
            if (
                not isinstance(row["entries_hmac"],str)
                or not hmac.compare_digest(expected,row["entries_hmac"])
            ):
                raise NativeV10SuppressionDenied("private local opt-out HMAC mismatch")
            payload=json.loads(plaintext)
            if not isinstance(payload,dict):
                raise ValueError("private opt-out document expected")
            normalized=_canonical(
                payload["items"],format_version=payload["format"],
            )
            if _bytes(normalized)!=plaintext:
                raise NativeV10SuppressionDenied(
                    "noncanonical or altered local opt-out evidence"
                )
            return normalized
        except (InvalidToken,TypeError,ValueError,KeyError,UnicodeDecodeError) as exc:
            raise NativeV10SuppressionDenied(
                "original private opt-out register cannot be authenticated"
            ) from exc

    def _get_in_tx(self,db:sqlite3.Connection,*,account_id:str)->sqlite3.Row|None:
        return db.execute(
            "SELECT * FROM v10_core_local_optouts "
            "WHERE owner_id=? AND tenant_id=? AND account_id=?",
            (self._caller.principal_id,self._caller.tenant_id,account_id),
        ).fetchone()

    def append_by_host(
        self,*,account_id:str,blocked_emails:list[str],
        source_kind:str,evidence_ref:str,expected_generation:int,
        authorized_operator:str,operator_confirmed:bool,
    )->dict:
        """Host-only monotonic addition; no MCP/WIT list, delete or replace."""
        self._check()
        if (
            operator_confirmed is not True
            or type(expected_generation) is not int
            or expected_generation<0
            or not isinstance(authorized_operator,str)
            or authorized_operator!=self._caller.principal_id
            or not isinstance(source_kind,str)
            or source_kind not in _SOURCES
            or not isinstance(evidence_ref,str)
            or not _EVIDENCE_REF.fullmatch(evidence_ref)
        ):
            raise NativeV10SuppressionDenied(
                "exact original host operator, evidence and CAS required"
            )
        addresses=_normalized_addresses(blocked_emails,maximum=_MAX_APPEND)
        self._drafts._reader.assert_mail_account_for_draft(account_id)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._get_in_tx(db,account_id=account_id)
            old_gen=0 if row is None else row["generation"]
            if old_gen!=expected_generation:
                raise NativeV10SuppressionDenied("stale local opt-out generation")
            existing=self._validated_row(row)["items"] if row is not None else []
            # Keep ALL earlier evidence, including separately authenticated
            # independent events for one blocked address. Identity is a
            # triple, not the address alone. Old v1 rows are upgraded
            # lazily in the exact same BEGIN IMMEDIATE append transaction.
            original={
                (item["address"],item["source_kind"],item["evidence_ref"]):item
                for item in existing
            }
            combined=dict(original)
            originally_blocked={item["address"] for item in existing}
            for address in addresses:
                identity=(address,source_kind,evidence_ref)
                if identity not in combined:
                    combined[identity]={
                        "address":address,"source_kind":source_kind,
                        "evidence_ref":evidence_ref,
                    }
            if len(combined)>_MAX_ENTRIES:
                raise NativeV10SuppressionDenied(
                    "Core evidence inventory full; do not truncate old proofs"
                )
            if len(combined)==len(original):
                return {
                    "ok":True,"account_id":account_id,
                    "suppression_generation":old_gen,
                    "added_block_count":0,"added_evidence_count":0,
                    "append_only":True,
                    "smtp_send_possible":False,"approved_to_send":False,
                }
            canonical=_canonical(list(combined.values()),format_version=2)
            plaintext=_bytes(canonical)
            ciphertext=self._drafts._cipher.encrypt(plaintext)
            generation=old_gen+1
            digest=self._tag(
                owner_id=self._caller.principal_id,
                tenant_id=self._caller.tenant_id,
                account_id=account_id,generation=generation,
                plaintext=plaintext,
            )
            db.execute(
                "INSERT INTO v10_core_local_optouts("
                "owner_id,tenant_id,account_id,generation,"
                "entries_ciphertext,entries_hmac,updated_unix"
                ") VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(owner_id,tenant_id,account_id) DO UPDATE SET "
                "generation=excluded.generation,"
                "entries_ciphertext=excluded.entries_ciphertext,"
                "entries_hmac=excluded.entries_hmac,"
                "updated_unix=excluded.updated_unix",
                (
                    self._caller.principal_id,self._caller.tenant_id,account_id,
                    generation,ciphertext,digest,int(time.time()),
                ),
            )
        return {
            "ok":True,"account_id":account_id,
            "suppression_generation":generation,
            "added_block_count":len(
                {item["address"] for item in combined.values()}-originally_blocked
            ),
            "added_evidence_count":len(combined)-len(original),
            "append_only":True,"smtp_send_possible":False,
            "approved_to_send":False,
        }

    def append_legacy_evidence_by_host(
        self,*,account_id:str,evidence:list[dict],
        expected_generation:int,authorized_operator:str,
        operator_confirmed:bool,original_source_sha256:str,
    )->dict:
        """Atomically archive verified original-v9 suppression evidence.

        This is NOT a public MCP tool, tenant-delegated plugin capability,
        unsubscribe-completeness attestation or source mutation. The
        independent trusted host importer reads the exact SHA-pinned
        legacy global store; this method only accepts its strictly
        bounded, independently attributable evidence.
        """
        self._check()
        if (
            operator_confirmed is not True
            or type(expected_generation) is not int
            or expected_generation<0
            or authorized_operator!=self._caller.principal_id
            or not isinstance(original_source_sha256,str)
            or not re.fullmatch(r"[a-f0-9]{64}",original_source_sha256)
            or not isinstance(evidence,list)
            or len(evidence)>_MAX_ENTRIES
        ):
            raise NativeV10SuppressionDenied(
                "exact original host suppression source, owner and CAS required"
            )
        proposed={}
        for entry in evidence:
            if not isinstance(entry,dict) or set(entry)!={
                "address","source_kind","evidence_ref",
            }:
                raise NativeV10SuppressionDenied(
                    "untrusted original-v9 suppression evidence"
                )
            address=entry["address"]
            kind=entry["source_kind"]
            reference=entry["evidence_ref"]
            if (
                not isinstance(address,str)
                or not _ADDRESS.fullmatch(address)
                or address!=address.casefold()
                or not isinstance(kind,str) or kind not in _LEGACY_SOURCES
                or not isinstance(reference,str)
                or not _EVIDENCE_REF.fullmatch(reference)
                or not reference.startswith("v9-")
            ):
                raise NativeV10SuppressionDenied(
                    "unsupported original-v9 suppression provenance"
                )
            identity=(address,kind,reference)
            if identity in proposed:
                raise NativeV10SuppressionDenied(
                    "duplicate original-v9 evidence would lose provenance"
                )
            proposed[identity]=dict(entry)
        # Exact selected original sender is enforced before new Core writes.
        self._drafts._reader.assert_mail_account_for_draft(account_id)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._get_in_tx(db,account_id=account_id)
            old_generation=0 if row is None else row["generation"]
            if old_generation!=expected_generation:
                raise NativeV10SuppressionDenied(
                    "stale original-v9 reconciliation generation"
                )
            old=self._validated_row(row)["items"] if row is not None else []
            original={
                (x["address"],x["source_kind"],x["evidence_ref"]):x
                for x in old
            }
            combined=dict(original)
            combined.update(proposed)
            if len(combined)>_MAX_ENTRIES:
                raise NativeV10SuppressionDenied(
                    "legacy evidence capacity exceeded; refuse partial import"
                )
            old_addresses={x["address"] for x in old}
            delta=len(combined)-len(original)
            if delta:
                generation=old_generation+1
                canonical=_canonical(list(combined.values()),format_version=2)
                plaintext=_bytes(canonical)
                ciphertext=self._drafts._cipher.encrypt(plaintext)
                digest=self._tag(
                    owner_id=self._caller.principal_id,
                    tenant_id=self._caller.tenant_id,
                    account_id=account_id,generation=generation,
                    plaintext=plaintext,
                )
                db.execute(
                    "INSERT INTO v10_core_local_optouts("
                    "owner_id,tenant_id,account_id,generation,"
                    "entries_ciphertext,entries_hmac,updated_unix"
                    ") VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(owner_id,tenant_id,account_id) DO UPDATE SET "
                    "generation=excluded.generation,"
                    "entries_ciphertext=excluded.entries_ciphertext,"
                    "entries_hmac=excluded.entries_hmac,"
                    "updated_unix=excluded.updated_unix",
                    (
                        self._caller.principal_id,self._caller.tenant_id,
                        account_id,generation,ciphertext,digest,int(time.time()),
                    ),
                )
            else:
                generation=old_generation
        return {
            "ok":True,"account_id":account_id,
            "original_v9_source_sha256":original_source_sha256,
            "suppression_generation":generation,
            "added_evidence_count":delta,
            "added_block_count":len(
                {x["address"] for x in combined.values()}-old_addresses
            ),
            "all_staged_original_v9_rows_intact":True,
            "instance_global_legacy_suppressions_not_account_scoped":True,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "recipient_authorization_complete":False,
            "append_only":True,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }

    def append_provider_export_by_host(
        self,*,account_id:str,evidence:list[dict],
        provider_export_sha256:str,expected_generation:int,
        authorized_operator:str,operator_confirmed:bool,
        verify_original_grants_in_tx:Callable[[sqlite3.Connection],None]|None=None,
        persist_original_source_in_tx:Callable[[sqlite3.Connection],None]|None=None,
    )->dict:
        """Atomic, bounded, PRIVATE owner-confirmed external export events.

        A host-confirmed file is not proof of an authenticated live
        provider sync. This monotonic deny-only import never accepts
        resubscribe, engagement, consent or unverified provider grants.
        """
        self._check()
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_generation) is not int or expected_generation<0
            or not isinstance(provider_export_sha256,str)
            or not re.fullmatch(r"[a-f0-9]{64}",provider_export_sha256)
            or not isinstance(evidence,list)
            or not 1<=len(evidence)<=_MAX_ENTRIES
            or (
                verify_original_grants_in_tx is not None
                and not callable(verify_original_grants_in_tx)
            )
            or (
                persist_original_source_in_tx is not None
                and not callable(persist_original_source_in_tx)
            )
        ):
            raise NativeV10SuppressionDenied(
                "provider export requires bounded trusted original owner and exact CAS"
            )
        proposed={}
        for entry in evidence:
            if not isinstance(entry,dict) or set(entry)!={
                "address","source_kind","evidence_ref",
            }:
                raise NativeV10SuppressionDenied(
                    "untrusted external provider proof format"
                )
            address=entry["address"]
            kind=entry["source_kind"]
            reference=entry["evidence_ref"]
            if (
                not isinstance(address,str)
                or not _ADDRESS.fullmatch(address)
                or address!=address.casefold()
                or not isinstance(kind,str) or kind not in _PROVIDER_SOURCES
                or not isinstance(reference,str)
                or not re.fullmatch(r"provider-v1-[a-f0-9]{64}",reference)
            ):
                raise NativeV10SuppressionDenied(
                    "unsupported external provider provenance"
                )
            identity=(address,kind,reference)
            if identity in proposed:
                raise NativeV10SuppressionDenied(
                    "duplicate provider evidence would lose exact provenance"
                )
            proposed[identity]=dict(entry)
        # Exact preexisting ORIGINAL mail account, never an arbitrary
        # agent-supplied From or a newly invented provider identity.
        self._drafts._reader.assert_mail_account_for_draft(account_id)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            # Trusted Core HTTPS bridge: original signed installation,
            # actor session, network ACL and selected grant verified
            # INSIDE this SAME SQL write transaction. A different
            # process cannot revoke between preflight and append.
            if verify_original_grants_in_tx is not None:
                verify_original_grants_in_tx(db)
            row=self._get_in_tx(db,account_id=account_id)
            old_generation=0 if row is None else row["generation"]
            if old_generation!=expected_generation:
                raise NativeV10SuppressionDenied(
                    "stale original provider evidence generation"
                )
            existing=self._validated_row(row)["items"] if row is not None else []
            original={
                (x["address"],x["source_kind"],x["evidence_ref"]):x
                for x in existing
            }
            combined=dict(original)
            combined.update(proposed)
            if len(combined)>_MAX_ENTRIES:
                raise NativeV10SuppressionDenied(
                    "provider proofs exceed complete private registry capacity; no partial import"
                )
            old_addresses={x["address"] for x in existing}
            delta=len(combined)-len(original)
            if delta:
                generation=old_generation+1
                canonical=_canonical(list(combined.values()),format_version=2)
                plaintext=_bytes(canonical)
                ciphertext=self._drafts._cipher.encrypt(plaintext)
                digest=self._tag(
                    owner_id=self._caller.principal_id,
                    tenant_id=self._caller.tenant_id,
                    account_id=account_id,generation=generation,
                    plaintext=plaintext,
                )
                db.execute(
                    "INSERT INTO v10_core_local_optouts("
                    "owner_id,tenant_id,account_id,generation,"
                    "entries_ciphertext,entries_hmac,updated_unix"
                    ") VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(owner_id,tenant_id,account_id) DO UPDATE SET "
                    "generation=excluded.generation,"
                    "entries_ciphertext=excluded.entries_ciphertext,"
                    "entries_hmac=excluded.entries_hmac,"
                    "updated_unix=excluded.updated_unix",
                    (
                        self._caller.principal_id,self._caller.tenant_id,
                        account_id,generation,ciphertext,digest,int(time.time()),
                    ),
                )
            else:
                generation=old_generation
            # Trusted native HTTPS path: full encrypted original adapter
            # source AND derived independent recipient proofs are one
            # transaction, never a post-commit best-effort audit write.
            # Offline owner-attested provider file imports keep the old API.
            if persist_original_source_in_tx is not None:
                persist_original_source_in_tx(db)
        return {
            "ok":True,
            "provider_export_sha256":provider_export_sha256,
            "original_sender_account_id":account_id,
            "suppression_generation":generation,
            "added_evidence_count":delta,
            "added_block_count":len(
                {x["address"] for x in combined.values()}-old_addresses
            ),
            "all_previous_independent_proofs_retained":True,
            "provider_export_is_operator_claim_not_verified_live_sync":True,
            "external_provider_optouts_reconciled":False,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "recipient_authorization_complete":False,
            "append_only":True,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }

    def _evaluate_in_tx(self,db:sqlite3.Connection,*,payload:dict)->dict:
        self._check()
        if not isinstance(payload,dict):
            raise NativeV10SuppressionDenied("decrypted original draft required")
        account_id=payload.get("account_id")
        if not isinstance(account_id,str) or not account_id:
            raise NativeV10SuppressionDenied("original sender missing")
        recipients=[]
        for role in ("to","cc","bcc"):
            values=payload.get(role)
            if not isinstance(values,list) or len(values)>50:
                raise NativeV10SuppressionDenied("invalid original recipient roles")
            for address in values:
                if not isinstance(address,str) or not _ADDRESS.fullmatch(address):
                    raise NativeV10SuppressionDenied("invalid original recipient")
                recipients.append(address.casefold())
        if not recipients or len(recipients)>50:
            raise NativeV10SuppressionDenied("bounded original recipients required")
        row=self._get_in_tx(db,account_id=account_id)
        if row is None:
            generation=0
            digest=""
            local_blocks=set()
        else:
            evidence=self._validated_row(row)
            generation=row["generation"]
            digest=row["entries_hmac"]
            local_blocks={item["address"] for item in evidence["items"]}
        archive=self._historical_archive
        if archive is None:
            # Only possible for a standalone pre-integration registry,
            # NEVER for the native Core after it instantiates history.
            historical={
                "historical_archive_present":False,
                "historical_archive_mapped_to_sender":True,
                "historical_archive_source_count":0,
                "historical_archive_mapped_source_count":0,
                "historical_blocked_recipient_count":0,
                "historical_binding_revision":0,
                "_historical_blocked_addresses":set(),
                "_projection_hmac":"",
            }
        else:
            historical=archive._evaluate_for_sender_in_tx(
                db,account_id=account_id,recipients=recipients,
            )
        # The owner-pinned offline adapter MAY contribute additional
        # deny proofs, NEVER consent. Authenticate every signed batch
        # and complete proof relationship in this exact draft/review
        # snapshot before any local clearance can be reported.
        if self._signed_provider is not None:
            signed=self._signed_provider._evaluate_for_sender_in_tx(
                db,account_id=account_id,
            )
        else:
            signed={
                "signed_provider_feed_count":0,
                "signed_provider_feed_not_live_provider_auth":True,
                "_projection_hmac":"",
            }
        combined=local_blocks|historical["_historical_blocked_addresses"]
        blocked=sum(address in combined for address in recipients)
        # Exact old development v10 receipt bytes stay unchanged until
        # an original history source/binding appears. Subsequent
        # archival / new bindings are HMAC-revision fenced even if the
        # 2,000-proof local document and draft were not mutated.
        if historical["_projection_hmac"]:
            digest=self._drafts._review_hmac(
                b"original-v9-suppression-composite-review-v1",
                _bytes({
                    "account_id":account_id,
                    "local_generation":generation,
                    "local_hmac":digest,
                    "original_history_hmac":historical["_projection_hmac"],
                }),
            )
        if signed["_projection_hmac"]:
            digest=self._drafts._review_hmac(
                b"signed-provider-local-optout-review-composite-v1",
                _bytes({
                    "account_id":account_id,
                    "local_generation":generation,
                    "local_or_legacy_hmac":digest,
                    "signed_feed_hmac":signed["_projection_hmac"],
                }),
            )
        known_local=bool(
            row is not None
            or (
                historical["historical_archive_present"]
                and historical["historical_archive_mapped_to_sender"]
            )
        )
        clear=bool(
            known_local and blocked==0
            and historical["historical_archive_mapped_to_sender"]
        )
        return {
            "local_suppression_snapshot_configured":known_local,
            "suppression_generation":generation,
            "suppression_hmac":digest,
            "recipient_count":len(recipients),
            "locally_blocked_recipient_count":blocked,
            "local_suppression_clear":clear,
            "historical_archive_present":historical[
                "historical_archive_present"
            ],
            "historical_archive_mapped_to_sender":historical[
                "historical_archive_mapped_to_sender"
            ],
            "historical_archive_source_count":historical[
                "historical_archive_source_count"
            ],
            "historical_archive_mapped_source_count":historical[
                "historical_archive_mapped_source_count"
            ],
            "historical_blocked_recipient_count":historical[
                "historical_blocked_recipient_count"
            ],
            "historical_binding_revision":historical[
                "historical_binding_revision"
            ],
            "all_roles_checked_including_bcc":True,
            "owner_pinned_signed_provider_feed_count":
                signed["signed_provider_feed_count"],
            "owner_pinned_adapter_is_not_authenticated_live_provider_api":True,
            "external_provider_optouts_reconciled":False,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
        }

    def check_draft(self,*,draft_id:str)->dict:
        """Read-only actor/project-owned MCP counts, no opt-out evidence or SMTP."""
        self._check()
        if not isinstance(draft_id,str) or not _DRAFT.fullmatch(draft_id):
            raise NativeV10SuppressionDenied("original draft ID required")
        snapshot=self._drafts.get(draft_id=draft_id)
        payload=snapshot["message"]
        self._drafts._reader.assert_mail_account_for_draft(payload["account_id"])
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN")
            row=db.execute(
                "SELECT state,revision,payload_sha256 FROM v10_core_mail_drafts "
                "WHERE id=? AND owner_id=? AND tenant_id=?",
                (draft_id,self._caller.principal_id,self._caller.tenant_id),
            ).fetchone()
            if (
                row is None or row["state"]!="draft"
                or row["revision"]!=snapshot["revision"]
                or not hmac.compare_digest(
                    str(row["payload_sha256"]),
                    hashlib.sha256(_bytes(payload)).hexdigest(),
                )
            ):
                raise NativeV10SuppressionDenied("draft changed before local opt-out check")
            decision=self._evaluate_in_tx(db,payload=payload)
        return {
            "ok":True,"draft_id":draft_id,
            "draft_revision":snapshot["revision"],
            "account_id":payload["account_id"],
            **{k:v for k,v in decision.items() if k!="suppression_hmac"},
            "recipient_authorization_complete":False,
            "smtp_send_possible":False,
            "approved_to_send":False,
            "live_cutover_authorized":False,
        }


__all__=["NativeV10SuppressionRegistry","NativeV10SuppressionDenied"]

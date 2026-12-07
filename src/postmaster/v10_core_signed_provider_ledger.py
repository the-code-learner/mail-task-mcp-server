"""Owner-pinned signed external adapter feed: complete private chain + deny ledger.

An offline Ed25519 signature confirms one previously host-pinned exporter
key, NOT an independently authenticated external provider API nor source
completeness. Signed-source batch and its resulting *all-or-nothing*
recipient-deny proofs commit in the SAME private Core SQLite transaction.

No API credentials, network/IMAP/SMTP, plugin grants or MCP mutation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from typing import Any

from cryptography.fernet import InvalidToken
from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import NativeV10MailDrafts,_bytes
from .v10_core_suppression_registry import (
    NativeV10SuppressionRegistry,_canonical,_MAX_ENTRIES,
)
from .v10_core_host_signed_provider_import import (
    verify_signed_provider_document,NativeV10SignedProviderImportDenied,
)

_TAG_DOMAIN=b"original-owner-signed-provider-source-v1"
_RECEIPT_DOMAIN=b"original-owner-signed-provider-receipt-v1"
_REVIEW_DOMAIN=b"original-owner-signed-provider-review-v1"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SIGNED_PREFIX="provider-signed-v1-"


class NativeV10SignedProviderLedgerDenied(PermissionError):
    """Signed provider source/recipient evidence cannot be authenticated."""


class NativeV10SignedProviderLedger:
    def __init__(
        self,*,broker:PermissionBroker,drafts:NativeV10MailDrafts,
        registry:NativeV10SuppressionRegistry,caller:TrustedCaller,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(registry,NativeV10SuppressionRegistry)
            or not isinstance(caller,TrustedCaller)
            or drafts._caller!=caller or drafts._broker is not broker
            or registry._caller!=caller or registry._drafts is not drafts
            or registry._broker is not broker
        ):
            raise NativeV10SignedProviderLedgerDenied(
                "signed feed must share exact original Core broker, actor and project"
            )
        self._broker=broker
        self._drafts=drafts
        self._registry=registry
        self._caller=caller
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_signed_provider_batches (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    feed_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence>=1),
                    source_sha256 TEXT NOT NULL,
                    previous_source_sha256 TEXT NOT NULL,
                    cursor_before TEXT NOT NULL,
                    cursor_after TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL,
                    entries_ciphertext BLOB NOT NULL,
                    entries_hmac TEXT NOT NULL,
                    receipt_hmac TEXT NOT NULL,
                    created_unix INTEGER NOT NULL,
                    PRIMARY KEY (
                        owner_id,tenant_id,account_id,provider_id,feed_id,sequence
                    )
                );
            """)
            db.execute("BEGIN")
            # Treat restored, foreign-actor or previously signed data as
            # untrusted until EVERY record and corresponding active
            # deny proof is reauthenticated. No sender approval exists.
            self._verify_all_in_tx(db)

    def _entries_tag(
        self,*,row:dict,plaintext:bytes,
    )->str:
        return self._drafts._review_hmac(_TAG_DOMAIN,_bytes({
            "owner_id":row["owner_id"],"tenant_id":row["tenant_id"],
            "account_id":row["account_id"],"provider_id":row["provider_id"],
            "feed_id":row["feed_id"],"sequence":row["sequence"],
            "source_sha256":row["source_sha256"],
            "previous_source_sha256":row["previous_source_sha256"],
            "cursor_before":row["cursor_before"],
            "cursor_after":row["cursor_after"],
            "public_key_hex":row["public_key_hex"],
            "created_unix":row["created_unix"],
            "content_sha256":hashlib.sha256(plaintext).hexdigest(),
        }))

    def _receipt_tag(self,*,row:dict,previous_receipt:str)->str:
        return self._drafts._review_hmac(_RECEIPT_DOMAIN,_bytes({
            "owner_id":row["owner_id"],"tenant_id":row["tenant_id"],
            "account_id":row["account_id"],
            "provider_id":row["provider_id"],"feed_id":row["feed_id"],
            "sequence":row["sequence"],
            "source_sha256":row["source_sha256"],
            "previous_source_sha256":row["previous_source_sha256"],
            "cursor_before":row["cursor_before"],
            "cursor_after":row["cursor_after"],
            "public_key_hex":row["public_key_hex"],
            "entries_hmac":row["entries_hmac"],
            "previous_receipt_hmac":previous_receipt,
        }))

    def _all_rows(self,db:sqlite3.Connection)->list[sqlite3.Row]:
        return db.execute(
            "SELECT * FROM v10_core_signed_provider_batches "
            "ORDER BY owner_id,tenant_id,account_id,provider_id,feed_id,sequence"
        ).fetchall()

    def _verify_all_in_tx(
        self,db:sqlite3.Connection,*,account_id:str|None=None,
    )->dict:
        """All rows globally checked, then report caller's scoped feed tags.

        Missing/replayed/out-of-order rows and all local proofs with
        signed-source prefix lacking a matching batch fail CLOSED.
        """
        rows=self._all_rows(db)
        groups={}
        source_proofs={}
        seen_event_ids={}
        for row in rows:
            owner=row["owner_id"]
            tenant=row["tenant_id"]
            account=row["account_id"]
            provider=row["provider_id"]
            feed=row["feed_id"]
            sequence=row["sequence"]
            if (
                not all(isinstance(v,str) and v for v in (
                    owner,tenant,account,provider,feed,
                ))
                or type(sequence) is not int or not 1<=sequence<=2000
                or type(row["created_unix"]) is not int
                or row["created_unix"]<0
                or not isinstance(row["public_key_hex"],str)
                or not _SHA.fullmatch(row["public_key_hex"])
            ):
                raise NativeV10SignedProviderLedgerDenied(
                    "signed provider source scope/revision corrupted"
                )
            key=(owner,tenant,account,provider,feed)
            previous=groups.get(key)
            if sequence!=((previous["sequence"]+1) if previous else 1):
                raise NativeV10SignedProviderLedgerDenied(
                    "signed provider source batch missing or reordered"
                )
            if (
                row["previous_source_sha256"]!=(
                    previous["source_sha256"] if previous else ""
                )
                or row["cursor_before"]!=(
                    previous["cursor_after"] if previous else ""
                )
                or (previous and (
                    row["public_key_hex"]!=previous["public_key_hex"]
                ))
            ):
                raise NativeV10SignedProviderLedgerDenied(
                    "signed provider cursor or signer changed without authorization"
                )
            try:
                plaintext=self._drafts._cipher.decrypt(
                    bytes(row["entries_ciphertext"])
                )
                doc=json.loads(plaintext)
                if _bytes(doc)!=plaintext:
                    raise NativeV10SignedProviderLedgerDenied(
                        "noncanonical original encrypted signed provider batch"
                    )
                verified=verify_signed_provider_document(
                    doc,public_key_hex=row["public_key_hex"],
                    actor=owner,tenant=tenant,
                )
            except (
                InvalidToken,UnicodeDecodeError,ValueError,TypeError,
                KeyError,NativeV10SignedProviderImportDenied,
            ) as exc:
                raise NativeV10SignedProviderLedgerDenied(
                    "original signed adapter source ciphertext/signature invalid"
                ) from exc
            payload=verified["payload"]
            if (
                payload["account_id"]!=account
                or payload["provider_id"]!=provider
                or payload["feed_id"]!=feed
                or payload["sequence"]!=sequence
                or payload["previous_source_sha256"]!=row["previous_source_sha256"]
                or payload["cursor_before"]!=row["cursor_before"]
                or payload["cursor_after"]!=row["cursor_after"]
                or verified["source_sha256"]!=row["source_sha256"]
                or not isinstance(row["entries_hmac"],str)
                or not hmac.compare_digest(
                    self._entries_tag(row=row,plaintext=plaintext),
                    row["entries_hmac"],
                )
                or not isinstance(row["receipt_hmac"],str)
                or not hmac.compare_digest(
                    self._receipt_tag(
                        row=row,previous_receipt=(
                            previous["receipt_hmac"] if previous else ""
                        ),
                    ),
                    row["receipt_hmac"],
                )
            ):
                raise NativeV10SignedProviderLedgerDenied(
                    "signed provider feed HMAC, source or cursor mismatch"
                )
            ids=seen_event_ids.setdefault(key,set())
            for event in verified["payload"]["events"]:
                if event["event_id"] in ids:
                    raise NativeV10SignedProviderLedgerDenied(
                        "original signed adapter event ID replayed across cursor batches"
                    )
                ids.add(event["event_id"])
            proof_set=source_proofs.setdefault(
                (owner,tenant,account),set()
            )
            for entry in verified["evidence"]:
                proof=(entry["address"],entry["source_kind"],entry["evidence_ref"])
                if proof in proof_set:
                    raise NativeV10SignedProviderLedgerDenied(
                        "signed event proof replayed across multiple batches"
                    )
                proof_set.add(proof)
            groups[key]=row

        # Exact set equality for signed proof provenance: cannot delete
        # an authenticated batch but leave its proof, nor delete a
        # signed proof while keeping its original immutable source.
        local_rows=db.execute(
            "SELECT * FROM v10_core_local_optouts"
        ).fetchall()
        existing_signed={}
        for local in local_rows:
            document=self._registry._validated_row(local)
            source=(local["owner_id"],local["tenant_id"],local["account_id"])
            for item in document["items"]:
                if item["evidence_ref"].startswith(_SIGNED_PREFIX):
                    existing_signed.setdefault(source,set()).add((
                        item["address"],item["source_kind"],item["evidence_ref"],
                    ))
        if existing_signed!=source_proofs:
            raise NativeV10SignedProviderLedgerDenied(
                "signed source batches and independent recipient deny proofs diverged"
            )

        tags=[]
        for (owner,tenant,account,provider,feed),record in groups.items():
            if (
                owner==self._caller.principal_id
                and tenant==self._caller.tenant_id
                and (account_id is None or account_id==account)
            ):
                tags.append({
                    "account_id":account,
                    "provider_id":provider,"feed_id":feed,
                    "sequence":record["sequence"],
                    "source_sha256":record["source_sha256"],
                    "receipt_hmac":record["receipt_hmac"],
                })
        tags.sort(key=lambda t:(
            t["account_id"],t["provider_id"],t["feed_id"],
        ))
        return {"source_count":len(tags),"tags":tags}

    def _evaluate_for_sender_in_tx(
        self,db:sqlite3.Connection,*,account_id:str,
    )->dict:
        verified=self._verify_all_in_tx(db,account_id=account_id)
        return {
            "signed_provider_feed_count":verified["source_count"],
            "signed_provider_feed_not_live_provider_auth":True,
            "_projection_hmac":(
                self._drafts._review_hmac(_REVIEW_DOMAIN,_bytes(
                    {"account_id":account_id,"tags":verified["tags"]},
                )) if verified["tags"] else ""
            ),
        }

    def append_by_host(
        self,*,verified:dict,expected_feed_sequence:int,
        expected_suppression_generation:int,authorized_operator:str,
        operator_confirmed:bool,
        external_witness_doc:dict|None=None,
    )->dict:
        self._drafts._reader._require_local_instance_mail_operator()
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_feed_sequence) is not int
            or not 0<=expected_feed_sequence<=2000
            or type(expected_suppression_generation) is not int
            or not 0<=expected_suppression_generation<=20000
            or not isinstance(verified,dict)
            or set(verified)!={
                "payload","public_key_hex","signature_hex",
                "source_sha256","evidence",
            }
        ):
            raise NativeV10SignedProviderLedgerDenied(
                "owner-pinned signed source requires exact host operator and CAS"
            )
        # Never accept a fabricated parser result: authenticate the
        # Ed25519 source and all event proof commitments AGAIN inside
        # the trusted Core before any DB transaction.
        validated=verify_signed_provider_document(
            {"payload":verified["payload"],
             "signature_hex":verified["signature_hex"]},
            public_key_hex=verified["public_key_hex"],
            actor=self._caller.principal_id,tenant=self._caller.tenant_id,
        )
        if validated!=verified:
            raise NativeV10SignedProviderLedgerDenied(
                "signed source parser proof payload modified by caller"
            )
        payload=verified["payload"]
        account=payload["account_id"]
        self._drafts._reader.assert_mail_account_for_draft(account)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            present_signed=self._verify_all_in_tx(db)
            # A second feed_id for one original owner/account/provider
            # would silently fork/reset the source cursor. Refuse until
            # an explicit separately audited rekey/transition exists.
            forks=db.execute(
                "SELECT DISTINCT feed_id FROM v10_core_signed_provider_batches "
                "WHERE owner_id=? AND tenant_id=? AND account_id=? "
                "AND provider_id=?",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    account,payload["provider_id"],
                ),
            ).fetchall()
            if forks and (
                len(forks)!=1 or forks[0]["feed_id"]!=payload["feed_id"]
            ):
                raise NativeV10SignedProviderLedgerDenied(
                    "signed source feed identity fork requires audited transition"
                )
            last=db.execute(
                "SELECT * FROM v10_core_signed_provider_batches "
                "WHERE owner_id=? AND tenant_id=? AND account_id=? "
                "AND provider_id=? AND feed_id=? ORDER BY sequence DESC LIMIT 1",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    account,payload["provider_id"],payload["feed_id"],
                ),
            ).fetchone()
            prior_seq=last["sequence"] if last else 0
            local=self._registry._get_in_tx(db,account_id=account)
            local_generation=local["generation"] if local else 0
            if local_generation!=expected_suppression_generation:
                raise NativeV10SignedProviderLedgerDenied(
                    "stale local suppression proof generation"
                )
            if (
                last is not None
                and payload["sequence"]==prior_seq
                and expected_feed_sequence==prior_seq
                and hmac.compare_digest(
                    last["source_sha256"],verified["source_sha256"],
                )
                and hmac.compare_digest(
                    last["public_key_hex"],verified["public_key_hex"],
                )
            ):
                return {
                    "ok":True,"new_source_added":False,
                    "signed_feed_sequence":prior_seq,
                    "suppression_generation":local_generation,
                    "added_independent_proofs":0,
                    "source_sha256":verified["source_sha256"],
                    "all_prior_signed_batches_and_proofs_intact":True,
                    "external_provider_optouts_reconciled":False,
                    "approved_to_send":False,"smtp_send_possible":False,
                    "live_cutover_authorized":False,
                }
            # Source updates after the FIRST batch must be grounded
            # against the owner-retained OUTSIDE-CORE checkpoint of
            # the last complete signed feed set. This denies a stale
            # valid rollback image with sequence 1 when an external
            # sequence 2 head was previously pinned. A one-time old
            # development v10 signed state can be checkpointed by
            # the owner before the next append with no migration loss.
            if present_signed["source_count"]:
                if external_witness_doc is None:
                    raise NativeV10SignedProviderLedgerDenied(
                        "independent externally pinned signed source head required before next append"
                    )
                from .v10_core_signed_provider_witness import _verify_in_tx
                _verify_in_tx(
                    self,db,external_witness_doc,exact=True,
                )
            elif external_witness_doc is not None:
                raise NativeV10SignedProviderLedgerDenied(
                    "external head pin cannot match absent first signed source"
                )
            if (
                expected_feed_sequence!=prior_seq
                or payload["sequence"]!=prior_seq+1
                or payload["previous_source_sha256"]!=(
                    last["source_sha256"] if last else ""
                )
                or payload["cursor_before"]!=(
                    last["cursor_after"] if last else ""
                )
                or (last and last["public_key_hex"]!=verified["public_key_hex"])
            ):
                raise NativeV10SignedProviderLedgerDenied(
                    "signed source sequence, cursor, or pinned key drift"
                )
            existing=self._registry._validated_row(local)["items"] if local else []
            original={
                (x["address"],x["source_kind"],x["evidence_ref"]):x
                for x in existing
            }
            combined=dict(original)
            for entry in verified["evidence"]:
                key=(
                    entry["address"],entry["source_kind"],
                    entry["evidence_ref"],
                )
                if key in combined:
                    raise NativeV10SignedProviderLedgerDenied(
                        "new signed feed event cannot reuse old proof commitment"
                    )
                combined[key]=entry
            if len(combined)>_MAX_ENTRIES:
                raise NativeV10SignedProviderLedgerDenied(
                    "signed feed would truncate existing independent proof; atomic denial"
                )
            canonical=_canonical(list(combined.values()),format_version=2)
            encrypted_items=_bytes(canonical)
            new_gen=local_generation+1
            new_cipher=self._drafts._cipher.encrypt(encrypted_items)
            new_hmac=self._registry._tag(
                owner_id=self._caller.principal_id,
                tenant_id=self._caller.tenant_id,
                account_id=account,generation=new_gen,
                plaintext=encrypted_items,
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
                    account,new_gen,new_cipher,new_hmac,int(time.time()),
                ),
            )
            document={
                "payload":payload,"signature_hex":verified["signature_hex"],
            }
            plaintext=_bytes(document)
            record={
                "owner_id":self._caller.principal_id,
                "tenant_id":self._caller.tenant_id,
                "account_id":account,
                "provider_id":payload["provider_id"],
                "feed_id":payload["feed_id"],
                "sequence":payload["sequence"],
                "source_sha256":verified["source_sha256"],
                "previous_source_sha256":payload["previous_source_sha256"],
                "cursor_before":payload["cursor_before"],
                "cursor_after":payload["cursor_after"],
                "public_key_hex":verified["public_key_hex"],
                "created_unix":int(time.time()),
            }
            record["entries_hmac"]=self._entries_tag(
                row=record,plaintext=plaintext,
            )
            record["receipt_hmac"]=self._receipt_tag(
                row=record,
                previous_receipt=last["receipt_hmac"] if last else "",
            )
            db.execute(
                "INSERT INTO v10_core_signed_provider_batches("
                "owner_id,tenant_id,account_id,provider_id,feed_id,"
                "sequence,source_sha256,previous_source_sha256,"
                "cursor_before,cursor_after,public_key_hex,"
                "entries_ciphertext,entries_hmac,receipt_hmac,created_unix"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    record["owner_id"],record["tenant_id"],
                    record["account_id"],record["provider_id"],
                    record["feed_id"],record["sequence"],
                    record["source_sha256"],record["previous_source_sha256"],
                    record["cursor_before"],record["cursor_after"],
                    record["public_key_hex"],
                    self._drafts._cipher.encrypt(plaintext),
                    record["entries_hmac"],record["receipt_hmac"],
                    record["created_unix"],
                ),
            )
            # Verify BOTH the signed source and the *entire* exact local
            # registry proof set before commit; a failure rolls back both.
            self._verify_all_in_tx(db)
        return {
            "ok":True,"new_source_added":True,
            "signed_feed_sequence":payload["sequence"],
            "suppression_generation":new_gen,
            "added_independent_proofs":len(verified["evidence"]),
            "source_sha256":verified["source_sha256"],
            "all_prior_signed_batches_and_proofs_intact":True,
            "independent_head_checkpoint_required_before_next_append":True,
            "owner_approved_adapter_signer_pinned":True,
            "signed_export_does_not_verify_live_provider_api":True,
            "external_provider_optouts_reconciled":False,
            "authoritative_optout_ingestion_complete":False,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }


__all__=["NativeV10SignedProviderLedger","NativeV10SignedProviderLedgerDenied"]

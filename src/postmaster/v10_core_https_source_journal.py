"""Core-private durable record of EVERY approved HTTPS adapter page.

This is *unverified provider-origin evidence*, not a SaaS authentication,
consent record or authorization to send. A successful trusted HTTPS stage
and original Core recipient CAS persist together in ONE SQLite transaction.
The plaintext is Fernet-encrypted, metadata and source bytes have independent
Core-key HMAC and receipt-chain integrity. A self-consistent full rollback
still requires an independently retained external head witness.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import json
import re
import sqlite3
import time

from cryptography.fernet import InvalidToken

from .v10_core_mail_drafts import _bytes, _ADDRESS
from .v10_core_host_provider_optout_import import _ACCOUNT, _PROVIDER, _ID, _EVENT_TIME, _KINDS
from .v10_core_host_signed_provider_import import _CURSOR
from .v10_core_suppression_registry import NativeV10SuppressionRegistry

_SOURCE_DOMAIN=b"v10-core-https-adapter-original-source-v1"
_RECEIPT_DOMAIN=b"v10-core-https-adapter-source-chain-v1"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX_ROWS=2000


class NativeV10HttpsSourceJournalDenied(PermissionError):
    """The original HTTPS evidence cannot be verified or preserved."""


class NativeV10HttpsSourceJournal:
    """Original Core only; not a public plugin/MCP DB or permission API."""

    def __init__(self,*,registry:NativeV10SuppressionRegistry):
        if not isinstance(registry,NativeV10SuppressionRegistry):
            raise NativeV10HttpsSourceJournalDenied("original Core suppression registry required")
        self._registry=registry
        self._broker=registry._broker
        self._drafts=registry._drafts
        self._caller=registry._caller
        self._drafts._reader._require_local_instance_mail_operator()
        with self._broker._lock,self._broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_https_adapter_sources (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    feed_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence>=1),
                    source_sha256 TEXT NOT NULL,
                    previous_receipt_hmac TEXT NOT NULL,
                    entries_ciphertext BLOB NOT NULL,
                    entries_hmac TEXT NOT NULL,
                    receipt_hmac TEXT NOT NULL,
                    created_unix INTEGER NOT NULL,
                    PRIMARY KEY(owner_id,tenant_id,account_id,provider_id,feed_id,sequence),
                    UNIQUE(owner_id,tenant_id,account_id,provider_id,feed_id,source_sha256)
                );
            """)
            self._verify_all_in_tx(db)

    def _entries_tag(self,row:dict,plaintext:bytes)->str:
        return self._drafts._review_hmac(_SOURCE_DOMAIN,_bytes({
            "owner_id":row["owner_id"],"tenant_id":row["tenant_id"],
            "account_id":row["account_id"],"provider_id":row["provider_id"],
            "feed_id":row["feed_id"],"sequence":row["sequence"],
            "source_sha256":row["source_sha256"],
            "previous_receipt_hmac":row["previous_receipt_hmac"],
            "created_unix":row["created_unix"],
            "content_sha256":hashlib.sha256(plaintext).hexdigest(),
        }))

    def _receipt_tag(self,row:dict)->str:
        return self._drafts._review_hmac(_RECEIPT_DOMAIN,_bytes({
            "owner_id":row["owner_id"],"tenant_id":row["tenant_id"],
            "account_id":row["account_id"],"provider_id":row["provider_id"],
            "feed_id":row["feed_id"],"sequence":row["sequence"],
            "source_sha256":row["source_sha256"],
            "previous_receipt_hmac":row["previous_receipt_hmac"],
            "entries_hmac":row["entries_hmac"],
        }))

    def _validate_source(self,source:dict,*,owner:str,tenant:str,
                         account:str,provider:str,feed:str,sha:str)->set[tuple]:
        if (
            type(source) is not dict
            or set(source)!={"actor_id","project_id","account_id",
                "provider_id","feed_id","start_cursor","end_cursor",
                "destinations","pages"}
            or source["actor_id"]!=owner or source["project_id"]!=tenant
            or source["account_id"]!=account or source["provider_id"]!=provider
            or source["feed_id"]!=feed
            or type(source["start_cursor"]) is not str
            or (source["start_cursor"]!="" and not _CURSOR.fullmatch(source["start_cursor"]))
            or type(source["end_cursor"]) is not str
            or not _CURSOR.fullmatch(source["end_cursor"])
            or source["start_cursor"]==source["end_cursor"]
            or type(source["destinations"]) not in (tuple,list)
            or not 1<=len(source["destinations"])<=8
            or len(set(source["destinations"]))!=len(source["destinations"])
            or any(type(d) is not str or not re.fullmatch(r"[a-z][a-z0-9_]{2,63}",d)
                   for d in source["destinations"])
            or type(source["pages"]) is not list
            or len(source["pages"])!=len(source["destinations"])
            or hashlib.sha256(_bytes(source)).hexdigest()!=sha
        ):
            raise NativeV10HttpsSourceJournalDenied("HTTPS original adapter source identity invalid")
        cursor=source["start_cursor"]
        ids=set()
        proofs=set()
        for index,page in enumerate(source["pages"]):
            if (
                type(page) is not dict
                or set(page)!={"format","actor_id","project_id","account_id",
                    "provider_id","feed_id","page_index","cursor_before",
                    "cursor_after","has_more","complete","events"}
                or type(page["format"]) is not int or page["format"]!=1
                or page["actor_id"]!=owner or page["project_id"]!=tenant
                or page["account_id"]!=account or page["provider_id"]!=provider
                or page["feed_id"]!=feed
                or type(page["page_index"]) is not int or page["page_index"]!=index
                or page["cursor_before"]!=cursor
                or type(page["cursor_after"]) is not str
                or not _CURSOR.fullmatch(page["cursor_after"])
                or page["cursor_after"]==cursor
                or type(page["has_more"]) is not bool
                or page["has_more"]!=(index<len(source["pages"])-1)
                or type(page["complete"]) is not bool
                or page["complete"]!=(index==len(source["pages"])-1)
                or type(page["events"]) is not list
                or not 1<=len(page["events"])<=64
            ):
                raise NativeV10HttpsSourceJournalDenied("HTTPS source page order/cursor invalid")
            cursor=page["cursor_after"]
            for event in page["events"]:
                if (
                    type(event) is not dict
                    or set(event)!={"event_id","recipient","kind","event_at"}
                    or type(event["event_id"]) is not str
                    or not _ID.fullmatch(event["event_id"])
                    or event["event_id"] in ids
                    or type(event["recipient"]) is not str
                    or not _ADDRESS.fullmatch(event["recipient"])
                    or event["recipient"]!=event["recipient"].casefold()
                    or type(event["kind"]) is not str or event["kind"] not in _KINDS
                    or type(event["event_at"]) is not str
                    or not _EVENT_TIME.fullmatch(event["event_at"])
                ):
                    raise NativeV10HttpsSourceJournalDenied("invalid retained negative provider event")
                try:
                    instant=datetime.fromisoformat(event["event_at"].replace("Z","+00:00"))
                    if instant.utcoffset() is None or not 1970<=instant.year<=2100:
                        raise ValueError("invalid instant")
                except ValueError as exc:
                    raise NativeV10HttpsSourceJournalDenied("invalid event timestamp") from exc
                ids.add(event["event_id"])
                identity={
                    "actor_id":owner,"project_id":tenant,"account_id":account,
                    "provider_id":provider,"feed_id":feed,"source_sha256":sha,
                    "event":event,
                }
                proofs.add((event["recipient"],_KINDS[event["kind"]],
                    "provider-v1-"+hashlib.sha256(_bytes(identity)).hexdigest()))
        if cursor!=source["end_cursor"]:
            raise NativeV10HttpsSourceJournalDenied("incomplete retained provider cursor")
        return proofs

    def _verify_all_in_tx(self,db:sqlite3.Connection)->dict:
        # Scope the independently encrypted source audit to the original
        # Core actor/project. Another project in the same private SQLite
        # cannot inject records into, or deny availability of, this view.
        # Each project's rows are authenticated when its Core is opened.
        rows=db.execute(
            "SELECT * FROM v10_core_https_adapter_sources "
            "WHERE owner_id=? AND tenant_id=? "
            "ORDER BY account_id,provider_id,feed_id,sequence",
            (self._caller.principal_id,self._caller.tenant_id),
        ).fetchall()
        if len(rows)>_MAX_ROWS:
            raise NativeV10HttpsSourceJournalDenied("too many original source receipts")
        groups={}
        source_count=0
        for row in rows:
            try:
                owner=row["owner_id"]
                tenant=row["tenant_id"]
                account=row["account_id"]
                provider=row["provider_id"]
                feed=row["feed_id"]
                sha=row["source_sha256"]
                if (
                    owner!=self._caller.principal_id or tenant!=self._caller.tenant_id
                    or not _ACCOUNT.fullmatch(account)
                    or not _PROVIDER.fullmatch(provider)
                    or not _ID.fullmatch(feed)
                    or type(row["sequence"]) is not int or not 1<=row["sequence"]<=_MAX_ROWS
                    or not isinstance(sha,str) or not _SHA.fullmatch(sha)
                    or not isinstance(row["previous_receipt_hmac"],str)
                    or type(row["created_unix"]) is not int or row["created_unix"]<0
                ):
                    raise ValueError("invalid original receipt metadata")
                plaintext=self._drafts._cipher.decrypt(bytes(row["entries_ciphertext"]))
                source=json.loads(plaintext)
                if _bytes(source)!=plaintext:
                    raise ValueError("noncanonical source ciphertext")
                if not hmac.compare_digest(self._entries_tag(row,plaintext),row["entries_hmac"]):
                    raise ValueError("altered original source HMAC")
                if not hmac.compare_digest(self._receipt_tag(row),row["receipt_hmac"]):
                    raise ValueError("altered source chain HMAC")
                proofs=self._validate_source(source,owner=owner,tenant=tenant,
                    account=account,provider=provider,feed=feed,sha=sha)
                key=(owner,tenant,account,provider,feed)
                old=groups.get(key)
                if (
                    row["sequence"]!=(old["sequence"]+1 if old else 1)
                    or row["previous_receipt_hmac"]!=(old["receipt_hmac"] if old else "")
                    or (old and source["start_cursor"]!=old["end_cursor"])
                    or (old and sha==old["source_sha256"])
                ):
                    raise ValueError("source replay or cursor/receipt chain break")
                local=self._registry._get_in_tx(db,account_id=account)
                known=set()
                if local is not None:
                    known={(x["address"],x["source_kind"],x["evidence_ref"])
                           for x in self._registry._validated_row(local)["items"]}
                if not proofs<=known:
                    raise ValueError("original HTTPS source missing independently encrypted recipient blocks")
                groups[key]={"sequence":row["sequence"],"receipt_hmac":row["receipt_hmac"],
                    "end_cursor":source["end_cursor"],"source_sha256":sha}
                source_count+=1
            except (InvalidToken,TypeError,ValueError,KeyError,UnicodeDecodeError,
                    NativeV10HttpsSourceJournalDenied) as exc:
                raise NativeV10HttpsSourceJournalDenied(
                    "encrypted original HTTPS source or independent proof invalid"
                ) from exc
        return {"sources_verified":source_count,"feeds_verified":len(groups)}

    def verify_by_host(self)->dict:
        """Only non-PII counts/flags; no provider page or addresses returned."""
        self._drafts._reader._require_local_instance_mail_operator()
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN")
            result=self._verify_all_in_tx(db)
        return {**result,"ok":True,"local_source_chain_verified":True,
                "external_provider_optouts_reconciled":False,
                "authoritative_optout_ingestion_complete":False,
                "approved_to_send":False,"smtp_send_possible":False,
                "live_cutover_authorized":False}

    def append_in_tx(self,db:sqlite3.Connection,*,source:dict,
                     expected_source_sha256:str,
                     external_witness_doc:dict|None=None)->None:
        """CALL ONLY after recipient proof CAS, inside the SAME BEGIN IMMEDIATE."""
        existing=self._verify_all_in_tx(db)
        # A complete rollback of all private encrypted source rows and
        # their private HMAC key is internally self-consistent. Starting
        # with the second source, require a separately SHA-pinned OUTSIDE
        # Core head snapshot matching the exact current database.
        if existing["sources_verified"]:
            if external_witness_doc is None:
                raise NativeV10HttpsSourceJournalDenied(
                    "independently pinned complete original HTTPS source head required"
                )
            from .v10_core_https_source_witness import _verify_in_tx
            _verify_in_tx(self,db,external_witness_doc,exact=True)
        elif external_witness_doc is not None:
            raise NativeV10HttpsSourceJournalDenied(
                "external head cannot match an empty original HTTPS archive"
            )
        if existing["sources_verified"]>=_MAX_ROWS:
            raise NativeV10HttpsSourceJournalDenied("original source journal full")
        owner=self._caller.principal_id
        tenant=self._caller.tenant_id
        account=source["account_id"]
        provider=source["provider_id"]
        feed=source["feed_id"]
        sha=expected_source_sha256
        proofs=self._validate_source(source,owner=owner,tenant=tenant,
            account=account,provider=provider,feed=feed,sha=sha)
        if not proofs:
            raise NativeV10HttpsSourceJournalDenied("no original denial evidence to preserve")
        others=db.execute(
            "SELECT DISTINCT feed_id FROM v10_core_https_adapter_sources "
            "WHERE owner_id=? AND tenant_id=? AND account_id=? AND provider_id=?",
            (owner,tenant,account,provider),
        ).fetchall()
        if others and (len(others)!=1 or others[0]["feed_id"]!=feed):
            raise NativeV10HttpsSourceJournalDenied("provider feed fork denied")
        last=db.execute(
            "SELECT * FROM v10_core_https_adapter_sources "
            "WHERE owner_id=? AND tenant_id=? AND account_id=? AND provider_id=? AND feed_id=? "
            "ORDER BY sequence DESC LIMIT 1",
            (owner,tenant,account,provider,feed),
        ).fetchone()
        if last:
            old_plaintext=self._drafts._cipher.decrypt(bytes(last["entries_ciphertext"]))
            old_source=json.loads(old_plaintext)
            if source["start_cursor"]!=old_source["end_cursor"]:
                raise NativeV10HttpsSourceJournalDenied("original HTTP source cursor gap/replay")
        previous=last["receipt_hmac"] if last else ""
        sequence=last["sequence"]+1 if last else 1
        plaintext=_bytes(source)
        row={
            "owner_id":owner,"tenant_id":tenant,"account_id":account,
            "provider_id":provider,"feed_id":feed,"sequence":sequence,
            "source_sha256":sha,"previous_receipt_hmac":previous,
            "created_unix":int(time.time()),
        }
        row["entries_hmac"]=self._entries_tag(row,plaintext)
        row["receipt_hmac"]=self._receipt_tag(row)
        ciphertext=self._drafts._cipher.encrypt(plaintext)
        db.execute(
            "INSERT INTO v10_core_https_adapter_sources ("
            "owner_id,tenant_id,account_id,provider_id,feed_id,sequence,"
            "source_sha256,previous_receipt_hmac,entries_ciphertext,entries_hmac,"
            "receipt_hmac,created_unix) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (owner,tenant,account,provider,feed,sequence,sha,previous,
             ciphertext,row["entries_hmac"],row["receipt_hmac"],row["created_unix"]),
        )
        self._verify_all_in_tx(db)


__all__=["NativeV10HttpsSourceJournal","NativeV10HttpsSourceJournalDenied"]

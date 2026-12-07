"""Sealed, COMPLETE ORIGINAL v9 global suppression history archive in pages.

An archive is NOT a recipient-block preflight projection or a consent
decision. The earlier bounded legacy importer remains the only host
path that projects original suppress events into active native local
blocks. A very large archive must not grant SMTP send, nor pretend
that archived-only recipients were projected into all sender accounts.

Reads exactly the pinned v9 staged, immutable query-only analytics
database and preserves EVERY original suppression and event row,
including historical unsuppress events. Writes only a new separate
native Core nonroot encrypted archive, transactionally all-or-nothing.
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
from .v10_core_migrated_read import NativeV10MigratedReader
from .v10_core_suppression_registry import NativeV10SuppressionRegistry
from .v10_core_legacy_suppression_import import (
    NativeV10LegacySuppressionImport,
    NativeV10LegacySuppressionDenied,_SOURCE_COLS,_EVENT_COLS,
    _V9_REASONS,_V9_ACTIONS,_text,_email,
)

_PAGE=250
_MAX=50000
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_PAGE_DOMAIN=b"original-v9-suppression-page-v1"
_MANIFEST_DOMAIN=b"original-v9-suppression-manifest-v1"
_BINDING_DOMAIN=b"original-v9-suppression-account-binding-v1"
_KIND_SOURCE="recipient_suppressions"
_KIND_EVENT="suppression_events"
_COLUMNS_SOURCE=(
    "recipient","active","reason","source","soft_bounce_count",
    "related_delivery_id","created_at","updated_at",
)
_COLUMNS_EVENT=(
    "id","recipient","action","reason","source","related_delivery_id","created_at",
)


class NativeV10OriginalSuppressionPagesDenied(PermissionError):
    """Original global suppression history cannot be archived without loss."""


def _normalized_record(kind:str,values:dict)->dict:
    if kind==_KIND_SOURCE:
        if not isinstance(values,dict) or set(values)!=set(_COLUMNS_SOURCE):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original v9 suppression row incomplete"
            )
        row={
            "recipient":_email(values["recipient"]),
            "active":values["active"],
            "reason":_text(values["reason"],maximum=100),
            "source":_text(values["source"],maximum=128),
            "soft_bounce_count":values["soft_bounce_count"],
            "related_delivery_id":_text(
                values["related_delivery_id"],maximum=240,allow_empty=True,
            ),
            "created_at":_text(values["created_at"],maximum=100),
            "updated_at":_text(values["updated_at"],maximum=100),
        }
        if (
            type(row["active"]) is not int or row["active"] not in (0,1)
            or type(row["soft_bounce_count"]) is not int
            or row["soft_bounce_count"]<0
            or row["reason"] not in _V9_REASONS
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original v9 suppression row unsafe"
            )
        return row
    if kind==_KIND_EVENT:
        if not isinstance(values,dict) or set(values)!=set(_COLUMNS_EVENT):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original v9 suppression event incomplete"
            )
        row={
            "id":values["id"],
            "recipient":_email(values["recipient"]),
            "action":_text(values["action"],maximum=64),
            "reason":_text(values["reason"],maximum=100,allow_empty=True),
            "source":_text(values["source"],maximum=128,allow_empty=True),
            "related_delivery_id":_text(
                values["related_delivery_id"],maximum=240,allow_empty=True,
            ),
            "created_at":_text(values["created_at"],maximum=100),
        }
        if (
            type(row["id"]) is not int or row["id"]<1
            or row["action"] not in _V9_ACTIONS
            or (row["action"]=="suppress" and row["reason"] not in _V9_REASONS)
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original v9 suppression event unsafe"
            )
        return row
    raise NativeV10OriginalSuppressionPagesDenied(
        "unknown original-v9 source table"
    )


def _page_document(*,source_sha:str,index:int,items:list[dict])->dict:
    if (
        not isinstance(source_sha,str) or not _DIGEST.fullmatch(source_sha)
        or type(index) is not int or index<0
        or not isinstance(items,list)
        or not (1<=len(items)<=_PAGE or (index==0 and len(items)==0))
    ):
        raise NativeV10OriginalSuppressionPagesDenied(
            "invalid bounded historical source page"
        )
    cleaned=[]
    for item in items:
        if not isinstance(item,dict) or set(item)!={"kind","record"}:
            raise NativeV10OriginalSuppressionPagesDenied(
                "unexpected original history page item"
            )
        cleaned.append({
            "kind":item["kind"],
            "record":_normalized_record(item["kind"],item["record"]),
        })
    return {
        "format":1,
        "semantics":"original_v9_global_suppression_archive_only_not_preflight",
        "source_sha256":source_sha,
        "page_index":index,
        "items":cleaned,
    }


def _counts(items:list[dict])->dict:
    return {
        "total":len(items),
        "sources":sum(x["kind"]==_KIND_SOURCE for x in items),
        "events":sum(x["kind"]==_KIND_EVENT for x in items),
        "active":sum(
            x["kind"]==_KIND_SOURCE and x["record"]["active"]==1 for x in items
        ),
        "suppressed":sum(
            x["kind"]==_KIND_EVENT and x["record"]["action"]=="suppress"
            for x in items
        ),
        "unsuppressed":sum(
            x["kind"]==_KIND_EVENT and x["record"]["action"]=="unsuppress"
            for x in items
        ),
    }


class NativeV10OriginalSuppressionPageArchive:
    """Immutable original-global history pages; NO local suppression projection."""

    def __init__(
        self,*,broker:PermissionBroker,drafts:NativeV10MailDrafts,
        reader:NativeV10MigratedReader,caller:TrustedCaller,
        registry:NativeV10SuppressionRegistry,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(caller,TrustedCaller)
            or not isinstance(registry,NativeV10SuppressionRegistry)
            or registry._caller!=caller or registry._drafts is not drafts
            or registry._broker is not broker
            or drafts._caller!=caller or reader._caller!=caller
            or drafts._broker is not broker or drafts._reader is not reader
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original global history source requires exact Core process identity"
            )
        reader._require_local_instance_mail_operator()
        self._broker=broker
        self._drafts=drafts
        self._reader=reader
        self._caller=caller
        self._registry=registry
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_original_suppression_manifests (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL CHECK(generation>=1),
                    page_count INTEGER NOT NULL CHECK(page_count>=1),
                    total_rows INTEGER NOT NULL CHECK(total_rows>=0),
                    source_row_count INTEGER NOT NULL CHECK(source_row_count>=0),
                    event_row_count INTEGER NOT NULL CHECK(event_row_count>=0),
                    active_count INTEGER NOT NULL CHECK(active_count>=0),
                    suppress_event_count INTEGER NOT NULL CHECK(suppress_event_count>=0),
                    unsuppress_event_count INTEGER NOT NULL CHECK(unsuppress_event_count>=0),
                    manifest_hmac TEXT NOT NULL,
                    imported_unix INTEGER NOT NULL,
                    PRIMARY KEY(owner_id,tenant_id,source_sha256),
                    UNIQUE(owner_id,tenant_id,generation)
                );
                CREATE TABLE IF NOT EXISTS v10_core_original_suppression_pages (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    page_index INTEGER NOT NULL CHECK(page_index>=0),
                    entries_ciphertext BLOB NOT NULL,
                    entries_hmac TEXT NOT NULL,
                    row_count INTEGER NOT NULL CHECK(row_count>=0),
                    PRIMARY KEY(owner_id,tenant_id,source_sha256,page_index)
                );
                CREATE TABLE IF NOT EXISTS v10_core_original_suppression_bindings (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    archive_generation INTEGER NOT NULL CHECK(archive_generation>=1),
                    archive_manifest_hmac TEXT NOT NULL,
                    generation INTEGER NOT NULL CHECK(generation>=1),
                    binding_hmac TEXT NOT NULL,
                    added_unix INTEGER NOT NULL,
                    PRIMARY KEY(owner_id,tenant_id,account_id,source_sha256),
                    UNIQUE(owner_id,tenant_id,account_id,generation)
                );
            """)
            for manifest in db.execute(
                "SELECT * FROM v10_core_original_suppression_manifests"
            ):
                self._validated_manifest(db,manifest)
            # Orphaned pages are an integrity error, not benign rows.
            if db.execute(
                "SELECT 1 FROM v10_core_original_suppression_pages p "
                "LEFT JOIN v10_core_original_suppression_manifests m "
                "ON m.owner_id=p.owner_id AND m.tenant_id=p.tenant_id "
                "AND m.source_sha256=p.source_sha256 "
                "WHERE m.source_sha256 IS NULL LIMIT 1"
            ).fetchone():
                raise NativeV10OriginalSuppressionPagesDenied(
                    "orphaned historical suppression pages cannot be authenticated"
                )
            # Existing archive-only v10 states have an empty table: no
            # rewriting old ciphertext, old manifest or old reviews.
            last_revision={}
            for binding in db.execute(
                "SELECT * FROM v10_core_original_suppression_bindings "
                "ORDER BY owner_id,tenant_id,account_id,generation"
            ):
                self._validated_binding(db,binding)
                scope=(
                    binding["owner_id"],binding["tenant_id"],
                    binding["account_id"],
                )
                expected=last_revision.get(scope,0)+1
                if binding["generation"]!=expected:
                    raise NativeV10OriginalSuppressionPagesDenied(
                        "lost historic sender binding generation"
                    )
                last_revision[scope]=expected

    def _page_tag(self,*,owner:str,tenant:str,source_sha:str,
                  generation:int,index:int,plaintext:bytes)->str:
        return self._drafts._review_hmac(_PAGE_DOMAIN,_bytes({
            "owner_id":owner,"tenant_id":tenant,
            "source_sha256":source_sha,"generation":generation,
            "page_index":index,
            "content_sha256":hashlib.sha256(plaintext).hexdigest(),
        }))

    def _manifest_tag(self,*,owner:str,tenant:str,source_sha:str,
                      generation:int,counts:dict,page_tags:list[str])->str:
        return self._drafts._review_hmac(_MANIFEST_DOMAIN,_bytes({
            "owner_id":owner,"tenant_id":tenant,
            "source_sha256":source_sha,"generation":generation,
            "counts":counts,"page_tags":page_tags,
        }))

    def _validated_manifest(
        self,db:sqlite3.Connection,manifest:sqlite3.Row,*,
        include_blocks:bool=False,
    )->dict:
        owner=manifest["owner_id"]
        tenant=manifest["tenant_id"]
        source_sha=manifest["source_sha256"]
        generation=manifest["generation"]
        page_count=manifest["page_count"]
        if (
            not isinstance(owner,str) or not owner
            or not isinstance(tenant,str) or not tenant
            or not isinstance(source_sha,str) or not _DIGEST.fullmatch(source_sha)
            or type(generation) is not int or generation<1
            or type(page_count) is not int or not 1<=page_count<=(_MAX//_PAGE+1)
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original history manifest identity corrupted"
            )
        pages=db.execute(
            "SELECT * FROM v10_core_original_suppression_pages "
            "WHERE owner_id=? AND tenant_id=? AND source_sha256=? "
            "ORDER BY page_index",
            (owner,tenant,source_sha),
        ).fetchall()
        if len(pages)!=page_count:
            raise NativeV10OriginalSuppressionPagesDenied(
                "original history missing an encrypted page"
            )
        page_tags=[]
        seen=0
        last_source=None
        last_event_id=0
        phase="sources"
        totals={k:0 for k in ("total","sources","events","active","suppressed","unsuppressed")}
        blocked_addresses=set()
        for index,row in enumerate(pages):
            if row["page_index"]!=index or row["generation"]!=generation:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "original history shuffled or replayed page revision"
                )
            try:
                plaintext=self._drafts._cipher.decrypt(bytes(row["entries_ciphertext"]))
                expected=self._page_tag(
                    owner=owner,tenant=tenant,source_sha=source_sha,
                    generation=generation,index=index,plaintext=plaintext,
                )
                if not isinstance(row["entries_hmac"],str) or not hmac.compare_digest(
                    expected,row["entries_hmac"],
                ):
                    raise NativeV10OriginalSuppressionPagesDenied(
                        "original history page HMAC mismatch"
                    )
                doc=json.loads(plaintext)
                if not isinstance(doc,dict) or set(doc)!={
                    "format","semantics","source_sha256","page_index","items",
                }:
                    raise NativeV10OriginalSuppressionPagesDenied(
                        "original history page format invalid"
                    )
                canonical=_page_document(
                    source_sha=source_sha,index=index,items=doc["items"],
                )
                if doc!=canonical or _bytes(canonical)!=plaintext:
                    raise NativeV10OriginalSuppressionPagesDenied(
                        "altered original global history document"
                    )
            except (InvalidToken,KeyError,UnicodeDecodeError,
                    ValueError,TypeError) as exc:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "sealed old-v9 history page unavailable"
                ) from exc
            if row["row_count"]!=len(doc["items"]):
                raise NativeV10OriginalSuppressionPagesDenied(
                    "historical source page count corrupted"
                )
            for item in doc["items"]:
                if item["kind"]==_KIND_SOURCE:
                    email=item["record"]["recipient"]
                    if phase!="sources" or (
                        last_source is not None and email<=last_source
                    ):
                        raise NativeV10OriginalSuppressionPagesDenied(
                            "original suppression source ordering corrupted"
                        )
                    last_source=email
                    if include_blocks and item["record"]["active"]==1:
                        blocked_addresses.add(email)
                else:
                    phase="events"
                    event_id=item["record"]["id"]
                    if event_id<=last_event_id:
                        raise NativeV10OriginalSuppressionPagesDenied(
                            "original suppression event ordering corrupted"
                        )
                    last_event_id=event_id
                    # A v9 unsuppress event is archived, not a NEW
                    # native v10 resubscription/consent. Every historic
                    # suppress event remains protective.
                    if include_blocks and item["record"]["action"]=="suppress":
                        blocked_addresses.add(item["record"]["recipient"])
            page_totals=_counts(doc["items"])
            for key in totals:
                totals[key]+=page_totals[key]
            page_tags.append(row["entries_hmac"])
            seen+=len(doc["items"])
        if seen>_MAX:
            raise NativeV10OriginalSuppressionPagesDenied(
                "historical pages exceed admitted global source size"
            )
        expected_counts={
            "total":manifest["total_rows"],
            "sources":manifest["source_row_count"],
            "events":manifest["event_row_count"],
            "active":manifest["active_count"],
            "suppressed":manifest["suppress_event_count"],
            "unsuppressed":manifest["unsuppress_event_count"],
        }
        if totals!=expected_counts:
            raise NativeV10OriginalSuppressionPagesDenied(
                "original global history summary not consistent with sealed pages"
            )
        digest=self._manifest_tag(
            owner=owner,tenant=tenant,source_sha=source_sha,
            generation=generation,counts=totals,page_tags=page_tags,
        )
        if (
            not isinstance(manifest["manifest_hmac"],str)
            or not hmac.compare_digest(digest,manifest["manifest_hmac"])
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "global historical evidence manifest HMAC mismatch"
            )
        result={"counts":totals,"page_count":page_count}
        if include_blocks:
            # PRIVATE in-process only; never surfaced in CLI or MCP.
            result["_blocked_addresses"]=blocked_addresses
        return result

    def _binding_tag(
        self,*,owner:str,tenant:str,account_id:str,
        source_sha:str,archive_generation:int,
        archive_hmac:str,generation:int,
    )->str:
        return self._drafts._review_hmac(_BINDING_DOMAIN,_bytes({
            "owner_id":owner,"tenant_id":tenant,
            "account_id":account_id,
            "source_sha256":source_sha,
            "archive_generation":archive_generation,
            "archive_manifest_hmac":archive_hmac,
            "generation":generation,
        }))

    def _validated_binding(
        self,db:sqlite3.Connection,binding:sqlite3.Row,
    )->sqlite3.Row:
        """Authenticate exact original actor/project/sender and source pin.

        This does NOT confer consent/approval. Every binding is an
        append-only account-scoped *deny guard* from ORIGINAL history.
        """
        owner=binding["owner_id"]
        tenant=binding["tenant_id"]
        account=binding["account_id"]
        sha=binding["source_sha256"]
        generation=binding["generation"]
        archive_generation=binding["archive_generation"]
        if (
            not all(isinstance(v,str) and v for v in (owner,tenant,account))
            or not isinstance(sha,str) or not _DIGEST.fullmatch(sha)
            or type(generation) is not int or generation<1
            or type(archive_generation) is not int or archive_generation<1
            or not isinstance(binding["archive_manifest_hmac"],str)
            or not isinstance(binding["binding_hmac"],str)
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original-v9 sender binding identity invalid"
            )
        source=db.execute(
            "SELECT * FROM v10_core_original_suppression_manifests "
            "WHERE owner_id=? AND tenant_id=? AND source_sha256=?",
            (owner,tenant,sha),
        ).fetchone()
        if (
            source is None
            or source["generation"]!=archive_generation
            or not hmac.compare_digest(
                source["manifest_hmac"],binding["archive_manifest_hmac"],
            )
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "mapped source missing, replaced or wrong original revision"
            )
        expected=self._binding_tag(
            owner=owner,tenant=tenant,account_id=account,
            source_sha=sha,archive_generation=archive_generation,
            archive_hmac=source["manifest_hmac"],generation=generation,
        )
        if not hmac.compare_digest(expected,binding["binding_hmac"]):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original actor/project/sender binding HMAC invalid"
            )
        return source

    def bind_for_sender_by_host(
        self,*,account_id:str,source_sha256:str,
        expected_generation:int,authorized_operator:str,
        operator_confirmed:bool,
    )->dict:
        """Explicit ALL-pages conservative original-global -> sender guard.

        No SMTP, no MCP mutator, no implicit account or project mapping.
        Full source content is cryptographically rechecked inside the SAME
        BEGIN IMMEDIATE that appends the exact owner-scoped binding.
        """
        self._reader._require_local_instance_mail_operator()
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_generation) is not int or expected_generation<0
            or not isinstance(source_sha256,str)
            or not _DIGEST.fullmatch(source_sha256)
            or not isinstance(account_id,str) or not account_id
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "original host sender, source SHA and exact CAS required"
            )
        self._reader.assert_mail_account_for_draft(account_id)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            source=db.execute(
                "SELECT * FROM v10_core_original_suppression_manifests "
                "WHERE owner_id=? AND tenant_id=? AND source_sha256=?",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    source_sha256,
                ),
            ).fetchone()
            if source is None:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "exact authenticated archived original-v9 source not found"
                )
            complete=self._validated_manifest(
                db,source,include_blocks=True,
            )
            version=db.execute(
                "SELECT COALESCE(MAX(generation),0) "
                "FROM v10_core_original_suppression_bindings "
                "WHERE owner_id=? AND tenant_id=? AND account_id=?",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    account_id,
                ),
            ).fetchone()[0]
            if version!=expected_generation:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "stale original-v9 sender source binding generation"
                )
            prior=db.execute(
                "SELECT * FROM v10_core_original_suppression_bindings "
                "WHERE owner_id=? AND tenant_id=? AND account_id=? "
                "AND source_sha256=?",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    account_id,source_sha256,
                ),
            ).fetchone()
            if prior is not None:
                self._validated_binding(db,prior)
                added=False
            else:
                version+=1
                tag=self._binding_tag(
                    owner=self._caller.principal_id,
                    tenant=self._caller.tenant_id,
                    account_id=account_id,
                    source_sha=source_sha256,
                    archive_generation=source["generation"],
                    archive_hmac=source["manifest_hmac"],
                    generation=version,
                )
                db.execute(
                    "INSERT INTO v10_core_original_suppression_bindings("
                    "owner_id,tenant_id,account_id,source_sha256,"
                    "archive_generation,archive_manifest_hmac,generation,"
                    "binding_hmac,added_unix) VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        self._caller.principal_id,self._caller.tenant_id,
                        account_id,source_sha256,source["generation"],
                        source["manifest_hmac"],version,tag,int(time.time()),
                    ),
                )
                added=True
            # No local evidence registry rewrite or 2000 cap bypass.
            # The source's exact events remain sealed in original pages.
        return {
            "ok":True,"account_id":account_id,
            "original_v9_source_sha256":source_sha256,
            "history_binding_generation":version,
            "new_sender_mapping_added":added,
            "verified_original_page_count":complete["page_count"],
            "verified_original_rows":complete["counts"]["total"],
            "conservative_historical_blocked_count":len(
                complete["_blocked_addresses"]
            ),
            "all_historical_unsuppress_events_remain_non_authorizing":True,
            "original_global_source_requires_mapping_for_all_senders":True,
            "additional_provider_optout_sources_unknown":True,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }

    def _evaluate_for_sender_in_tx(
        self,db:sqlite3.Connection,*,account_id:str,
        recipients:list[str],
    )->dict:
        """Read-only COMPLETE sealed global archive deny overlay.

        Called by the original Core suppression registry while the
        immutable draft and no-send review use ONE SQLite snapshot.
        Unmapped archived sources always force incomplete/deny.
        """
        self._reader._require_local_instance_mail_operator()
        originals=db.execute(
            "SELECT * FROM v10_core_original_suppression_manifests "
            "WHERE owner_id=? AND tenant_id=? ORDER BY generation",
            (self._caller.principal_id,self._caller.tenant_id),
        ).fetchall()
        bindings=db.execute(
            "SELECT * FROM v10_core_original_suppression_bindings "
            "WHERE owner_id=? AND tenant_id=? AND account_id=? "
            "ORDER BY generation",
            (
                self._caller.principal_id,self._caller.tenant_id,
                account_id,
            ),
        ).fetchall()
        known={}
        all_blocks=set()
        archive_tags=[]
        for source in originals:
            verified=self._validated_manifest(
                db,source,include_blocks=True,
            )
            sha=source["source_sha256"]
            known[sha]=source
            all_blocks.update(verified["_blocked_addresses"])
            archive_tags.append({
                "source":sha,"generation":source["generation"],
                "manifest_hmac":source["manifest_hmac"],
            })
        binding_tags=[]
        covered=set()
        for index,binding in enumerate(bindings,1):
            self._validated_binding(db,binding)
            if binding["generation"]!=index:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "missing append-only original history binding"
                )
            sha=binding["source_sha256"]
            if sha not in known:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "original-v9 binding source no longer available"
                )
            covered.add(sha)
            binding_tags.append({
                "source":sha,"generation":binding["generation"],
                "binding_hmac":binding["binding_hmac"],
            })
        complete=bool(set(known)==covered)
        # A completely absent archive does NOT claim historical coverage;
        # it is a neutral old-v10 state. No SMTP path exists either way.
        projection_hmac=(
            self._drafts._review_hmac(
                b"original-v9-suppression-binding-revision-v1",
                _bytes({
                    "archives":archive_tags,
                    "bindings":binding_tags,
                    "account_id":account_id,
                    "complete":complete,
                }),
            ) if originals or bindings else ""
        )
        return {
            "historical_archive_present":bool(originals),
            "historical_archive_mapped_to_sender":complete,
            "historical_archive_source_count":len(originals),
            "historical_archive_mapped_source_count":len(covered),
            "historical_blocked_recipient_count":sum(
                address in all_blocks for address in recipients
            ),
            "historical_binding_revision":max(
                (x["generation"] for x in bindings),default=0,
            ),
            "_historical_blocked_addresses":all_blocks,
            "_projection_hmac":projection_hmac,
        }

    def _inventory(self)->dict:
        self._reader._require_local_instance_mail_operator()
        inspector=NativeV10LegacySuppressionImport(
            reader=self._reader,
            registry=self._registry,
            caller=self._caller,
        )
        source_sha=inspector._sha256_source()
        with self._reader._database("analytics") as db:
            if db is None:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "original global v9 analytics source absent"
                )
            inspector._columns(db,_KIND_SOURCE,_SOURCE_COLS)
            inspector._columns(db,_KIND_EVENT,_EVENT_COLS)
            rows=[]
            for kind,columns,sort in (
                (_KIND_SOURCE,_COLUMNS_SOURCE,"recipient"),
                (_KIND_EVENT,_COLUMNS_EVENT,"id"),
            ):
                # Bounded by MAX+1 across BOTH original global tables,
                # never LIMIT 2000 silently and never discard old unsuppress.
                count=db.execute("SELECT COUNT(*) FROM "+kind).fetchone()[0]
                if (
                    type(count) is not int or count<0
                    or count+len(rows)>_MAX
                ):
                    raise NativeV10OriginalSuppressionPagesDenied(
                        "original global history exceeds verified paging bound"
                    )
                for row in db.execute(
                    "SELECT "+",".join(columns)+" FROM "+kind+" ORDER BY "+sort
                ):
                    rows.append({
                        "kind":kind,
                        "record":_normalized_record(kind,dict(row)),
                    })
        if inspector._sha256_source()!=source_sha:
            raise NativeV10OriginalSuppressionPagesDenied(
                "pinned original source changed during history archive"
            )
        return {"source_sha":source_sha,"items":rows}

    def audit(self)->dict:
        source=self._inventory()
        counts=_counts(source["items"])
        return self._redacted(
            source_sha=source["source_sha"],
            counts=counts,page_count=max(1,(counts["total"]+_PAGE-1)//_PAGE),
        )

    @staticmethod
    def _redacted(*,source_sha:str,counts:dict,page_count:int)->dict:
        return {
            "ok":True,"original_v9_source_sha256":source_sha,
            "original_global_rows_scanned":counts["total"],
            "original_global_suppression_rows":counts["sources"],
            "original_global_event_rows":counts["events"],
            "original_global_active_count":counts["active"],
            "original_global_suppress_event_count":counts["suppressed"],
            "original_global_unsuppress_event_count":counts["unsuppressed"],
            "encrypted_original_history_page_count":page_count,
            "original_global_history_archive_only":True,
            "archive_does_not_activate_recipient_suppression":True,
            "legacy_instance_global_scope_not_account_authorization":True,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }

    def archive_by_host(
        self,*,expected_generation:int,authorized_operator:str,
        operator_confirmed:bool,
    )->dict:
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_generation) is not int
            or expected_generation<0
        ):
            raise NativeV10OriginalSuppressionPagesDenied(
                "exact original host consent to archival and CAS required"
            )
        source=self._inventory()
        source_sha=source["source_sha"]
        items=source["items"]
        counts=_counts(items)
        pages=[
            items[i:i+_PAGE]
            for i in range(0,len(items),_PAGE)
        ] or [[]]
        # An actually empty source still has one authenticatable
        # zero-entry header page, not a fictional opt-out completion.
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            revision=int(db.execute(
                "SELECT COALESCE(MAX(generation),0) "
                "FROM v10_core_original_suppression_manifests "
                "WHERE owner_id=? AND tenant_id=?",
                (self._caller.principal_id,self._caller.tenant_id),
            ).fetchone()[0])
            if revision!=expected_generation:
                raise NativeV10OriginalSuppressionPagesDenied(
                    "stale global suppression archive revision"
                )
            found=db.execute(
                "SELECT * FROM v10_core_original_suppression_manifests "
                "WHERE owner_id=? AND tenant_id=? AND source_sha256=?",
                (self._caller.principal_id,self._caller.tenant_id,source_sha),
            ).fetchone()
            if found is not None:
                self._validated_manifest(db,found)
                return {
                    **self._redacted(
                        source_sha=source_sha,counts=counts,
                        page_count=len(pages),
                    ),
                    "history_archived":True,
                    "added_private_history":False,
                    "archive_generation":revision,
                }
            generation=revision+1
            tags=[]
            for index,page in enumerate(pages):
                # Empty original v9 tables still produce exactly one
                # authenticatable zero-entry snapshot; no fabricated
                # unsubscribe/consent completion.
                document=_page_document(
                    source_sha=source_sha,index=index,items=page,
                )
                plaintext=_bytes(document)
                tag=self._page_tag(
                    owner=self._caller.principal_id,
                    tenant=self._caller.tenant_id,source_sha=source_sha,
                    generation=generation,index=index,plaintext=plaintext,
                )
                db.execute(
                    "INSERT INTO v10_core_original_suppression_pages("
                    "owner_id,tenant_id,source_sha256,generation,"
                    "page_index,entries_ciphertext,entries_hmac,row_count"
                    ") VALUES(?,?,?,?,?,?,?,?)",
                    (
                        self._caller.principal_id,self._caller.tenant_id,
                        source_sha,generation,index,
                        self._drafts._cipher.encrypt(plaintext),
                        tag,len(page),
                    ),
                )
                tags.append(tag)
            manifest_tag=self._manifest_tag(
                owner=self._caller.principal_id,
                tenant=self._caller.tenant_id,source_sha=source_sha,
                generation=generation,counts=counts,page_tags=tags,
            )
            db.execute(
                "INSERT INTO v10_core_original_suppression_manifests("
                "owner_id,tenant_id,source_sha256,generation,"
                "page_count,total_rows,source_row_count,event_row_count,"
                "active_count,suppress_event_count,unsuppress_event_count,"
                "manifest_hmac,imported_unix"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    source_sha,generation,len(pages),counts["total"],
                    counts["sources"],counts["events"],counts["active"],
                    counts["suppressed"],counts["unsuppressed"],
                    manifest_tag,int(time.time()),
                ),
            )
        return {
            **self._redacted(
                source_sha=source_sha,counts=counts,page_count=len(pages),
            ),
            "history_archived":True,"added_private_history":True,
            "archive_generation":generation,
        }


__all__=[
    "NativeV10OriginalSuppressionPageArchive",
    "NativeV10OriginalSuppressionPagesDenied",
]

"""Host-only audited import of *original* v9 global suppression history.

The old ReliabilityStore used /data/email_analytics.db and wrote two
instance-GLOBAL tables: recipient_suppressions and suppression_events.
Do not import v9 MailBridge/ReliabilityStore constructors: those mutate
SQLite schemas, keys and WAL. The verified native reader opens the
unchanged staged historical DB with immutable=1 and query_only=ON.

Only an explicit original local operator may map the global history to
ONE known sender account in ONE caller/project. No event implies
resubscribe/consent, and this is NOT complete opt-out reconciliation.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
from typing import Any

from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import _ADDRESS,_bytes
from .v10_core_migrated_read import NativeV10MigratedReader
from .v10_core_suppression_registry import (
    NativeV10SuppressionRegistry,NativeV10SuppressionDenied,
)

_MAX_ROWS=2000
_V9_REASONS=frozenset({
    "unsubscribe","hard_bounce","repeated_soft_bounce","manual",
})
_V9_ACTIONS=frozenset({"suppress","unsuppress"})
_SOURCE_COLS=frozenset({
    "recipient","active","reason","source","soft_bounce_count",
    "related_delivery_id","created_at","updated_at",
})
_EVENT_COLS=frozenset({
    "id","recipient","action","reason","source",
    "related_delivery_id","created_at",
})


class NativeV10LegacySuppressionDenied(PermissionError):
    """Staged original v9 global opt-out source is not fully verifiable."""


def _text(value:Any,*,maximum:int,allow_empty:bool=False)->str:
    if (
        not isinstance(value,str)
        or len(value)>maximum
        or (not allow_empty and not value)
        or any(ord(c)<32 or ord(c)==127 for c in value)
    ):
        raise NativeV10LegacySuppressionDenied(
            "original v9 suppression field not safely recoverable"
        )
    return value


def _email(value:Any)->str:
    if not isinstance(value,str) or not _ADDRESS.fullmatch(value):
        raise NativeV10LegacySuppressionDenied(
            "original legacy recipient address unsupported"
        )
    return value.casefold()


def _reference(kind:str,origin_sha:str,record:dict)->str:
    # Each independently identified old event or current-state row
    # retains an immutable, collision-resistant evidence commitment
    # that includes its source DB identity and complete original fields.
    proof=hashlib.sha256(_bytes({
        "kind":kind,"original_analytics_sha256":origin_sha,
        "record":record,
    })).hexdigest()
    return "v9-"+proof


class NativeV10LegacySuppressionImport:
    """Trusted host audit/import; no MCP, plugin, IMAP or SMTP API."""

    def __init__(
        self,*,reader:NativeV10MigratedReader,
        registry:NativeV10SuppressionRegistry,
        caller:TrustedCaller,
    )->None:
        if (
            not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(registry,NativeV10SuppressionRegistry)
            or not isinstance(caller,TrustedCaller)
            or reader._caller!=caller
            or registry._caller!=caller
            or registry._drafts._reader is not reader
        ):
            raise NativeV10LegacySuppressionDenied(
                "original Core operator and project required"
            )
        reader._require_local_instance_mail_operator()
        self._reader=reader
        self._registry=registry
        self._caller=caller

    def _sha256_source(self)->str:
        self._reader._require_local_instance_mail_operator()
        self._reader._check()
        path=self._reader._paths["analytics"]
        try:
            fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
            try:
                entry=os.fstat(fd)
                if (
                    not stat.S_ISREG(entry.st_mode)
                    or entry.st_nlink!=1
                    or entry.st_uid!=self._reader._evidence.runtime_uid
                ):
                    raise NativeV10LegacySuppressionDenied(
                        "original v9 analytics inode is not pinned private state"
                    )
                digest=hashlib.sha256()
                while True:
                    data=os.read(fd,131072)
                    if not data:
                        break
                    digest.update(data)
                return digest.hexdigest()
            finally:
                os.close(fd)
        except OSError as exc:
            raise NativeV10LegacySuppressionDenied(
                "original migrated v9 suppression database not available"
            ) from exc

    @staticmethod
    def _columns(db:sqlite3.Connection,table:str,required:frozenset[str])->None:
        existing={
            str(row["name"]) for row in db.execute(
                "PRAGMA table_info("+table+")"
            )
        }
        if not required.issubset(existing):
            raise NativeV10LegacySuppressionDenied(
                "original-v9 suppression history missing or structurally incomplete"
            )

    def inventory(self,*,account_id:str)->dict:
        """Strict full history inventory; private result contains evidence rows.

        Caller must NOT directly return this result to MCP, logs or stdout:
        only audit() or import_by_host() returns redacted summaries.
        """
        self._reader._require_local_instance_mail_operator()
        self._registry._check()
        self._registry._drafts._reader.assert_mail_account_for_draft(account_id)
        source_sha=self._sha256_source()
        with self._reader._database("analytics") as db:
            if db is None:
                raise NativeV10LegacySuppressionDenied(
                    "missing original-v9 source; completeness unknown"
                )
            self._columns(db,"recipient_suppressions",_SOURCE_COLS)
            self._columns(db,"suppression_events",_EVENT_COLS)
            source_rows=db.execute(
                "SELECT recipient,active,reason,source,soft_bounce_count,"
                "related_delivery_id,created_at,updated_at "
                "FROM recipient_suppressions ORDER BY recipient LIMIT ?",
                (_MAX_ROWS+1,),
            ).fetchall()
            event_rows=db.execute(
                "SELECT id,recipient,action,reason,source,"
                "related_delivery_id,created_at "
                "FROM suppression_events ORDER BY id LIMIT ?",
                (_MAX_ROWS+1,),
            ).fetchall()
            if len(source_rows)>_MAX_ROWS or len(event_rows)>_MAX_ROWS:
                raise NativeV10LegacySuppressionDenied(
                    "historical v9 evidence exceeds atomic import capacity"
                )
            evidence=[]
            active=0
            inactive=0
            suppressions=0
            unsuppressions=0
            for row in source_rows:
                person=_email(row["recipient"])
                record={
                    "recipient":person,
                    "active":row["active"],
                    "reason":_text(row["reason"],maximum=100),
                    "source":_text(row["source"],maximum=128),
                    "soft_bounce_count":row["soft_bounce_count"],
                    "related_delivery_id":_text(
                        row["related_delivery_id"],maximum=240,allow_empty=True,
                    ),
                    "created_at":_text(row["created_at"],maximum=100),
                    "updated_at":_text(row["updated_at"],maximum=100),
                }
                if (
                    type(record["active"]) is not int
                    or record["active"] not in (0,1)
                    or type(record["soft_bounce_count"]) is not int
                    or record["soft_bounce_count"]<0
                    or record["reason"] not in _V9_REASONS
                ):
                    raise NativeV10LegacySuppressionDenied(
                        "invalid historical suppression state, refusing omission"
                    )
                if record["active"]==1:
                    active+=1
                    evidence.append({
                        "address":person,
                        "source_kind":"legacy_v9_active_suppression",
                        "evidence_ref":_reference("active",source_sha,record),
                    })
                else:
                    inactive+=1
            previous=0
            for row in event_rows:
                person=_email(row["recipient"])
                record={
                    "id":row["id"],
                    "recipient":person,
                    "action":_text(row["action"],maximum=64),
                    "reason":_text(row["reason"],maximum=100,allow_empty=True),
                    "source":_text(row["source"],maximum=128,allow_empty=True),
                    "related_delivery_id":_text(
                        row["related_delivery_id"],maximum=240,allow_empty=True,
                    ),
                    "created_at":_text(row["created_at"],maximum=100),
                }
                if (
                    type(record["id"]) is not int
                    or record["id"]<=previous
                    or record["action"] not in _V9_ACTIONS
                    or (
                        record["action"]=="suppress"
                        and record["reason"] not in _V9_REASONS
                    )
                ):
                    raise NativeV10LegacySuppressionDenied(
                        "malformed historical v9 suppression action"
                    )
                previous=record["id"]
                if record["action"]=="suppress":
                    suppressions+=1
                    evidence.append({
                        "address":person,
                        "source_kind":"legacy_v9_suppress_event",
                        "evidence_ref":_reference("event",source_sha,record),
                    })
                else:
                    # Historical unsuppress is NOT authorization to
                    # contact the recipient again in native v10. Keep
                    # the original entire event history in pinned v9
                    # and report only counts. Do not lose old evidence.
                    unsuppressions+=1
            if len(evidence)>_MAX_ROWS:
                raise NativeV10LegacySuppressionDenied(
                    "full source needs a separately reviewed paginated importer"
                )
        self._reader._check()
        return {
            "account_id":account_id,
            "original_v9_source_sha256":source_sha,
            "original_global_active_count":active,
            "original_global_inactive_count":inactive,
            "original_global_suppress_event_count":suppressions,
            "original_global_unsuppress_event_count":unsuppressions,
            "original_global_rows_scanned":len(source_rows)+len(event_rows),
            "legacy_distinct_evidence_count":len(evidence),
            "_private_evidence":evidence,
        }

    @staticmethod
    def _redacted(record:dict)->dict:
        return {
            k:v for k,v in record.items()
            if k!="_private_evidence"
        }

    def audit(self,*,account_id:str)->dict:
        result=self.inventory(account_id=account_id)
        return {
            "ok":True,**self._redacted(result),
            "original_history_source_tables_structurally_complete":True,
            "global_legacy_scope_requires_explicit_sender_mapping":True,
            "old_unsuppress_never_grants_new_delivery_authority":True,
            "historical_ignored_contacts_not_yet_reconciled":True,
            "all_sending_accounts_imported":False,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "smtp_send_possible":False,"approved_to_send":False,
            "live_cutover_authorized":False,
        }

    def import_by_host(
        self,*,account_id:str,expected_generation:int,
        authorized_operator:str,operator_confirmed:bool,
    )->dict:
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_generation) is not int
            or expected_generation<0
        ):
            raise NativeV10LegacySuppressionDenied(
                "original host confirmation and generation required"
            )
        result=self.inventory(account_id=account_id)
        try:
            receipt=self._registry.append_legacy_evidence_by_host(
                account_id=account_id,
                evidence=result["_private_evidence"],
                expected_generation=expected_generation,
                authorized_operator=authorized_operator,
                operator_confirmed=True,
                original_source_sha256=result["original_v9_source_sha256"],
            )
        except NativeV10SuppressionDenied as exc:
            raise NativeV10LegacySuppressionDenied(
                "original history could not be imported without losing evidence"
            ) from exc
        return {
            **receipt,**self._redacted(result),
            "original_history_source_tables_structurally_complete":True,
            "global_legacy_scope_requires_explicit_sender_mapping":True,
            "old_unsuppress_never_grants_new_delivery_authority":True,
            "historical_ignored_contacts_not_yet_reconciled":True,
            "all_sending_accounts_imported":False,
        }


__all__=[
    "NativeV10LegacySuppressionImport","NativeV10LegacySuppressionDenied",
]

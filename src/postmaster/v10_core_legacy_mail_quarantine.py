"""Lossless v9 scheduled SMTP handoff as an inert, persistent native Core ledger.

The original v9 scheduler can have explicitly authorized messages queued
for future delivery. Even a perfectly restored old jobs table must NEVER
be interpreted as permission for a NEW v10 SMTP worker to send it again,
because the v9 process may have previously claimed SMTP transmission.

This intentionally records only original IDs, owner+project, statuses
and SHA256 fingerprints in a separate private Core DB. No message bodies,
email addresses, tracking tokens, SMTP credentials or idempotency keys
are copied. EVERY row is quarantined: there is no dispatch or claim API.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_migrated_read import NativeV10MigratedReader

_PIN=re.compile(r"[a-f0-9]{64}\Z")
_STATUSES=frozenset({
    "scheduled","sending","completed","failed",
    "cancelled","paused","waiting_approval",
})
_REQUIRED=frozenset({
    "id","owner_id","project_id","status","approval_mode",
    "schedule_type","next_run_utc","payload_json",
})


class NativeV10LegacyMailHandoffDenied(PermissionError):
    """Original SMTP handoff remains unsafe or may have changed on restart."""


class NativeV10LegacyMailQuarantine:
    """No-sending original v9 queue ledger; scoped Core visibility only."""

    def __init__(
        self, *,broker:PermissionBroker,
        reader:NativeV10MigratedReader,
        caller:TrustedCaller,
        expected_original_manifest_sha256:str|None,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(caller,TrustedCaller)
            or reader._caller!=caller
            or (
                expected_original_manifest_sha256 is not None
                and (
                    not isinstance(expected_original_manifest_sha256,str)
                    or not _PIN.fullmatch(expected_original_manifest_sha256)
                )
            )
        ):
            raise NativeV10LegacyMailHandoffDenied(
                "trusted independently pinned v9 SMTP handoff required"
            )
        self._broker=broker
        self._reader=reader
        self._caller=caller
        self._pin=expected_original_manifest_sha256
        # Fetch verified old staged (NOT live v9) data before writing
        # even the new Core metadata table. Unknown original schema
        # must fail closed instead of silently appearing as zero jobs.
        source=self._scan_original_source()
        self._admit_source(source)

    @staticmethod
    def _fingerprint(row:dict, payload:dict)->str:
        return hashlib.sha256(json.dumps({
            "id":row["id"],
            "owner_id":row["owner_id"],
            "project_id":row["project_id"],
            "status":row["status"],
            "approval_mode":row["approval_mode"],
            "schedule_type":row["schedule_type"],
            "next_run_utc":row["next_run_utc"],
            "payload":payload,
        },sort_keys=True,ensure_ascii=False,
          separators=(",",":")).encode("utf-8")).hexdigest()

    def _scan_original_source(self)->list[dict]:
        self._reader._check()
        seen_keys=set()
        records=[]
        with self._reader._database("scheduler") as db:
            if db is None:
                return records
            try:
                tables={str(x[0]) for x in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )}
                if "jobs" not in tables:
                    raise NativeV10LegacyMailHandoffDenied(
                        "original scheduled-mail schema not recognized"
                    )
                cols={str(x[1]) for x in db.execute("PRAGMA table_info(jobs)")}
                if not _REQUIRED.issubset(cols):
                    raise NativeV10LegacyMailHandoffDenied(
                        "original scheduled-email table requires migration adapter"
                    )
                rows=db.execute(
                    "SELECT id,owner_id,project_id,status,approval_mode,"
                    "schedule_type,next_run_utc,payload_json "
                    "FROM jobs WHERE action_type='scheduled_email_send'"
                ).fetchall()
                if "job_history" not in tables and rows:
                    raise NativeV10LegacyMailHandoffDenied(
                        "original SMTP claim history missing"
                    )
                claims={
                    str(x[0]) for x in db.execute(
                        "SELECT DISTINCT job_id FROM job_history "
                        "WHERE event_type='email_send_claimed'"
                    )
                } if "job_history" in tables else set()
            except sqlite3.Error as exc:
                raise NativeV10LegacyMailHandoffDenied(
                    "original scheduled mail state cannot be audited"
                ) from exc
        for item in rows:
            row=dict(item)
            if (
                any(type(row[k]) is not str or not row[k]
                    for k in ("id","owner_id","project_id","status",
                              "approval_mode","schedule_type","payload_json"))
                or row["status"] not in _STATUSES
                or row["status"]=="sending"
                or (row["status"]=="scheduled" and row["id"] in claims)
                or len(row["id"])>255
                or len(row["owner_id"])>128
                or len(row["project_id"])>128
            ):
                raise NativeV10LegacyMailHandoffDenied(
                    "ambiguous original SMTP state cannot be imported"
                )
            try:
                payload=json.loads(row["payload_json"])
            except (TypeError,ValueError) as exc:
                raise NativeV10LegacyMailHandoffDenied(
                    "original scheduled mail payload invalid"
                ) from exc
            if not isinstance(payload,dict):
                raise NativeV10LegacyMailHandoffDenied(
                    "original scheduled mail payload malformed"
                )
            key=payload.get("idempotency_key")
            if type(key) is not str or not key or len(key)>256:
                raise NativeV10LegacyMailHandoffDenied(
                    "original SMTP idempotency key missing"
                )
            key_sha=hashlib.sha256(key.encode("utf-8")).hexdigest()
            if key_sha in seen_keys:
                raise NativeV10LegacyMailHandoffDenied(
                    "duplicate original SMTP idempotency key"
                )
            seen_keys.add(key_sha)
            if row["status"]=="scheduled" and (
                row["approval_mode"]!="automatic"
                or row["schedule_type"]!="once"
                or payload.get("authorization")!="explicit_schedule"
                or not isinstance(payload.get("account_id"),str)
                or not payload["account_id"]
                or not isinstance(payload.get("sender_address"),str)
                or not payload["sender_address"]
                or not isinstance(payload.get("message"),dict)
                or not payload["message"].get("to")
                or not isinstance(payload["message"]["to"],list)
                or not isinstance(row["next_run_utc"],str)
                or not row["next_run_utc"]
            ):
                raise NativeV10LegacyMailHandoffDenied(
                    "pending original v9 SMTP send lacked explicit authorization"
                )
            records.append({
                "id":row["id"],
                "owner_id":row["owner_id"],
                "tenant_id":row["project_id"],
                "legacy_status":row["status"],
                "source_digest":self._fingerprint(row,payload),
                "idempotency_digest":key_sha,
                "previously_claimed":int(row["id"] in claims),
            })
        return sorted(records,key=lambda item:item["id"])

    def _admit_source(self,source:list[dict])->None:
        with self._broker._lock,self._broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_original_smtp_quarantine (
                    original_job_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    legacy_status TEXT NOT NULL,
                    source_digest TEXT NOT NULL,
                    idempotency_digest TEXT NOT NULL UNIQUE,
                    previously_claimed INTEGER NOT NULL,
                    source_manifest_sha256 TEXT NOT NULL,
                    admitted_unix INTEGER NOT NULL,
                    dispatch_state TEXT NOT NULL CHECK(
                        dispatch_state='QUARANTINED_NEVER_EXECUTE'
                    )
                );
                CREATE INDEX IF NOT EXISTS idx_v10_original_smtp_scope
                  ON v10_original_smtp_quarantine(
                    owner_id,tenant_id,legacy_status
                  );
            """)
            db.execute("BEGIN IMMEDIATE")
            existing={
                str(row["original_job_id"]):dict(row)
                for row in db.execute(
                    "SELECT * FROM v10_original_smtp_quarantine"
                ).fetchall()
            }
            source_ids={x["id"] for x in source}
            if set(existing)-source_ids:
                raise NativeV10LegacyMailHandoffDenied(
                    "previously captured original SMTP job disappeared"
                )
            pin=self._pin or "fresh-install-without-original-v9"
            for record in source:
                old=existing.get(record["id"])
                if old is not None:
                    if (
                        old["owner_id"]!=record["owner_id"]
                        or old["tenant_id"]!=record["tenant_id"]
                        or old["legacy_status"]!=record["legacy_status"]
                        or old["source_digest"]!=record["source_digest"]
                        or old["idempotency_digest"]!=record["idempotency_digest"]
                        or old["previously_claimed"]!=record["previously_claimed"]
                        or old["source_manifest_sha256"]!=pin
                        or old["dispatch_state"]!="QUARANTINED_NEVER_EXECUTE"
                    ):
                        raise NativeV10LegacyMailHandoffDenied(
                            "original mail handoff differs after v10 Core restart"
                        )
                    continue
                try:
                    db.execute(
                        "INSERT INTO v10_original_smtp_quarantine("
                        "original_job_id,owner_id,tenant_id,legacy_status,"
                        "source_digest,idempotency_digest,previously_claimed,"
                        "source_manifest_sha256,admitted_unix,dispatch_state)"
                        " VALUES(?,?,?,?,?,?,?,?,?,'QUARANTINED_NEVER_EXECUTE')",
                        (
                            record["id"],record["owner_id"],
                            record["tenant_id"],record["legacy_status"],
                            record["source_digest"],record["idempotency_digest"],
                            record["previously_claimed"],pin,int(time.time()),
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise NativeV10LegacyMailHandoffDenied(
                        "original SMTP id or idempotency collision denied"
                    ) from exc
        self._total=len(source)

    def scoped_review(self,*,limit:int=20,offset:int=0)->dict:
        self._reader._check()
        if (
            type(limit) is not int or not 1<=limit<=100
            or type(offset) is not int or not 0<=offset<=10000
        ):
            raise NativeV10LegacyMailHandoffDenied(
                "bounded original SMTP handoff page required"
            )
        with self._broker._lock,self._broker._connect() as db:
            records=db.execute(
                "SELECT original_job_id,legacy_status,previously_claimed,"
                "dispatch_state FROM v10_original_smtp_quarantine "
                "WHERE owner_id=? AND tenant_id=? "
                "ORDER BY original_job_id ASC LIMIT ? OFFSET ?",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    limit,offset,
                ),
            ).fetchall()
            count=db.execute(
                "SELECT COUNT(*) FROM v10_original_smtp_quarantine "
                "WHERE owner_id=? AND tenant_id=?",
                (self._caller.principal_id,self._caller.tenant_id),
            ).fetchone()[0]
        return {
            "ok":True,"read_only":True,
            "original_v9_mail_jobs":[{
                "original_job_id":x["original_job_id"],
                "original_status":x["legacy_status"],
                "previously_claimed_by_v9":bool(x["previously_claimed"]),
                "handoff_state":x["dispatch_state"],
            } for x in records],
            "scoped_total":int(count),
            "limit":limit,"offset":offset,
            "all_original_sends_quarantined":True,
            "automatic_replay_allowed":False,
            "smtp_send_possible":False,
            "live_cutover_authorized":False,
        }


__all__=[
    "NativeV10LegacyMailQuarantine","NativeV10LegacyMailHandoffDenied",
]

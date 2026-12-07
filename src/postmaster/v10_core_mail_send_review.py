"""Draft-bound, privacy-preserving send REVIEW requests; SMTP always disabled.

A project-scoped MCP caller may prepare an immutable request to have
a human review the EXACT currently encrypted draft and RFC5322 preview.
This is not approval, not a queued sender and not a delivery capability.

Only a future independently authenticated host application may implement
a separate recipient-policy/suppression re-check and signed one-time
approval/SMTP-handoff protocol. No host approval, dispatch, retry, SMTP
credentials or networking API exists here. Original v9 scheduled sends
stay in the separate permanent non-replayable quarantine ledger.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from typing import Any

from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import (
    NativeV10MailDrafts,NativeV10MailDraftDenied,
    _DRAFT,_bytes,
)
from .v10_core_legacy_mail_quarantine import NativeV10LegacyMailQuarantine
from .v10_core_recipient_policy import NativeV10RecipientPolicy
from .v10_core_suppression_registry import NativeV10SuppressionRegistry

_KEY=re.compile(r"[A-Za-z0-9_.:@-]{12,128}\Z")
_REQ=re.compile(r"rev_[a-f0-9]{32}\Z")
_NEEDS="NEEDS_EXPLICIT_HUMAN_REVIEW_NOT_APPROVED"
_CANCELLED="CANCELLED_NO_DELIVERY"
_MAX=1000


class NativeV10MailReviewDenied(PermissionError):
    """No original-actor authorized send preparation exists."""


class NativeV10MailSendReview:
    """Atomic no-send immutable-intent ledger bound to current draft revision."""

    def __init__(
        self, *,broker:PermissionBroker,drafts:NativeV10MailDrafts,
        quarantine:NativeV10LegacyMailQuarantine,caller:TrustedCaller,
        recipient_policy:NativeV10RecipientPolicy,
        suppression_registry:NativeV10SuppressionRegistry,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(quarantine,NativeV10LegacyMailQuarantine)
            or not isinstance(caller,TrustedCaller)
            or not isinstance(recipient_policy,NativeV10RecipientPolicy)
            or not isinstance(suppression_registry,NativeV10SuppressionRegistry)
            or suppression_registry._caller!=caller
            or suppression_registry._drafts is not drafts
            or suppression_registry._broker is not broker
            or recipient_policy._caller!=caller
            or recipient_policy._drafts is not drafts
            or recipient_policy._broker is not broker
            or drafts._caller!=caller
            or quarantine._caller!=caller
            or broker is not drafts._broker
            or broker is not quarantine._broker
        ):
            raise NativeV10MailReviewDenied(
                "review store requires the same original host Core identity"
            )
        self._broker=broker
        self._drafts=drafts
        self._quarantine=quarantine
        self._recipient_policy=recipient_policy
        self._suppression_registry=suppression_registry
        self._caller=caller
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_mail_send_review_requests (
                    request_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    draft_id TEXT NOT NULL,
                    draft_revision INTEGER NOT NULL,
                    idempotency_digest TEXT NOT NULL,
                    message_commitment TEXT NOT NULL,
                    preview_mime_sha256 TEXT NOT NULL,
                    sender_account_id TEXT NOT NULL,
                    recipient_count INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(
                        state IN (
                            'NEEDS_EXPLICIT_HUMAN_REVIEW_NOT_APPROVED',
                            'CANCELLED_NO_DELIVERY'
                        )
                    ),
                    created_unix INTEGER NOT NULL,
                    updated_unix INTEGER NOT NULL,
                    UNIQUE(tenant_id,owner_id,idempotency_digest),
                    UNIQUE(tenant_id,owner_id,draft_id,draft_revision)
                );
                CREATE INDEX IF NOT EXISTS idx_v10_send_review_owner
                ON v10_mail_send_review_requests(
                    owner_id,tenant_id,state,created_unix
                );
            """)
            # Compatibility with existing unmerged DEVELOPMENT v10
            # review receipts. Never drop/recreate the table or approve
            # an old review because a policy changed. Added columns
            # default to version zero (no policy), so old requests
            # remain visible but not eligible for future approval.
            existing={str(x["name"]) for x in db.execute(
                "PRAGMA table_info(v10_mail_send_review_requests)"
            )}
            if "policy_generation" not in existing:
                db.execute(
                    "ALTER TABLE v10_mail_send_review_requests "
                    "ADD COLUMN policy_generation INTEGER NOT NULL DEFAULT 0"
                )
            if "policy_hmac" not in existing:
                db.execute(
                    "ALTER TABLE v10_mail_send_review_requests "
                    "ADD COLUMN policy_hmac TEXT NOT NULL DEFAULT ''"
                )
            # Existing development receipts are preserved, not re-approved.
            if "suppression_generation" not in existing:
                db.execute(
                    "ALTER TABLE v10_mail_send_review_requests "
                    "ADD COLUMN suppression_generation INTEGER NOT NULL DEFAULT 0"
                )
            if "suppression_hmac" not in existing:
                db.execute(
                    "ALTER TABLE v10_mail_send_review_requests "
                    "ADD COLUMN suppression_hmac TEXT NOT NULL DEFAULT ''"
                )

    def _check(self)->None:
        self._drafts._check()
        self._quarantine._reader._check()

    def _intent(self,row:sqlite3.Row,*,db:sqlite3.Connection)->dict:
        draft=db.execute(
            "SELECT * FROM v10_core_mail_drafts "
            "WHERE id=? AND owner_id=? AND tenant_id=?",
            (
                row["draft_id"],self._caller.principal_id,
                self._caller.tenant_id,
            ),
        ).fetchone()
        current=(
            draft is not None
            and draft["state"]=="draft"
            and draft["revision"]==row["draft_revision"]
        )
        if current:
            # The exact committed encrypted draft and current recipient
            # policy are read from this SAME transaction/snapshot. A
            # host policy change makes an older review obsolete, not
            # implicitly approved or retroactively rewritten.
            original_payload=self._drafts._load(draft)
            policy=self._recipient_policy._evaluate_in_tx(
                db,payload=original_payload,
            )
            suppression=self._suppression_registry._evaluate_in_tx(
                db,payload=original_payload,
            )
            suppression_current=bool(
                suppression["local_suppression_snapshot_configured"]
                and row["suppression_generation"]==suppression["suppression_generation"]
                and hmac.compare_digest(
                    row["suppression_hmac"],suppression["suppression_hmac"],
                )
            )
            local_suppression_clear=bool(
                suppression_current and suppression["local_suppression_clear"]
            )
            version_current=(
                row["policy_generation"]==policy["policy_generation"]
                and hmac.compare_digest(
                    row["policy_hmac"],policy["policy_hmac"],
                )
            )
            allowed=bool(
                version_current
                and policy["all_recipients_match_current_allowlist"]
            )
        else:
            version_current=False
            allowed=False
            suppression_current=False
            local_suppression_clear=False
        return {
            "request_id":row["request_id"],
            "draft_id":row["draft_id"],
            "draft_revision":row["draft_revision"],
            "message_commitment":row["message_commitment"],
            "mime_sha256":row["preview_mime_sha256"],
            "sender_account_id":row["sender_account_id"],
            "recipient_count":row["recipient_count"],
            "review_state":row["state"],
            "draft_revision_still_current":bool(current),
            "recipient_policy_generation_at_review":row["policy_generation"],
            "recipient_policy_still_current":bool(version_current),
            "recipient_allowlist_check_passed":allowed,
            "local_suppression_generation_at_review":row["suppression_generation"],
            "local_suppression_snapshot_still_current":bool(suppression_current),
            "local_suppression_check_passed":bool(local_suppression_clear),
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "all_roles_checked_including_bcc":True,
            "recipient_suppression_review_still_required":True,
            "requires_fresh_explicit_human_approval":True,
            "original_v9_scheduled_sends_quarantined":True,
            "recipient_policy_and_suppression_not_yet_rechecked":True,
            "approved_to_send":False,
            "smtp_send_possible":False,
            "automatic_replay_allowed":False,
            "live_cutover_authorized":False,
        }

    def prepare(
        self, *,draft_id:str,expected_draft_revision:int,
        idempotency_key:str,
    )->dict:
        self._check()
        if (
            type(expected_draft_revision) is not int
            or expected_draft_revision<1
            or not isinstance(draft_id,str)
            or not _DRAFT.fullmatch(draft_id)
            or not isinstance(idempotency_key,str)
            or not _KEY.fullmatch(idempotency_key)
        ):
            raise NativeV10MailReviewDenied(
                "exact current encrypted draft and review idempotency key required"
            )
        snapshot=self._drafts.get(draft_id=draft_id)
        if snapshot["revision"]!=expected_draft_revision:
            raise NativeV10MailReviewDenied(
                "stale original encrypted draft cannot request send review"
            )
        # Preview reads the ONLY authorized original sender, never an
        # agent-supplied From header. It never contacts SMTP/IMAP.
        preview=self._drafts.preview_mime(draft_id=draft_id)
        if (
            preview["revision"]!=expected_draft_revision
            or preview["smtp_send_possible"] is not False
        ):
            raise NativeV10MailReviewDenied(
                "draft changed or preview unexpectedly enabled delivery"
            )
        payload=snapshot["message"]
        commitment=self._drafts._review_hmac(
            b"exact-draft-payload",_bytes(payload),
        )
        key_digest=self._drafts._review_hmac(
            b"client-review-request",idempotency_key.encode("utf-8"),
        )
        content_digest=hashlib.sha256(_bytes(payload)).hexdigest()
        count=sum(len(payload[k]) for k in ("to","cc","bcc"))
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current=db.execute(
                "SELECT revision,payload_sha256,state "
                "FROM v10_core_mail_drafts WHERE id=? AND owner_id=? "
                "AND tenant_id=?",
                (
                    draft_id,self._caller.principal_id,
                    self._caller.tenant_id,
                ),
            ).fetchone()
            if (
                current is None or current["state"]!="draft"
                or current["revision"]!=expected_draft_revision
                or not hmac.compare_digest(
                    str(current["payload_sha256"]),content_digest,
                )
            ):
                raise NativeV10MailReviewDenied(
                    "atomic review preparation refused changed original draft"
                )
            # Recheck the exact To/Cc/Bcc against the CURRENT
            # host-managed rule version UNDER the same BEGIN IMMEDIATE
            # write fence. A policy check is not authorization to send,
            # and an absent policy is always a deny for eligibility.
            policy=self._recipient_policy._evaluate_in_tx(
                db,payload=payload,
            )
            suppression=self._suppression_registry._evaluate_in_tx(
                db,payload=payload,
            )
            existing=db.execute(
                "SELECT * FROM v10_mail_send_review_requests "
                "WHERE owner_id=? AND tenant_id=? AND "
                "(idempotency_digest=? OR (draft_id=? AND draft_revision=?))",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    key_digest,draft_id,expected_draft_revision,
                ),
            ).fetchall()
            if existing:
                if len(existing)!=1:
                    raise NativeV10MailReviewDenied(
                        "conflicting original send review identities"
                    )
                row=existing[0]
                if (
                    row["draft_id"]!=draft_id
                    or row["draft_revision"]!=expected_draft_revision
                    or row["message_commitment"]!=commitment
                    or row["preview_mime_sha256"]!=preview["mime_sha256"]
                    or row["sender_account_id"]!=payload["account_id"]
                    or row["recipient_count"]!=count
                    or row["policy_generation"]!=policy["policy_generation"]
                    or row["policy_hmac"]!=policy["policy_hmac"]
                    or row["suppression_generation"]!=suppression["suppression_generation"]
                    or row["suppression_hmac"]!=suppression["suppression_hmac"]
                    or row["state"]!=_NEEDS
                ):
                    raise NativeV10MailReviewDenied(
                        "review request idempotency collision, stale content or cancellation"
                    )
                return self._intent(row,db=db)
            total=db.execute(
                "SELECT COUNT(*) FROM v10_mail_send_review_requests "
                "WHERE owner_id=? AND tenant_id=? AND state=?",
                (self._caller.principal_id,self._caller.tenant_id,_NEEDS),
            ).fetchone()[0]
            if total>=_MAX:
                raise NativeV10MailReviewDenied(
                    "original actor has too many pending send review requests"
                )
            rid="rev_"+secrets.token_hex(16)
            now=int(time.time())
            db.execute(
                "INSERT INTO v10_mail_send_review_requests("
                "request_id,owner_id,tenant_id,draft_id,draft_revision,"
                "idempotency_digest,message_commitment,preview_mime_sha256,"
                "sender_account_id,recipient_count,state,created_unix,updated_unix,"
                "policy_generation,policy_hmac,"
                "suppression_generation,suppression_hmac"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    rid,self._caller.principal_id,self._caller.tenant_id,
                    draft_id,expected_draft_revision,key_digest,
                    commitment,preview["mime_sha256"],payload["account_id"],
                    count,_NEEDS,now,now,
                    policy["policy_generation"],policy["policy_hmac"],
                    suppression["suppression_generation"],suppression["suppression_hmac"],
                ),
            )
            row=db.execute(
                "SELECT * FROM v10_mail_send_review_requests WHERE request_id=?",
                (rid,),
            ).fetchone()
            return self._intent(row,db=db)

    def list(self,*,limit:int=20,offset:int=0)->dict:
        self._check()
        if (
            type(limit) is not int or not 1<=limit<=100
            or type(offset) is not int or not 0<=offset<=10000
        ):
            raise NativeV10MailReviewDenied(
                "bounded original send review page required"
            )
        with self._broker._lock,self._broker._connect() as db:
            rows=db.execute(
                "SELECT * FROM v10_mail_send_review_requests "
                "WHERE owner_id=? AND tenant_id=? "
                "ORDER BY created_unix DESC,request_id DESC LIMIT ? OFFSET ?",
                (
                    self._caller.principal_id,self._caller.tenant_id,
                    limit,offset,
                ),
            ).fetchall()
            return {
                "ok":True,"requests":[self._intent(x,db=db) for x in rows],
                "limit":limit,"offset":offset,
                "more_possible":len(rows)==limit,
                "all_requests_non_sendable":True,
                "smtp_send_possible":False,
            }

    def cancel(self,*,request_id:str)->dict:
        self._check()
        if not isinstance(request_id,str) or not _REQ.fullmatch(request_id):
            raise NativeV10MailReviewDenied(
                "invalid original no-send review request ID"
            )
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute(
                "SELECT * FROM v10_mail_send_review_requests "
                "WHERE request_id=? AND owner_id=? AND tenant_id=?",
                (
                    request_id,self._caller.principal_id,
                    self._caller.tenant_id,
                ),
            ).fetchone()
            if row is None:
                raise NativeV10MailReviewDenied(
                    "send review request not found in current project"
                )
            if row["state"]!=_NEEDS:
                raise NativeV10MailReviewDenied(
                    "cancelled send review can never be reactivated"
                )
            update=db.execute(
                "UPDATE v10_mail_send_review_requests SET state=?,updated_unix=? "
                "WHERE request_id=? AND owner_id=? AND tenant_id=? AND state=?",
                (
                    _CANCELLED,int(time.time()),request_id,
                    self._caller.principal_id,self._caller.tenant_id,_NEEDS,
                ),
            )
            if update.rowcount!=1:
                raise NativeV10MailReviewDenied(
                    "review cancellation compare-and-swap failed"
                )
            return {
                "ok":True,"request_id":request_id,
                "review_state":_CANCELLED,
                "approved_to_send":False,"smtp_send_possible":False,
                "automatic_replay_allowed":False,
            }


__all__=["NativeV10MailSendReview","NativeV10MailReviewDenied"]

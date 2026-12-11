"""Host-only v10 event owner quarantine AFTER disabling the original plugin.

The original Core login session is verified against the actual SQLite Core
AuthorityLedger. A host-signed, short-lived, session-bound, two-click
review intent can permanently append in_doubt -> operator_review without
re-enabling or calling the guest. Source and attempt HMAC chains must
both verify. No SMTP, network, WIT, callback, replay, WebGUI route or
deployed production hook is implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime,timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_event_handoff_v10 import CoreGenericEventHandoffV10
from .plugin_tool_catalog_v10 import TrustedCaller

_EVT=re.compile(r"evt_[a-f0-9]{32}\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SESSION=re.compile(r"[A-Za-z0-9_-]{20,128}\Z")
_NONCE=re.compile(r"[a-f0-9]{32}\Z")
_DOMAIN="postmaster.v10.original-owner-disabled-plugin-event-review.v1"
_MAX_TTL=300


class CoreOriginalOwnerEventReviewDenied(PermissionError):
    """Fixed redacted denial, never a user record or grant."""


def _deny()->None:
    raise CoreOriginalOwnerEventReviewDenied(
        "original Core v10 owner event review denied; no guest replay"
    )


@dataclass(frozen=True,repr=False)
class OriginalOwnerEventReviewIntentV10:
    tenant_id:str
    principal_id:str
    source_event_id:str
    claim_hash:str
    session_sha256:str
    nonce:str
    expires_epoch:int
    review_mac:str


@dataclass(frozen=True,repr=False)
class OriginalOwnerReviewableEventV10:
    """Only original actor's HMAC-authenticated in_doubt event."""
    source_event_id:str
    claim_hash:str
    plugin_id:str
    event_name:str
    state:str="in_doubt"


@dataclass(frozen=True,repr=False)
class OriginalOwnerEventQuarantineReceiptV10:
    source_event_id:str
    claim_hash:str
    terminal_state:str="operator_review"
    original_source_verified:bool=True
    plugin_installed_or_reactivated:bool=False
    auto_replay_allowed:bool=False
    production_ready:bool=False


class OriginalCoreDisabledEventOwnerReviewV10:
    """One-way, host-only owner quarantine; never a WIT execution path.

    The Core session DB and event WAL are separate SQLite databases.
    A concurrent session revocation between checking the session and
    terminal quarantine is not atomic; quarantine REDUCES execution
    authority and never authorizes or retries an external effect.
    """

    def __init__(
        self,*,handoff:CoreGenericEventHandoffV10,
        authority:CoreAuthorityLedger,
        independent_owner_review_key:bytes,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or explicit_development_opt_in is not True
            or not isinstance(handoff,CoreGenericEventHandoffV10)
            or not isinstance(authority,CoreAuthorityLedger)
            or type(independent_owner_review_key) is not bytes
            or not 32<=len(independent_owner_review_key)<=64
            or hmac.compare_digest(independent_owner_review_key,handoff._key)
            or hmac.compare_digest(independent_owner_review_key,handoff.source._key)
        ):
            _deny()
        self._handoff=handoff
        self._authority=authority
        self._key=independent_owner_review_key
        handoff.audit_all()

    def _seal(self,*parts:object)->str:
        raw=json.dumps(
            [_DOMAIN,*parts],separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(self._key,raw,hashlib.sha256).hexdigest()

    def _session(self,caller:TrustedCaller,host_session_id:str)->str:
        if (
            not isinstance(caller,TrustedCaller)
            or type(caller.principal_id) is not str
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
            or type(caller.tenant_id) is not str
            or not caller.tenant_id
            or type(host_session_id) is not str
            or _SESSION.fullmatch(host_session_id) is None
        ):
            _deny()
        now=int(time.time())
        broker=self._authority._broker
        try:
            with broker._lock,broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute(
                    "SELECT principal_id,tenant_id,expires_at,revoked_at "
                    "FROM v10_core_sessions WHERE session_id=?",
                    (host_session_id,),
                ).fetchone()
                if (
                    row is None
                    or row["principal_id"]!=caller.principal_id
                    or row["tenant_id"]!=caller.tenant_id
                    or row["revoked_at"] is not None
                    or type(row["expires_at"]) is not int
                    or row["expires_at"]<=now
                ):
                    _deny()
        except (sqlite3.Error,TypeError,ValueError):
            _deny()
        return hashlib.sha256(
            (_DOMAIN+"\0"+host_session_id).encode("utf-8"),
        ).hexdigest()

    def _original_review_target(
        self,db:sqlite3.Connection,*,caller:TrustedCaller,
        event_id:str,claim_hash:str,
    )->dict:
        meta,targets=self._handoff._audit_locked(db)
        row=targets.get(claim_hash)
        if (
            row is None or row["state"]!="in_doubt"
            or row["source_event"]!=event_id
            or row["tenant"]!=caller.tenant_id
        ):
            _deny()
        original=db.execute(
            "SELECT tenant,principal_hash,event_name,schema_digest "
            "FROM v10_extension_events WHERE event_id=?",
            (event_id,),
        ).fetchone()
        if (
            original is None
            or original["tenant"]!=caller.tenant_id
            or original["event_name"]!=row["surface_name"]
            or original["schema_digest"]!=row["schema_digest"]
            or not hmac.compare_digest(
                original["principal_hash"],
                self._handoff.source._seal(
                    "principal",caller.tenant_id,caller.principal_id,
                ),
            )
        ):
            _deny()
        return {"meta":meta,"row":row}

    def _reviewable(
        self,*,caller:TrustedCaller,event_id:str,claim_hash:str,
    )->None:
        if (
            type(event_id) is not str or _EVT.fullmatch(event_id) is None
            or type(claim_hash) is not str or _SHA.fullmatch(claim_hash) is None
        ):
            _deny()
        self._handoff.audit_all()
        try:
            with self._handoff._connect(readonly=True) as db:
                self._original_review_target(
                    db,caller=caller,event_id=event_id,claim_hash=claim_hash,
                )
        except (sqlite3.Error,TypeError,ValueError):
            _deny()

    def reviewable_attempts_by_authenticated_host(
        self,*,caller:TrustedCaller,host_session_id:str,
        max_results:int=20,
    )->tuple[OriginalOwnerReviewableEventV10,...]:
        """Safe small original-owner inventory; never global tenant counts.

        This does NOT reveal guest payload, resource handle, owner login
        secret or raw event values. It includes only uncertain old targets
        originally created by this exact authenticated Core principal,
        even if the corresponding guest installation has since vanished.
        """
        if type(max_results) is not int or not 1<=max_results<=20:
            _deny()
        self._session(caller,host_session_id)
        self._handoff.audit_all()
        candidates=[]
        try:
            with self._handoff._connect(readonly=True) as db:
                _,targets=self._handoff._audit_locked(db)
                principal_hash=self._handoff.source._seal(
                    "principal",caller.tenant_id,caller.principal_id,
                )
                for row in targets.values():
                    if (
                        row["state"]!="in_doubt"
                        or row["tenant"]!=caller.tenant_id
                    ):
                        continue
                    event=db.execute(
                        "SELECT principal_hash,event_name FROM "
                        "v10_extension_events WHERE event_id=?",
                        (row["source_event"],),
                    ).fetchone()
                    if (
                        event is None
                        or not hmac.compare_digest(
                            event["principal_hash"],principal_hash,
                        )
                        or event["event_name"]!=row["surface_name"]
                    ):
                        continue
                    candidates.append(OriginalOwnerReviewableEventV10(
                        source_event_id=row["source_event"],
                        claim_hash=row["claim_hash"],
                        plugin_id=row["plugin_id"],
                        event_name=row["surface_name"],
                    ))
            # Never return a cross-tenant count, or extra event entries
            # that the host identity was not entitled to view.
            candidates.sort(key=lambda item:(item.event_name,item.claim_hash))
            self._session(caller,host_session_id)
            return tuple(candidates[:max_results])
        except (sqlite3.Error,TypeError,ValueError):
            _deny()

    def issue_short_lived_review_intent_by_host(
        self,*,caller:TrustedCaller,host_session_id:str,
        event_id:str,claim_hash:str,
        explicit_owner_review_click:bool=False,
        validity_seconds:int=120,
    )->OriginalOwnerEventReviewIntentV10:
        """Host-only reviewed UI stage; not a GET or background action."""
        if (
            explicit_owner_review_click is not True
            or type(validity_seconds) is not int
            or not 1<=validity_seconds<=_MAX_TTL
        ):
            _deny()
        session_sha=self._session(caller,host_session_id)
        self._reviewable(
            caller=caller,event_id=event_id,claim_hash=claim_hash,
        )
        expires=int(time.time())+validity_seconds
        nonce=secrets.token_hex(16)
        mac=self._seal(
            "review-intent",caller.tenant_id,caller.principal_id,
            event_id,claim_hash,session_sha,nonce,expires,
        )
        return OriginalOwnerEventReviewIntentV10(
            tenant_id=caller.tenant_id,principal_id=caller.principal_id,
            source_event_id=event_id,claim_hash=claim_hash,
            session_sha256=session_sha,nonce=nonce,
            expires_epoch=expires,review_mac=mac,
        )

    def quarantine_original_ambiguous_after_disable_by_host(
        self,*,caller:TrustedCaller,host_session_id:str,
        intent:OriginalOwnerEventReviewIntentV10,
        explicit_second_owner_confirmation:bool=False,
    )->OriginalOwnerEventQuarantineReceiptV10:
        """A terminal no-replay review, even when original install is gone."""
        if (
            explicit_second_owner_confirmation is not True
            or not isinstance(caller,TrustedCaller)
            or not isinstance(intent,OriginalOwnerEventReviewIntentV10)
            or intent.tenant_id!=caller.tenant_id
            or intent.principal_id!=caller.principal_id
            or type(intent.expires_epoch) is not int
            or type(intent.nonce) is not str
            or _NONCE.fullmatch(intent.nonce) is None
            or type(intent.session_sha256) is not str
            or _SHA.fullmatch(intent.session_sha256) is None
            or type(intent.review_mac) is not str
            or _SHA.fullmatch(intent.review_mac) is None
        ):
            _deny()
        now=int(time.time())
        if not now<intent.expires_epoch<=now+_MAX_TTL:
            _deny()
        session_sha=self._session(caller,host_session_id)
        if not hmac.compare_digest(intent.session_sha256,session_sha):
            _deny()
        expected=self._seal(
            "review-intent",caller.tenant_id,caller.principal_id,
            intent.source_event_id,intent.claim_hash,session_sha,
            intent.nonce,intent.expires_epoch,
        )
        if not hmac.compare_digest(intent.review_mac,expected):
            _deny()
        self._reviewable(
            caller=caller,event_id=intent.source_event_id,
            claim_hash=intent.claim_hash,
        )
        try:
            with self._handoff._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                context=self._original_review_target(
                    db,caller=caller,event_id=intent.source_event_id,
                    claim_hash=intent.claim_hash,
                )
                meta=context["meta"]
                old=context["row"]
                seq=meta["count"]+1
                stamp=datetime.now(timezone.utc).isoformat()
                evidence=self._handoff._seal(
                    "owner-quarantine-evidence",intent.review_mac,
                    session_sha,intent.nonce,
                )
                fields=(
                    old["source_event"],old["tenant"],old["plugin_id"],
                    old["installation_id"],old["artifact_sha256"],
                    old["generation"],old["surface_name"],old["schema_digest"],
                )
                mac=self._handoff._seal(
                    "transition",meta["origin"],seq,intent.claim_hash,
                    *fields,"operator_review",evidence,stamp,meta["tail_mac"],
                )
                db.execute(
                    "INSERT INTO v10_event_handoff_transitions("
                    "seq,claim_hash,source_event,tenant,plugin_id,"
                    "installation_id,artifact_sha256,generation,"
                    "surface_name,schema_digest,state,evidence_sha256,"
                    "occurred_utc,previous_mac,row_mac)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (seq,intent.claim_hash,*fields,"operator_review",
                     evidence,stamp,meta["tail_mac"],mac),
                )
                changed=db.execute(
                    "UPDATE v10_event_handoff_meta "
                    "SET count=?,tail_mac=?,mode_mac=? "
                    "WHERE id=1 AND count=? AND tail_mac=?",
                    (
                        seq,mac,
                        self._handoff._seal(
                            "mode",meta["origin"],seq,mac,
                        ),
                        meta["count"],meta["tail_mac"],
                    ),
                ).rowcount
                if changed!=1:
                    _deny()
        except (sqlite3.Error,TypeError,ValueError):
            _deny()
        return OriginalOwnerEventQuarantineReceiptV10(
            source_event_id=intent.source_event_id,
            claim_hash=intent.claim_hash,
        )


__all__=(
    "CoreOriginalOwnerEventReviewDenied",
    "OriginalOwnerEventReviewIntentV10",
    "OriginalOwnerReviewableEventV10",
    "OriginalOwnerEventQuarantineReceiptV10",
    "OriginalCoreDisabledEventOwnerReviewV10",
)

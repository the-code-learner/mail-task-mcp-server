"""Original v9 ReliabilityStore semantic preservation (NO SMTP/IMAP/network).

The original user-facing delivery reliability and recipient suppression
records live INSIDE the already-pinned EmailAnalyticsStore SQLite database,
NOT a separate new persistent database. Exact source-to-target typed row
parity alone does not detect whether the *original* state is contradictory
(e.g. an active unsubscribe suppression whose last ledger event is an
unsuppress, a duplicated identical sent SMTP operation, or an invalid
soft-bounce counter). This is a separate strict OFFLINE semantic audit.

The probe uses only immutable WAL-consistent ORIGINAL SQLite copies:
NEVER create ReliabilityStore here: its constructor migrates schema. It
never calls process_inbound, send_email, record_attempt, suppress, unsubscribe
or any SMTP/IMAP provider. No recipient address or message body is logged.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3

from .core_candidate_operational_probes_v10 import (
    _frozen_database,_finish,FrozenOperationalReceiptV10,
    FrozenOperationalStateDenied,MAX_DB_BYTES,MAX_ROWS,
)

_RELIABILITY_COLUMNS={
    "recipient_suppressions":{
        "recipient","active","reason","source","soft_bounce_count",
        "related_delivery_id","created_at","updated_at",
    },
    "suppression_events":{
        "id","recipient","action","reason","source",
        "related_delivery_id","created_at",
    },
    "delivery_attempts":{
        "id","operation_id","delivery_id","account_id","recipient",
        "attempt_number","state","classification","phase",
        "message_id","idempotency_key","started_at","completed_at",
        "next_retry_at",
    },
    "conversation_events":{
        "id","delivery_id","account_id","recipient","event_type",
        "observed","classification","confidence","created_at",
    },
    "tracking_deliveries":{
        "id","account_id","recipient","delivery_state","attempt_count",
        "bounce_classification","conversation_state",
    },
}
_REL=frozenset(_RELIABILITY_COLUMNS)
_SUPPRESSION_REASONS=frozenset({
    "hard_bounce","repeated_soft_bounce","unsubscribe","manual",
})
_ACTIONS=frozenset({"suppress","unsuppress"})


def audit_original_frozen_reliability_v10(
    *, database:Path,max_db_bytes:int=MAX_DB_BYTES,
    max_rows:int=MAX_ROWS,
)->FrozenOperationalReceiptV10:
    """Complete original v9 ReliabilityStore schema, ledger and retry identity.

    This only establishes semantic integrity of an offline frozen copy.
    A separate Source-PINNED exact database parity and a host-enforced
    runtime no-send fence are also mandatory for Core readiness.
    """
    with _frozen_database(
        database,required=_REL,columns=_RELIABILITY_COLUMNS,
        max_db_bytes=max_db_bytes,max_rows=max_rows,
    ) as (db,counts,digest):
        history={}
        seen_event_ids=set()
        event_count=0
        for row in db.execute(
            "SELECT id,recipient,action,reason,source,created_at "
            "FROM suppression_events ORDER BY id"
        ):
            eid,address,action,reason,source,when=row
            event_count+=1
            if (
                type(eid) is not int or eid<=0 or eid in seen_event_ids
                or type(address) is not str or len(address)>254
                or "@" not in address or address!=address.strip().lower()
                or action not in _ACTIONS
                or type(source) is not str or not source
                or type(when) is not str or not when
                or (action=="suppress" and reason not in _SUPPRESSION_REASONS)
                or (action=="unsuppress" and reason not in ("",None))
            ):
                raise FrozenOperationalStateDenied(
                    "original unsubscribe, bounce or manual suppression audit corrupted"
                )
            seen_event_ids.add(eid)
            history[address.casefold()]=(action,reason)
        active=0
        total=0
        for row in db.execute(
            "SELECT recipient,active,reason,source,soft_bounce_count,"
            "created_at,updated_at FROM recipient_suppressions"
        ):
            address,is_active,reason,source,soft_count,created,updated=row
            total+=1
            if (
                type(address) is not str or len(address)>254
                or "@" not in address or address!=address.strip().lower()
                or type(is_active) is not int or is_active not in (0,1)
                or reason not in _SUPPRESSION_REASONS
                or type(source) is not str or not source
                or type(soft_count) is not int or soft_count<0
                or type(created) is not str or not created
                or type(updated) is not str or not updated
            ):
                raise FrozenOperationalStateDenied(
                    "original recipient suppression state invalid"
                )
            last=history.get(address.casefold())
            if is_active:
                active+=1
                # Every original v9 suppress() changes the active record
                # and appends exactly one audit event in one transaction.
                if last!=("suppress",reason):
                    raise FrozenOperationalStateDenied(
                        "original active unsubscribe/recipient suppression ledger differs"
                    )
            elif last and last[0]=="suppress":
                # Inactive soft bounce rows may have no ledger yet.
                # Previously suppressed recipients must have a later
                # original unsuppress event to become eligible again.
                raise FrozenOperationalStateDenied(
                    "original suppression became inactive without unsuppress history"
                )
        sent=set()
        sending_count=0
        for row in db.execute(
            "SELECT operation_id,recipient,account_id,attempt_number,"
            "state,message_id,idempotency_key,started_at,completed_at "
            "FROM delivery_attempts"
        ):
            op,recipient,account,attempt,state,message_id,idem,started,completed=row
            if (
                type(op) is not str or not 1<=len(op)<=512
                or type(recipient) is not str or not recipient or "@" not in recipient
                or type(account) is not str or not account
                or type(attempt) is not int or attempt<1
                or type(state) is not str or not state
                or type(message_id) is not str
                or type(idem) is not str
                or type(started) is not str or not started
                or type(completed) is not str
            ):
                raise FrozenOperationalStateDenied(
                    "original attempted SMTP delivery ledger row corrupted"
                )
            if state=="sent":
                sending_count+=1
                # Independent recipients of a campaign are valid. A
                # duplicated EXACT SENT per operation+recipient+message
                # would invalidate at-most-once delivery assumptions.
                identity=(op,recipient.casefold(),message_id,idem)
                if identity in sent:
                    raise FrozenOperationalStateDenied(
                        "original identical sent SMTP attempt already committed twice"
                    )
                sent.add(identity)
        for (observed,) in db.execute("SELECT observed FROM conversation_events"):
            if type(observed) is not str or len(observed)>1024*1024:
                raise FrozenOperationalStateDenied("original response/DSN history invalid")
            try:
                parsed=json.loads(observed)
                if type(parsed) not in (dict,list):
                    raise ValueError("unverifiable conversation JSON")
            except (TypeError,ValueError) as exc:
                raise FrozenOperationalStateDenied(
                    "original inbound response history requires explicit repair"
                ) from exc
        for attempt_count,delivery_state in db.execute(
            "SELECT attempt_count,delivery_state FROM tracking_deliveries"
        ):
            if (
                type(attempt_count) is not int or attempt_count<0
                or type(delivery_state) is not str or not delivery_state
            ):
                raise FrozenOperationalStateDenied(
                    "original tracked delivery reliability summary invalid"
                )
        counters={
            **counts,
            "active_recipient_suppressions":active,
            "original_sent_attempts":sending_count,
        }
        return _finish("reliability",counters,digest)


__all__=["audit_original_frozen_reliability_v10"]

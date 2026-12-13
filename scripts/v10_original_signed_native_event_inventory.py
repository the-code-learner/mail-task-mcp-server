"""Actual signed first-party Knowledge/Scheduler source-event inventory.

One existing original MCP/JWT Core exposes only *its own* authenticated
native source-atomic HMAC event receipts. Fresh and original v9 DATA+CODE
upgrade use their distinct original SQLite journals, NOT an invented event
database. No plugin guest, side effect, retry, SMTP/IMAP or release switch.

The trusted signed SDK must hold the original Core authority session guard
before invoking this host-only read. Agent JSON cannot provide identity,
tenant, untrusted database path, raw query, plugin or provider coordinates.
"""
from __future__ import annotations

import hmac
import re
from typing import Any

from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from v10_fresh_native_atomic_event_journal import FreshNativeAtomicEventJournal
from v10_original_knowledge_atomic_event_journal import (
    OriginalV10KnowledgeAtomicEventJournal,
)
from v10_original_scheduler_manual_job_atomic_events import (
    OriginalV10SchedulerManualJobEventJournal,
)

_CURSOR=re.compile(r"v1\.([1-9][0-9]{0,5})\.([a-f0-9]{64})\Z")


class NativeSignedEventInventoryDenied(PermissionError):
    """Fixed no-tenant diagnostic; never serialize private source data."""


def _deny()->None:
    raise NativeSignedEventInventoryDenied(
        "signed native first-party event inventory denied"
    )


def _seal_cursor(
    journal:Any,identity:CoreRequestIdentity,domain:str,
    scope:tuple[str,str],seq:int,
)->str:
    body=[
        "postmaster.v10.first-party.mcp-event-cursor.v1",
        domain,identity.caller.principal_id,identity.caller.tenant_id,
        scope[0],scope[1],seq,
    ]
    if isinstance(journal,FreshNativeAtomicEventJournal):
        return journal._seal("mcp_cursor",body)
    return journal._seal("mcp_cursor",body)


def read_native_signed_core_events_by_host(
    *,host:Any,identity:CoreRequestIdentity,
    domain:str,cursor:str|None=None,limit:int=20,
)->dict[str,Any]:
    """Full HMAC/revision audit THEN read owned source events, no dispatch.

    Cursor is a secret-key MAC bound to exact owner, tenant, approved scope,
    journal domain and original sequence. It cannot be reused by another
    Core principal and does not permit guest replay/ack or raw SQL access.
    """
    try:
        if (
            host is None or not isinstance(identity,CoreRequestIdentity)
            or not identity.host_session_id
            or identity.caller.principal_id.startswith("plugin:")
            or domain not in ("knowledge","scheduler")
            or type(limit) is not int or not 1<=limit<=30
            or cursor is not None and (
                type(cursor) is not str or len(cursor)>80
            )
            or not callable(getattr(host,"effective_scope_by_host",None))
        ):
            _deny()
        scope=host.effective_scope_by_host(identity)
        if (
            type(scope) is not tuple or len(scope)!=2
            or not all(type(v) is str and v for v in scope)
        ):
            _deny()
        area=host.knowledge if domain=="knowledge" else host.projects
        journal=area.event_journal
        if not isinstance(journal,(
            FreshNativeAtomicEventJournal,
            OriginalV10KnowledgeAtomicEventJournal
                if domain=="knowledge"
                else OriginalV10SchedulerManualJobEventJournal,
        )):
            _deny()
        if isinstance(journal,FreshNativeAtomicEventJournal):
            if journal.domain!=domain:
                _deny()
        after=0
        if cursor is not None:
            match=_CURSOR.fullmatch(cursor)
            if match is None:
                _deny()
            after=int(match.group(1))
            if not hmac.compare_digest(
                match.group(2),_seal_cursor(
                    journal,identity,domain,scope,after,
                ),
            ):
                _deny()
        found=journal.own_signed_events_by_host(
            identity=identity,scope=scope,after_seq=after,limit=limit,
        )
        if type(found) is not tuple or len(found)>limit+1:
            _deny()
        visible=found[:limit]
        if visible:
            after=visible[-1]["seq"]
        next_cursor=(
            f"v1.{after}.{_seal_cursor(journal,identity,domain,scope,after)}"
            if after>0 else None
        )
        return {
            "domain":domain,
            "events":[{
                "event_id":row["event_id"],
                "event_name":row["event_name"],
                "resource_id":row["resource_id"],
                "occurred_utc":row["occurred_utc"],
            } for row in visible],
            "next_cursor":next_cursor,
            "has_more":len(found)>limit,
            "source_first_party_HMAC_audited":True,
            "guest_dispatch_or_replay_authorized":False,
            "plaintext_source_payload_returned":False,
        }
    except BaseException:
        _deny()


__all__=("NativeSignedEventInventoryDenied",
         "read_native_signed_core_events_by_host")

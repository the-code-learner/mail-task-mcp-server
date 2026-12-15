"""Host-only original native Knowledge/Scheduler -> generic Core outbox bridge.

This is the first source-attested forwarding stage, NOT a dispatcher.
Actual original first-party SQLite source-atomic HMAC event remains in its
existing Knowledge/Scheduler WAL (fresh OR migrated v9). A trusted signed
Core owner may explicitly materialize a bounded page in a separate generic
Core WAL, along with an independent HMAC source-link in the SAME generic
outbox transaction. No plugin guest, retry of effects, SMTP/IMAP/network or
provider secrets are available. Forwarding a pure event header is idempotent;
the eventual effectful WIT handoff is a distinct, ONE-USE mechanism.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from typing import Any

from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_runner_ipc_v10 import NativeEventPayloadV10
from v10_original_signed_native_event_inventory import (
    read_native_signed_core_events_by_host,
)

_SCHEMA="postmaster.v10.native-source-attested-generic-outbox.v1"
_EVT=re.compile(r"evt_[a-f0-9]{32}\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX=512


class NativeCoreOutboxMaterializationDenied(PermissionError):
    """Fixed refusal; no source, principal, secret or operation in output."""


def _deny()->None:
    raise NativeCoreOutboxMaterializationDenied(
        "signed native source to generic Core outbox materialization denied"
    )


def _json(parts:Any)->bytes:
    try:
        raw=json.dumps(
            parts,ensure_ascii=True,sort_keys=True,
            separators=(",",":"),allow_nan=False,
        ).encode("ascii")
        if not 1<=len(raw)<=8192:
            _deny()
        return raw
    except BaseException:
        _deny()


@dataclass(frozen=True)
class NativeCoreOutboxForwardReceipt:
    forwarded:tuple[dict[str,str],...]
    next_cursor:str|None
    has_more:bool
    original_native_source_HMAC_verified:bool=True
    generic_source_outbox_HMAC_verified:bool=True
    guest_execution_or_provider_egress_enabled:bool=False
    automatic_guest_retry_authorized:bool=False
    production_ready:bool=False


@dataclass(frozen=True)
class NativeCoreOutboxVerifiedSource:
    """Only trusted host may receive a source-attested pure-WIT handle."""

    original_native_event_id:str
    queued_event_id:str
    event_name:str
    resource_handle:str
    deterministic_source_scalar:int
    typed_payload:NativeEventPayloadV10
    source_full_HMAC_chain_verified:bool=True
    generic_link_full_HMAC_chain_verified:bool=True
    external_effects_authorized:bool=False
    auto_replay_allowed:bool=False


class NativeCoreSourceEventMaterializer:
    """One trusted host-owned source-to-outbox typed metadata bridge.

    The native source remains independently durable; only a host-approved
    pure metadata forwarding transaction can be idempotently rechecked.
    This never claims a two-database atomic transaction or a delivered
    WIT side effect. A later guest dispatcher MUST reprove the original
    source and current scoped owner/plugin broker grants.
    """

    def __init__(
        self,*,host:Any,
        outbox:CoreGenericTransactionalEventOutboxV10,
        independent_host_hmac_key:bytes,
        explicit_development_opt_in:bool=False,
        initialize_mode:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(outbox,CoreGenericTransactionalEventOutboxV10)
            or not callable(getattr(host,"recheck_thread_safe_by_host",None))
            or not callable(getattr(host,"effective_scope_by_host",None))
            or getattr(getattr(host,"knowledge",None),"event_journal",None) is None
            or getattr(getattr(host,"projects",None),"event_journal",None) is None
            or type(independent_host_hmac_key) is not bytes
            or len(independent_host_hmac_key)!=32
            or hmac.compare_digest(independent_host_hmac_key,outbox._key)
            or type(initialize_mode) is not bool
        ):
            _deny()
        self.host=host
        self.outbox=outbox
        self._key=independent_host_hmac_key
        self._owner_pid=os.getpid()
        try:
            self.outbox.audit_all()
            if initialize_mode:
                with self.outbox._connect() as db:
                    db.execute("PRAGMA synchronous=FULL")
                    db.executescript("""
                        CREATE TABLE v10_native_source_links_meta(
                            id INTEGER PRIMARY KEY CHECK(id=1),
                            origin TEXT NOT NULL,
                            count INTEGER NOT NULL,
                            tail_mac TEXT NOT NULL,
                            meta_mac TEXT NOT NULL
                        );
                        CREATE TABLE v10_native_source_links(
                            seq INTEGER PRIMARY KEY,
                            native_event_id TEXT NOT NULL UNIQUE,
                            queued_event_id TEXT NOT NULL UNIQUE,
                            source_domain TEXT NOT NULL,
                            tenant_id TEXT NOT NULL,
                            principal_hash TEXT NOT NULL,
                            resource_hash TEXT NOT NULL,
                            event_name TEXT NOT NULL,
                            payload_sha256 TEXT NOT NULL,
                            previous_mac TEXT NOT NULL,
                            row_mac TEXT NOT NULL
                        );
                    """)
                    origin=secrets.token_hex(32)
                    prev="0"*64
                    db.execute(
                        "INSERT INTO v10_native_source_links_meta"
                        "(id,origin,count,tail_mac,meta_mac) VALUES(1,?,?,?,?)",
                        (origin,0,prev,self._seal("meta",origin,0,prev)),
                    )
            self.audit_by_host()
        except BaseException:
            _deny()

    def _seal(self,*parts:Any)->str:
        return hmac.new(
            self._key,_json([_SCHEMA,*parts]),hashlib.sha256,
        ).hexdigest()

    def _audit_locked(
        self,db:sqlite3.Connection,
    )->tuple[dict[str,Any],dict[str,dict[str,Any]]]:
        meta_row=db.execute(
            "SELECT origin,count,tail_mac,meta_mac "
            "FROM v10_native_source_links_meta WHERE id=1"
        ).fetchone()
        if meta_row is None:
            _deny()
        meta=dict(meta_row)
        if (
            type(meta["origin"]) is not str
            or _SHA.fullmatch(meta["origin"]) is None
            or type(meta["count"]) is not int
            or not 0<=meta["count"]<=_MAX
            or type(meta["tail_mac"]) is not str
            or _SHA.fullmatch(meta["tail_mac"]) is None
            or not hmac.compare_digest(
                meta["meta_mac"],self._seal(
                    "meta",meta["origin"],
                    meta["count"],meta["tail_mac"],
                ),
            )
        ):
            _deny()
        previous="0"*64
        links={}
        count=0
        for row in db.execute(
            "SELECT * FROM v10_native_source_links ORDER BY seq"
        ):
            count+=1
            r=dict(row)
            if (
                count>_MAX or r["seq"]!=count
                or type(r["native_event_id"]) is not str
                or _EVT.fullmatch(r["native_event_id"]) is None
                or type(r["queued_event_id"]) is not str
                or _EVT.fullmatch(r["queued_event_id"]) is None
                or r["native_event_id"] in links
                or r["source_domain"] not in ("knowledge","scheduler")
                or type(r["tenant_id"]) is not str
                or not r["tenant_id"]
                or any(
                    type(r[k]) is not str or _SHA.fullmatch(r[k]) is None
                    for k in (
                        "principal_hash","resource_hash",
                        "payload_sha256","previous_mac","row_mac",
                    )
                )
                or r["previous_mac"]!=previous
            ):
                _deny()
            expected=self._seal(
                "link",meta["origin"],count,r["native_event_id"],
                r["queued_event_id"],r["source_domain"],r["tenant_id"],
                r["principal_hash"],r["resource_hash"],
                r["event_name"],r["payload_sha256"],previous,
            )
            if not hmac.compare_digest(expected,r["row_mac"]):
                _deny()
            generic=db.execute(
                "SELECT event_id,tenant,op_hash,event_name,"
                "principal_hash,resource_hash,payload_sha256 "
                "FROM v10_extension_events WHERE event_id=?",
                (r["queued_event_id"],),
            ).fetchone()
            if (
                generic is None or generic["tenant"]!=r["tenant_id"]
                or generic["event_name"]!=r["event_name"]
                or generic["principal_hash"]!=r["principal_hash"]
                or generic["resource_hash"]!=r["resource_hash"]
                or generic["payload_sha256"]!=r["payload_sha256"]
                or generic["op_hash"]!=self.outbox._seal(
                    "operation",r["tenant_id"],
                    "op_"+r["native_event_id"][4:],
                )
            ):
                _deny()
            links[r["native_event_id"]]=r
            previous=expected
        if (
            count!=meta["count"]
            or not hmac.compare_digest(previous,meta["tail_mac"])
        ):
            _deny()
        return meta,links

    def audit_by_host(self)->dict[str,Any]:
        try:
            if self._owner_pid!=os.getpid():
                _deny()
            self.outbox.audit_all()
            with self.outbox._connect(readonly=True) as db:
                if (
                    db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                meta,links=self._audit_locked(db)
            return {
                "kind":_SCHEMA,
                "signed_original_source_link_count":meta["count"],
                "source_to_generic_link_HMAC_chain_verified":True,
                "native_Source_And_Generic_SQLite_are_separate":True,
                "pure_metadata_forward_only":True,
                "guest_or_provider_effect_authorized":False,
                "automatic_replay_allowed":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()

    def _forward_page_under_signed_session(
        self,*,identity:CoreRequestIdentity,domain:str,
        cursor:str|None=None,limit:int=20,
        explicit_owner_approval:bool=False,
    )->NativeCoreOutboxForwardReceipt:
        """Explicit native source-proof -> generic after-commit event page.

        The original HMAC-proven source event is already COMMITTED. The
        materialization and its independently HMAC-sealed original linkage
        are atomic in the *separate generic outbox WAL*. No plugin IPC,
        receipt/ack or execution occurs here. Repeating an exact source
        page may reuse a verified link, never generate a second event.
        """
        try:
            if (
                explicit_owner_approval is not True
                or not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
                or identity.caller.principal_id.startswith("plugin:")
                or domain not in ("knowledge","scheduler")
                or type(limit) is not int or not 1<=limit<=20
                or self._owner_pid!=os.getpid()
            ):
                _deny()
            self.host.recheck_thread_safe_by_host()
            feed=read_native_signed_core_events_by_host(
                host=self.host,identity=identity,
                domain=domain,cursor=cursor,limit=limit,
            )
            scope=self.host.effective_scope_by_host(identity)
            caller=identity.caller
            self.audit_by_host()
            forwarded=[]
            for item in feed["events"]:
                native_id=item["event_id"]
                event_name=item["event_name"]
                resource=item["resource_id"]
                handle="res_"+hashlib.sha256(_json([
                    domain,scope[0],scope[1],resource,
                ])).hexdigest()[:32]
                digest=hashlib.sha256(_json([
                    _SCHEMA,domain,native_id,event_name,
                    handle,item["occurred_utc"],caller.tenant_id,
                    caller.principal_id,
                ])).hexdigest()
                # Only reviewed, host-installed after_commit source event
                # declarations may enter the generic outbox; no arbitrary
                # plugin-supplied event name or payload passes through.
                point=self.outbox._surfaces.surface(caller,event_name)
                if point.kind!="event" or point.phase!="after_commit":
                    _deny()
                with self.outbox._connect() as db:
                    db.execute("PRAGMA synchronous=FULL")
                    db.execute("BEGIN IMMEDIATE")
                    meta,old=self._audit_locked(db)
                    link=old.get(native_id)
                    if link is not None:
                        if (
                            link["source_domain"]!=domain
                            or link["tenant_id"]!=caller.tenant_id
                            or link["principal_hash"]!=self.outbox._seal(
                                "principal",caller.tenant_id,
                                caller.principal_id,
                            )
                            or link["resource_hash"]!=self.outbox._seal(
                                "resource",caller.tenant_id,handle,
                            )
                            or link["event_name"]!=event_name
                            or link["payload_sha256"]!=digest
                        ):
                            _deny()
                        queued=link["queued_event_id"]
                    else:
                        if meta["count"]>=_MAX:
                            _deny()
                        receipt=self.outbox.append_under_domain_transaction(
                            db=db,core_caller=caller,
                            operation_id="op_"+native_id[4:],
                            event_name=event_name,resource_handle=handle,
                            payload_sha256=digest,
                        )
                        queued=receipt.event_id
                        seq=meta["count"]+1
                        principal=self.outbox._seal(
                            "principal",caller.tenant_id,
                            caller.principal_id,
                        )
                        hashed_resource=self.outbox._seal(
                            "resource",caller.tenant_id,handle,
                        )
                        mac=self._seal(
                            "link",meta["origin"],seq,native_id,queued,
                            domain,caller.tenant_id,principal,
                            hashed_resource,event_name,digest,
                            meta["tail_mac"],
                        )
                        db.execute(
                            "INSERT INTO v10_native_source_links("
                            "seq,native_event_id,queued_event_id,"
                            "source_domain,tenant_id,principal_hash,"
                            "resource_hash,event_name,payload_sha256,"
                            "previous_mac,row_mac) "
                            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                seq,native_id,queued,domain,caller.tenant_id,
                                principal,hashed_resource,event_name,digest,
                                meta["tail_mac"],mac,
                            ),
                        )
                        changed=db.execute(
                            "UPDATE v10_native_source_links_meta "
                            "SET count=?,tail_mac=?,meta_mac=? "
                            "WHERE id=1 AND count=? AND tail_mac=?",
                            (
                                seq,mac,self._seal(
                                    "meta",meta["origin"],seq,mac,
                                ),meta["count"],meta["tail_mac"],
                            ),
                        ).rowcount
                        if changed!=1:
                            _deny()
                forwarded.append({
                    "original_native_event_id":native_id,
                    "generic_queued_event_id":queued,
                })
            self.host.recheck_thread_safe_by_host()
            self.audit_by_host()
            return NativeCoreOutboxForwardReceipt(
                forwarded=tuple(forwarded),
                next_cursor=feed["next_cursor"],
                has_more=feed["has_more"],
            )
        except BaseException:
            _deny()


    def forward_page_by_host(
        self,*,identity:CoreRequestIdentity,domain:str,
        cursor:str|None=None,limit:int=20,
        explicit_owner_approval:bool=False,
    )->NativeCoreOutboxForwardReceipt:
        """Hold the exact Core persisted JWT session/revoke SQLite fence.

        No JSON actor selection or arbitrary verified identity is enough:
        even a once-valid identity whose original session was revoked must
        not create a NEW generic source materialization after revocation.
        """
        try:
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
            ):
                _deny()
            router=self.host.original_app.state.v10_core_files
            with router._original_session_guard(identity):
                return self._forward_page_under_signed_session(
                    identity=identity,domain=domain,cursor=cursor,
                    limit=limit,
                    explicit_owner_approval=explicit_owner_approval,
                )
        except BaseException:
            _deny()


    def prove_native_event_and_generic_link_by_host(
        self,*,identity:CoreRequestIdentity,domain:str,
        original_native_event_id:str,generic_queued_event_id:str,
        cursor:str|None=None,
    )->NativeCoreOutboxVerifiedSource:
        """Immutable source receipt checked BEFORE any eventual WIT attempt.

        The original signed authority session is live (not merely a JWT
        string), the original Knowledge/Scheduler source row and COMPLETE
        HMAC predecessor chain are intact, and the matching generic WAL
        event/link has its own separately keyed complete HMAC chain. No
        model, guest or provider can pick a source payload or resource
        scope. Returns opaque handles, authenticated typed metadata and a legacy numeric discriminator.
        """
        try:
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
                or identity.caller.principal_id.startswith("plugin:")
                or domain not in ("knowledge","scheduler")
                or type(original_native_event_id) is not str
                or _EVT.fullmatch(original_native_event_id) is None
                or type(generic_queued_event_id) is not str
                or _EVT.fullmatch(generic_queued_event_id) is None
                or self._owner_pid!=os.getpid()
            ):
                _deny()
            router=self.host.original_app.state.v10_core_files
            with router._original_session_guard(identity):
                self.host.recheck_thread_safe_by_host()
                source=read_native_signed_core_events_by_host(
                    host=self.host,identity=identity,
                    domain=domain,cursor=cursor,limit=30,
                )
                matching=[
                    event for event in source["events"]
                    if event["event_id"]==original_native_event_id
                ]
                if len(matching)!=1:
                    _deny()
                event=matching[0]
                scope=self.host.effective_scope_by_host(identity)
                if (
                    type(scope) is not tuple or len(scope)!=2
                    or not all(type(v) is str and v for v in scope)
                ):
                    _deny()
                handle="res_"+hashlib.sha256(_json([
                    domain,scope[0],scope[1],event["resource_id"],
                ])).hexdigest()[:32]
                digest=hashlib.sha256(_json([
                    _SCHEMA,domain,original_native_event_id,
                    event["event_name"],handle,event["occurred_utc"],
                    identity.caller.tenant_id,
                    identity.caller.principal_id,
                ])).hexdigest()
                self.audit_by_host()
                with self.outbox._connect(readonly=True) as db:
                    if (
                        db.execute("PRAGMA query_only").fetchone()[0]!=1
                        or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                    ):
                        _deny()
                    _,links=self._audit_locked(db)
                    link=links.get(original_native_event_id)
                    if (
                        link is None
                        or link["queued_event_id"]!=generic_queued_event_id
                        or link["source_domain"]!=domain
                        or link["tenant_id"]!=identity.caller.tenant_id
                        or link["event_name"]!=event["event_name"]
                        or not hmac.compare_digest(
                            link["principal_hash"],self.outbox._seal(
                                "principal",identity.caller.tenant_id,
                                identity.caller.principal_id,
                            ),
                        )
                        or not hmac.compare_digest(
                            link["resource_hash"],self.outbox._seal(
                                "resource",identity.caller.tenant_id,handle,
                            ),
                        )
                        or not hmac.compare_digest(
                            link["payload_sha256"],digest,
                        )
                    ):
                        _deny()
                self.host.recheck_thread_safe_by_host()
            # Build typed metadata solely from the exact HMAC-audited
            # source+link. No source body, raw resource ID, owner or time
            # string is disclosed. The authenticated context digest binds
            # source event time and owner without transferring them.
            typed=NativeEventPayloadV10(event_name=event["event_name"],
                event_id=generic_queued_event_id,resource_handle=handle,
                source_context_sha256=digest)
            typed.words()
            return NativeCoreOutboxVerifiedSource(
                original_native_event_id=original_native_event_id,
                queued_event_id=generic_queued_event_id,
                event_name=event["event_name"],
                resource_handle=handle,typed_payload=typed,
                deterministic_source_scalar=int(
                    original_native_event_id[4:6],16,
                ) & 7,
            )
        except BaseException:
            _deny()


__all__=("NativeCoreOutboxMaterializationDenied",
         "NativeCoreOutboxForwardReceipt",
         "NativeCoreOutboxVerifiedSource",
         "NativeCoreSourceEventMaterializer")

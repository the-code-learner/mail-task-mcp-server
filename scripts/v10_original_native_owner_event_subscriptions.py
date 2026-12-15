"""Persisted owner-reviewed native event subscriptions in the REAL Core outbox.

Core-only, no MCP tool or guest API. A subscription is a scoped, revocable
host HMAC ledger entry, NOT a plugin-installation grant, send consent,
effect execution, callback, replay claim or provider entitlement. The
original JWT/tenant/owner, native source and separate generic outbox are
reproven before approval and before every prospective pure WIT attempt.

All records reside in the already existing generic Core outbox SQLite FULL
WAL. The original signed Knowledge/Scheduler WAL remains strictly separate
and unchanged. Two-phase WIT delivery keeps its existing durable in_doubt
semantics; a revoke cannot reopen a burned guest attempt.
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
from typing import Any

from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from postmaster.plugin_authority_ledger_v10 import (
    verify_authority_under_broker_fence,
)
from postmaster.plugin_extension_surfaces_v10 import ActiveContribution
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.plugin_wit_extension_dispatch_v10 import CoreWitExtensionDispatcher
from v10_original_native_event_outbox_materializer import (
    NativeCoreSourceEventMaterializer,
    NativeCoreOutboxVerifiedSource,
)

_SCHEMA="postmaster.v10.original-owner-reviewed-native-event-subscriptions.v1"
_HASH=re.compile(r"[a-f0-9]{64}\Z")
_SUB=re.compile(r"sub_[a-f0-9]{32}\Z")
_EVT=re.compile(r"evt_[a-f0-9]{32}\Z")
_HANDLE=re.compile(r"res_[a-f0-9]{32}\Z")
_MAX=1024


class OriginalNativeEventSubscriptionDenied(PermissionError):
    """Fixed refusal; tenant/owner/session/selected Core resources private."""


def _deny()->None:
    raise OriginalNativeEventSubscriptionDenied(
        "signed original owner native event subscription denied"
    )


def _canon(obj:Any)->bytes:
    try:
        raw=json.dumps(
            [_SCHEMA,obj],sort_keys=True,ensure_ascii=True,
            separators=(",",":"),allow_nan=False,
        ).encode("ascii")
        if not 1<=len(raw)<=8192:
            _deny()
        return raw
    except BaseException:
        _deny()


@dataclass(frozen=True)
class OriginalOwnerNativeSubscription:
    subscription_id:str
    event_name:str
    installation_id:str
    approved_for_selected_resource:bool=True
    plugin_execution_or_replay_authorized:bool=False
    production_ready:bool=False


class OriginalOwnerNativeEventSubscriptionLedger:
    """HMAC WAL reviewed subscriptions; deny-only if stale or tampered."""

    def __init__(
        self,*,materializer:NativeCoreSourceEventMaterializer,
        dispatcher:CoreWitExtensionDispatcher,
        independent_host_hmac_key:bytes,
        explicit_development_opt_in:bool=False,
        initialize_mode:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or explicit_development_opt_in is not True
            or not isinstance(materializer,NativeCoreSourceEventMaterializer)
            or not isinstance(dispatcher,CoreWitExtensionDispatcher)
            or dispatcher._surfaces is not materializer.outbox._surfaces
            or dispatcher._authority is not materializer.host.access_bridge._authority
            or dispatcher._scoped._broker is not
               materializer.host.access_bridge._authority._broker
            or type(independent_host_hmac_key) is not bytes
            or len(independent_host_hmac_key)!=32
            or any(hmac.compare_digest(independent_host_hmac_key,k) for k in (
                materializer._key,materializer.outbox._key,
            ))
            or type(initialize_mode) is not bool
        ):
            _deny()
        self.materializer=materializer
        self.dispatcher=dispatcher
        self._key=independent_host_hmac_key
        self._pid=os.getpid()
        try:
            materializer.audit_by_host()
            if initialize_mode:
                with materializer.outbox._connect() as db:
                    db.execute("PRAGMA synchronous=FULL")
                    db.executescript("""
                        CREATE TABLE v10_owner_event_subscription_meta(
                            id INTEGER PRIMARY KEY CHECK(id=1),
                            origin TEXT NOT NULL,
                            count INTEGER NOT NULL,
                            tail_mac TEXT NOT NULL,
                            meta_mac TEXT NOT NULL
                        );
                        CREATE TABLE v10_owner_event_subscription_transitions(
                            seq INTEGER PRIMARY KEY,
                            subscription_id TEXT NOT NULL,
                            transition TEXT NOT NULL,
                            tenant_id TEXT NOT NULL,
                            owner_mac TEXT NOT NULL,
                            owner_scope_mac TEXT NOT NULL,
                            resource_mac TEXT NOT NULL,
                            event_name TEXT NOT NULL,
                            source_domain TEXT NOT NULL,
                            source_event_id TEXT NOT NULL,
                            generic_event_id TEXT NOT NULL,
                            plugin_id TEXT NOT NULL,
                            installation_id TEXT NOT NULL,
                            artifact_sha256 TEXT NOT NULL,
                            generation INTEGER NOT NULL,
                            schema_digest TEXT NOT NULL,
                            occurred_utc TEXT NOT NULL,
                            previous_mac TEXT NOT NULL,
                            row_mac TEXT NOT NULL
                        );
                        CREATE UNIQUE INDEX v10_owner_sub_one_approval
                        ON v10_owner_event_subscription_transitions(
                            subscription_id,transition
                        );
                    """)
                    origin=secrets.token_hex(32)
                    prev="0"*64
                    db.execute(
                        "INSERT INTO v10_owner_event_subscription_meta"
                        "(id,origin,count,tail_mac,meta_mac) VALUES"
                        "(1,?,?,?,?)",
                        (origin,0,prev,self._seal("meta",origin,0,prev)),
                    )
            self.audit_by_host()
        except BaseException:
            _deny()

    def _seal(self,*parts:Any)->str:
        return hmac.new(
            self._key,_canon(list(parts)),hashlib.sha256,
        ).hexdigest()

    def _locked_audit(self,db:sqlite3.Connection)->tuple[dict,dict]:
        row=db.execute(
            "SELECT origin,count,tail_mac,meta_mac "
            "FROM v10_owner_event_subscription_meta WHERE id=1"
        ).fetchone()
        if row is None:
            _deny()
        meta=dict(row)
        if (
            type(meta["origin"]) is not str
            or _HASH.fullmatch(meta["origin"]) is None
            or type(meta["count"]) is not int
            or not 0<=meta["count"]<=_MAX
            or type(meta["tail_mac"]) is not str
            or _HASH.fullmatch(meta["tail_mac"]) is None
            or not hmac.compare_digest(
                meta["meta_mac"],self._seal(
                    "meta",meta["origin"],meta["count"],meta["tail_mac"],
                ),
            )
        ):
            _deny()
        previous="0"*64
        active={}
        for count,r in enumerate(db.execute(
            "SELECT * FROM v10_owner_event_subscription_transitions ORDER BY seq"
        ),start=1):
            item=dict(r)
            if (
                count>_MAX or item["seq"]!=count
                or item["transition"] not in ("approve","revoke")
                or type(item["subscription_id"]) is not str
                or _SUB.fullmatch(item["subscription_id"]) is None
                or type(item["tenant_id"]) is not str
                or not item["tenant_id"]
                or item["source_domain"] not in ("knowledge","scheduler")
                or type(item["event_name"]) is not str
                or len(item["event_name"])>80
                or type(item["generation"]) is not int
                or not 1<=item["generation"]<=1_000_000
                or any(
                    type(item[k]) is not str or _HASH.fullmatch(item[k]) is None
                    for k in (
                        "owner_mac","owner_scope_mac","resource_mac",
                        "artifact_sha256","schema_digest",
                        "previous_mac","row_mac",
                    )
                )
                or any(
                    type(item[k]) is not str or _EVT.fullmatch(item[k]) is None
                    for k in ("source_event_id","generic_event_id")
                )
                or item["previous_mac"]!=previous
            ):
                _deny()
            expected=self._seal(
                "transition",meta["origin"],count,item["subscription_id"],
                item["transition"],item["tenant_id"],item["owner_mac"],
                item["owner_scope_mac"],item["resource_mac"],item["event_name"],
                item["source_domain"],item["source_event_id"],
                item["generic_event_id"],item["plugin_id"],
                item["installation_id"],item["artifact_sha256"],
                item["generation"],item["schema_digest"],
                item["occurred_utc"],previous,
            )
            if not hmac.compare_digest(item["row_mac"],expected):
                _deny()
            key=item["subscription_id"]
            old=active.get(key)
            if item["transition"]=="approve":
                if old is not None:
                    _deny()
            else:
                if old is None or old["transition"]!="approve":
                    _deny()
                immutable=(
                    "subscription_id","tenant_id","owner_mac",
                    "owner_scope_mac","resource_mac","event_name",
                    "source_domain","source_event_id","generic_event_id",
                    "plugin_id","installation_id","artifact_sha256",
                    "generation","schema_digest",
                )
                if any(old[k]!=item[k] for k in immutable):
                    _deny()
            source=db.execute(
                "SELECT tenant,event_name,schema_digest,principal_hash,"
                "resource_hash FROM v10_extension_events WHERE event_id=?",
                (item["generic_event_id"],),
            ).fetchone()
            if (
                source is None or source["tenant"]!=item["tenant_id"]
                or source["event_name"]!=item["event_name"]
                or source["schema_digest"]!=item["schema_digest"]
                or source["principal_hash"]!=item["owner_mac"]
                or source["resource_hash"]!=item["resource_mac"]
            ):
                _deny()
            active[key]=item
            previous=expected
        if (
            len(active)>_MAX
            or sum(1 for _ in db.execute(
                "SELECT 1 FROM v10_owner_event_subscription_transitions"
            ))!=meta["count"]
            or not hmac.compare_digest(previous,meta["tail_mac"])
        ):
            _deny()
        return meta,active

    def audit_by_host(self)->dict[str,Any]:
        try:
            if self._pid!=os.getpid():
                _deny()
            self.materializer.audit_by_host()
            with self.materializer.outbox._connect(readonly=True) as db:
                if (
                    db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                meta,items=self._locked_audit(db)
            return {
                "kind":_SCHEMA,
                "HMAC_signed_owner_subscription_transitions":meta["count"],
                "approved_selected_subscriptions":sum(
                    r["transition"]=="approve" for r in items.values()
                ),
                "revoked_selected_subscriptions":sum(
                    r["transition"]=="revoke" for r in items.values()
                ),
                "same_generic_SQLite_FULL_WAL":True,
                "original_native_source_independently_verified":True,
                "guest_or_provider_execution_enabled":False,
                "automatic_WIT_retry_enabled":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()

    def assert_live_under_generic_arm_transaction_by_host(
        self,db:sqlite3.Connection,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        queued_event_id:str,
    )->None:
        """Atomic signed subscription consent fence with the handoff WAL.

        MUST be called only by trusted CoreGenericEventHandoffV10 under
        the original generic Core outbox SAME SQLite BEGIN IMMEDIATE that
        writes one-use in_doubt or accepted, with PRAGMA synchronous=FULL. It does NOT
        create a new JWT/broker connection, spawn a guest or perform an
        external effect. Concurrent owner revocation on this SAME WAL
        cannot commit between this check and the durable arm/ack transition.
        """
        try:
            if (
                self._pid!=os.getpid()
                or not isinstance(db,sqlite3.Connection)
                or not db.in_transaction
                or not isinstance(contribution,ActiveContribution)
                or not isinstance(caller,TrustedCaller)
                or type(caller.principal_id) is not str
                or not caller.principal_id
                or caller.principal_id.startswith("plugin:")
                or type(caller.tenant_id) is not str
                or not caller.tenant_id
                or contribution.tenant_id!=caller.tenant_id
                or type(generation) is not int
                or generation!=self.dispatcher._generation
                or type(queued_event_id) is not str
                or _EVT.fullmatch(queued_event_id) is None
            ):
                _deny()
            # This also verifies exact trusted SQLite inode, WAL, FULL
            # sync durability and that the caller ALREADY owns a writer
            # transaction, never a faked duplicate source DB handle.
            self.materializer.outbox._check_domain_connection(db)
            _,links=self.materializer._audit_locked(db)
            _,subscriptions=self._locked_audit(db)
            queued=db.execute(
                "SELECT tenant,event_name,schema_digest,principal_hash,"
                "resource_hash FROM v10_extension_events WHERE event_id=?",
                (queued_event_id,),
            ).fetchone()
            if queued is None or queued["tenant"]!=caller.tenant_id:
                _deny()
            principal_hash=self.materializer.outbox._seal(
                "principal",caller.tenant_id,caller.principal_id,
            )
            if not hmac.compare_digest(
                principal_hash,queued["principal_hash"],
            ):
                _deny()
            link=[r for r in links.values()
                  if r["queued_event_id"]==queued_event_id]
            if len(link)!=1:
                _deny()
            source=link[0]
            if (
                source["tenant_id"]!=caller.tenant_id
                or source["principal_hash"]!=principal_hash
                or source["resource_hash"]!=queued["resource_hash"]
                or source["event_name"]!=queued["event_name"]
            ):
                _deny()
            eligible=[
                row for row in subscriptions.values()
                if (
                    row["transition"]=="approve"
                    and row["tenant_id"]==caller.tenant_id
                    and row["owner_mac"]==principal_hash
                    and row["resource_mac"]==queued["resource_hash"]
                    and row["source_domain"]==source["source_domain"]
                    and row["source_event_id"]==source["native_event_id"]
                    and row["generic_event_id"]==queued_event_id
                    and row["event_name"]==queued["event_name"]
                    and row["schema_digest"]==queued["schema_digest"]
                    and row["plugin_id"]==contribution.identity.plugin_id
                    and row["installation_id"]==
                        contribution.identity.installation_id
                    and row["artifact_sha256"]==
                        contribution.identity.artifact_sha256
                    and row["generation"]==generation
                    and row["event_name"]==
                        contribution.declaration.surface_name
                    and contribution.declaration.export_name=="on_event"
                )
            ]
            if len(eligible)!=1:
                _deny()
        except BaseException:
            _deny()

    def _approved_source(
        self,*,identity:CoreRequestIdentity,
        contribution:ActiveContribution,domain:str,
        source_event_id:str,generic_event_id:str,
    )->tuple[NativeCoreOutboxVerifiedSource,tuple[str,str]]:
        if (
            not isinstance(identity,CoreRequestIdentity)
            or not identity.host_session_id
            or identity.caller.principal_id.startswith("plugin:")
            or not isinstance(contribution,ActiveContribution)
            or contribution.tenant_id!=identity.caller.tenant_id
            or contribution.identity.plugin_id!="com.postmaster.extensions"
            or contribution.identity.installation_id!="inst_extensions123"
            or contribution.declaration.export_name!="on_event"
            or type(contribution.generation) is not int
            or contribution.generation<1
            or domain not in ("knowledge","scheduler")
        ):
            _deny()
        proof=self.materializer.prove_native_event_and_generic_link_by_host(
            identity=identity,domain=domain,
            original_native_event_id=source_event_id,
            generic_queued_event_id=generic_event_id,
        )
        point=self.dispatcher._authorize_surface(
            identity.caller,contribution,"event",proof.resource_handle,
        )
        if (
            point.kind!="event" or point.phase!="after_commit"
            or point.name!=proof.event_name
            or contribution.declaration.surface_name!=proof.event_name
        ):
            _deny()
        # The real broker checks active installation, original JWT/owner
        # resource grant AND original selected scope in one SQLite write
        # barrier. This is a preflight: WIT itself must RECHECK post-IPC.
        service,operation=point.required_capability.rsplit(".",1)
        request=PermissionRequest(
            service,operation,proof.resource_handle,
        )
        authority=self.dispatcher._authority
        ticket=authority.issue_ticket(
            identity.caller,contribution.identity,
            host_session_id=identity.host_session_id,
            resource_id=proof.resource_handle,
            capability=point.required_capability,
        )
        if ticket.installation_generation!=self.dispatcher._generation:
            _deny()
        installation=ScopedInstallation.from_host(
            identity.caller.tenant_id,
            contribution.identity,self.dispatcher._generation,
        )
        decision=self.dispatcher._scoped.authorize(installation,request)
        broker=self.dispatcher._scoped._broker
        with broker._lock,broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            verify_authority_under_broker_fence(
                db,ticket,caller=identity.caller,
                artifact=contribution.identity,
                resource_id=proof.resource_handle,
                capability=point.required_capability,
            )
            self.dispatcher._scoped.verify_decision_under_broker_fence(
                db,decision,request,
            )
        scope=self.materializer.host.effective_scope_by_host(identity)
        if (
            type(scope) is not tuple or len(scope)!=2
            or not all(type(v) is str and v for v in scope)
            or _HANDLE.fullmatch(proof.resource_handle) is None
        ):
            _deny()
        return proof,scope

    def _subscription_parts(
        self,*,identity:CoreRequestIdentity,
        contribution:ActiveContribution,proof:NativeCoreOutboxVerifiedSource,
        scope:tuple[str,str],domain:str,
    )->tuple[str,str,str,str]:
        tenant=identity.caller.tenant_id
        owner_mac=self.materializer.outbox._seal(
            "principal",tenant,identity.caller.principal_id,
        )
        resource_mac=self.materializer.outbox._seal(
            "resource",tenant,proof.resource_handle,
        )
        scope_mac=self._seal(
            "scope",tenant,identity.caller.principal_id,scope[0],scope[1],
        )
        sub_id="sub_"+self._seal(
            "id",tenant,owner_mac,scope_mac,resource_mac,
            domain,proof.event_name,
            contribution.identity.plugin_id,
            contribution.identity.installation_id,
            contribution.identity.artifact_sha256,
            self.dispatcher._generation,
        )[:32]
        return sub_id,owner_mac,resource_mac,scope_mac

    def _write_transition(
        self,*,subscription_id:str,transition:str,
        identity:CoreRequestIdentity,contribution:ActiveContribution,
        proof:NativeCoreOutboxVerifiedSource,scope:tuple[str,str],
        domain:str,
    )->None:
        sub_id,owner_mac,resource_mac,scope_mac=self._subscription_parts(
            identity=identity,contribution=contribution,proof=proof,
            scope=scope,domain=domain,
        )
        if sub_id!=subscription_id:
            _deny()
        router=self.materializer.host.original_app.state.v10_core_files
        with router._original_session_guard(identity):
            self.materializer.host.recheck_thread_safe_by_host()
            with self.materializer.outbox._connect() as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                meta,entries=self._locked_audit(db)
                old=entries.get(sub_id)
                if transition=="approve":
                    if old is not None:
                        _deny()
                elif (
                    transition!="revoke" or old is None
                    or old["transition"]!="approve"
                    or old["source_event_id"]!=proof.original_native_event_id
                    or old["generic_event_id"]!=proof.queued_event_id
                ):
                    _deny()
                if meta["count"]>=_MAX:
                    _deny()
                # Owner must be able to REVOKE prior consent even after
                # plugin uninstall or a scoped grant was already revoked.
                # Never re-open a disabled installation just to clean up
                # a stale approved subscription; the prior HMAC row pins
                # its exact signed WIT contract digest.
                if transition=="revoke":
                    schema_digest=old["schema_digest"]
                else:
                    point=self.dispatcher._surfaces.surface(
                        identity.caller,proof.event_name,
                    )
                    schema_digest=point.schema_digest
                seq=meta["count"]+1
                stamp=datetime.now(timezone.utc).isoformat()
                values=(
                    sub_id,transition,identity.caller.tenant_id,owner_mac,
                    scope_mac,resource_mac,proof.event_name,domain,
                    proof.original_native_event_id,proof.queued_event_id,
                    contribution.identity.plugin_id,
                    contribution.identity.installation_id,
                    contribution.identity.artifact_sha256,
                    self.dispatcher._generation,schema_digest,
                    stamp,meta["tail_mac"],
                )
                mac=self._seal(
                    "transition",meta["origin"],seq,*values,
                )
                db.execute(
                    "INSERT INTO v10_owner_event_subscription_transitions("
                    "seq,subscription_id,transition,tenant_id,owner_mac,"
                    "owner_scope_mac,resource_mac,event_name,source_domain,"
                    "source_event_id,generic_event_id,plugin_id,"
                    "installation_id,artifact_sha256,generation,"
                    "schema_digest,occurred_utc,previous_mac,row_mac)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (seq,*values,mac),
                )
                updated=db.execute(
                    "UPDATE v10_owner_event_subscription_meta "
                    "SET count=?,tail_mac=?,meta_mac=? "
                    "WHERE id=1 AND count=? AND tail_mac=?",
                    (seq,mac,self._seal(
                        "meta",meta["origin"],seq,mac,
                    ),meta["count"],meta["tail_mac"]),
                ).rowcount
                if updated!=1:
                    _deny()

    def approve_selected_by_host(
        self,*,identity:CoreRequestIdentity,
        contribution:ActiveContribution,domain:str,
        original_native_event_id:str,generic_queued_event_id:str,
        explicit_owner_approval:bool=False,
    )->OriginalOwnerNativeSubscription:
        try:
            if explicit_owner_approval is not True or self._pid!=os.getpid():
                _deny()
            proof,scope=self._approved_source(
                identity=identity,contribution=contribution,domain=domain,
                source_event_id=original_native_event_id,
                generic_event_id=generic_queued_event_id,
            )
            sub_id,_,_,_=self._subscription_parts(
                identity=identity,contribution=contribution,
                proof=proof,scope=scope,domain=domain,
            )
            self._write_transition(
                subscription_id=sub_id,transition="approve",
                identity=identity,contribution=contribution,
                proof=proof,scope=scope,domain=domain,
            )
            self.audit_by_host()
            return OriginalOwnerNativeSubscription(
                subscription_id=sub_id,event_name=proof.event_name,
                installation_id=contribution.identity.installation_id,
            )
        except BaseException:
            _deny()

    def revoke_selected_by_host(
        self,*,identity:CoreRequestIdentity,
        contribution:ActiveContribution,domain:str,
        original_native_event_id:str,generic_queued_event_id:str,
        subscription_id:str,explicit_owner_approval:bool=False,
    )->None:
        try:
            if (
                explicit_owner_approval is not True
                or type(subscription_id) is not str
                or _SUB.fullmatch(subscription_id) is None
                or self._pid!=os.getpid()
            ):
                _deny()
            # Deliberately do NOT require current plugin installation
            # or a live scoped grant merely to REVOKE an earlier owner
            # approval. Only original signed source/tenant/owner proof and
            # the already HMAC-recorded exact prior grant ID are needed.
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
                or identity.caller.principal_id.startswith("plugin:")
                or not isinstance(contribution,ActiveContribution)
                or contribution.tenant_id!=identity.caller.tenant_id
                or domain not in ("knowledge","scheduler")
                or type(original_native_event_id) is not str
                or _EVT.fullmatch(original_native_event_id) is None
                or type(generic_queued_event_id) is not str
                or _EVT.fullmatch(generic_queued_event_id) is None
            ):
                _deny()
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=identity,domain=domain,
                original_native_event_id=original_native_event_id,
                generic_queued_event_id=generic_queued_event_id,
            )
            if proof.event_name!=contribution.declaration.surface_name:
                _deny()
            scope=self.materializer.host.effective_scope_by_host(identity)
            if (
                type(scope) is not tuple or len(scope)!=2
                or not all(type(v) is str and v for v in scope)
            ):
                _deny()
            self._write_transition(
                subscription_id=subscription_id,transition="revoke",
                identity=identity,contribution=contribution,
                proof=proof,scope=scope,domain=domain,
            )
            self.audit_by_host()
        except BaseException:
            _deny()

    def authorize_original_native_event_by_host(
        self,*,identity:CoreRequestIdentity,
        contribution:ActiveContribution,domain:str,
        original_native_event_id:str,generic_queued_event_id:str,
    )->bool:
        """Source proof AND persisted consent AND live scoped grant every time.

        Called by the ORIGINAL WIT event preflight, not a standalone
        authorization: the irreversible handoff and original authority
        revalidation remain mandatory. No API selects owner or tenant.
        """
        try:
            if self._pid!=os.getpid():
                _deny()
            proof,scope=self._approved_source(
                identity=identity,contribution=contribution,domain=domain,
                source_event_id=original_native_event_id,
                generic_event_id=generic_queued_event_id,
            )
            sub_id,owner_mac,resource_mac,scope_mac=(
                self._subscription_parts(
                    identity=identity,contribution=contribution,
                    proof=proof,scope=scope,domain=domain,
                )
            )
            self.audit_by_host()
            with self.materializer.outbox._connect(readonly=True) as db:
                _,entries=self._locked_audit(db)
                row=entries.get(sub_id)
                point=self.dispatcher._surfaces.surface(
                    identity.caller,proof.event_name,
                )
                if (
                    row is None or row["transition"]!="approve"
                    or row["tenant_id"]!=identity.caller.tenant_id
                    or row["owner_mac"]!=owner_mac
                    or row["resource_mac"]!=resource_mac
                    or row["owner_scope_mac"]!=scope_mac
                    or row["schema_digest"]!=point.schema_digest
                    or row["generation"]!=self.dispatcher._generation
                    or row["plugin_id"]!=contribution.identity.plugin_id
                    or row["installation_id"]!=contribution.identity.installation_id
                    or row["artifact_sha256"]!=contribution.identity.artifact_sha256
                    or row["source_domain"]!=domain
                    or row["event_name"]!=proof.event_name
                ):
                    _deny()
            return True
        except BaseException:
            _deny()


__all__=(
    "OriginalNativeEventSubscriptionDenied",
    "OriginalOwnerNativeSubscription",
    "OriginalOwnerNativeEventSubscriptionLedger",
)

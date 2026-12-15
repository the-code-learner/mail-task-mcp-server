"""Host-only v10 GENERIC event handoff ledger: one irreversible attempt.

This does not execute WIT guests, retry, deliver, pull payloads or start a
background dispatcher. It durably commits prepared -> in_doubt BEFORE a
separate trusted host may call an external plugin. A crash at any subsequent
point leaves in_doubt and MUST NOT auto-retry, even if the guest may never
have received anything. Explicit externally verified acceptance or manual
review can append a terminal record, but neither can rearm the original.
All persistent data is stored in the SAME WAL SQLite as the source event
outbox so source rows and target attempt state share host atomicity.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime,timezone
import hmac
import json
import os
import re
import sqlite3
from typing import Callable

from .plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,CoreV10EventOutboxDenied,
)
from .plugin_extension_surfaces_v10 import (
    ActiveContribution,Surface,SurfaceDenied,
)
from .plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

_KINDS=("prepared","in_doubt","accepted","operator_review")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_EVT=re.compile(r"evt_[a-f0-9]{32}\Z")
_SCHEMA="postmaster.v10.generic-core-event-handoff.v1"
_MAX=150000


class CoreV10EventHandoffDenied(RuntimeError):
    """Fixed redacted no-replay error; no tenant, mail or host secret."""


def _deny()->None:
    raise CoreV10EventHandoffDenied(
        "v10 original Core event handoff refused; automatic replay forbidden"
    )


@dataclass(frozen=True)
class CoreEventHandoffReceiptV10:
    claim_hash:str
    status:str
    attempt_count:int
    signed_source_event_verified:bool=True
    plugin_executed:bool=False
    auto_retry_or_dispatch_authorized:bool=False
    production_ready:bool=False


class CoreGenericEventHandoffV10:
    """One-use HMAC-sealed handoff; real WIT dispatch is intentionally absent."""

    def __init__(
        self,*,source:CoreGenericTransactionalEventOutboxV10,
        host_hmac_key:bytes,
        original_installation_active:Callable[
            [TrustedCaller,ActiveContribution,int],bool,
        ],
        owner_scoped_event_access:Callable[
            [TrustedCaller,ActiveContribution,Surface],bool,
        ],
        explicit_development_opt_in:bool=False,
        initialize_mode:bool=False,
        owner_subscription_arm_guard:Callable[
            [sqlite3.Connection,TrustedCaller,ActiveContribution,int,str],None
        ]|None=None,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or explicit_development_opt_in is not True
            or not isinstance(source,CoreGenericTransactionalEventOutboxV10)
            or type(host_hmac_key) is not bytes
            or not 32<=len(host_hmac_key)<=64
            or hmac.compare_digest(host_hmac_key,source._key)
            or not callable(original_installation_active)
            or not callable(owner_scoped_event_access)
            or type(initialize_mode) is not bool
            or owner_subscription_arm_guard is not None
               and not callable(owner_subscription_arm_guard)
        ):
            _deny()
        self.source=source
        self._key=host_hmac_key
        self._installation_active=original_installation_active
        self._owner_grant=owner_scoped_event_access
        # The optional TRUSTED Core owner subscription guard runs ONLY
        # inside the SAME generic outbox FULL WAL BEGIN IMMEDIATE that
        # writes the irreversible in_doubt transition, before guest IPC.
        # Legacy fixture-only handoffs remain unchanged by default.
        self._owner_subscription_arm_guard=owner_subscription_arm_guard
        source.audit_all()
        if initialize_mode:
            try:
                with self._connect() as db:
                    db.executescript(
                        "CREATE TABLE v10_event_handoff_meta("
                        "id INTEGER PRIMARY KEY CHECK(id=1),"
                        "origin TEXT NOT NULL,count INTEGER NOT NULL,"
                        "tail_mac TEXT NOT NULL,mode_mac TEXT NOT NULL);"
                        "CREATE TABLE v10_event_handoff_transitions("
                        "seq INTEGER PRIMARY KEY,"
                        "claim_hash TEXT NOT NULL,"
                        "source_event TEXT NOT NULL,"
                        "tenant TEXT NOT NULL,"
                        "plugin_id TEXT NOT NULL,"
                        "installation_id TEXT NOT NULL,"
                        "artifact_sha256 TEXT NOT NULL,"
                        "generation INTEGER NOT NULL,"
                        "surface_name TEXT NOT NULL,"
                        "schema_digest TEXT NOT NULL,"
                        "state TEXT NOT NULL,"
                        "evidence_sha256 TEXT NOT NULL,"
                        "occurred_utc TEXT NOT NULL,"
                        "previous_mac TEXT NOT NULL,"
                        "row_mac TEXT NOT NULL);"
                        "CREATE UNIQUE INDEX v10_event_one_prepare "
                        "ON v10_event_handoff_transitions("
                        "source_event,tenant,plugin_id)"
                        "WHERE state='prepared';"
                    )
                    import secrets
                    origin=secrets.token_hex(32)
                    prev="0"*64
                    db.execute(
                        "INSERT INTO v10_event_handoff_meta"
                        "(id,origin,count,tail_mac,mode_mac)"
                        "VALUES(1,?,?,?,?)",
                        (origin,0,prev,self._seal("mode",origin,0,prev)),
                    )
            except sqlite3.Error:
                _deny()
        self.audit_all()

    def _seal(self,*parts:object)->str:
        raw=json.dumps(
            [_SCHEMA,*parts],
            separators=(",",":"),ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(self._key,raw,"sha256").hexdigest()

    def _connect(self,*,readonly:bool=False):
        # A caller cannot supply a path; it is the exact trusted source
        # Core domain SQLite, opened through the host-only original object.
        from contextlib import contextmanager,closing
        @contextmanager
        def use():
            with closing(self.source._connect(readonly=readonly)) as db:
                # The SQLite connection context commits successful host-only
                # bootstrap or arm and rolls back a failed transition before
                # the descriptor is closed. Reader opens in query_only mode.
                with db:
                    if not readonly:
                        db.execute("PRAGMA synchronous=FULL")
                    if db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal":
                        _deny()
                    yield db
        return use()

    def _authorize(
        self,caller:TrustedCaller,
        contribution:ActiveContribution,
        generation:int,
    )->Surface:
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(contribution,ActiveContribution)
            or not isinstance(contribution.identity,VerifiedArtifact)
            or type(generation) is not int or not 1<=generation<=1_000_000
            or type(caller.principal_id) is not str
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
            or type(caller.tenant_id) is not str
            or contribution.tenant_id!=caller.tenant_id
        ):
            _deny()
        try:
            if self._installation_active(caller,contribution,generation) is not True:
                _deny()
            point=self.source._surfaces.authorize_dispatch(
                caller,contribution,expected_kind="event",
                may_consume=lambda c,e,s:(
                    self._owner_grant(c,e,s) is True
                    and self._installation_active(c,e,generation) is True
                ),
            )
            if point.phase!="after_commit":
                _deny()
            return point
        except (SurfaceDenied,ValueError,TypeError):
            _deny()

    def _read_event(
        self,db:sqlite3.Connection,event_id:str,tenant:str,
        point:Surface,
    )->None:
        row=db.execute(
            "SELECT tenant,event_name,schema_digest FROM v10_extension_events"
            " WHERE event_id=?",
            (event_id,),
        ).fetchone()
        if (
            row is None or row["tenant"]!=tenant
            or row["event_name"]!=point.name
            or row["schema_digest"]!=point.schema_digest
        ):
            _deny()

    def _audit_locked(self,db:sqlite3.Connection)->tuple[dict,dict[str,dict]]:
        raw=db.execute(
            "SELECT origin,count,tail_mac,mode_mac"
            " FROM v10_event_handoff_meta WHERE id=1"
        ).fetchone()
        if raw is None:
            _deny()
        meta=dict(raw)
        if (
            not isinstance(meta["origin"],str)
            or not _SHA.fullmatch(meta["origin"])
            or type(meta["count"]) is not int
            or not 0<=meta["count"]<=_MAX
            or not isinstance(meta["tail_mac"],str)
            or not _SHA.fullmatch(meta["tail_mac"])
            or not hmac.compare_digest(
                meta["mode_mac"],
                self._seal(
                    "mode",meta["origin"],meta["count"],meta["tail_mac"],
                ),
            )
        ):
            _deny()
        previous="0"*64
        targets={}
        seen_prepared=set()
        count=0
        for row in db.execute(
            "SELECT * FROM v10_event_handoff_transitions ORDER BY seq"
        ):
            count+=1
            if count>_MAX:
                _deny()
            r=dict(row)
            target=r["claim_hash"]
            if (
                r["seq"]!=count or not _SHA.fullmatch(target)
                or not _EVT.fullmatch(r["source_event"])
                or not _SHA.fullmatch(r["artifact_sha256"])
                or not _SHA.fullmatch(r["schema_digest"])
                or not _SHA.fullmatch(r["previous_mac"])
                or not _SHA.fullmatch(r["row_mac"])
                or r["previous_mac"]!=previous
                or r["state"] not in _KINDS
                or type(r["generation"]) is not int
                or not 1<=r["generation"]<=1_000_000
                or r["evidence_sha256"]!=""
                and not _SHA.fullmatch(r["evidence_sha256"])
            ):
                _deny()
            expected_target=self._seal(
                "target",meta["origin"],r["tenant"],r["source_event"],
                r["plugin_id"],r["installation_id"],
                r["artifact_sha256"],r["generation"],
                r["surface_name"],r["schema_digest"],
            )
            if not hmac.compare_digest(expected_target,target):
                _deny()
            fields=(
                "source_event","tenant","plugin_id","installation_id",
                "artifact_sha256","generation","surface_name","schema_digest",
            )
            old=targets.get(target)
            if old is not None and any(r[f]!=old[f] for f in fields):
                _deny()
            key=(r["source_event"],r["tenant"],r["plugin_id"])
            if r["state"]=="prepared":
                if target in targets or key in seen_prepared or r["evidence_sha256"]:
                    _deny()
                seen_prepared.add(key)
            elif (
                old is None
                or old["state"] not in (
                    ("prepared",) if r["state"]=="in_doubt" else
                    ("in_doubt",) if r["state"] in ("accepted","operator_review")
                    else ()
                )
                or (r["state"]=="in_doubt" and r["evidence_sha256"])
                or (r["state"] in ("accepted","operator_review")
                    and not r["evidence_sha256"])
            ):
                _deny()
            mac=self._seal(
                "transition",meta["origin"],r["seq"],target,
                *[r[k] for k in fields],
                r["state"],r["evidence_sha256"],
                r["occurred_utc"],previous,
            )
            if not hmac.compare_digest(mac,r["row_mac"]):
                _deny()
            # Verify the original Core source row and schema are intact even
            # after an old plugin has been uninstalled. No replay permission.
            source=db.execute(
                "SELECT tenant,event_name,schema_digest "
                "FROM v10_extension_events WHERE event_id=?",
                (r["source_event"],),
            ).fetchone()
            if (
                source is None or source["tenant"]!=r["tenant"]
                or source["event_name"]!=r["surface_name"]
                or source["schema_digest"]!=r["schema_digest"]
            ):
                _deny()
            targets[target]=r
            previous=mac
        if count!=meta["count"] or not hmac.compare_digest(
            previous,meta["tail_mac"],
        ):
            _deny()
        return meta,targets

    def _append_locked(
        self,db:sqlite3.Connection,meta:dict,
        *,target:str,event_id:str,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        point:Surface,state:str,evidence:str,
    )->CoreEventHandoffReceiptV10:
        now=datetime.now(timezone.utc).isoformat()
        n=meta["count"]+1
        art=contribution.identity
        fields=(event_id,caller.tenant_id,art.plugin_id,
                art.installation_id,art.artifact_sha256,generation,
                point.name,point.schema_digest)
        mac=self._seal(
            "transition",meta["origin"],n,target,*fields,
            state,evidence,now,meta["tail_mac"],
        )
        db.execute(
            "INSERT INTO v10_event_handoff_transitions("
            "seq,claim_hash,source_event,tenant,plugin_id,"
            "installation_id,artifact_sha256,generation,surface_name,"
            "schema_digest,state,evidence_sha256,occurred_utc,"
            "previous_mac,row_mac) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (n,target,*fields,state,evidence,now,meta["tail_mac"],mac),
        )
        changed=db.execute(
            "UPDATE v10_event_handoff_meta "
            "SET count=?,tail_mac=?,mode_mac=? "
            "WHERE id=1 AND count=? AND tail_mac=?",
            (
                n,mac,self._seal("mode",meta["origin"],n,mac),
                meta["count"],meta["tail_mac"],
            ),
        ).rowcount
        if changed!=1:
            _deny()
        return CoreEventHandoffReceiptV10(
            claim_hash=target,status=state,
            attempt_count=1 if state!="prepared" else 0,
        )

    def _transition(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        event_id:str,claim_hash:str|None,
        new_state:str,evidence_sha256:str="",
        explicitly_approved:bool=False,
        externally_verified_outcome:bool=False,
    )->CoreEventHandoffReceiptV10:
        if (
            type(event_id) is not str or not _EVT.fullmatch(event_id)
            or type(claim_hash) not in (str,type(None))
            or claim_hash is not None and not _SHA.fullmatch(claim_hash)
            or new_state not in _KINDS
            or type(explicitly_approved) is not bool
            or type(externally_verified_outcome) is not bool
            or type(evidence_sha256) is not str
        ):
            _deny()
        if new_state=="prepared":
            if not explicitly_approved or evidence_sha256 or claim_hash is not None:
                _deny()
        elif new_state=="in_doubt":
            if not explicitly_approved or evidence_sha256 or claim_hash is None:
                _deny()
        elif new_state in ("accepted","operator_review"):
            if (
                not explicitly_approved or claim_hash is None
                or not _SHA.fullmatch(evidence_sha256)
                or (new_state=="accepted" and not externally_verified_outcome)
                or (new_state=="operator_review" and externally_verified_outcome)
            ):
                _deny()
        else:
            _deny()
        # Verify the entire source event HMAC chain BEFORE acquiring the
        # second logical ledger lock; both tables share one WAL SQLite file.
        self.source.audit_all()
        point=self._authorize(caller,contribution,generation)
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                meta,targets=self._audit_locked(db)
                self._read_event(db,event_id,caller.tenant_id,point)
                art=contribution.identity
                target=self._seal(
                    "target",meta["origin"],caller.tenant_id,event_id,
                    art.plugin_id,art.installation_id,
                    art.artifact_sha256,generation,point.name,
                    point.schema_digest,
                )
                if claim_hash is not None and not hmac.compare_digest(
                    claim_hash,target,
                ):
                    _deny()
                old=targets.get(target)
                if new_state=="prepared":
                    if old is not None or any(
                        r["source_event"]==event_id
                        and r["tenant"]==caller.tenant_id
                        and r["plugin_id"]==art.plugin_id
                        for r in targets.values()
                    ):
                        _deny()
                elif old is None or old["state"]!=(
                    "prepared" if new_state=="in_doubt" else "in_doubt"
                ):
                    _deny()
                if (
                    new_state in ("in_doubt","accepted")
                    and self._owner_subscription_arm_guard is not None
                ):
                    # A concurrent owner revoke on this SAME generic Core
                    # SQLite WAL either commits BEFORE this BEGIN IMMEDIATE
                    # (and the HMAC guard DENIES arming or acceptance) or
                    # blocks until the transition is durable. A revoke
                    # after WIT but before acknowledgement leaves in_doubt.
                    # Operator review remains available without consent.
                    self._owner_subscription_arm_guard(
                        db,caller,contribution,generation,event_id,
                    )
                result=self._append_locked(
                    db,meta,target=target,event_id=event_id,
                    caller=caller,contribution=contribution,
                    generation=generation,point=point,
                    state=new_state,evidence=evidence_sha256,
                )
                db.commit()
                return result
        except (sqlite3.Error,ValueError,TypeError,CoreV10EventOutboxDenied):
            _deny()

    def prepare_once_by_host(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        event_id:str,explicit_owner_approval:bool=False,
    )->CoreEventHandoffReceiptV10:
        """Register exact installed target. No WIT/network/guest invocation."""
        return self._transition(
            caller=caller,contribution=contribution,generation=generation,
            event_id=event_id,claim_hash=None,new_state="prepared",
            explicitly_approved=explicit_owner_approval,
        )

    def arm_before_any_guest_ipc_by_host(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        event_id:str,claim_hash:str,explicit_core_dispatch:bool=False,
    )->CoreEventHandoffReceiptV10:
        """Commit in_doubt to original source WAL BEFORE any guest effects."""
        return self._transition(
            caller=caller,contribution=contribution,generation=generation,
            event_id=event_id,claim_hash=claim_hash,new_state="in_doubt",
            explicitly_approved=explicit_core_dispatch,
        )

    def acknowledge_only_after_verified_result_by_host(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        event_id:str,claim_hash:str,
        evidence_sha256:str,verified_host_outcome:bool=False,
    )->CoreEventHandoffReceiptV10:
        """No guest-origin signature is trusted as proof of provider effect."""
        return self._transition(
            caller=caller,contribution=contribution,generation=generation,
            event_id=event_id,claim_hash=claim_hash,new_state="accepted",
            evidence_sha256=evidence_sha256,
            explicitly_approved=True,
            externally_verified_outcome=verified_host_outcome,
        )

    def quarantine_uncertain_by_host(
        self,*,caller:TrustedCaller,
        contribution:ActiveContribution,generation:int,
        event_id:str,claim_hash:str,
        manual_evidence_sha256:str,explicit_owner_review:bool=False,
    )->CoreEventHandoffReceiptV10:
        """Irreversible no-retry review; never a requeue transition."""
        return self._transition(
            caller=caller,contribution=contribution,generation=generation,
            event_id=event_id,claim_hash=claim_hash,new_state="operator_review",
            evidence_sha256=manual_evidence_sha256,
            explicitly_approved=explicit_owner_review,
        )

    def audit_all(self)->dict[str,object]:
        self.source.audit_all()
        try:
            with self._connect(readonly=True) as db:
                if (
                    db.execute("PRAGMA integrity_check").fetchone()[0]!="ok"
                    or db.execute("PRAGMA foreign_key_check").fetchone() is not None
                ):
                    _deny()
                _,targets=self._audit_locked(db)
                counts={x:0 for x in _KINDS}
                for r in targets.values():
                    counts[r["state"]]+=1
                return {
                    "kind":_SCHEMA,
                    "source_event_hmac_chain_verified":True,
                    "handoff_transition_hmac_chain_verified":True,
                    "distinct_target_count":len(targets),
                    **counts,
                    "attempts_replayable_after_crash":0,
                    "guest_wit_ipc_or_network_started":False,
                    "automatic_retry_or_dispatch_authorized":False,
                    "production_ready":False,
                    "live_cutover_authorized":False,
                }
        except (sqlite3.Error,ValueError,TypeError,OSError):
            _deny()


__all__=(
    "CoreV10EventHandoffDenied",
    "CoreEventHandoffReceiptV10",
    "CoreGenericEventHandoffV10",
)

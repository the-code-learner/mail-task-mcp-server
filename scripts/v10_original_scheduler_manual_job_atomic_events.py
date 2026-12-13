"""Host-only v10 original SchedulerEngine manual-job atomic HMAC event.

The ORIGINAL first-party SchedulerEngine.create_job uses ONE private
scheduler.db WAL transaction for jobs row and job_history._record.
A strictly source-bound signed Core operator may add a host HMAC event
envelope inside that exact job_history.result_json row BEFORE the
native SchedulerEngine COMMIT. There is NO separate outbox database,
schema table addition, guest dispatcher, SMTP worker or automatic job.

An independent adoption marker is in job_history under a reserved
non-job sentinel ID. It never creates or modifies an actual job row
and historical v9 source/backup/rollback remain immutable.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from typing import Any

from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from postmaster.scheduler_engine import SchedulerEngine

_DOMAIN="postmaster.v10.original-private-scheduler-manual-job-event.v1"
_ANCHOR_ACTION="v10_manual_job_event_anchor"
_ANCHOR_ID="__v10_manual_job_event_anchor__"
_EVENT_KEY="_v10_signed_manual_job_event"
_ANCHOR_KEY="_v10_source_scheduler_event_anchor"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_EVT=re.compile(r"evt_[a-f0-9]{32}\Z")
_MAX=100000
_MAX_JSON=32768


class OriginalV10SchedulerEventDenied(PermissionError):
    """Fixed redacted original Scheduler event refusal."""


def _deny()->None:
    raise OriginalV10SchedulerEventDenied(
        "original first-party v10 manual Scheduler HMAC event unavailable"
    )


def _json(obj:Any)->bytes:
    try:
        raw=json.dumps(
            obj,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        if len(raw)>_MAX_JSON:
            _deny()
        return raw
    except (TypeError,ValueError,UnicodeError,RecursionError,OverflowError):
        _deny()


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def _parse(value:str)->dict:
    if type(value) is not str or len(value)>_MAX_JSON:
        _deny()
    try:
        result=json.loads(
            value,object_pairs_hook=_unique_pairs,
            parse_constant=lambda x:_deny(),
        )
    except (ValueError,TypeError,UnicodeError,RecursionError):
        _deny()
    if type(result) is not dict:
        _deny()
    return result


class OriginalV10SchedulerManualJobEventJournal:
    """HMAC chain inside EXISTING canonical SchedulerEngine job_history."""

    def __init__(
        self,*,scheduler:SchedulerEngine,
        original_scheduler_sha256:str,host_event_key:bytes,
        initialize_new_journal:bool=False,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(scheduler,SchedulerEngine)
            or type(original_scheduler_sha256) is not str
            or _SHA.fullmatch(original_scheduler_sha256) is None
            or type(host_event_key) is not bytes
            or not 32<=len(host_event_key)<=64
            or type(initialize_new_journal) is not bool
        ):
            _deny()
        self.scheduler=scheduler
        self._source_sha=original_scheduler_sha256
        self._key=host_event_key
        self._path=Path(scheduler.settings.db_path)
        self._owner_pid=os.getpid()
        self._anchor_id=None
        self._count=0
        self._tail="0"*64
        self._check_path()
        try:
            with scheduler._lock,scheduler._connect() as db:
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA synchronous").fetchone()[0]!=2:
                    _deny()
                anchors=db.execute(
                    "SELECT id FROM job_history WHERE event_type=?",
                    (_ANCHOR_ACTION,),
                ).fetchall()
                if not anchors:
                    if (
                        not initialize_new_journal
                        or db.execute(
                            "SELECT 1 FROM jobs WHERE id=? LIMIT 1",
                            (_ANCHOR_ID,),
                        ).fetchone() is not None
                    ):
                        _deny()
                    db.execute("BEGIN IMMEDIATE")
                    now=db.execute(
                        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
                    ).fetchone()[0]
                    ins=db.execute(
                        "INSERT INTO job_history(job_id,occurred_at_utc,"
                        "event_type,result_json) VALUES(?,?,?,?)",
                        (_ANCHOR_ID,now,_ANCHOR_ACTION,"{}"),
                    )
                    anchor_id=ins.lastrowid
                    body={
                        "schema":_DOMAIN,
                        "source_scheduler_sha256":self._source_sha,
                        "anchor_id":anchor_id,
                        "created_utc":now,
                    }
                    body["mac"]=self._seal("anchor",body)
                    if db.execute(
                        "UPDATE job_history SET result_json=? WHERE id=?",
                        (_json({_ANCHOR_KEY:body}).decode("ascii"),
                         anchor_id),
                    ).rowcount!=1:
                        _deny()
                elif len(anchors)!=1:
                    _deny()
        except (sqlite3.Error,OSError,TypeError):
            _deny()
        self.audit_all()

    def _check_path(self)->None:
        if self._owner_pid!=os.getpid() or not self._path.is_absolute():
            _deny()
        try:
            s=self._path.lstat()
            p=self._path.parent.lstat()
            if (
                self._path.is_symlink()
                or self._path.resolve(strict=True)!=self._path
                or not stat.S_ISREG(s.st_mode)
                or s.st_nlink!=1 or s.st_uid!=os.geteuid()
                or stat.S_IMODE(s.st_mode)!=0o600
                or not stat.S_ISDIR(p.st_mode)
                or p.st_uid!=os.geteuid()
                or stat.S_IMODE(p.st_mode)!=0o700
            ):
                _deny()
        except OSError:
            _deny()

    def _seal(self,kind:str,body:Any)->str:
        return hmac.new(
            self._key,_json([_DOMAIN,kind,body]),hashlib.sha256,
        ).hexdigest()

    def _audit_locked(
        self,db:sqlite3.Connection,*,pending_history_id:int|None=None,
    )->tuple[int,str,int]:
        anchors=db.execute(
            "SELECT id,job_id,occurred_at_utc,event_type,result_json "
            "FROM job_history WHERE event_type=? ORDER BY id",
            (_ANCHOR_ACTION,),
        ).fetchall()
        if len(anchors)!=1:
            _deny()
        anchor=dict(anchors[0])
        parsed=_parse(anchor["result_json"])
        if set(parsed)!={_ANCHOR_KEY}:
            _deny()
        body=parsed[_ANCHOR_KEY]
        if (
            type(body) is not dict
            or set(body)!={
                "schema","source_scheduler_sha256",
                "anchor_id","created_utc","mac",
            }
            or body["schema"]!=_DOMAIN
            or body["source_scheduler_sha256"]!=self._source_sha
            or body["anchor_id"]!=anchor["id"]
            or body["created_utc"]!=anchor["occurred_at_utc"]
            or anchor["job_id"]!=_ANCHOR_ID
            or anchor["event_type"]!=_ANCHOR_ACTION
            or type(body["mac"]) is not str
            or _SHA.fullmatch(body["mac"]) is None
            or not hmac.compare_digest(
                body["mac"],self._seal(
                    "anchor",{k:v for k,v in body.items() if k!="mac"},
                ),
            )
        ):
            _deny()
        if self._anchor_id is not None and self._anchor_id!=anchor["id"]:
            _deny()
        prev=body["mac"]
        seq=0
        for row in db.execute(
            "SELECT id,job_id,occurred_at_utc,event_type,result_json "
            "FROM job_history WHERE id>? ORDER BY id",(anchor["id"],),
        ):
            if row["id"]==pending_history_id:
                continue
            seq+=1
            if seq>_MAX:
                _deny()
            current=dict(row)
            result=_parse(row["result_json"])
            event=result.pop(_EVENT_KEY,None)
            if (
                type(event) is not dict
                or set(event)!={
                    "schema","seq","event_id","history_id",
                    "tenant_mac","principal_mac","resource_mac",
                    "job_snapshot_sha256","previous_mac","mac",
                }
                or current["event_type"]!="created"
                or type(current["job_id"]) is not str
                or current["job_id"]==_ANCHOR_ID
                or event["schema"]!=_DOMAIN
                or type(event["seq"]) is not int
                or event["seq"]!=seq
                or type(event["history_id"]) is not int
                or event["history_id"]!=current["id"]
                or type(event["event_id"]) is not str
                or _EVT.fullmatch(event["event_id"]) is None
                or type(event["previous_mac"]) is not str
                or not hmac.compare_digest(event["previous_mac"],prev)
                or any(
                    type(event[k]) is not str or _SHA.fullmatch(event[k]) is None
                    for k in (
                        "tenant_mac","principal_mac","resource_mac",
                        "job_snapshot_sha256","mac",
                    )
                )
            ):
                _deny()
            expected=self._seal("event",[
                {
                    "id":current["id"],"job_id":current["job_id"],
                    "occurred_at_utc":current["occurred_at_utc"],
                    "event_type":current["event_type"],
                },result,{k:v for k,v in event.items() if k!="mac"},
            ])
            if not hmac.compare_digest(expected,event["mac"]):
                _deny()
            # The original private SchedulerEngine grants NO job edit,
            # execution, status promotion or delete. Validate the REAL
            # canonical source job row at every Core admission; a direct
            # SQLite write after a signed reminder must not silently
            # change its schedule, owner, payload or execution state.
            job=db.execute(
                "SELECT * FROM jobs WHERE id=?",(current["job_id"],),
            ).fetchone()
            if (
                job is None
                or job["action_type"] not in ("reminder","action_required")
                or job["approval_mode"]!="manual_only"
                or job["status"]!="scheduled"
                or job["execution_profile_id"] is not None
                or not hmac.compare_digest(
                    event["job_snapshot_sha256"],
                    hashlib.sha256(_json(dict(job))).hexdigest(),
                )
            ):
                _deny()
            prev=expected
        if self._anchor_id is not None and (
            seq<self._count or (
                seq==self._count and not hmac.compare_digest(prev,self._tail)
            )
        ):
            _deny()
        return seq,prev,anchor["id"]

    def audit_all(self)->dict[str,Any]:
        self._check_path()
        try:
            with self.scheduler._lock,self.scheduler._connect(read_only=True) as db:
                if (
                    db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                    or db.execute("PRAGMA query_only").fetchone()[0]!=1
                ):
                    _deny()
                count,tail,anchor=self._audit_locked(db)
            self._count=count
            self._tail=tail
            self._anchor_id=anchor
            return {
                "kind":_DOMAIN,
                "same_original_scheduler_SQLite_WAL_transaction":True,
                "original_source_table_count_unchanged":True,
                "actual_signed_manual_only_job_events":count,
                "original_source_event_tail_mac":tail,
                "source_bound_HMAC_event_chain_verified":True,
                "job_plaintext_or_email_payload_in_new_event":False,
                "automatic_mail_delivery_or_plugin_dispatch_allowed":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except (sqlite3.Error,OSError,TypeError,ValueError):
            _deny()

    def append_under_original_job_history_transaction(
        self,*,db:sqlite3.Connection,
        identity:CoreRequestIdentity,scope:tuple[str,str],
        job_id:str,event_type:str,
    )->str:
        """Same canonical original _record connection BEFORE job COMMIT."""
        if (
            self._owner_pid!=os.getpid()
            or not isinstance(db,sqlite3.Connection)
            or not db.in_transaction
            or not isinstance(identity,CoreRequestIdentity)
            or not isinstance(identity.caller,TrustedCaller)
            or type(scope) is not tuple or len(scope)!=2
            or not all(type(v) is str and v for v in scope)
            or type(job_id) is not str or not job_id
            or event_type!="created"
            or identity.caller.principal_id.startswith("plugin:")
            or not identity.caller.tenant_id
            or not identity.host_session_id
        ):
            _deny()
        self._check_path()
        try:
            dbs=db.execute("PRAGMA database_list").fetchall()
            if (
                not any(
                    x[1]=="main" and Path(x[2]).resolve(strict=True)==self._path
                    for x in dbs
                )
                or db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
                or db.execute("PRAGMA synchronous").fetchone()[0]!=2
            ):
                _deny()
            history_id=db.execute("SELECT last_insert_rowid()").fetchone()[0]
            if type(history_id) is not int or history_id<=0:
                _deny()
            count,prev,anchor=self._audit_locked(
                db,pending_history_id=history_id,
            )
            if count>=_MAX:
                _deny()
            history=db.execute(
                "SELECT id,job_id,occurred_at_utc,event_type,result_json "
                "FROM job_history WHERE id=?",(history_id,),
            ).fetchone()
            item=db.execute("SELECT * FROM jobs WHERE id=?",(job_id,)).fetchone()
            if (
                history is None or item is None
                or history["id"]<=anchor
                or db.execute("SELECT MAX(id) FROM job_history").fetchone()[0]
                   !=history_id
                or history["job_id"]!=job_id
                or history["event_type"]!="created"
                or item["id"]!=job_id
                or item["owner_id"]!=scope[0]
                or item["project_id"]!=scope[1]
                or item["action_type"] not in ("reminder","action_required")
                or item["approval_mode"]!="manual_only"
                or item["execution_profile_id"] is not None
                or item["status"]!="scheduled"
            ):
                _deny()
            original_result=_parse(history["result_json"])
            if _EVENT_KEY in original_result or _ANCHOR_KEY in original_result:
                _deny()
            evidence={
                "schema":_DOMAIN,"seq":count+1,
                "event_id":"evt_"+secrets.token_hex(16),
                "history_id":history_id,
                "tenant_mac":self._seal("tenant",identity.caller.tenant_id),
                "principal_mac":self._seal(
                    "principal",[identity.caller.tenant_id,
                                 identity.caller.principal_id],
                ),
                "resource_mac":self._seal("resource",[
                    scope[0],scope[1],job_id,
                ]),
                "job_snapshot_sha256":hashlib.sha256(
                    _json(dict(item))
                ).hexdigest(),
                "previous_mac":prev,
            }
            row={
                "id":history["id"],"job_id":history["job_id"],
                "occurred_at_utc":history["occurred_at_utc"],
                "event_type":history["event_type"],
            }
            evidence["mac"]=self._seal("event",[
                row,original_result,evidence,
            ])
            original_result[_EVENT_KEY]=evidence
            changed=db.execute(
                "UPDATE job_history SET result_json=? WHERE id=? "
                "AND result_json=?",
                (_json(original_result).decode("ascii"),
                 history_id,history["result_json"]),
            ).rowcount
            if changed!=1:
                _deny()
            after,tail,_=self._audit_locked(db)
            if (
                after!=count+1
                or not hmac.compare_digest(tail,evidence["mac"])
            ):
                _deny()
            return evidence["event_id"]
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()


    def own_signed_events_by_host(
        self,*,identity:CoreRequestIdentity,scope:tuple[str,str],
        after_seq:int,limit:int,
    )->tuple[dict[str,str|int],...]:
        """Actual original manual reminder events; authenticated, no send."""
        try:
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
                or type(scope) is not tuple or len(scope)!=2
                or not all(type(v) is str and v for v in scope)
                or identity.caller.principal_id.startswith("plugin:")
                or type(after_seq) is not int or not 0<=after_seq<=_MAX
                or type(limit) is not int or not 1<=limit<=30
            ):
                _deny()
            self._check_path()
            tenant_mac=self._seal("tenant",identity.caller.tenant_id)
            principal_mac=self._seal(
                "principal",[
                    identity.caller.tenant_id,identity.caller.principal_id,
                ],
            )
            with self.scheduler._lock,self.scheduler._connect(
                read_only=True
            ) as db:
                if (
                    db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                _,_,anchor=self._audit_locked(db)
                out=[]
                for row in db.execute(
                    "SELECT id,job_id,occurred_at_utc,event_type,"
                    "result_json FROM job_history WHERE id>? ORDER BY id",
                    (anchor,),
                ):
                    envelope=_parse(row["result_json"]).get(_EVENT_KEY)
                    if (
                        type(envelope) is not dict
                        or type(envelope.get("seq")) is not int
                    ):
                        _deny()
                    if envelope["seq"]<=after_seq:
                        continue
                    if (
                        envelope["principal_mac"]!=principal_mac
                        or envelope["tenant_mac"]!=tenant_mac
                    ):
                        continue
                    job=db.execute(
                        "SELECT owner_id,project_id,action_type,"
                        "approval_mode,execution_profile_id "
                        "FROM jobs WHERE id=?",(row["job_id"],),
                    ).fetchone()
                    if (
                        job is None
                        or (job["owner_id"],job["project_id"])!=scope
                        or job["action_type"] not in ("reminder","action_required")
                        or job["approval_mode"]!="manual_only"
                        or job["execution_profile_id"] is not None
                        or row["event_type"]!="created"
                        or not hmac.compare_digest(
                            envelope["resource_mac"],
                            self._seal(
                                "resource",[
                                    scope[0],scope[1],row["job_id"],
                                ],
                            ),
                        )
                    ):
                        _deny()
                    out.append({
                        "seq":envelope["seq"],
                        "event_id":envelope["event_id"],
                        "event_name":"scheduler.reminder.created",
                        "resource_id":row["job_id"],
                        "occurred_utc":row["occurred_at_utc"],
                    })
                    if len(out)>limit:
                        break
                return tuple(out)
        except BaseException:
            _deny()


__all__=(
    "OriginalV10SchedulerEventDenied",
    "OriginalV10SchedulerManualJobEventJournal",
)

"""HMAC manual reminder event in SAME canonical original SchedulerEngine WAL.

The v9 eight-SQLite source/backup/rollback is immutable. The private
migrated SchedulerEngine's existing job_history "created" record receives
an HMAC envelope in its result_json WHILE the canonical create_job SQL
transaction is still open. No ninth database, new table, SQLite trigger,
external provider operation, scheduled execution or job resend.

All job descriptions, message bodies, provider details and titles are
excluded from the envelope. Historical v9 job_history rows are not
changed. This is a local audit producer only, NOT plugin publication.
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

_SCHEMA="postmaster.v10.preproduction.original-scheduler-manual-event.v1"
_ANCHOR_EVENT="v10_host_scheduler_event_anchor"
_ANCHOR_JOB="__v10_host_scheduler_source_event_anchor__"
_EVENT_KEY="_v10_signed_original_scheduler_event"
_ANCHOR_KEY="_v10_signed_original_scheduler_anchor"
_TYPES=frozenset({"reminder","action_required"})
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_EVT=re.compile(r"evt_[0-9a-f]{32}\Z")
_MAX_ITEMS=100000
_MAX_JSON=65536
_MAX_SNAPSHOT=256*1024


class OriginalV10SchedulerEventDenied(PermissionError):
    """Fixed diagnostic. Never emit job titles, original paths or HMAC keys."""


def _deny()->None:
    raise OriginalV10SchedulerEventDenied(
        "source-migrated original Scheduler manual event is unavailable"
    )


def _canonical(value:Any,*,size:int=_MAX_JSON)->bytes:
    try:
        raw=json.dumps(
            value,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
    except (ValueError,TypeError,UnicodeError,OverflowError,RecursionError):
        _deny()
    if not 1<=len(raw)<=size:
        _deny()
    return raw


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def _load(raw:str)->dict:
    if type(raw) is not str or len(raw)>_MAX_JSON:
        _deny()
    try:
        parsed=json.loads(
            raw,object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: _deny(),
        )
    except (ValueError,TypeError,UnicodeError,RecursionError):
        _deny()
    if type(parsed) is not dict:
        _deny()
    return parsed


class OriginalV10SchedulerAtomicManualEventJournal:
    """One host-owned original native SQLite domain and one signed chain.

    A special job_history anchor record contains only the historical
    immutable source physical SHA and host HMAC. The job_id is reserved,
    never a real job, and there is no FK on job_history.job_id in v9.
    Native historical rows remain unchanged. After the anchor every
    new job_history row must be signed by a real authenticated Core
    transaction; this avoids accepting unsigned direct Scheduler writes.
    """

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
        self._owner_pid=os.getpid()
        self._path=Path(scheduler.settings.db_path)
        self._anchor_id=None
        self._count=0
        self._tail=None
        self._check_path()
        try:
            with scheduler._lock,scheduler._connect() as db:
                if (
                    db.execute("PRAGMA synchronous").fetchone()[0]!=2
                    or db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
                ):
                    _deny()
                anchors=db.execute(
                    "SELECT id FROM job_history WHERE event_type=? "
                    "OR job_id=?",
                    (_ANCHOR_EVENT,_ANCHOR_JOB),
                ).fetchall()
                if len(anchors)>1 or (not anchors and not initialize_new_journal):
                    _deny()
                if not anchors:
                    db.execute("BEGIN IMMEDIATE")
                    now=db.execute(
                        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
                    ).fetchone()[0]
                    ins=db.execute(
                        "INSERT INTO job_history("
                        "job_id,occurred_at_utc,event_type,result_json"
                        ") VALUES(?,?,?,?)",
                        (_ANCHOR_JOB,now,_ANCHOR_EVENT,"{}"),
                    )
                    anchor_id=ins.lastrowid
                    body={
                        "schema":_SCHEMA,
                        "source_scheduler_sha256":self._source_sha,
                        "anchor_id":anchor_id,
                        "created_utc":now,
                    }
                    body["mac"]=self._seal("anchor",body)
                    changed=db.execute(
                        "UPDATE job_history SET result_json=? WHERE id=?",
                        (_canonical({_ANCHOR_KEY:body}).decode("ascii"),
                         anchor_id),
                    ).rowcount
                    if changed!=1:
                        _deny()
        except (sqlite3.Error,OSError,TypeError):
            _deny()
        self.audit_all()

    def _check_path(self)->None:
        if self._owner_pid!=os.getpid() or not self._path.is_absolute():
            _deny()
        try:
            s=self._path.lstat()
            parent=self._path.parent.lstat()
            if (
                self._path.is_symlink() or self._path.resolve(strict=True)!=self._path
                or not stat.S_ISREG(s.st_mode)
                or s.st_nlink!=1 or s.st_uid!=os.geteuid()
                or stat.S_IMODE(s.st_mode)!=0o600
                or not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid!=os.geteuid()
                or stat.S_IMODE(parent.st_mode)!=0o700
            ):
                _deny()
        except OSError:
            _deny()

    def _seal(self,kind:str,body:Any)->str:
        return hmac.new(
            self._key,_canonical([_SCHEMA,kind,body]),hashlib.sha256,
        ).hexdigest()

    def _scan(self,db:sqlite3.Connection,*,pending_id:int|None=None)->tuple[int,str,int]:
        anchors=db.execute(
            "SELECT id,job_id,occurred_at_utc,event_type,result_json "
            "FROM job_history WHERE event_type=? OR job_id=?",
            (_ANCHOR_EVENT,_ANCHOR_JOB),
        ).fetchall()
        if len(anchors)!=1:
            _deny()
        anchor=dict(anchors[0])
        details=_load(anchor["result_json"])
        if set(details)!={_ANCHOR_KEY}:
            _deny()
        marker=details[_ANCHOR_KEY]
        if (
            type(marker) is not dict
            or set(marker)!={
                "schema","source_scheduler_sha256","anchor_id",
                "created_utc","mac",
            }
            or marker["schema"]!=_SCHEMA
            or marker["source_scheduler_sha256"]!=self._source_sha
            or marker["anchor_id"]!=anchor["id"]
            or marker["created_utc"]!=anchor["occurred_at_utc"]
            or type(marker["mac"]) is not str
            or _SHA.fullmatch(marker["mac"]) is None
            or anchor["job_id"]!=_ANCHOR_JOB
            or anchor["event_type"]!=_ANCHOR_EVENT
            or not hmac.compare_digest(
                marker["mac"],
                self._seal("anchor",{
                    k:v for k,v in marker.items() if k!="mac"
                }),
            )
            or self._anchor_id is not None
               and self._anchor_id!=anchor["id"]
        ):
            _deny()
        previous=marker["mac"]
        seq=0
        for row in db.execute(
            "SELECT id,job_id,occurred_at_utc,event_type,result_json "
            "FROM job_history WHERE id>? ORDER BY id",(anchor["id"],),
        ):
            if row["id"]==pending_id:
                continue
            seq+=1
            if seq>_MAX_ITEMS:
                _deny()
            current=dict(row)
            values=_load(current["result_json"])
            envelope=values.pop(_EVENT_KEY,None)
            if (
                type(envelope) is not dict
                or set(envelope)!={
                    "schema","seq","event_id","history_id",
                    "tenant_mac","principal_mac","resource_mac",
                    "snapshot_sha256","previous_mac","mac",
                }
                or current["event_type"]!="created"
                or type(current["job_id"]) is not str
                or not current["job_id"].startswith("job_")
                or type(envelope["seq"]) is not int
                or envelope["seq"]!=seq
                or envelope["schema"]!=_SCHEMA
                or type(envelope["event_id"]) is not str
                or _EVT.fullmatch(envelope["event_id"]) is None
                or envelope["history_id"]!=current["id"]
                or type(envelope["previous_mac"]) is not str
                or not hmac.compare_digest(envelope["previous_mac"],previous)
                or any(
                    type(envelope[k]) is not str
                    or _SHA.fullmatch(envelope[k]) is None
                    for k in (
                        "tenant_mac","principal_mac","resource_mac",
                        "snapshot_sha256","mac",
                    )
                )
                or values.get("action_type") not in _TYPES
            ):
                _deny()
            original={
                k:current[k] for k in (
                    "id","job_id","occurred_at_utc","event_type",
                )
            }
            expected=self._seal("event",[
                original,values,
                {k:v for k,v in envelope.items() if k!="mac"},
            ])
            if not hmac.compare_digest(envelope["mac"],expected):
                _deny()
            previous=expected
        if self._anchor_id is not None and (
            seq<self._count or (
                seq==self._count
                and not hmac.compare_digest(previous,self._tail)
            )
        ):
            _deny()
        return seq,previous,anchor["id"]

    def audit_all(self)->dict[str,Any]:
        self._check_path()
        try:
            with self.scheduler._lock,self.scheduler._connect(read_only=True) as db:
                if (
                    db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                count,tail,anchor=self._scan(db)
            self._count=count
            self._tail=tail
            self._anchor_id=anchor
            return {
                "kind":_SCHEMA,
                "original_source_scheduler_sha256_pinned":True,
                "same_original_scheduler_SQLite_WAL_transaction":True,
                "source_original_scheduler_job_history_table_reused":True,
                "first_party_signed_manual_job_events":count,
                "signed_original_scheduler_HMAC_tail":tail,
                "automatic_mail_or_plugin_delivery_allowed":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()

    def append_under_original_job_history_transaction(
        self,*,db:sqlite3.Connection,identity:CoreRequestIdentity,
        scope:tuple[str,str],job_id:str,event_type:str,
    )->str:
        """Called synchronously from canonical SchedulerEngine._record.

        Never commits. Any denial aborts both job creation and event,
        including its native job_history entry, within the original
        SchedulerEngine.create_job with-block.
        """
        if (
            os.getpid()!=self._owner_pid
            or not isinstance(db,sqlite3.Connection)
            or not db.in_transaction
            or not isinstance(identity,CoreRequestIdentity)
            or not isinstance(identity.caller,TrustedCaller)
            or not isinstance(scope,tuple)
            or len(scope)!=2
            or not all(type(v) is str and v for v in scope)
            or type(job_id) is not str or not job_id.startswith("job_")
            or event_type!="created"
            or not identity.host_session_id
            or not identity.caller.tenant_id
            or identity.caller.principal_id.startswith("plugin:")
        ):
            _deny()
        self._check_path()
        try:
            dbs=db.execute("PRAGMA database_list").fetchall()
            if (
                not any(
                    r[1]=="main" and Path(r[2]).resolve(strict=True)==self._path
                    for r in dbs
                )
                or db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
                or db.execute("PRAGMA synchronous").fetchone()[0]!=2
            ):
                _deny()
            history_id=db.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]
            if type(history_id) is not int or history_id<=0:
                _deny()
            count,previous,anchor=self._scan(db,pending_id=history_id)
            if count>=_MAX_ITEMS:
                _deny()
            history=db.execute(
                "SELECT id,job_id,occurred_at_utc,event_type,result_json "
                "FROM job_history WHERE id=?",(history_id,),
            ).fetchone()
            job=db.execute(
                "SELECT * FROM jobs WHERE id=?",(job_id,),
            ).fetchone()
            if (
                history is None or job is None
                or history_id<=anchor
                or db.execute("SELECT MAX(id) FROM job_history").fetchone()[0]
                   !=history_id
                or history["job_id"]!=job_id
                or history["event_type"]!="created"
                or job["owner_id"]!=scope[0]
                or job["project_id"]!=scope[1]
                or job["action_type"] not in _TYPES
                or job["approval_mode"]!="manual_only"
                or job["execution_profile_id"] is not None
                or job["status"]!="scheduled"
            ):
                _deny()
            native=_load(history["result_json"])
            if (
                _EVENT_KEY in native or _ANCHOR_KEY in native
                or native.get("owner_id")!=scope[0]
                or native.get("project_id")!=scope[1]
                or native.get("action_type")!=job["action_type"]
            ):
                _deny()
            body={
                "schema":_SCHEMA,
                "seq":count+1,
                "event_id":"evt_"+secrets.token_hex(16),
                "history_id":history_id,
                "tenant_mac":self._seal("tenant",identity.caller.tenant_id),
                "principal_mac":self._seal(
                    "principal",[identity.caller.tenant_id,
                                 identity.caller.principal_id],
                ),
                "resource_mac":self._seal(
                    "resource",[scope[0],scope[1],job_id],
                ),
                "snapshot_sha256":hashlib.sha256(
                    _canonical(dict(job),size=_MAX_SNAPSHOT)
                ).hexdigest(),
                "previous_mac":previous,
            }
            original={
                "id":history["id"],"job_id":history["job_id"],
                "occurred_at_utc":history["occurred_at_utc"],
                "event_type":history["event_type"],
            }
            body["mac"]=self._seal("event",[original,native,body])
            native[_EVENT_KEY]=body
            changed=db.execute(
                "UPDATE job_history SET result_json=? WHERE id=? "
                "AND result_json=?",
                (_canonical(native).decode("ascii"),
                 history_id,history["result_json"]),
            ).rowcount
            if changed!=1:
                _deny()
            new_count,new_tail,_=self._scan(db)
            if (
                new_count!=count+1
                or not hmac.compare_digest(new_tail,body["mac"])
            ):
                _deny()
            return body["event_id"]
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()


__all__=(
    "OriginalV10SchedulerEventDenied",
    "OriginalV10SchedulerAtomicManualEventJournal",
)

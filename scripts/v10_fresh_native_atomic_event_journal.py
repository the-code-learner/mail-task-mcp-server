"""Fresh first-party Knowledge/Scheduler source-atomic HMAC event journals.

Unlike a simulated plugin callback, this module attaches to the EXACT
original first-party KnowledgeStore._audit and SchedulerEngine._record SQL
transaction. Event insert fails => the same transaction rolls back native
Knowledge FTS5+revision or native Scheduler job+history. No cross-db
dual write, no guest execution, no provider, no automatic event replay.
A separately witnessed clean-generation HEAD still fences restart.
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
from typing import Any

from postmaster.plugin_access_jwt_v10 import CoreRequestIdentity
from postmaster.plugin_tool_catalog_v10 import TrustedCaller

_SCHEMA="postmaster.v10.preproduction.fresh-native-source-atomic-event.v1"
_DOMAIN=b"postmaster.v10.first-party-fresh-atomic-event.v1\0"
_COLUMNS={
    "knowledge":(
        "knowledge_audit",(
            "id","item_id","owner_id","project_id","action","actor",
            "details_json","created_at",
        ),
    ),
    "scheduler":(
        "job_history",(
            "id","job_id","occurred_at_utc","event_type","result_json",
        ),
    ),
}
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX=20000


class V10FreshAtomicEventDenied(PermissionError):
    """Fixed refusal; no owner, tenant, source content or HMAC in errors."""


def _deny()->None:
    raise V10FreshAtomicEventDenied(
        "fresh first-party original SQL atomic signed event denied"
    )


def _json(obj:Any)->bytes:
    try:
        raw=json.dumps(
            obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),
            allow_nan=False,
        ).encode("ascii")
        if not 1<=len(raw)<=32768:
            _deny()
        return raw
    except (TypeError,ValueError,UnicodeError,OverflowError,RecursionError):
        _deny()


class FreshNativeAtomicEventJournal:
    """One exact first-party DB, one independently keyed HMAC event chain."""

    def __init__(
        self,*,store:Any,domain:str,host_key:bytes,expected_db:Path,
    )->None:
        if (
            domain not in _COLUMNS
            or type(host_key) is not bytes or not 32<=len(host_key)<=128
            or not isinstance(expected_db,Path) or not expected_db.is_absolute()
            or expected_db.is_symlink()
            or os.geteuid()==0 or os.name!="posix"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
            or getattr(store,"_v10_owner_pid",None)!=os.getpid()
            or (
                domain=="knowledge" and
                str(getattr(store,"db_path",None))!=str(expected_db)
            )
            or (
                domain=="scheduler" and
                str(getattr(getattr(store,"settings",None),"db_path",None))
                   !=str(expected_db)
            )
        ):
            _deny()
        self.store=store
        self.domain=domain
        self.path=expected_db
        self._key=host_key
        self._pid=os.getpid()
        self._table,self._columns=_COLUMNS[domain]
        self._db=(store._conn if domain=="knowledge" else store._connect)
        self._seal_anchor=None
        try:
            with self.store._lock,self._db() as db:
                if not self._owns(db):
                    _deny()
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS v10_fresh_atomic_meta (
                      id INTEGER PRIMARY KEY CHECK(id=1),
                      schema TEXT NOT NULL,
                      domain TEXT NOT NULL,
                      origin TEXT NOT NULL,
                      mac TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS v10_fresh_atomic_events (
                      seq INTEGER PRIMARY KEY,
                      source_row_id INTEGER NOT NULL UNIQUE,
                      event_id TEXT NOT NULL UNIQUE,
                      event_name TEXT NOT NULL,
                      principal_sha256 TEXT NOT NULL,
                      tenant_sha256 TEXT NOT NULL,
                      resource_sha256 TEXT NOT NULL,
                      original_row_sha256 TEXT NOT NULL,
                      previous_mac TEXT NOT NULL,
                      occurred_utc TEXT NOT NULL,
                      mac TEXT NOT NULL
                    );
                """)
                anchor=db.execute(
                    "SELECT schema,domain,origin,mac "
                    "FROM v10_fresh_atomic_meta WHERE id=1"
                ).fetchone()
                if anchor is None:
                    origin=secrets.token_hex(32)
                    mac=self._seal("anchor",origin)
                    db.execute(
                        "INSERT INTO v10_fresh_atomic_meta"
                        "(id,schema,domain,origin,mac) VALUES(1,?,?,?,?)",
                        (_SCHEMA,domain,origin,mac),
                    )
            self.audit_all()
        except BaseException:
            _deny()

    def _seal(self,kind:str,*parts:Any)->str:
        return hmac.new(
            self._key,_DOMAIN+_json([self.domain,kind,*parts]),
            hashlib.sha256,
        ).hexdigest()

    def _owns(self,db:sqlite3.Connection)->bool:
        try:
            return bool(
                self._pid==os.getpid()
                and isinstance(db,sqlite3.Connection)
                and any(
                    row[1]=="main" and Path(row[2]).resolve(strict=True)==self.path
                    for row in db.execute("PRAGMA database_list")
                )
                and db.execute("PRAGMA journal_mode").fetchone()[0].lower()=="wal"
            )
        except (sqlite3.Error,OSError,ValueError):
            return False

    def _origin(self,db:sqlite3.Connection)->str:
        rows=db.execute(
            "SELECT schema,domain,origin,mac FROM v10_fresh_atomic_meta"
        ).fetchall()
        if len(rows)!=1:
            _deny()
        row=rows[0]
        if (
            row["schema"]!=_SCHEMA or row["domain"]!=self.domain
            or type(row["origin"]) is not str
            or _SHA.fullmatch(row["origin"]) is None
            or not hmac.compare_digest(
                self._seal("anchor",row["origin"]),row["mac"]
            )
        ):
            _deny()
        return row["origin"]

    def _source(self,db:sqlite3.Connection,row_id:int)->sqlite3.Row:
        columns=",".join(self._columns)
        row=db.execute(
            f"SELECT {columns} FROM {self._table} WHERE id=?",(row_id,)
        ).fetchone()
        if row is None:
            _deny()
        return row

    def _source_sha(self,row:sqlite3.Row)->str:
        return hashlib.sha256(_json([row[k] for k in self._columns])).hexdigest()

    def _audit(
        self,db:sqlite3.Connection,*,pending_source_id:int|None=None,
    )->tuple[int,str]:
        origin=self._origin(db)
        previous=self._seal("initial",origin)
        observed=set()
        count=0
        for row in db.execute(
            "SELECT * FROM v10_fresh_atomic_events ORDER BY seq"
        ):
            count+=1
            if count>_MAX or row["seq"]!=count:
                _deny()
            original=self._source(db,row["source_row_id"])
            event_name=(
                f"knowledge.{original['action']}"
                if self.domain=="knowledge"
                else "scheduler.reminder.created"
            )
            if (
                row["event_name"]!=event_name
                or original["id"] in observed
                or row["previous_mac"]!=previous
                or row["original_row_sha256"]!=self._source_sha(original)
                or type(row["event_id"]) is not str
                or not row["event_id"].startswith("evt_")
                or len(row["event_id"])!=36
                or any(
                    type(row[k]) is not str or _SHA.fullmatch(row[k]) is None
                    for k in ("principal_sha256","tenant_sha256",
                              "resource_sha256","original_row_sha256","mac")
                )
            ):
                _deny()
            expected=self._seal(
                "event",origin,count,row["source_row_id"],row["event_id"],
                row["event_name"],row["principal_sha256"],row["tenant_sha256"],
                row["resource_sha256"],row["original_row_sha256"],
                row["previous_mac"],row["occurred_utc"],
            )
            if not hmac.compare_digest(expected,row["mac"]):
                _deny()
            previous=row["mac"]
            observed.add(original["id"])
        # An authorized first-party source history row CANNOT exist without
        # its same-transaction event, even if an attacker omitted the event.
        # Fresh has NO imported historical events.
        statement=(
            "SELECT id FROM knowledge_audit WHERE actor='signed-core-mcp'"
            if self.domain=="knowledge"
            else "SELECT id FROM job_history WHERE event_type='created'"
        )
        expected_ids={row[0] for row in db.execute(statement)}
        if pending_source_id is not None:
            # At the precise original KnowledgeStore._audit or
            # SchedulerEngine._record insertion site the source row is
            # in-flight. Its SAME WAL transaction has not yet appended
            # the event, so permit this ONE exact pending row only.
            if (
                pending_source_id in observed
                or pending_source_id not in expected_ids
                or db.execute(
                    f"SELECT MAX(id) FROM {self._table}"
                ).fetchone()[0]!=pending_source_id
                or db.execute("SELECT last_insert_rowid()").fetchone()[0]
                   !=pending_source_id
            ):
                _deny()
            expected_ids.remove(pending_source_id)
        if expected_ids!=observed:
            _deny()
        return count,previous

    def audit_all(self)->dict[str,Any]:
        try:
            if self._pid!=os.getpid() or self.path.is_symlink():
                _deny()
            with self.store._lock,self._db(read_only=True) as db:
                if (
                    not self._owns(db)
                    or db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                count,tail=self._audit(db)
            return {
                "kind":_SCHEMA,
                "same_native_first_party_SQLite_WAL_transaction":True,
                "first_party_source_audit_rows_HMAC_proven":True,
                "fresh_native_atomic_signed_event_count":count,
                "original_first_party_atomic_signed_event_count":
                    count if self.domain=="knowledge" else 0,
                "actual_signed_manual_only_job_events":
                    count if self.domain=="scheduler" else 0,
                "full_chain_tail_mac":tail,
                "guest_WIT_event_delivery_enabled":False,
                "automatic_mail_sending_enabled":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            _deny()

    def append_under_first_party_sql_transaction(
        self,*,db:sqlite3.Connection,
        identity:CoreRequestIdentity,scope:tuple[str,str],
        original_row_id:int,event_name:str,resource_id:str,
    )->str:
        """MUST run after original source audit/history INSERT, before COMMIT."""
        try:
            if (
                not self._owns(db) or not db.in_transaction
                or not isinstance(identity,CoreRequestIdentity)
                or not isinstance(identity.caller,TrustedCaller)
                or type(scope) is not tuple or len(scope)!=2
                or scope!=(identity.caller.principal_id,identity.caller.tenant_id)
                or not identity.host_session_id
                or identity.caller.principal_id.startswith("plugin:")
                or type(original_row_id) is not int or original_row_id<=0
                or type(resource_id) is not str or not resource_id
                or len(resource_id)>128
                or event_name not in (
                    {"knowledge.create","knowledge.update","knowledge.delete"}
                    if self.domain=="knowledge"
                    else {"scheduler.reminder.created"}
                )
            ):
                _deny()
            original=self._source(db,original_row_id)
            if self.domain=="knowledge":
                if (
                    original["item_id"]!=resource_id
                    or (original["owner_id"],original["project_id"])!=scope
                    or original["actor"]!="signed-core-mcp"
                    or event_name!="knowledge."+original["action"]
                ):
                    _deny()
            else:
                result=json.loads(original["result_json"])
                if (
                    original["job_id"]!=resource_id
                    or original["event_type"]!="created"
                    or type(result) is not dict
                    or (result.get("owner_id"),result.get("project_id"))!=scope
                    or result.get("action_type")!="reminder"
                    or result.get("execution_profile_id") is not None
                ):
                    _deny()
            count,previous=self._audit(
                db,pending_source_id=original_row_id,
            )
            if count>=_MAX:
                _deny()
            origin=self._origin(db)
            seq=count+1
            event_id="evt_"+secrets.token_hex(16)
            actor=hashlib.sha256(identity.caller.principal_id.encode()).hexdigest()
            tenant=hashlib.sha256(identity.caller.tenant_id.encode()).hexdigest()
            resource=hashlib.sha256(resource_id.encode()).hexdigest()
            original_sha=self._source_sha(original)
            occurred=(
                original["created_at"] if self.domain=="knowledge"
                else original["occurred_at_utc"]
            )
            mac=self._seal(
                "event",origin,seq,original_row_id,event_id,
                event_name,actor,tenant,resource,original_sha,previous,occurred,
            )
            db.execute(
                "INSERT INTO v10_fresh_atomic_events "
                "(seq,source_row_id,event_id,event_name,principal_sha256,"
                "tenant_sha256,resource_sha256,original_row_sha256,"
                "previous_mac,occurred_utc,mac) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (seq,original_row_id,event_id,event_name,actor,tenant,
                 resource,original_sha,previous,occurred,mac),
            )
            return event_id
        except BaseException:
            _deny()


    def own_signed_events_by_host(
        self,*,identity:CoreRequestIdentity,scope:tuple[str,str],
        after_seq:int,limit:int,
    )->tuple[dict[str,str|int],...]:
        """Actual native WAL-backed first-party source events, no guest grant.

        Called ONLY under the already validated signed Core SDK session
        fence; it never binds an Access JWT or opens any provider transport.
        Entire original source row/event HMAC chain is independently audited
        on the SAME read-only SQLite connection before selecting own events.
        """
        try:
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
                or type(scope) is not tuple or len(scope)!=2
                or scope!=(identity.caller.principal_id,identity.caller.tenant_id)
                or identity.caller.principal_id.startswith("plugin:")
                or type(after_seq) is not int or not 0<=after_seq<=_MAX
                or type(limit) is not int or not 1<=limit<=30
                or self._pid!=os.getpid()
            ):
                _deny()
            principal_hash=hashlib.sha256(
                identity.caller.principal_id.encode("utf-8")
            ).hexdigest()
            tenant_hash=hashlib.sha256(
                identity.caller.tenant_id.encode("utf-8")
            ).hexdigest()
            with self.store._lock,self._db(read_only=True) as db:
                if (
                    not self._owns(db)
                    or db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                self._audit(db)
                out=[]
                for event in db.execute(
                    "SELECT seq,source_row_id,event_id,event_name,"
                    "principal_sha256,tenant_sha256,resource_sha256,"
                    "occurred_utc FROM v10_fresh_atomic_events "
                    "WHERE seq>? ORDER BY seq",(after_seq,),
                ):
                    if (
                        event["principal_sha256"]!=principal_hash
                        or event["tenant_sha256"]!=tenant_hash
                    ):
                        continue
                    source=self._source(db,event["source_row_id"])
                    if self.domain=="knowledge":
                        owner=(source["owner_id"],source["project_id"])
                        resource=source["item_id"]
                    else:
                        result=json.loads(source["result_json"])
                        if type(result) is not dict:
                            _deny()
                        owner=(result.get("owner_id"),result.get("project_id"))
                        resource=source["job_id"]
                    if (
                        owner!=scope or type(resource) is not str
                        or hashlib.sha256(resource.encode("utf-8")).hexdigest()
                           !=event["resource_sha256"]
                    ):
                        _deny()
                    out.append({
                        "seq":event["seq"],"event_id":event["event_id"],
                        "event_name":event["event_name"],
                        "resource_id":resource,
                        "occurred_utc":event["occurred_utc"],
                    })
                    if len(out)>limit:
                        break
                return tuple(out)
        except BaseException:
            _deny()


__all__=("FreshNativeAtomicEventJournal","V10FreshAtomicEventDenied")

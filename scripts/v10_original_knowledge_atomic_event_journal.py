"""Host-only signed event journal INSIDE the genuine original KnowledgeStore WAL.

No new DB or schema table: each originally committed KnowledgeStore
create/update/delete audit row receives a source-HMAC signed event envelope
IN THE VERY SAME SQLite transaction. The canonical v9 KnowledgeStore
revision/FTS5/chunk and source rollback remain unchanged. Other first-party
domains and generic plugin subscriptions are NOT yet event producers.

Events are hashes and IDs only, never titles, knowledge content, credentials,
raw email, payload or provider endpoints. The original v9 knowledge audit's
preexisting 'details_json' content remains untouched apart from a new
namespaced metadata field; the event journal does not extract older contents.

This is NOT a generic WIT/plugin dispatcher or permission grant. It cannot
send, publish, auto-retry, or even deliver an event to a plugin.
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
from postmaster.knowledge_store import KnowledgeStore

_DOMAIN="postmaster.v10.original-private-knowledge-atomic-event-journal.v1"
_ANCHOR_ACTION="v10_host_knowledge_event_anchor"
_ANCHOR_ACTOR="trusted-v10-core-host"
_SIGNED_ACTOR="signed-core-mcp"
_EVENT_KEY="_v10_signed_source_event"
_ANCHOR_KEY="_v10_source_event_anchor"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_EVT=re.compile(r"evt_[a-f0-9]{32}\Z")
_ALLOWED=frozenset({"create","update","delete"})
_LIMIT=100000
_MAX_DETAILS=32768
_MAX_SNAPSHOT=256*1024


class OriginalV10KnowledgeEventDenied(PermissionError):
    """Fixed redacted rejection; source paths and original text never leak."""


def _deny()->None:
    raise OriginalV10KnowledgeEventDenied(
        "original first-party v10 Knowledge signed atomic event unavailable"
    )


def _canonical(obj:Any)->bytes:
    try:
        raw=json.dumps(
            obj,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        if len(raw)>_MAX_DETAILS:
            _deny()
        return raw
    except (ValueError,TypeError,UnicodeError,OverflowError,RecursionError):
        _deny()


def _source_item_sha(item:sqlite3.Row)->str:
    """Hash actual canonical first-party Knowledge row, including UTF-8.

    The event envelope is tiny, but a valid signed Core Knowledge message
    may contain ~16K international characters with >32K ASCII escaping.
    Bound source snapshot separately so UTF-8 is never silently rejected.
    """
    if not isinstance(item,sqlite3.Row):
        _deny()
    try:
        raw=json.dumps(
            dict(item),sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
    except (ValueError,TypeError,UnicodeError,OverflowError,RecursionError):
        _deny()
    if not 1<=len(raw)<=_MAX_SNAPSHOT:
        _deny()
    return hashlib.sha256(raw).hexdigest()


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            _deny()
        result[key]=value
    return result


def _json_obj(raw:str)->dict:
    if type(raw) is not str or len(raw)>_MAX_DETAILS:
        _deny()
    try:
        value=json.loads(
            raw,object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: _deny(),
        )
    except (ValueError,UnicodeError,TypeError,RecursionError):
        _deny()
    if type(value) is not dict:
        _deny()
    return value


class OriginalV10KnowledgeAtomicEventJournal:
    """HMAC-evidence from original first-party Knowledge writes, no new DB.

    A single adoption marker anchors the original knowledge DB physical SHA.
    Only AFTER that marker can signed Core knowledge mutations be appended.
    Every audit row after adoption must be a complete signed event. A
    separate SHA/HMAC external clean generation still prevents *restarts*
    from silently rolling back a deleted end-of-log; this object also pins
    the observed tail in RAM to refuse rollback during one live service.
    """

    def __init__(
        self,*,store:KnowledgeStore,source_knowledge_sha256:str,
        host_event_key:bytes,initialize_new_journal:bool=False,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(store,KnowledgeStore)
            or type(source_knowledge_sha256) is not str
            or _SHA.fullmatch(source_knowledge_sha256) is None
            or type(host_event_key) is not bytes
            or not 32<=len(host_event_key)<=64
            or type(initialize_new_journal) is not bool
        ):
            _deny()
        self.store=store
        self._key=host_event_key
        self._source_sha=source_knowledge_sha256
        self._path=Path(store.db_path)
        self._owner_pid=os.getpid()
        self._count=0
        self._tail="0"*64
        self._anchor_id=None
        self._check_path()
        try:
            with store._lock,store._conn() as db:
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA synchronous").fetchone()[0]!=2:
                    _deny()
                anchors=db.execute(
                    "SELECT id FROM knowledge_audit WHERE action=?",
                    (_ANCHOR_ACTION,),
                ).fetchall()
                if not anchors:
                    if not initialize_new_journal:
                        _deny()
                    # An extra ordinary knowledge_audit row, NOT an
                    # alternate data file, table, SQL trigger or new schema.
                    db.execute("BEGIN IMMEDIATE")
                    now=db.execute(
                        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
                    ).fetchone()[0]
                    ins=db.execute(
                        "INSERT INTO knowledge_audit("
                        "item_id,owner_id,project_id,action,actor,"
                        "details_json,created_at) VALUES(NULL,NULL,NULL,?,?,?,?)",
                        (_ANCHOR_ACTION,_ANCHOR_ACTOR,"{}",now),
                    )
                    anchor_id=ins.lastrowid
                    body={
                        "schema":_DOMAIN,
                        "original_knowledge_sha256":self._source_sha,
                        "anchor_id":anchor_id,
                        "created_utc":now,
                    }
                    body["mac"]=self._seal("anchor",body)
                    changed=db.execute(
                        "UPDATE knowledge_audit SET details_json=? WHERE id=?",
                        (_canonical({_ANCHOR_KEY:body}).decode("ascii"),
                         anchor_id),
                    ).rowcount
                    if changed!=1:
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
            self._key,_canonical([_DOMAIN,kind,body]),hashlib.sha256,
        ).hexdigest()

    def _audit_locked(
        self,db:sqlite3.Connection,*,pending_audit_id:int|None=None,
        in_flight_item_id:str|None=None,
    )->tuple[int,str,int]:
        anchors=db.execute(
            "SELECT id,item_id,owner_id,project_id,action,actor,"
            "details_json,created_at FROM knowledge_audit "
            "WHERE action=? ORDER BY id",(_ANCHOR_ACTION,),
        ).fetchall()
        if len(anchors)!=1:
            _deny()
        anchor=dict(anchors[0])
        base=_json_obj(anchor["details_json"])
        if set(base)!={_ANCHOR_KEY}:
            _deny()
        marker=base[_ANCHOR_KEY]
        if (
            type(marker) is not dict
            or set(marker)!={
                "schema","original_knowledge_sha256","anchor_id",
                "created_utc","mac",
            }
            or marker["schema"]!=_DOMAIN
            or marker["original_knowledge_sha256"]!=self._source_sha
            or marker["anchor_id"]!=anchor["id"]
            or marker["created_utc"]!=anchor["created_at"]
            or type(marker["mac"]) is not str
            or _SHA.fullmatch(marker["mac"]) is None
            or anchor["item_id"] is not None
            or anchor["owner_id"] is not None
            or anchor["project_id"] is not None
            or anchor["action"]!=_ANCHOR_ACTION
            or anchor["actor"]!=_ANCHOR_ACTOR
            or not hmac.compare_digest(
                marker["mac"],
                self._seal("anchor",{
                    k:v for k,v in marker.items() if k!="mac"
                }),
            )
        ):
            _deny()
        if self._anchor_id is not None and self._anchor_id!=anchor["id"]:
            _deny()
        prev=marker["mac"]
        seq=0
        latest={}
        for row in db.execute(
            "SELECT id,item_id,owner_id,project_id,action,actor,"
            "details_json,created_at FROM knowledge_audit "
            "WHERE id>? ORDER BY id",(anchor["id"],),
        ):
            if row["id"]==pending_audit_id:
                # The canonical original KnowledgeStore._audit just
                # inserted this row in the SAME uncommitted transaction.
                # It is signed only AFTER all already committed HMAC
                # predecessors are verified; never skip any other row.
                continue
            seq+=1
            if seq>_LIMIT:
                _deny()
            current=dict(row)
            details=_json_obj(row["details_json"])
            envelope=details.pop(_EVENT_KEY,None)
            if (
                type(envelope) is not dict
                or set(envelope)!={
                    "schema","seq","event_id","audit_id",
                    "tenant_mac","principal_mac","resource_mac",
                    "snapshot_sha256","previous_mac","mac",
                }
                or current["action"] not in _ALLOWED
                or current["actor"]!=_SIGNED_ACTOR
                or type(current["item_id"]) is not str
                or type(current["owner_id"]) is not str
                or type(current["project_id"]) is not str
                or current["id"]!=envelope["audit_id"]
                or envelope["schema"]!=_DOMAIN
                or type(envelope["seq"]) is not int
                or envelope["seq"]!=seq
                or type(envelope["event_id"]) is not str
                or _EVT.fullmatch(envelope["event_id"]) is None
                or type(envelope["previous_mac"]) is not str
                or not hmac.compare_digest(envelope["previous_mac"],prev)
                or any(
                    type(envelope[k]) is not str
                    or _SHA.fullmatch(envelope[k]) is None
                    for k in (
                        "tenant_mac","principal_mac","resource_mac",
                        "snapshot_sha256","mac",
                    )
                )
            ):
                _deny()
            base_row={
                k:current[k] for k in (
                    "id","item_id","owner_id","project_id",
                    "action","actor","created_at",
                )
            }
            expected=self._seal("event",[
                base_row,details,{k:v for k,v in envelope.items() if k!="mac"},
            ])
            if not hmac.compare_digest(envelope["mac"],expected):
                _deny()
            latest[current["item_id"]]=(
                current["action"],envelope["snapshot_sha256"],
                current["owner_id"],current["project_id"],
            )
            prev=expected
        # A valid audit MAC alone cannot protect the live FIRST-PARTY row
        # from a direct private-SQLite edit after the signed operation.
        # Check each item's most recent native source snapshot (or deletion).
        # The one in-flight item is deliberately exempt INSIDE its own
        # canonical uncommitted KnowledgeStore transaction: create/update
        # has already changed it, and delete is recorded BEFORE DELETE SQL.
        # The signed MCP return path and all later Core admissions check
        # the completed committed state without this exemption.
        for item_id,(action,snapshot,owner,project) in latest.items():
            if item_id==in_flight_item_id:
                continue
            source_item=db.execute(
                "SELECT * FROM knowledge_items WHERE id=?",(item_id,),
            ).fetchone()
            if action=="delete":
                if source_item is not None:
                    _deny()
            elif (
                source_item is None
                or source_item["owner_id"]!=owner
                or source_item["project_id"]!=project
                or not hmac.compare_digest(
                    snapshot,_source_item_sha(source_item),
                )
            ):
                _deny()
        # The FIRST verified scan establishes the in-memory tail at the
        # independently HMAC-verified adoption anchor. Subsequent scans
        # reject same-count tail replacement and any truncated suffix.
        if self._anchor_id is not None and (
            seq<self._count or (
                seq==self._count
                and not hmac.compare_digest(prev,self._tail)
            )
        ):
            _deny()
        return seq,prev,anchor["id"]

    def audit_all(self)->dict[str,Any]:
        self._check_path()
        try:
            with self.store._lock,self.store._conn(read_only=True) as db:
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
                "same_original_knowledge_SQLite_domain":True,
                "source_original_schema_table_count_unchanged":True,
                "original_first_party_atomic_signed_event_count":count,
                "original_source_event_tail_mac":tail,
                "host_HMAC_full_chain_verified":True,
                "source_content_plaintext_in_events":False,
                "actual_plugin_delivery_or_retry_allowed":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()

    def append_under_original_knowledge_audit_transaction(
        self,*,db:sqlite3.Connection,identity:CoreRequestIdentity,
        scope:tuple[str,str],item_id:str,owner_id:str,project_id:str|None,
        action:str,
    )->str:
        """Same exact ORIGINAL KnowledgeStore._audit SQLite connection.

        Never commits itself. Failure rolls back BOTH Knowledge rows/FTS5
        and the event since the canonical KnowledgeStore owns COMMIT.
        """
        if (
            self._owner_pid!=os.getpid()
            or not isinstance(db,sqlite3.Connection)
            or not db.in_transaction
            or not isinstance(identity,CoreRequestIdentity)
            or not isinstance(identity.caller,TrustedCaller)
            or type(scope) is not tuple or len(scope)!=2
            or scope!=(owner_id,project_id)
            or not all(type(x) is str and x for x in scope)
            or type(item_id) is not str or not item_id
            or type(action) is not str or action not in _ALLOWED
            or not identity.host_session_id
            or identity.caller.principal_id.startswith("plugin:")
            or not identity.caller.tenant_id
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
            audit_id=db.execute("SELECT last_insert_rowid()").fetchone()[0]
            if type(audit_id) is not int or audit_id<=0:
                _deny()
            count,prev,anchor=self._audit_locked(
                db,pending_audit_id=audit_id,
                in_flight_item_id=item_id,
            )
            if count>=_LIMIT:
                _deny()
            row=db.execute(
                "SELECT id,item_id,owner_id,project_id,action,actor,"
                "details_json,created_at FROM knowledge_audit WHERE id=?",
                (audit_id,),
            ).fetchone()
            if (
                row is None or row["id"]<=anchor
                or db.execute("SELECT MAX(id) FROM knowledge_audit").fetchone()[0]
                   !=audit_id
                or row["item_id"]!=item_id
                or row["owner_id"]!=owner_id
                or row["project_id"]!=project_id
                or row["action"]!=action
                or row["actor"]!=_SIGNED_ACTOR
            ):
                _deny()
            details=_json_obj(row["details_json"])
            if _EVENT_KEY in details or _ANCHOR_KEY in details:
                _deny()
            # This SELECT runs before KnowledgeStore finishes its same
            # domain COMMIT, including on delete when the original row
            # still exists. Hash source content, never expose it.
            item=db.execute(
                "SELECT * FROM knowledge_items WHERE id=?",(item_id,),
            ).fetchone()
            if item is None:
                _deny()
            snapshot_sha=_source_item_sha(item)
            body={
                "schema":_DOMAIN,
                "seq":count+1,
                "event_id":"evt_"+secrets.token_hex(16),
                "audit_id":audit_id,
                "tenant_mac":self._seal("tenant",identity.caller.tenant_id),
                "principal_mac":self._seal(
                    "principal",[identity.caller.tenant_id,
                                 identity.caller.principal_id],
                ),
                "resource_mac":self._seal(
                    "resource",[owner_id,project_id,item_id],
                ),
                "snapshot_sha256":snapshot_sha,
                "previous_mac":prev,
            }
            original_row={
                "id":row["id"],"item_id":row["item_id"],
                "owner_id":row["owner_id"],
                "project_id":row["project_id"],
                "action":row["action"],
                "actor":row["actor"],
                "created_at":row["created_at"],
            }
            body["mac"]=self._seal("event",[original_row,details,body])
            details[_EVENT_KEY]=body
            changed=db.execute(
                "UPDATE knowledge_audit SET details_json=? WHERE id=? "
                "AND details_json=?",
                (_canonical(details).decode("ascii"),audit_id,
                 row["details_json"]),
            ).rowcount
            if changed!=1:
                _deny()
            # The signed marker and newly staged record must independently
            # validate BEFORE KnowledgeStore commits its write transaction.
            staged_count,staged_tail,_=self._audit_locked(
                db,in_flight_item_id=item_id,
            )
            if (
                staged_count!=count+1
                or not hmac.compare_digest(staged_tail,body["mac"])
            ):
                _deny()
            return body["event_id"]
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()


    def own_signed_events_by_host(
        self,*,identity:CoreRequestIdentity,scope:tuple[str,str],
        after_seq:int,limit:int,
    )->tuple[dict[str,str|int],...]:
        """Source-bound signed Knowledge events in the original PRIVATE WAL.

        No original legacy owner auto-adoption, unsanitized Knowledge body,
        provider egress, guest handler or new authorization authority.
        """
        try:
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.host_session_id
                or type(scope) is not tuple or len(scope)!=2
                or not all(type(v) is str and v for v in scope)
                or identity.caller.principal_id.startswith("plugin:")
                or type(after_seq) is not int or not 0<=after_seq<=_LIMIT
                or type(limit) is not int or not 1<=limit<=30
            ):
                _deny()
            self._check_path()
            principal_mac=self._seal(
                "principal",[
                    identity.caller.tenant_id,identity.caller.principal_id,
                ],
            )
            tenant_mac=self._seal("tenant",identity.caller.tenant_id)
            with self.store._lock,self.store._conn(read_only=True) as db:
                if (
                    db.execute("PRAGMA query_only").fetchone()[0]!=1
                    or db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                ):
                    _deny()
                _,_,anchor=self._audit_locked(db)
                out=[]
                for row in db.execute(
                    "SELECT id,item_id,owner_id,project_id,action,actor,"
                    "details_json,created_at FROM knowledge_audit "
                    "WHERE id>? ORDER BY id",(anchor,),
                ):
                    envelope=_json_obj(row["details_json"]).get(_EVENT_KEY)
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
                    if (
                        (row["owner_id"],row["project_id"])!=scope
                        or row["actor"]!=_SIGNED_ACTOR
                        or row["action"] not in _ALLOWED
                        or not hmac.compare_digest(
                            envelope["resource_mac"],
                            self._seal(
                                "resource",[
                                    scope[0],scope[1],row["item_id"],
                                ],
                            ),
                        )
                    ):
                        _deny()
                    out.append({
                        "seq":envelope["seq"],
                        "event_id":envelope["event_id"],
                        "event_name":"knowledge."+row["action"],
                        "resource_id":row["item_id"],
                        "occurred_utc":row["created_at"],
                    })
                    if len(out)>limit:
                        break
                return tuple(out)
        except BaseException:
            _deny()


__all__=(
    "OriginalV10KnowledgeEventDenied",
    "OriginalV10KnowledgeAtomicEventJournal",
)

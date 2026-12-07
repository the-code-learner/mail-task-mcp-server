"""Real original v9 Files, schedules and memory in native v10 Core, READ ONLY.

This is NOT a guest plugin API or a WebGUI/remote HTTP authorization.
Native Core owns this adapter only after a fully verified fresh/upgrade
source admission. It binds the *trusted locally launched* Core principal
and project-group (OSS tenant) to every query. No arbitrary owner, project
or filesystem path is accepted from MCP arguments.

Read-only SQLite mode=ro&immutable=1 is valid only on the already frozen,
WAL-checkpointed, sealed and verified NEW candidate copy; NEVER point this
at the original live v9 data. Do not construct original v9 Store classes:
their constructors migrate tables/write keys or initialize schedulers.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any, Iterator
from urllib.parse import quote

from .plugin_core_origin_gate_v10 import (
    CoreV10OriginGate,CoreV10CandidateEvidence,
)
from .plugin_tool_catalog_v10 import TrustedCaller

_IDENT=re.compile(r"[^\x00-\x1f\x7f]{1,255}\Z")
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_TEXT_BYTES=65536
_MAX_PAGE=100


class NativeV10MigratedReadDenied(PermissionError):
    """No requested project record is available to this trusted Core actor."""


class NativeV10MigratedReader:
    """Fixed SQL projections. No secrets, mail payload, arbitrary SQL or writes."""

    def __init__(
        self, *,gate:CoreV10OriginGate,
        evidence:CoreV10CandidateEvidence,
        caller:TrustedCaller,candidate_environment:Path,
    )->None:
        if (
            not isinstance(gate,CoreV10OriginGate)
            or not isinstance(evidence,CoreV10CandidateEvidence)
            or not isinstance(caller,TrustedCaller)
            or not isinstance(candidate_environment,Path)
            or not candidate_environment.is_absolute()
        ):
            raise NativeV10MigratedReadDenied("trusted Core data reader required")
        gate.assert_current_candidate_by_host(evidence)
        self._gate=gate
        self._evidence=evidence
        self._caller=caller
        self._data=evidence.staged_root/"data"
        self._env=candidate_environment
        self._paths=self._validated_paths()

    @staticmethod
    def _value(value:Any)->str:
        if not isinstance(value,str) or not _IDENT.fullmatch(value):
            raise NativeV10MigratedReadDenied("invalid legacy identifier")
        return value

    @staticmethod
    def _page(limit:int,offset:int)->tuple[int,int]:
        if (
            type(limit) is not int or not 1<=limit<=_MAX_PAGE
            or type(offset) is not int or not 0<=offset<=10000
        ):
            raise NativeV10MigratedReadDenied("bounded Core page required")
        return limit,offset

    def _check(self)->None:
        self._gate.assert_current_candidate_by_host(self._evidence)
        if self._data.is_symlink() or not self._data.is_dir():
            raise NativeV10MigratedReadDenied("verified v10 data root unavailable")

    def _validated_paths(self)->dict[str,Path]:
        self._check()
        try:
            if (
                self._env.is_symlink()
                or not self._env.is_file()
                or self._env.stat().st_uid!=os.geteuid()
                or self._env.stat().st_mode&0o077
                or self._env.stat().st_size>256*1024
            ):
                raise NativeV10MigratedReadDenied("untrusted private candidate config")
            raw=self._env.read_bytes()
            pairs={}
            for line in raw.splitlines():
                if not line or line.lstrip().startswith(b"#"):
                    continue
                key,sep,value=line.partition(b"=")
                if (
                    not sep or not re.fullmatch(rb"[A-Z][A-Z0-9_]*",key)
                    or key in pairs
                ):
                    raise NativeV10MigratedReadDenied("ambiguous state configuration")
                pairs[key]=value
        except (OSError,ValueError,TypeError) as exc:
            raise NativeV10MigratedReadDenied(
                "private v10 configuration unavailable"
            ) from exc
        configured={
            "files":(b"FILE_STORE_DB_PATH","/data/files.db"),
            "blob_root":(b"FILE_STORE_ROOT","/data/files"),
            "knowledge":(b"CONTEXT_DB_PATH","/data/knowledge.db"),
            "scheduler":(b"SCHEDULER_DB_PATH","/data/scheduler.db"),
        }
        paths={}
        for name,(key,default) in configured.items():
            try:
                raw_value=pairs.get(key,default.encode("utf-8")).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise NativeV10MigratedReadDenied(
                    "non-UTF8 state path unsupported"
                ) from exc
            # Any state path outside the legacy /data mount is a custom
            # external mount. It MUST NOT silently fall back to defaults
            # or allow a plugin-controlled path. A separate verified
            # external-mount adapter is required.
            if (
                not raw_value.startswith("/data/")
                or len(raw_value)>1024
                or any(part in {"..",".",""} for part in raw_value[6:].split("/"))
            ):
                raise NativeV10MigratedReadDenied(
                    "external/custom legacy state path needs explicit adapter"
                )
            p=self._data.joinpath(*raw_value[6:].split("/"))
            node=p
            while node!=self._data:
                if node.is_symlink():
                    raise NativeV10MigratedReadDenied(
                        "original v9 data path symlink disallowed"
                    )
                node=node.parent
            paths[name]=p
        return paths

    @contextmanager
    def _database(self,name:str)->Iterator[sqlite3.Connection|None]:
        self._check()
        p=self._paths[name]
        if not p.exists():
            # v7, v8 and fresh state may not contain an optional store.
            yield None
            return
        try:
            s=p.lstat()
            if (
                not stat.S_ISREG(s.st_mode)
                or s.st_nlink!=1
                or s.st_uid!=self._evidence.runtime_uid
            ):
                raise NativeV10MigratedReadDenied(
                    "original migrated SQLite inode unavailable"
                )
            db=sqlite3.connect(
                "file:"+quote(str(p),safe="/")+"?mode=ro&immutable=1",
                uri=True,timeout=5,
            )
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
        except (sqlite3.Error,OSError) as exc:
            raise NativeV10MigratedReadDenied(
                "original migrated SQLite unavailable"
            ) from exc
        try:
            yield db
        finally:
            db.close()

    def files_list(self,*,limit:int=20,offset:int=0)->dict:
        self._check()
        limit,offset=self._page(limit,offset)
        with self._database("files") as db:
            if db is None:
                rows=[]
            else:
                try:
                    rows=db.execute(
                        "SELECT id,filename,media_type,size_bytes,sha256,"
                        "created_at,updated_at "
                        "FROM stored_files "
                        "WHERE owner_id=? AND project_id=? "
                        "ORDER BY updated_at DESC,id ASC LIMIT ? OFFSET ?",
                        (self._caller.principal_id,self._caller.tenant_id,
                         limit,offset),
                    ).fetchall()
                except sqlite3.Error as exc:
                    raise NativeV10MigratedReadDenied(
                        "original scoped Stored Files schema unavailable"
                    ) from exc
        return {
            "ok":True,"read_only":True,
            "files":[dict(x) for x in rows],
            "limit":limit,"offset":offset,
            "more_possible":len(rows)==limit,
        }

    def file_read_text(self,*,file_id:str)->dict:
        self._check()
        file_id=self._value(file_id)
        with self._database("files") as db:
            if db is None:
                raise NativeV10MigratedReadDenied("file not found or not owned by caller")
            try:
                row=db.execute(
                    "SELECT filename,media_type,size_bytes,sha256 "
                    "FROM stored_files WHERE id=? AND owner_id=? AND project_id=?",
                    (file_id,self._caller.principal_id,self._caller.tenant_id),
                ).fetchone()
            except sqlite3.Error as exc:
                raise NativeV10MigratedReadDenied("original stored FileStore schema unavailable") from exc
        if row is None:
            raise NativeV10MigratedReadDenied("file not found or not owned by caller")
        length,digest,media=row["size_bytes"],row["sha256"],row["media_type"]
        if (
            type(length) is not int or not 0<=length<=_MAX_TEXT_BYTES
            or not isinstance(digest,str) or not _SHA.fullmatch(digest)
            or not isinstance(media,str)
            or not (media.startswith("text/") or media=="application/json")
        ):
            raise NativeV10MigratedReadDenied(
                "binary, oversized or untrusted original file content is not a text resource"
            )
        root=self._paths["blob_root"]
        blob=root/"blobs"/digest[:2]/digest[2:]
        for path in (root,root/"blobs",blob.parent,blob):
            if path.is_symlink():
                raise NativeV10MigratedReadDenied("untrusted original file blob path")
        try:
            fd=os.open(blob,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
            try:
                meta=os.fstat(fd)
                if (
                    not stat.S_ISREG(meta.st_mode)
                    or meta.st_nlink!=1
                    or meta.st_size!=length
                    or meta.st_uid!=self._evidence.runtime_uid
                ):
                    raise NativeV10MigratedReadDenied(
                        "original stored blob identity changed"
                    )
                with os.fdopen(fd,"rb",closefd=False) as stream:
                    payload=stream.read(_MAX_TEXT_BYTES+1)
            finally:
                os.close(fd)
        except OSError as exc:
            raise NativeV10MigratedReadDenied("original stored file unavailable") from exc
        if (
            len(payload)!=length
            or hashlib.sha256(payload).hexdigest()!=digest
        ):
            raise NativeV10MigratedReadDenied(
                "original stored file integrity changed"
            )
        try:
            content=payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise NativeV10MigratedReadDenied(
                "original file is not valid UTF-8 text"
            ) from exc
        if "\x00" in content:
            raise NativeV10MigratedReadDenied(
                "binary data disallowed in native Core text tool"
            )
        return {
            "ok":True,"read_only":True,"file_id":file_id,
            "filename":row["filename"],"media_type":media,
            "sha256":digest,"content":content,
        }

    def scheduler_list(self,*,limit:int=20,offset:int=0)->dict:
        self._check()
        limit,offset=self._page(limit,offset)
        with self._database("scheduler") as db:
            if db is None:
                rows=[]
            else:
                try:
                    rows=db.execute(
                        "SELECT id,title,action_type,status,approval_mode,"
                        "next_run_utc,created_at,updated_at FROM jobs "
                        "WHERE owner_id=? AND project_id=? "
                        "ORDER BY COALESCE(next_run_utc,'9999') ASC,id ASC "
                        "LIMIT ? OFFSET ?",
                        (self._caller.principal_id,self._caller.tenant_id,
                         limit,offset),
                    ).fetchall()
                except sqlite3.Error as exc:
                    raise NativeV10MigratedReadDenied(
                        "original scheduled work schema unavailable"
                    ) from exc
        # NO payload_json, recipients, auth tokens, idempotency keys, or
        # content; all original pending sends remain paused.
        return {
            "ok":True,"read_only":True,"autonomous_execution":False,
            "jobs":[dict(x) for x in rows],
            "limit":limit,"offset":offset,
            "more_possible":len(rows)==limit,
        }

    def knowledge_list(
        self,*,kind:str|None=None,limit:int=20,offset:int=0,
    )->dict:
        self._check()
        limit,offset=self._page(limit,offset)
        if kind is not None and kind not in ("memory","skill"):
            raise NativeV10MigratedReadDenied("invalid original knowledge kind")
        with self._database("knowledge") as db:
            if db is None:
                rows=[]
            else:
                sql=(
                    "SELECT id,kind,title,priority,revision,"
                    "always_include,updated_at FROM knowledge_items "
                    "WHERE owner_id=? AND project_id=? AND enabled=1"
                )
                args=[self._caller.principal_id,self._caller.tenant_id]
                if kind is not None:
                    sql+=" AND kind=?"
                    args.append(kind)
                sql+=" ORDER BY priority DESC,updated_at DESC,id ASC LIMIT ? OFFSET ?"
                args.extend((limit,offset))
                try:
                    rows=db.execute(sql,tuple(args)).fetchall()
                except sqlite3.Error as exc:
                    raise NativeV10MigratedReadDenied(
                        "original memory/skill schema unavailable"
                    ) from exc
        return {
            "ok":True,"read_only":True,
            "items":[dict(x) for x in rows],
            "limit":limit,"offset":offset,
            "more_possible":len(rows)==limit,
        }

    def knowledge_get(self,*,item_id:str)->dict:
        self._check()
        item_id=self._value(item_id)
        with self._database("knowledge") as db:
            if db is None:
                raise NativeV10MigratedReadDenied("memory/skill not owned by caller")
            try:
                row=db.execute(
                    "SELECT id,kind,title,content,priority,revision,updated_at "
                    "FROM knowledge_items WHERE id=? AND owner_id=? "
                    "AND project_id=? AND enabled=1",
                    (item_id,self._caller.principal_id,self._caller.tenant_id),
                ).fetchone()
            except sqlite3.Error as exc:
                raise NativeV10MigratedReadDenied(
                    "original memory/skill schema unavailable"
                ) from exc
        if row is None:
            raise NativeV10MigratedReadDenied("memory/skill not owned by caller")
        content=row["content"]
        if not isinstance(content,str) or len(content.encode("utf-8"))>_MAX_TEXT_BYTES:
            raise NativeV10MigratedReadDenied(
                "large knowledge content requires separate bounded streaming service"
            )
        return {"ok":True,"read_only":True,**dict(row)}


__all__=["NativeV10MigratedReader","NativeV10MigratedReadDenied"]

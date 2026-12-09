"""Real in-process, strictly read-only first-party Core Access/MCP/Files admission.

Unlike the earlier synthetic child READY, this verifier checks the ACTUAL
Core Access JWT bridge, first-party FastMCP SDK tool manager, and original
FileStore SQLite+content-addressed inode before the Starlette lifespan opens.
An optional guarded ingress refuses requests before startup, after shutdown,
after a failed recheck and for anything beyond explicitly read-only browser
and MCP operations. It never authenticates on model-supplied host evidence.

This is developer-only, on disposable /tmp Core files. It does NOT prove
the synthetic supervisor CHILD's state, real sandbox isolation, production
SMTP/network fencing or safe Portainer migration. No promotion API exists.
"""
from __future__ import annotations

import asyncio
from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
from typing import Any,Mapping
from urllib.parse import quote

from .core_candidate_file_store_probe_v10 import (
    _hash_inode,_path,FrozenFileStoreDenied,
)
from .core_mcp_file_dispatch_v10 import (
    CORE_FILE_TOOL_NAME,CoreMcpFileStoreV10,
)
from .core_v10_asgi_assembly import (
    CoreV10ASGIAssembly,CoreV10SignedBrowserASGI,
)
from .file_store import FileStore
from .core_v10_live_knowledge_readiness import (
    CoreV10LiveKnowledgeReadiness,CoreV10KnowledgeReadinessDenied,
)
from .core_v10_live_operational_readiness import (
    CoreV10LiveOperationalReadiness,CoreV10OperationalReadinessDenied,
)
from .core_v10_live_broker_readiness import (
    CoreV10LiveBrokerReadiness,CoreV10BrokerReadinessDenied,
)
from .plugin_access_jwt_v10 import (
    AccessAuthenticationDenied,CoreAccessSessionBridge,
)
from .plugin_signed_wit_access_gateway_v10 import CoreSignedWitAccessGateway

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_FILE_ID=re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_DANGER_PATH="/admin/v10/files/upload"
_MAX_RPC_BYTES=16384


class CoreV10LiveReadinessDenied(RuntimeError):
    """The actual staged Core composition is unsafe or changed during use."""


@dataclass(frozen=True)
class CoreV10LiveReadinessReceipt:
    """Three real first-party services inspected; no production readiness."""
    service_count: int
    original_file_count: int
    original_file_evidence_sha256: str
    trust_binding_sha256: str
    actual_sdk_tool_count: int
    access_signed_principal_verified: bool
    read_only_ingress: bool
    real_core_broker_verified: bool = False
    original_broker_policy_sha256: str | None = None
    original_broker_session_binding_sha256: str | None = None
    real_knowledge_verified: bool = False
    original_knowledge_sha256: str | None = None
    original_knowledge_items: int = 0
    original_knowledge_embedded_chunks: int = 0
    real_scheduler_mail_tracking_verified: bool = False
    original_scheduler_jobs: int = 0
    original_tracking_deliveries: int = 0
    original_mail_accounts: int = 0
    original_pending_smtp_send_bindings: int = 0
    original_operational_evidence_sha256: str | None = None
    real_delivery_reliability_verified: bool = False
    original_active_recipient_suppressions: int = 0
    original_suppression_history_events: int = 0
    original_sent_attempt_rows: int = 0
    synthetic_disposable_only: bool = True
    production_ready: bool = False
    smtp_or_plugin_execution_verified: bool = False


class CoreV10LiveFileMcpReadiness:
    """Host-provided exact immutable staging expectations, not HTTP inputs.

    expected_file_id=None is supported only for declared fresh-empty
    candidate and requires zero stored rows. In upgrade mode the trusted
    host MUST pin a real original file ID, SHA and owner from its own
    independently verified backup. No user request can choose this file.
    """
    def __init__(
        self, *, access_bridge:CoreAccessSessionBridge,
        gateway:CoreSignedWitAccessGateway,
        file_store:FileStore,public_host:str,
        signed_access_assertion_by_host:str,
        expected_file_id:str|None,
        expected_file_sha256:str|None,
        expected_file_owner_id:str|None,
        expected_original_file_count:int,
        verified_broker_by_host:CoreV10LiveBrokerReadiness|None=None,
        verified_knowledge_by_host:CoreV10LiveKnowledgeReadiness|None=None,
        verified_operational_by_host:CoreV10LiveOperationalReadiness|None=None,
        explicit_development_opt_in:bool=False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not isinstance(gateway,CoreSignedWitAccessGateway)
            or gateway._bridge is not access_bridge
            or not isinstance(file_store,FileStore)
            or gateway._files is None or gateway._files._store is not file_store
            or type(public_host) is not str or gateway._host!=public_host
            or type(signed_access_assertion_by_host) is not str
            or not 1<=len(signed_access_assertion_by_host)<=8192
            or (
                verified_broker_by_host is not None
                and (
                    not isinstance(
                        verified_broker_by_host,CoreV10LiveBrokerReadiness
                    )
                    or verified_broker_by_host._bridge is not access_bridge
                    or verified_broker_by_host._assertion!=signed_access_assertion_by_host
                )
            )
            or (
                verified_knowledge_by_host is not None
                and not isinstance(
                    verified_knowledge_by_host,CoreV10LiveKnowledgeReadiness
                )
            )
            or (
                verified_operational_by_host is not None
                and not isinstance(
                    verified_operational_by_host,CoreV10LiveOperationalReadiness
                )
            )
            or type(expected_original_file_count) is not int
            or not 0<=expected_original_file_count<=100000
            or (
                expected_file_id is None and (
                    expected_file_sha256 is not None
                    or expected_file_owner_id is not None
                    or expected_original_file_count!=0
                )
            )
            or (
                expected_file_id is not None and (
                    type(expected_file_id) is not str
                    or not _FILE_ID.fullmatch(expected_file_id)
                    or type(expected_file_sha256) is not str
                    or not _SHA.fullmatch(expected_file_sha256)
                    or type(expected_file_owner_id) is not str
                    or not expected_file_owner_id
                    or expected_original_file_count<=0
                )
            )
        ):
            raise CoreV10LiveReadinessDenied("pinned host-only real Core startup plan required")
        self._bridge=access_bridge
        self._gateway=gateway
        self._store=file_store
        self._host=public_host
        self._signed_jwt=signed_access_assertion_by_host
        self._file_id=expected_file_id
        self._digest=expected_file_sha256
        self._owner=expected_file_owner_id
        self._count=expected_original_file_count
        self._broker=verified_broker_by_host
        self._knowledge=verified_knowledge_by_host
        self._operational=verified_operational_by_host
        self._active=False
        self._app=None
        self._lock=threading.RLock()
        self._receipt:CoreV10LiveReadinessReceipt|None=None

    @staticmethod
    def _disposable_path(path:Path,*,directory:bool) -> None:
        _path(path,directory=directory)
        temp=Path(tempfile.gettempdir()).resolve(strict=True)
        if path==temp or not path.is_relative_to(temp):
            raise CoreV10LiveReadinessDenied(
                "real Core integration fixture must live under disposable OS temp"
            )
        # All intermediate source ancestors are trusted and symlink-free.
        for ancestor in (path,*path.parents):
            if ancestor==temp:
                break
            if ancestor.is_symlink():
                raise CoreV10LiveReadinessDenied("linked Core source ancestor")

    def _validate_actual_app(self,app:Any) -> tuple[Any,CoreV10ASGIAssembly]:
        try:
            routes=app.routes
            if len(routes)!=1 or routes[0].path not in {"","/"}:
                raise CoreV10LiveReadinessDenied("unexpected non-Core ASGI routes")
            ingress=routes[0].app
            if (
                not isinstance(ingress,CoreV10ReadOnlyIngress)
                or ingress._policy is not self
            ):
                raise CoreV10LiveReadinessDenied("real Core read-only ingress missing")
            assembly=ingress._assembly
            browser=app.state.v10_signed_browser
            files=app.state.v10_core_files
            native=app.state.v10_native_scope
            mcp=app.state.v10_core_mcp
            if (
                not isinstance(assembly,CoreV10ASGIAssembly)
                or not isinstance(browser,CoreV10SignedBrowserASGI)
                or browser is not assembly.browser
                or browser.gateway is not self._gateway
                or browser.bridge is not self._bridge
                or browser.store is not self._store
                or assembly.native_scope is not native
                or native._bridge is not self._bridge
                or not isinstance(files,CoreMcpFileStoreV10)
                or files._bridge is not self._bridge
                or files._store is not self._store
                or not callable(getattr(mcp.session_manager,"run",None))
            ):
                raise CoreV10LiveReadinessDenied("actual JWT/MCP/Files pairing changed")
            names=[tool.name for tool in mcp._tool_manager.list_tools()]
            if names != [CORE_FILE_TOOL_NAME]:
                raise CoreV10LiveReadinessDenied("non-first-party MCP tool added")
            if not callable(assembly.mcp):
                raise CoreV10LiveReadinessDenied("MCP SDK transport missing")
            return mcp,assembly
        except (AttributeError,TypeError) as exc:
            raise CoreV10LiveReadinessDenied("actual first-party Core assembly unavailable") from exc

    def _actual_files(self) -> str:
        root=self._store.root
        db_path=Path(self._store.db_path)
        try:
            self._disposable_path(root,directory=True)
            self._disposable_path(db_path,directory=False)
            self._disposable_path(self._store.blob_root,directory=True)
            self._disposable_path(self._store.incoming_root,directory=True)
            if any(self._store.incoming_root.iterdir()):
                raise CoreV10LiveReadinessDenied("incomplete Core FileStore upload present")
            # Real SQLite running in WAL mode; immutable=1 would IGNORE an
            # active WAL and could falsely certify stale data. Open mode=ro
            # with query_only instead and read within one transaction.
            uri="file:"+quote(str(db_path),safe="/")+"?mode=ro"
            with closing(sqlite3.connect(uri,uri=True,timeout=2)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("BEGIN")
                if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                    raise CoreV10LiveReadinessDenied("real FileStore SQLite integrity broken")
                tables={r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )}
                if not {
                    "stored_files","file_store_reservations",
                    "file_store_pending_gc",
                } <= tables:
                    raise CoreV10LiveReadinessDenied("real original FileStore tables missing")
                for name in ("file_store_reservations","file_store_pending_gc"):
                    if db.execute("SELECT COUNT(*) FROM "+name).fetchone()[0]:
                        raise CoreV10LiveReadinessDenied("FileStore has pending writes or GC")
                count=int(db.execute("SELECT COUNT(*) FROM stored_files").fetchone()[0])
                if count!=self._count:
                    raise CoreV10LiveReadinessDenied("original FileStore record count changed")
                if self._file_id is not None:
                    metadata=db.execute(
                        "SELECT owner_id,sha256,size_bytes FROM stored_files WHERE id=?",
                        (self._file_id,),
                    ).fetchone()
                    if (
                        metadata is None or metadata[0]!=self._owner
                        or metadata[1]!=self._digest
                        or type(metadata[2]) is not int
                        or not 0<=metadata[2]<=512*1024*1024
                    ):
                        raise CoreV10LiveReadinessDenied("host-pinned original file identity lost")
                else:
                    metadata=None
                db.execute("ROLLBACK")
            if self._file_id is None:
                source=hashlib.sha256(b"postmaster.v10.actual-empty-file-store.v1").hexdigest()
            else:
                digest=self._digest
                blob=self._store.blob_root/digest[:2]/digest[2:]
                self._disposable_path(blob.parent,directory=True)
                actual,size=_hash_inode(blob,max_bytes=512*1024*1024)
                if actual!=digest or size!=metadata[2]:
                    raise CoreV10LiveReadinessDenied("host original FileStore bytes changed")
                source=hashlib.sha256((
                    self._file_id+"|"+self._owner+"|"+digest+"|"+str(size)
                ).encode("utf-8")).hexdigest()
            return source
        except (sqlite3.Error,OSError,FrozenFileStoreDenied) as exc:
            raise CoreV10LiveReadinessDenied("actual FileStore verification failed") from exc

    def _verify_locked(self,app:Any) -> CoreV10LiveReadinessReceipt:
        mcp,_=self._validate_actual_app(app)
        identity=self._bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self._signed_jwt,
        })
        if not identity.caller.principal_id or not identity.host_session_id:
            raise CoreV10LiveReadinessDenied("original signed Core session unavailable")
        files_digest=self._actual_files()
        # Optional fourth service: the actual original Core PermissionBroker
        # and AuthorityLedger. No fake/proxy object or model-selected
        # fingerprint can elevate a three-service receipt to full Core.
        broker_evidence=(
            self._broker.verify_by_host(identity)
            if self._broker is not None else None
        )
        knowledge_evidence=(
            self._knowledge.verify_by_host()
            if self._knowledge is not None else None
        )
        operational_evidence=(
            self._operational.verify_by_host()
            if self._operational is not None else None
        )
        binding=hashlib.sha256((
            "postmaster.v10.real-access-mcp-files.v4|"
            +identity.caller.principal_id+"|"
            +identity.host_session_id+"|"
            +self._host+"|"+CORE_FILE_TOOL_NAME+"|"+files_digest+"|"
            +(broker_evidence.verified_access_binding_sha256
              if broker_evidence is not None else "unverified-broker")+"|"
            +(knowledge_evidence.original_logical_sha256
              if knowledge_evidence is not None else "unverified-knowledge")+"|"
            +(operational_evidence.trusted_evidence_sha256
              if operational_evidence is not None else "unverified-operational")
        ).encode("utf-8")).hexdigest()
        return CoreV10LiveReadinessReceipt(
            service_count=(
                3+int(broker_evidence is not None)
                +int(knowledge_evidence is not None)
                +(operational_evidence.verified_services
                  if operational_evidence is not None else 0)
            ),
            original_file_count=self._count,
            original_file_evidence_sha256=files_digest,
            trust_binding_sha256=binding,actual_sdk_tool_count=1,
            access_signed_principal_verified=True,read_only_ingress=True,
            real_core_broker_verified=broker_evidence is not None,
            original_broker_policy_sha256=(
                broker_evidence.broker_policy_sha256
                if broker_evidence is not None else None
            ),
            original_broker_session_binding_sha256=(
                broker_evidence.verified_access_binding_sha256
                if broker_evidence is not None else None
            ),
            real_knowledge_verified=knowledge_evidence is not None,
            original_knowledge_sha256=(
                knowledge_evidence.original_logical_sha256
                if knowledge_evidence is not None else None
            ),
            original_knowledge_items=(
                knowledge_evidence.original_items
                if knowledge_evidence is not None else 0
            ),
            original_knowledge_embedded_chunks=(
                knowledge_evidence.original_embedded_chunks
                if knowledge_evidence is not None else 0
            ),
            real_scheduler_mail_tracking_verified=operational_evidence is not None,
            original_scheduler_jobs=(
                operational_evidence.original_scheduler_jobs
                if operational_evidence is not None else 0
            ),
            original_tracking_deliveries=(
                operational_evidence.original_tracking_deliveries
                if operational_evidence is not None else 0
            ),
            original_mail_accounts=(
                operational_evidence.original_mail_accounts
                if operational_evidence is not None else 0
            ),
            original_pending_smtp_send_bindings=(
                operational_evidence.original_pending_smtp_send_bindings
                if operational_evidence is not None else 0
            ),
            original_operational_evidence_sha256=(
                operational_evidence.trusted_evidence_sha256
                if operational_evidence is not None else None
            ),
            real_delivery_reliability_verified=bool(
                operational_evidence
                and operational_evidence.real_delivery_reliability_verified
            ),
            original_active_recipient_suppressions=(
                operational_evidence.original_active_recipient_suppressions
                if operational_evidence is not None else 0
            ),
            original_suppression_history_events=(
                operational_evidence.original_suppression_history_events
                if operational_evidence is not None else 0
            ),
            original_sent_attempt_rows=(
                operational_evidence.original_sent_attempt_rows
                if operational_evidence is not None else 0
            ),
        )

    def start_by_host(self,app:Any) -> CoreV10LiveReadinessReceipt:
        with self._lock:
            if self._active:
                raise CoreV10LiveReadinessDenied("Core app lifespan already active")
            self._active=False
            self._receipt=None
            try:
                receipt=self._verify_locked(app)
            except Exception:
                self._app=None
                raise
            self._app=app
            self._receipt=receipt
            self._active=True
            return receipt

    def recheck_by_host(self,app:Any) -> CoreV10LiveReadinessReceipt:
        with self._lock:
            if not self._active or app is not self._app or self._receipt is None:
                raise CoreV10LiveReadinessDenied("Core readiness revoked or never started")
            try:
                receipt=self._verify_locked(app)
                if (
                    not hmac.compare_digest(
                        receipt.trust_binding_sha256,self._receipt.trust_binding_sha256
                    )
                    or receipt!=self._receipt
                ):
                    raise CoreV10LiveReadinessDenied("Core readiness changed since lifespan")
                return receipt
            except Exception as exc:
                self._active=False
                self._receipt=None
                raise CoreV10LiveReadinessDenied(
                    "real Core readiness became invalid"
                ) from exc

    def stop_by_host(self) -> None:
        with self._lock:
            self._active=False
            self._receipt=None
            self._app=None

    @property
    def active(self)->bool:
        with self._lock:
            return self._active


def _unique_json(pairs:list[tuple[str,Any]])->dict:
    result={}
    for k,v in pairs:
        if k in result:
            raise ValueError("ambiguous original MCP JSON-RPC")
        result[k]=v
    return result


class CoreV10ReadOnlyIngress:
    """Enforced private admission around the ACTUAL Core ASGI/MCP transport.

    No owner/admin writes or browser FileStore upload in staged candidate.
    JSON-RPC commands are whitelisted to read-only MCP methods, never
    arbitrary model-supplied 'action', including delete/import_attached.
    """

    def __init__(self,assembly:CoreV10ASGIAssembly,
                 policy:CoreV10LiveFileMcpReadiness):
        if (
            not isinstance(assembly,CoreV10ASGIAssembly)
            or not isinstance(policy,CoreV10LiveFileMcpReadiness)
        ):
            raise CoreV10LiveReadinessDenied("trusted real Core ingress required")
        self._assembly=assembly
        self._policy=policy
        self._app=None

    def bind_by_host(self,app:Any)->None:
        if self._app is not None:
            raise CoreV10LiveReadinessDenied("Core candidate ingress cannot rebind")
        self._app=app

    async def __call__(self,scope,receive,send):
        if scope.get("type")!="http":
            # Parent Starlette owns the real MCP session manager lifespan;
            # never synthesize an alternate host-verified lifespan.
            await self._assembly(scope,receive,send)
            return
        from .core_v10_asgi_assembly import _reject
        if not self._policy.active or self._app is None:
            await _reject(send,503)
            return
        try:
            await asyncio.to_thread(self._policy.recheck_by_host,self._app)
        except (CoreV10LiveReadinessDenied,AccessAuthenticationDenied):
            await _reject(send,503)
            return
        method,path=scope.get("method"),scope.get("path")
        allowed_browser=(
            method in {"GET","HEAD"} and
            (
                path=="/admin/v10/files"
                or (
                    type(path) is str
                    and path.startswith("/admin/v10/files/download/")
                    and _FILE_ID.fullmatch(path.split("/")[-1]) is not None
                )
            )
        )
        if allowed_browser:
            await self._assembly(scope,receive,send)
            return
        if path=="/mcp" and method=="POST":
            try:
                headers=scope.get("headers")
                lengths=[
                    v for k,v in headers
                    if k.lower()==b"content-length"
                ]
                if (
                    len(lengths)!=1 or not lengths[0].isascii()
                    or not lengths[0].isdigit()
                    or len(lengths[0])>5
                    or not 0<int(lengths[0])<=_MAX_RPC_BYTES
                ):
                    raise CoreV10LiveReadinessDenied("bounded JSON-RPC body required")
                expected=int(lengths[0])
                total=0
                parts=[]
                while True:
                    event=await asyncio.wait_for(receive(),timeout=5)
                    if event.get("type")!="http.request":
                        raise CoreV10LiveReadinessDenied("JSON-RPC body interrupted")
                    part=event.get("body",b"")
                    if type(part) is not bytes or total+len(part)>expected:
                        raise CoreV10LiveReadinessDenied("invalid JSON-RPC body framing")
                    parts.append(part)
                    total+=len(part)
                    if not event.get("more_body",False):
                        break
                if total!=expected:
                    raise CoreV10LiveReadinessDenied("original MCP body truncated")
                wire=b"".join(parts)
                obj=json.loads(wire,object_pairs_hook=_unique_json)
                if type(obj) is not dict or obj.get("jsonrpc")!="2.0":
                    raise CoreV10LiveReadinessDenied("single original JSON-RPC call required")
                op=obj.get("method")
                if op in {"initialize","tools/list","notifications/initialized","ping"}:
                    pass
                elif op=="tools/call":
                    params=obj.get("params")
                    if (
                        type(params) is not dict
                        or params.get("name")!=CORE_FILE_TOOL_NAME
                        or type(params.get("arguments")) is not dict
                        or params["arguments"]!={"action":"list"}
                    ):
                        raise CoreV10LiveReadinessDenied("staged Core MCP only permits list")
                else:
                    raise CoreV10LiveReadinessDenied("unknown or mutating MCP method")
                done=False
                async def replay():
                    nonlocal done
                    if done:
                        return {"type":"http.disconnect"}
                    done=True
                    return {
                        "type":"http.request","body":wire,"more_body":False,
                    }
                await self._assembly(scope,replay,send)
                return
            except (ValueError,TypeError,KeyError,AttributeError,
                    CoreV10LiveReadinessDenied,asyncio.TimeoutError):
                await _reject(send,403)
                return
        # No writes to original FileStore, mail, scheduler, broker or runner
        # can enter through this ASGI candidate. This is not a kernel-level
        # network/SMTP fence; guest/container isolation is a separate task.
        await _reject(send,403)


__all__=[
    "CoreV10LiveReadinessDenied","CoreV10LiveReadinessReceipt",
    "CoreV10LiveFileMcpReadiness","CoreV10ReadOnlyIngress",
]

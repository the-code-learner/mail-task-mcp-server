"""Actual Core PermissionBroker/AuthorityLedger read-only runtime admission.

The independently pinned root protects ALL original broker policy tables,
indexes/triggers/DDL and typed row values, excluding ONLY the two explicitly
ephemeral Core/Access session tables' row contents. Those session schemas,
foreign keys and a specific original signed JWT->Core session binding are
still verified under one WAL-aware SQLite read transaction on EVERY request.

No PermissionBroker or CoreAuthorityLedger constructor is invoked here: those
would mutate/create tables. No MCP, guest, HTTP header, WIT or child process
can select or override expected original policy digests or broker path.

This protects only disposable, same-process Core development staging. The
root is unsigned: production MUST obtain it separately from a host-trusted
backup/witness, and enforce remote anti-rollback and multi-process fencing.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import struct
import tempfile
import time
from typing import Any
from urllib.parse import quote

from .core_candidate_file_store_probe_v10 import (
    _path,FrozenFileStoreDenied,
)
from .plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,
)
from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_permissions_v10 import PermissionBroker

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX_ORIGINAL_ROWS=25000
_MAX_SCHEMAS=128
_MAX_CELL_BYTES=2*1024*1024
_MAX_DB_BYTES=256*1024*1024
_EPHEMERAL=frozenset({
    "v10_core_sessions","v10_external_access_sessions",
})
_REQUIRED={
    "plugin_grants":frozenset({
        "id","plugin_id","artifact_sha256","service","operation",
        "scope","visibility","allowed_resources","revoked_at",
    }),
    "plugin_permission_audit":frozenset({"id","plugin_id","event","actor"}),
    "v10_scoped_plugin_grants":frozenset({
        "id","tenant_id","installation_id","plugin_id","artifact_sha256",
        "generation","service","operation","scope","visibility",
        "allowed_resources","revoked_at",
    }),
    "v10_scoped_permission_audit":frozenset({
        "id","tenant_id","installation_id","plugin_id","event","actor",
    }),
    "v10_scoped_owner_consent":frozenset({
        "grant_id","tenant_id","owner_principal_id",
        "resource_id","capability","owner_acl_revision",
    }),
    "v10_core_sessions":frozenset({
        "session_id","principal_id","tenant_id","revision",
        "expires_at","revoked_at",
    }),
    "v10_external_access_sessions":frozenset({
        "token_fingerprint","session_id","principal_id","tenant_id",
        "jwt_expires_at",
    }),
    "v10_plugin_installations":frozenset({
        "installation_id","tenant_id","plugin_id","artifact_sha256",
        "generation","revision","enabled",
    }),
    "v10_plugin_lifecycle_audit":frozenset({
        "id","installation_id","tenant_id","plugin_id","generation",
        "revision","event",
    }),
    "v10_actor_resource_acl":frozenset({
        "tenant_id","principal_id","resource_id","capability",
        "allowed","revision",
    }),
}


class CoreV10BrokerReadinessDenied(RuntimeError):
    """Core broker policy or signed Access session cannot be trusted."""


@dataclass(frozen=True)
class BrokerPolicySnapshotV10:
    """Strict, non-secret digest of policy (excludes ONLY session row data)."""
    policy_sha256: str
    policy_rows: int
    original_table_count: int
    contains_ephemeral_session_schema: bool = True
    production_ready: bool = False


@dataclass(frozen=True)
class BrokerSessionEvidenceV10:
    """Exact original signed Access session and frozen original policy."""
    broker_policy_sha256: str
    original_policy_rows: int
    verified_access_session_revision: int
    verified_access_binding_sha256: str
    original_broker_verified: bool = True
    production_ready: bool = False


def _quote_sql(name:str)->str:
    if type(name) is not str or not 1<=len(name)<=128 or "\x00" in name:
        raise CoreV10BrokerReadinessDenied("unbounded original broker SQL identifier")
    return '"' + name.replace('"','""') + '"'


def _feed(h:Any, value:Any)->None:
    if value is None:
        kind=b"N"; data=b""
    elif type(value) is int:
        kind=b"I"; data=str(value).encode("ascii")
    elif type(value) is float:
        kind=b"F"; data=value.hex().encode("ascii")
    elif type(value) is str:
        kind=b"T"; data=value.encode("utf-8","strict")
    elif type(value) is bytes:
        kind=b"B"; data=value
    else:
        raise CoreV10BrokerReadinessDenied("unsupported broker policy storage class")
    if len(data)>_MAX_CELL_BYTES:
        raise CoreV10BrokerReadinessDenied("oversized broker policy cell")
    h.update(kind+struct.pack(">Q",len(data))+data)


def _check_path(path:Path)->Path:
    if not isinstance(path,Path) or not path.is_absolute():
        raise CoreV10BrokerReadinessDenied("host must choose absolute broker path")
    try:
        _path(path,directory=False)
        temp=Path(tempfile.gettempdir()).resolve(strict=True)
        if path==temp or not path.is_relative_to(temp):
            raise CoreV10BrokerReadinessDenied(
                "real broker staging must be a disposable temp database"
            )
        if path.stat().st_size>_MAX_DB_BYTES:
            raise CoreV10BrokerReadinessDenied("unbounded original broker database")
        for ancestor in path.parents:
            if ancestor==temp:
                break
            if ancestor.is_symlink():
                raise CoreV10BrokerReadinessDenied("untrusted linked broker ancestor")
        return path
    except (OSError,FrozenFileStoreDenied) as exc:
        raise CoreV10BrokerReadinessDenied("unsafe original Core broker database") from exc


def _snapshot_under_read_transaction(db:sqlite3.Connection,*,max_rows:int)->BrokerPolicySnapshotV10:
    if db.in_transaction is not True:
        raise CoreV10BrokerReadinessDenied("consistent broker read transaction required")
    if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
        raise CoreV10BrokerReadinessDenied("original broker SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise CoreV10BrokerReadinessDenied("original Core authority foreign key invalid")
    objects=list(db.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master "
        "WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name,tbl_name"
    ))
    if len(objects)>_MAX_SCHEMAS:
        raise CoreV10BrokerReadinessDenied("unbounded original Core broker schema")
    schema={o[1] for o in objects if o[0]=="table"}
    if not set(_REQUIRED)<=schema:
        raise CoreV10BrokerReadinessDenied("original Core broker/Access tables unavailable")
    h=hashlib.sha256(b"postmaster.v10.actual-core-broker-policy.v1\0")
    count=0
    schema_count=0
    for kind,name,table,ddl in objects:
        if kind not in {"table","index","view","trigger"}:
            raise CoreV10BrokerReadinessDenied("unknown original broker schema object")
        for value in ("schema",kind,name,table,ddl):
            _feed(h,value)
        if kind!="table":
            continue
        schema_count+=1
        columns=list(db.execute("PRAGMA table_info("+_quote_sql(name)+")"))
        found={str(row[1]) for row in columns}
        if name in _REQUIRED and not _REQUIRED[name]<=found:
            raise CoreV10BrokerReadinessDenied("original authority schema fields missing")
        if not columns or len(columns)!=len(found) or len(columns)>80:
            raise CoreV10BrokerReadinessDenied("unverifiable original broker table")
        for column in columns:
            # SQLite schema DDL is hashed above; its column metadata is
            # included again to refuse ambiguous generated/hidden columns.
            for value in column:
                _feed(h,value)
        if name in _EPHEMERAL:
            # Schema and FK still validated. Authenticated session row is
            # checked separately in the SAME WAL-aware SQLite transaction.
            continue
        selection=",".join(_quote_sql(str(row[1])) for row in columns)
        values=[]
        for row in db.execute("SELECT "+selection+" FROM "+_quote_sql(name)):
            count+=1
            if count>max_rows:
                raise CoreV10BrokerReadinessDenied("Core broker policy row budget exhausted")
            rowhash=hashlib.sha256(b"postmaster.v10.original-broker-row.v1\0")
            for value in row:
                _feed(rowhash,value)
            values.append(rowhash.digest())
        values.sort()
        _feed(h,name)
        _feed(h,len(values))
        for digest in values:
            h.update(digest)
    return BrokerPolicySnapshotV10(
        policy_sha256=h.hexdigest(),policy_rows=count,
        original_table_count=schema_count,
    )


def snapshot_actual_broker_policy_v10(
    *,database:Path,max_rows:int=_MAX_ORIGINAL_ROWS,
)->BrokerPolicySnapshotV10:
    """Host-only policy root producer; use independent trusted source backup.

    Running it on the candidate and then supplying that same digest as the
    expected source defeats migration integrity. Tests only use disposable
    source fixtures; production needs an authenticated independent witness.
    """
    if type(max_rows) is not int or not 1<=max_rows<=_MAX_ORIGINAL_ROWS:
        raise CoreV10BrokerReadinessDenied("invalid independent broker row budget")
    path=_check_path(database)
    uri="file:"+quote(str(path),safe="/")+"?mode=ro"
    try:
        with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN")
            return _snapshot_under_read_transaction(db,max_rows=max_rows)
    except (sqlite3.Error,OSError,UnicodeError) as exc:
        raise CoreV10BrokerReadinessDenied(
            "actual Core authority policy unavailable"
        ) from exc


class CoreV10LiveBrokerReadiness:
    """Extra REAL service for the Core candidate; never a guest callback.

    Optional binding to actual CoreAccessSessionBridge._authority._broker.
    Checks the same original session ID/fingerprint/subject, protected
    tenant and the host-pinned full broker policy before each HTTP request.
    """

    def __init__(
        self, *, access_bridge:CoreAccessSessionBridge,
        original_authority:CoreAuthorityLedger,
        original_broker:PermissionBroker,
        signed_access_assertion_by_host:str,
        expected_policy_sha256:str,
        expected_policy_rows:int,
        explicit_development_opt_in:bool=False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not isinstance(original_authority,CoreAuthorityLedger)
            or not isinstance(original_broker,PermissionBroker)
            or access_bridge._authority is not original_authority
            or original_authority._broker is not original_broker
            or type(signed_access_assertion_by_host) is not str
            or not 1<=len(signed_access_assertion_by_host)<=8192
            or type(expected_policy_sha256) is not str
            or not _SHA.fullmatch(expected_policy_sha256)
            or type(expected_policy_rows) is not int
            or not 0<=expected_policy_rows<=_MAX_ORIGINAL_ROWS
        ):
            raise CoreV10BrokerReadinessDenied(
                "host-pinned original PermissionBroker/AuthorityLedger required"
            )
        self._bridge=access_bridge
        self._authority=original_authority
        self._broker=original_broker
        self._assertion=signed_access_assertion_by_host
        self._expected_policy_sha256=expected_policy_sha256
        self._expected_policy_rows=expected_policy_rows

    def verify_by_host(self,identity:CoreRequestIdentity)->BrokerSessionEvidenceV10:
        if not isinstance(identity,CoreRequestIdentity):
            raise CoreV10BrokerReadinessDenied("verified original Access identity required")
        try:
            verified=self._bridge._verifier.verify(self._assertion)
            tenant=self._bridge._tenant(verified)
            if (
                tenant!=identity.caller.tenant_id
                or verified.principal_id!=identity.caller.principal_id
                or type(identity.host_session_id) is not str
                or not identity.host_session_id
            ):
                raise CoreV10BrokerReadinessDenied(
                    "Core broker principal/tenant/session substitution"
                )
            path=_check_path(self._broker._path)
            uri="file:"+quote(str(path),safe="/")+"?mode=ro"
            with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("BEGIN")
                policy=_snapshot_under_read_transaction(db,max_rows=_MAX_ORIGINAL_ROWS)
                if (
                    policy.policy_rows!=self._expected_policy_rows
                    or not hmac.compare_digest(
                        policy.policy_sha256,self._expected_policy_sha256
                    )
                ):
                    raise CoreV10BrokerReadinessDenied(
                        "original Core permission policy deviated from trusted host"
                    )
                row=db.execute("""
                    SELECT s.session_id,s.principal_id,s.tenant_id,
                           s.revision,s.expires_at,s.revoked_at,
                           a.token_fingerprint,a.jwt_expires_at
                    FROM v10_external_access_sessions a
                    JOIN v10_core_sessions s ON s.session_id=a.session_id
                    WHERE a.token_fingerprint=?
                """,(verified.token_fingerprint,)).fetchone()
                if (
                    row is None or row[0]!=identity.host_session_id
                    or row[1]!=identity.caller.principal_id
                    or row[2]!=identity.caller.tenant_id
                    or type(row[3]) is not int or row[3]<1
                    or type(row[4]) is not int or row[4]<=int(time.time())
                    or row[5] is not None
                    or row[6]!=verified.token_fingerprint
                    or row[7]!=verified.expires_at
                ):
                    raise CoreV10BrokerReadinessDenied(
                        "original signed Access->broker session binding invalid"
                    )
                binding=hashlib.sha256((
                    "postmaster.v10.original-broker-access-binding.v1|"
                    +policy.policy_sha256+"|"+identity.host_session_id+"|"
                    +verified.token_fingerprint+"|"+str(row[3])+"|"
                    +identity.caller.tenant_id+"|"+identity.caller.principal_id
                ).encode("utf-8")).hexdigest()
                return BrokerSessionEvidenceV10(
                    broker_policy_sha256=policy.policy_sha256,
                    original_policy_rows=policy.policy_rows,
                    verified_access_session_revision=row[3],
                    verified_access_binding_sha256=binding,
                )
        except (sqlite3.Error,OSError,FrozenFileStoreDenied,UnicodeError) as exc:
            raise CoreV10BrokerReadinessDenied(
                "actual original broker/session read-only probe failed"
            ) from exc


__all__=[
    "CoreV10BrokerReadinessDenied","BrokerPolicySnapshotV10",
    "BrokerSessionEvidenceV10","CoreV10LiveBrokerReadiness",
    "snapshot_actual_broker_policy_v10",
]

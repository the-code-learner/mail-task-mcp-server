"""v10 Core-only migration bridge for original Stored Files (read-only).

This is a REAL original v9 FileStore DB/blob reader, not the synthetic CRM
fixture. The Core resolves every old file_id inside a verified NEW v10 staged
data root, checks its original project-group (tenant) ownership, and
authorizes its exact derived resource alias using:
  1. a verified host Core session + original actor/resource ACL,
  2. one installed artifact/digest/generation-scoped explicit permission,
  3. a fresh broker BEGIN IMMEDIATE recheck at handoff.
A plugin cannot get a DB connection, a host path, an encryption key, a file
descriptor, or a FileStore constructor. Only trusted Core code receives the
bounded bytes, AFTER all independent authorizations and SHA-256 verification.

DEVELOPMENT ONLY: this service does NOT mount an MCP tool or expose bytes to
a WASM guest and does not attest Linux process isolation. It is intentionally
limited to the offline migrated v9 candidate and never authorizes arbitrary
community plugin execution. Byte disclosure cannot be recalled after return.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import quote

from .plugin_authority_ledger_v10 import (
    CoreAuthorityLedger,verify_authority_under_broker_fence,
)
from .plugin_core_origin_gate_v10 import (
    CoreV10OriginGate,CoreV10CandidateEvidence,CoreV10OriginDenied,
)
from .plugin_permissions_v10 import (
    PermissionBroker,PermissionRequest,PluginPermissionDenied,
)
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from .plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

_SHA = re.compile(r"[a-f0-9]{64}\Z")
_MAX_FILE_ID=255
_MAX_BYTES=1024*1024
_CAPABILITY="files.shared.read"
_SERVICE="files.shared"
_OPERATION="read"


class CoreMigratedFileDenied(PermissionError):
    """No original legacy file bytes can be disclosed without Core approval."""


@dataclass(frozen=True)
class CoreMigratedFileView:
    """Safe Core-only original file metadata; no path, key or DB handle."""
    file_id: str
    project_group: str
    filename: str
    size_bytes: int
    sha256: str


class CoreMigratedFileReadService:
    """Exact original Filed ID -> staged blob with independent v10 controls."""

    def __init__(
        self, *, gate:CoreV10OriginGate,
        evidence:CoreV10CandidateEvidence,
        broker:PermissionBroker,
        authority:CoreAuthorityLedger,
        scoped:ScopedPermissionBroker,
    )->None:
        if (
            not isinstance(gate,CoreV10OriginGate)
            or not isinstance(evidence,CoreV10CandidateEvidence)
            or not isinstance(broker,PermissionBroker)
            or not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(scoped,ScopedPermissionBroker)
            or authority._broker is not broker
            or scoped._broker is not broker
        ):
            raise TypeError("same original trusted Core/broker and v10 origin gate required")
        gate.assert_current_candidate_by_host(evidence)
        if (
            evidence.installation_origin!="prior-version-upgrade"
            or evidence.original_v9_restore_verified is not True
        ):
            raise CoreMigratedFileDenied(
                "no original file state in this first-time installation"
            )
        root=evidence.staged_root/"data"
        if root.is_symlink() or not root.is_dir():
            raise CoreMigratedFileDenied("verified staged data unavailable")
        self._root=root
        self._db=root/"files.db"
        self._gate=gate
        self._evidence=evidence
        self._broker=broker
        self._authority=authority
        self._scoped=scoped

    @staticmethod
    def resource_alias_for_host(file_id:str)->str:
        """Stable opaque v10 grant resource, even for numeric v9 UUID IDs.

        The original Core ACL format requires a letter-leading resource_id.
        Legacy FileStore IDs can begin with digits or contain punctuation.
        A SHA-derived host-only alias removes that incompatibility without
        making the alias an authorization token.
        """
        if (type(file_id) is not str or not file_id
            or len(file_id)>_MAX_FILE_ID
            or "\x00" in file_id):
            raise CoreMigratedFileDenied("invalid legacy Stored File identifier")
        return "file_"+hashlib.sha256(file_id.encode("utf-8")).hexdigest()

    def _read_and_check(
        self,*, file_id:str, caller:TrustedCaller,
    )->tuple[CoreMigratedFileView,bytes]:
        if not self._db.is_file() or self._db.is_symlink():
            raise CoreMigratedFileDenied("original staged FileStore unavailable")
        # This is an offline, immutable WAL-free v3 snapshot copy.
        # NEVER query original live v9 /data or open a writing constructor.
        uri="file:"+quote(str(self._db),safe="/")+"?mode=ro&immutable=1"
        try:
            db=sqlite3.connect(uri,uri=True,timeout=5)
            try:
                db.execute("PRAGMA query_only=ON")
                row=db.execute(
                    "SELECT owner_id,project_id,filename,size_bytes,sha256 "
                    "FROM stored_files WHERE id=?",(file_id,),
                ).fetchone()
            finally:
                db.close()
        except (sqlite3.Error,OSError) as exc:
            raise CoreMigratedFileDenied("original FileStore index unavailable") from exc
        if row is None:
            raise CoreMigratedFileDenied("original file unavailable in requested project")
        owner,group,name,length,digest=row
        # Tenant == project GROUP, not a SaaS user identity. No cross-group
        # or 'global' file leakage via an insufficiently scoped grant.
        if (type(group) is not str or group!=caller.tenant_id
            or type(owner) is not str or not owner
            or type(name) is not str or not name
            or type(length) is not int or length<0 or length>_MAX_BYTES
            or type(digest) is not str or not _SHA.fullmatch(digest)):
            raise CoreMigratedFileDenied("original file group or metadata invalid")
        blob=self._root/"files"/"blobs"/digest[:2]/digest[2:]
        if any(p.is_symlink() for p in (blob,blob.parent,blob.parent.parent)):
            raise CoreMigratedFileDenied("original file blob path untrusted")
        try:
            # O_NOFOLLOW prevents a symlink swap at the final path. Check
            # regular file and link count; do not allow arbitrary host file
            # references through a malicious restored FileStore index.
            fd=os.open(blob,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
            try:
                details=os.fstat(fd)
                if (not stat.S_ISREG(details.st_mode)
                    or details.st_nlink!=1
                    or details.st_size!=length):
                    raise CoreMigratedFileDenied("original file blob metadata changed")
                with os.fdopen(fd,"rb",closefd=False) as stream:
                    content=stream.read(_MAX_BYTES+1)
            finally:
                os.close(fd)
        except OSError as exc:
            raise CoreMigratedFileDenied("original file blob unavailable") from exc
        if len(content)!=length or hashlib.sha256(content).hexdigest()!=digest:
            raise CoreMigratedFileDenied("original file SHA256 not preserved")
        return (
            CoreMigratedFileView(file_id,group,name,length,digest),
            content,
        )

    def read_by_host(
        self, *, caller:TrustedCaller,host_session_id:str,
        artifact:VerifiedArtifact,installation:ScopedInstallation,
        file_id:str,
    )->tuple[CoreMigratedFileView,bytes]:
        """Read only for trusted Core; never dispatch this API to guest/MCP."""
        self._gate.assert_current_candidate_by_host(self._evidence)
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(artifact,VerifiedArtifact)
            or not isinstance(installation,ScopedInstallation)
            or installation.tenant_id!=caller.tenant_id
            or installation.plugin_id!=artifact.plugin_id
            or installation.installation_id!=artifact.installation_id
            or installation.artifact_sha256!=artifact.artifact_sha256
            or type(host_session_id) is not str
        ):
            raise CoreMigratedFileDenied("authenticated original Core context required")
        alias=self.resource_alias_for_host(file_id)
        request=PermissionRequest(_SERVICE,_OPERATION,alias)
        ticket=self._authority.issue_ticket(
            caller,artifact,host_session_id=host_session_id,
            resource_id=alias,capability=_CAPABILITY,
        )
        decision=self._scoped.authorize(installation,request)
        original,content=self._read_and_check(file_id=file_id,caller=caller)
        # Final revoke/owner/session/installation fence. A revoked grant
        # between initial permission and file read cannot pass this lock.
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                verify_authority_under_broker_fence(
                    db,ticket,caller=caller,artifact=artifact,
                    resource_id=alias,capability=_CAPABILITY,
                )
                self._scoped.verify_decision_under_broker_fence(
                    db,decision,request,
                )
                self._gate.assert_current_candidate_by_host(self._evidence)
                db.commit()
            except BaseException:
                db.rollback()
                raise
        return original,content


__all__=["CoreMigratedFileReadService","CoreMigratedFileDenied",
         "CoreMigratedFileView"]

"""Host-owned v10 AES-256-GCM sealed Bearer secrets at rest (opt-in).

This is a Core-only, development-stage persistence adapter, never a guest WIT
service, MCP tool or deployed config. The 256-bit encryption key must come
from a separate trusted host/KMS integration: it is NOT stored, derived from
a user password, printed, or bundled in the SQLite database.

The host binds every ciphertext to its exact tenant, signed installation,
SHA256, generation, destination, expiry and revision using AEAD associated
data. Re-encrypting under a different scope or tampering with ciphertext
cannot silently disclose a token.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import stat
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_egress_credentials_v10 import (
    CoreBearerCredentialVault, EgressCredentialDenied,
)
from .plugin_core_egress_policy_v10 import _Pending
from .plugin_scoped_permissions_v10 import ScopedInstallation
from .plugin_tool_catalog_v10 import VerifiedArtifact

_SCHEMA = 1
_NONCE_BYTES = 12
_MAX_ROWS = 1024
_GUARD_PAYLOAD = b"PMCORE-V10-AEAD-KEY-GUARD-V1"
_GUARD_AAD = b"postmaster-v10-aead-core-host-master-key-epoch:"


class SealedCredentialDenied(EgressCredentialDenied):
    """No plaintext credential was released from trusted Core sealed storage."""


@dataclass(frozen=True)
class CoreSealedCredentialMetadata:
    tenant_id: str
    plugin_id: str
    installation_id: str
    artifact_sha256: str
    generation: int
    destination_id: str
    revision: int
    expires_at: int


def _aad(meta: CoreSealedCredentialMetadata) -> bytes:
    return json.dumps({
        "v": _SCHEMA,
        "tenant_id":meta.tenant_id,
        "plugin_id":meta.plugin_id,
        "installation_id":meta.installation_id,
        "artifact_sha256":meta.artifact_sha256,
        "generation":meta.generation,
        "destination_id":meta.destination_id,
        "revision":meta.revision,
        "expires_at":meta.expires_at,
    },sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


class CoreAeadSealedCredentialStore:
    """Host key + owner-only SQLite AEAD envelopes with transactional CAS.

    Two Core processes using the same parent directory and SAME externally
    provisioned key may read one database; SQLite BEGIN IMMEDIATE protects
    revision CAS against simultaneous writes. Tokens are decrypted only on a
    trusted host restoration call.
    """

    def __init__(
        self, *, db_path:Path, host_key:bytes, authority:CoreAuthorityLedger,
    ):
        if not isinstance(authority,CoreAuthorityLedger):
            raise TypeError("paired Core signed-installation authority required")
        if type(host_key) is not bytes or len(host_key)!=32:
            raise SealedCredentialDenied("32-byte externally provisioned host key required")
        if os.name!="posix" or not hasattr(os,"getuid") or os.getuid()==0:
            raise SealedCredentialDenied("nonroot POSIX Core required for sealed store")
        path=Path(db_path)
        if not path.is_absolute() or path.name in ("",".",".."):
            raise SealedCredentialDenied("absolute private Core credential DB path required")
        parent=path.parent
        try:
            meta=os.lstat(parent)
            if (
                not stat.S_ISDIR(meta.st_mode)
                or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o700
                or parent.resolve(strict=True)!=parent
            ):
                raise SealedCredentialDenied("owned nonsymlink mode-0700 Core directory required")
            flags=os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW
            flags|=getattr(os,"O_CLOEXEC",0)
            try:
                fd=os.open(str(path),flags,0o600)
            except FileExistsError:
                fd=os.open(str(path),
                           os.O_RDWR|os.O_NOFOLLOW|getattr(os,"O_CLOEXEC",0))
            try:
                info=os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode)
                    or info.st_uid!=os.geteuid()
                    or stat.S_IMODE(info.st_mode)!=0o600
                    or info.st_nlink!=1):
                    raise SealedCredentialDenied("unsafe existing Core credential DB file")
            finally:
                os.close(fd)
        except (OSError,ValueError) as exc:
            raise SealedCredentialDenied("cannot securely open sealed credential DB") from exc
        self._path=path
        self._authority=authority
        self._lock=threading.RLock()
        self._key=AESGCM(host_key)
        self._guard_ready=False
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_sealed_bearer (
                    tenant_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    destination_id TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK(revision>0),
                    expires_at INTEGER NOT NULL,
                    nonce BLOB NOT NULL CHECK(length(nonce)=12),
                    ciphertext BLOB NOT NULL,
                    PRIMARY KEY (
                        tenant_id, plugin_id, installation_id,
                        artifact_sha256, generation, destination_id
                    )
                );
                CREATE TABLE IF NOT EXISTS v10_core_sealed_key_guard (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    key_epoch INTEGER NOT NULL CHECK(key_epoch>=1),
                    nonce BLOB NOT NULL CHECK(length(nonce)=12),
                    ciphertext BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS v10_core_sealed_key_rotation_audit (
                    epoch INTEGER PRIMARY KEY,
                    rewrapped_count INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS v10_core_sealed_audit (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    destination_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    revision INTEGER NOT NULL,
                    event TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute(
                "SELECT key_epoch FROM v10_core_sealed_key_guard WHERE id=1"
            ).fetchone()
            if existing is None:
                count=db.execute(
                    "SELECT COUNT(*) FROM v10_core_sealed_bearer"
                ).fetchone()[0]
                if count:
                    # No silent legacy migration: a partially adopted DB
                    # must not be rekeyed without proving EVERY ciphertext.
                    raise SealedCredentialDenied(
                        "legacy unguarded Core credential DB requires explicit migration"
                    )
                nonce,cipher=self._make_key_guard(self._key,1)
                db.execute(
                    "INSERT INTO v10_core_sealed_key_guard VALUES (1,?,?,?)",
                    (1,nonce,cipher),
                )
            self._check_guard(db)
        self._guard_ready=True

    @staticmethod
    def _make_key_guard(aead:AESGCM,epoch:int) -> tuple[bytes,bytes]:
        if type(epoch) is not int or epoch<1:
            raise SealedCredentialDenied("invalid Core master key epoch")
        nonce=secrets.token_bytes(_NONCE_BYTES)
        return nonce,aead.encrypt(
            nonce,_GUARD_PAYLOAD,_GUARD_AAD+str(epoch).encode("ascii"),
        )

    def _check_guard(self,db:sqlite3.Connection) -> int:
        try:
            row=db.execute(
                "SELECT key_epoch,nonce,ciphertext "
                "FROM v10_core_sealed_key_guard WHERE id=1"
            ).fetchone()
            if row is None or type(row["key_epoch"]) is not int or row["key_epoch"]<1:
                raise SealedCredentialDenied("Core master key guard unavailable")
            epoch=row["key_epoch"]
            decoded=self._key.decrypt(
                row["nonce"],row["ciphertext"],
                _GUARD_AAD+str(epoch).encode("ascii"),
            )
            if decoded!=_GUARD_PAYLOAD:
                raise SealedCredentialDenied("Core master key guard invalid")
            return epoch
        except (InvalidTag,ValueError,TypeError,sqlite3.Error) as exc:
            raise SealedCredentialDenied(
                "Core master key wrong, rotated, or guard tampered"
            ) from exc

    def key_epoch_by_host(self) -> int:
        """A non-secret epoch; cannot be used to read or rotate a token."""
        with self._lock,self._connect() as db:
            return self._check_guard(db)

    def _connect(self):
        db=sqlite3.connect(str(self._path),timeout=2,isolation_level=None,factory=OwnedSQLiteConnection)
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA busy_timeout=2000")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("PRAGMA journal_mode=DELETE")
        if getattr(self,"_guard_ready",False):
            self._check_guard(db)
        return db

    @staticmethod
    def _scope(tenant_id:str,artifact:VerifiedArtifact,
               generation:int,destination_id:str)->ScopedInstallation:
        try:
            return CoreBearerCredentialVault._identity(
                tenant_id,artifact,generation,destination_id,
            )
        except (ValueError,EgressCredentialDenied) as exc:
            raise SealedCredentialDenied("invalid exact Core credential scope") from exc

    @staticmethod
    def _where(meta:CoreSealedCredentialMetadata):
        return (
            meta.tenant_id,meta.plugin_id,meta.installation_id,
            meta.artifact_sha256,meta.generation,meta.destination_id,
        )

    @staticmethod
    def _metadata(identity:ScopedInstallation,destination_id:str,
                  revision:int,expires_at:int)->CoreSealedCredentialMetadata:
        return CoreSealedCredentialMetadata(
            identity.tenant_id,identity.plugin_id,identity.installation_id,
            identity.artifact_sha256,identity.generation,destination_id,
            revision,expires_at,
        )

    def _active(self,identity:ScopedInstallation):
        artifact=VerifiedArtifact(
            identity.plugin_id,identity.installation_id,
            identity.artifact_sha256,
        )
        if not self._authority.is_active_installation(
            artifact,tenant_id=identity.tenant_id,generation=identity.generation,
        ):
            raise SealedCredentialDenied("inactive exact Core installation")

    @staticmethod
    def _approved(actor:str,confirmed:bool):
        if (type(actor) is not str or not actor or actor.startswith("plugin:")
            or confirmed is not True):
            raise SealedCredentialDenied("approved Core host actor required")

    @staticmethod
    def _expires(expires_at:int):
        now=int(time.time())
        if (type(expires_at) is not int or
            not now+1<expires_at<=now+90*86400):
            raise SealedCredentialDenied("credential expiry must be bounded and in future")

    def _seal(self,token:str,metadata:CoreSealedCredentialMetadata,
              aead:AESGCM|None=None)->tuple[bytes,bytes]:
        raw=CoreBearerCredentialVault._validate_token(token)
        try:
            nonce=secrets.token_bytes(_NONCE_BYTES)
            ciphertext=(self._key if aead is None else aead).encrypt(
                nonce,bytes(raw),_aad(metadata),
            )
            return nonce,ciphertext
        finally:
            CoreBearerCredentialVault._wipe(raw)

    def _open(self,row:sqlite3.Row,metadata:CoreSealedCredentialMetadata,
              aead:AESGCM|None=None)->bytearray:
        nonce=row["nonce"]
        ciphertext=row["ciphertext"]
        if (type(nonce) is not bytes or len(nonce)!=_NONCE_BYTES
            or type(ciphertext) is not bytes or not 40<=len(ciphertext)<=4096):
            raise SealedCredentialDenied("invalid sealed credential envelope")
        try:
            decoded=bytearray((self._key if aead is None else aead).decrypt(
                nonce,ciphertext,_aad(metadata),
            ))
        except (InvalidTag,ValueError,TypeError) as exc:
            raise SealedCredentialDenied("credential integrity or scope verification failed") from exc
        try:
            # The AES GCM tag already binds the exact record fields. The
            # textual Bearer grammar is separately checked after decrypt.
            token=decoded.decode("ascii")
            verified=CoreBearerCredentialVault._validate_token(token)
            CoreBearerCredentialVault._wipe(verified)
        except (UnicodeDecodeError,EgressCredentialDenied) as exc:
            CoreBearerCredentialVault._wipe(decoded)
            raise SealedCredentialDenied("decrypted credential is invalid") from exc
        return decoded

    @staticmethod
    def _audit(db,meta,event):
        db.execute("""
            INSERT INTO v10_core_sealed_audit (
                tenant_id,installation_id,destination_id,generation,
                revision,event,created_at
            ) VALUES (?,?,?,?,?,?,?)
        """,(
            meta.tenant_id,meta.installation_id,meta.destination_id,
            meta.generation,meta.revision,event,int(time.time()),
        ))

    def bind_by_host(
        self, *,tenant_id:str,artifact:VerifiedArtifact,generation:int,
        destination_id:str,bearer_token:str,expires_at:int,
        authorized_actor:str,user_confirmed:bool,
    )->int:
        self._approved(authorized_actor,user_confirmed)
        identity=self._scope(tenant_id,artifact,generation,destination_id)
        self._active(identity)
        self._expires(expires_at)
        meta=self._metadata(identity,destination_id,1,expires_at)
        nonce,cipher=self._seal(bearer_token,meta)
        with self._lock,self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_guard(db)
            if db.execute("SELECT COUNT(*) FROM v10_core_sealed_bearer").fetchone()[0]>=_MAX_ROWS:
                raise SealedCredentialDenied("Core sealed credential capacity exceeded")
            try:
                db.execute("""
                    INSERT INTO v10_core_sealed_bearer VALUES (
                        ?,?,?,?,?,?,?,?, ?,?
                    )
                """,self._where(meta)+(1,expires_at,nonce,cipher))
            except sqlite3.IntegrityError as exc:
                raise SealedCredentialDenied("sealed credential already exists") from exc
            self._audit(db,meta,"bound")
            return 1

    def rotate_by_host(
        self, *,tenant_id:str,artifact:VerifiedArtifact,generation:int,
        destination_id:str,expected_revision:int,bearer_token:str,
        expires_at:int,authorized_actor:str,user_confirmed:bool,
    )->int:
        self._approved(authorized_actor,user_confirmed)
        identity=self._scope(tenant_id,artifact,generation,destination_id)
        self._active(identity)
        self._expires(expires_at)
        if type(expected_revision) is not int or expected_revision<1:
            raise SealedCredentialDenied("exact credential revision required")
        new=self._metadata(identity,destination_id,expected_revision+1,expires_at)
        nonce,cipher=self._seal(bearer_token,new)
        with self._lock,self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_guard(db)
            result=db.execute("""
                UPDATE v10_core_sealed_bearer
                SET revision=?,expires_at=?,nonce=?,ciphertext=?
                WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                  AND artifact_sha256=? AND generation=? AND destination_id=?
                  AND revision=?
            """,(new.revision,expires_at,nonce,cipher)
                +self._where(new)+(expected_revision,))
            if result.rowcount!=1:
                raise SealedCredentialDenied("stale sealed credential revision")
            self._audit(db,new,"rotated")
            return new.revision

    def revoke_by_host(
        self, *,tenant_id:str,artifact:VerifiedArtifact,generation:int,
        destination_id:str,expected_revision:int,
        authorized_actor:str,user_confirmed:bool,
    )->None:
        self._approved(authorized_actor,user_confirmed)
        identity=self._scope(tenant_id,artifact,generation,destination_id)
        if type(expected_revision) is not int or expected_revision<1:
            raise SealedCredentialDenied("exact credential revision required")
        meta=self._metadata(identity,destination_id,expected_revision,0)
        with self._lock,self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_guard(db)
            result=db.execute("""
                DELETE FROM v10_core_sealed_bearer
                WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                  AND artifact_sha256=? AND generation=? AND destination_id=?
                  AND revision=?
            """,self._where(meta)+(expected_revision,))
            if result.rowcount!=1:
                raise SealedCredentialDenied("sealed credential already retired or rotated")
            self._audit(db,meta,"revoked")

    def _checked_pending_by_host(
        self, pending: _Pending, db:sqlite3.Connection,
    ) -> tuple[CoreSealedCredentialMetadata,bytearray]:
        """Validate one exact Core authenticated service invocation.

        Decrypt only inside the trusted Core, with the original signed scope.
        AAD covers every bound field and rejects moved/altered records.
        """
        if not isinstance(pending,_Pending) or pending.endpoint.auth_mode!="bearer":
            raise SealedCredentialDenied("reviewed Core Bearer endpoint required")
        identity=self._scope(
            pending.caller.tenant_id,pending.artifact,
            pending.generation,pending.endpoint.resource_id,
        )
        self._active(identity)
        template=self._metadata(identity,pending.endpoint.resource_id,1,0)
        row=db.execute("""
            SELECT revision,expires_at,nonce,ciphertext
            FROM v10_core_sealed_bearer
            WHERE tenant_id=? AND plugin_id=? AND installation_id=?
              AND artifact_sha256=? AND generation=? AND destination_id=?
        """,self._where(template)).fetchone()
        if row is None or row["expires_at"]<=int(time.time()):
            raise SealedCredentialDenied("missing or expired sealed Core credential")
        metadata=self._metadata(
            identity,pending.endpoint.resource_id,
            row["revision"],row["expires_at"],
        )
        return metadata,self._open(row,metadata)

    def _preflight_by_host(self,pending:_Pending)->int:
        """Gate DNS on current ciphertext integrity and exact signed scope."""
        with self._lock,self._connect() as db:
            metadata,plaintext=self._checked_pending_by_host(pending,db)
            try:
                return metadata.revision
            finally:
                CoreBearerCredentialVault._wipe(plaintext)

    def _assert_current_by_host(
        self,pending:_Pending,expected_revision:int,
    )->None:
        """Recheck DB revocation/rotation after DNS but before TCP."""
        if type(expected_revision) is not int:
            raise SealedCredentialDenied("sealed credential revision required")
        with self._lock,self._connect() as db:
            metadata,plaintext=self._checked_pending_by_host(pending,db)
            try:
                if metadata.revision!=expected_revision:
                    raise SealedCredentialDenied("sealed credential rotated during DNS")
            finally:
                CoreBearerCredentialVault._wipe(plaintext)

    def _send_with_current_by_host(
        self,pending:_Pending,expected_revision:int,send,
    ):
        """Serialize concurrent DB revocation with exactly ONE HTTP send.

        This host-only operation holds SQLite BEGIN IMMEDIATE while headers
        are sent; no plaintext is returned to the caller. Future remote
        effect idempotency and total deadlines remain mandatory before prod.
        """
        if type(expected_revision) is not int or not callable(send):
            raise SealedCredentialDenied("trusted Core sealed send boundary required")
        with self._lock,self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_guard(db)
            metadata,plaintext=self._checked_pending_by_host(pending,db)
            try:
                if metadata.revision!=expected_revision:
                    raise SealedCredentialDenied("sealed credential changed before send")
                # Python immutable strings cannot be fully zeroized. This
                # header is owned solely by the Core transport for one send.
                outcome=send("Bearer "+plaintext.decode("ascii"))
                self._audit(db,metadata,"used")
                return outcome
            finally:
                CoreBearerCredentialVault._wipe(plaintext)

    @staticmethod
    def _rewrap_one(
        *, plaintext:bytearray,
        metadata:CoreSealedCredentialMetadata,
        new_cipher:AESGCM,
    ) -> tuple[bytes,bytes]:
        """Fresh nonce per row and unchanged signed-scope AAD."""
        nonce=secrets.token_bytes(_NONCE_BYTES)
        return nonce,new_cipher.encrypt(nonce,bytes(plaintext),_aad(metadata))

    def rotate_master_key_by_host(
        self, *, new_host_key:bytes, expected_epoch:int,
        authorized_actor:str, user_confirmed:bool,
    ) -> tuple[int,int]:
        """All-or-nothing SQLite AES-GCM master-key rotation.

        A trusted Core admin provisions the new key via a separate secure
        host mechanism and distributes it to other Core processes only after
        this transaction commits. The previous epoch can no longer open DB.
        """
        self._approved(authorized_actor,user_confirmed)
        if type(new_host_key) is not bytes or len(new_host_key)!=32:
            raise SealedCredentialDenied("new external 32-byte Core master key required")
        if type(expected_epoch) is not int or expected_epoch<1:
            raise SealedCredentialDenied("exact Core master key epoch required")
        new_cipher=AESGCM(new_host_key)
        with self._lock:
            try:
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    epoch=self._check_guard(db)
                    if epoch!=expected_epoch:
                        raise SealedCredentialDenied("stale Core master key epoch")
                    next_epoch=epoch+1
                    if next_epoch>2**62:
                        raise SealedCredentialDenied("Core master key epoch exhausted")
                    nonce,guard_cipher=self._make_key_guard(new_cipher,next_epoch)
                    # Reject reuse of original master key.
                    try:
                        self._key.decrypt(
                            nonce,guard_cipher,
                            _GUARD_AAD+str(next_epoch).encode("ascii"),
                        )
                    except InvalidTag:
                        pass
                    else:
                        raise SealedCredentialDenied("Core master key reuse denied")

                    rows=db.execute("""
                        SELECT tenant_id,plugin_id,installation_id,
                               artifact_sha256,generation,destination_id,
                               revision,expires_at,nonce,ciphertext
                        FROM v10_core_sealed_bearer
                        ORDER BY tenant_id,installation_id,generation,destination_id
                    """).fetchall()
                    if len(rows)>_MAX_ROWS:
                        raise SealedCredentialDenied("sealed key rotation row budget exceeded")
                    for row in rows:
                        metadata=CoreSealedCredentialMetadata(
                            row["tenant_id"],row["plugin_id"],row["installation_id"],
                            row["artifact_sha256"],row["generation"],
                            row["destination_id"],row["revision"],row["expires_at"],
                        )
                        plaintext=self._open(row,metadata)
                        try:
                            fresh_nonce,fresh_cipher=self._rewrap_one(
                                plaintext=plaintext,metadata=metadata,
                                new_cipher=new_cipher,
                            )
                        finally:
                            CoreBearerCredentialVault._wipe(plaintext)
                        updated=db.execute("""
                            UPDATE v10_core_sealed_bearer
                            SET nonce=?,ciphertext=?
                            WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                              AND artifact_sha256=? AND generation=? AND
                              destination_id=? AND revision=?
                        """,(fresh_nonce,fresh_cipher)
                            +self._where(metadata)+(metadata.revision,))
                        if updated.rowcount!=1:
                            raise SealedCredentialDenied("sealed row changed during rewrap")

                    changed=db.execute("""
                        UPDATE v10_core_sealed_key_guard
                        SET key_epoch=?,nonce=?,ciphertext=? WHERE id=1 AND key_epoch=?
                    """,(next_epoch,nonce,guard_cipher,epoch))
                    if changed.rowcount!=1:
                        raise SealedCredentialDenied("Core master key epoch race")
                    db.execute("""
                        INSERT INTO v10_core_sealed_key_rotation_audit(
                            epoch,rewrapped_count,actor,created_at
                        ) VALUES (?,?,?,?)
                    """,(next_epoch,len(rows),authorized_actor,int(time.time())))
                # The DB has committed; only now switch the local Core key.
                # Other Core processes must be re-provisioned separately.
                self._key=new_cipher
                return next_epoch,len(rows)
            except SealedCredentialDenied:
                raise
            except (sqlite3.Error,InvalidTag,ValueError,TypeError) as exc:
                raise SealedCredentialDenied("atomic Core master key rotation failed") from exc

    def retire_generation_by_host(
        self, *,tenant_id:str,artifact:VerifiedArtifact,generation:int,
        authorized_actor:str,user_confirmed:bool,
    )->int:
        self._approved(authorized_actor,user_confirmed)
        identity=self._scope(tenant_id,artifact,generation,"all_destinations")
        with self._lock,self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_guard(db)
            rows=db.execute("""
                SELECT destination_id,revision FROM v10_core_sealed_bearer
                WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                  AND artifact_sha256=? AND generation=?
            """,(
                identity.tenant_id,identity.plugin_id,identity.installation_id,
                identity.artifact_sha256,identity.generation,
            )).fetchall()
            db.execute("""
                DELETE FROM v10_core_sealed_bearer
                WHERE tenant_id=? AND plugin_id=? AND installation_id=?
                  AND artifact_sha256=? AND generation=?
            """,(
                identity.tenant_id,identity.plugin_id,identity.installation_id,
                identity.artifact_sha256,identity.generation,
            ))
            for row in rows:
                self._audit(db,self._metadata(
                    identity,row["destination_id"],row["revision"],0,
                ),"retired")
            return len(rows)

    def metadata_by_host(self)->tuple[CoreSealedCredentialMetadata,...]:
        """Safe host-only list of scopes and expiry; never ciphertext or token."""
        with self._lock,self._connect() as db:
            rows=db.execute("""
                SELECT tenant_id,plugin_id,installation_id,artifact_sha256,
                       generation,destination_id,revision,expires_at
                FROM v10_core_sealed_bearer
                ORDER BY tenant_id,installation_id,generation,destination_id
            """).fetchall()
            return tuple(CoreSealedCredentialMetadata(**dict(r)) for r in rows)


__all__=[
    "CoreAeadSealedCredentialStore","CoreSealedCredentialMetadata",
    "SealedCredentialDenied",
]

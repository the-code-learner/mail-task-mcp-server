"""Host-only in-memory Bearer credential binding for v10 approved HTTPS.

Never imported or exposed by the signed WASM Runner, guest WIT, MCP tool
handlers or deployed runtime. All secrets are supplied by authenticated host
administration and scoped to one tenant+plugin+installation+SHA+generation+
approved destination. Nothing is written to SQLite, HTTP logs or audit
metadata. Python cannot guarantee complete zeroization of immutable strings;
this is a development foundation, NOT a production credential vault.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import threading
import time
from typing import Callable, TypeVar

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_egress_policy_v10 import _Pending, EgressDenied
from .plugin_scoped_permissions_v10 import ScopedInstallation
from .plugin_tool_catalog_v10 import VerifiedArtifact, TENANT_RE

_TOKEN = re.compile(r"[A-Za-z0-9._~+/\-]+={0,2}\Z")
_DEST = re.compile(r"[a-z][a-z0-9_]{2,63}\Z")
_MAX_LIFETIME = 90 * 86400
_MAX_BINDINGS = 512
_MAX_AUDIT = 2048
_R = TypeVar("_R")


class EgressCredentialDenied(EgressDenied):
    """No usable Core-owned credential for the exact authorized destination."""


@dataclass(repr=False)
class _Credential:
    identity: ScopedInstallation
    destination_id: str
    token: bytearray = field(repr=False)
    expires_at: int
    revision: int


@dataclass(frozen=True)
class CoreCredentialAudit:
    tenant_id: str
    installation_id: str
    destination_id: str
    generation: int
    event: str
    revision: int
    timestamp: int


class CoreBearerCredentialVault:
    """Trusted Core-only volatile credential store, with exact generation CAS."""

    def __init__(self, *, authority: CoreAuthorityLedger) -> None:
        if not isinstance(authority,CoreAuthorityLedger):
            raise TypeError("paired Core signed-installation authority required")
        self._authority=authority
        self._lock=threading.RLock()
        self._slots: dict[tuple[str,str,str,str,int,str],_Credential]={}
        self._revision=0
        self._audit: list[CoreCredentialAudit]=[]

    @staticmethod
    def _approve(actor: str, approved: bool) -> None:
        if (type(actor) is not str or not actor or actor.startswith("plugin:")
            or approved is not True):
            raise EgressCredentialDenied("authenticated Core credential admin approval required")

    @staticmethod
    def _validate_token(token: str) -> bytearray:
        if (type(token) is not str or not 24<=len(token)<=2048
            or not _TOKEN.fullmatch(token)):
            raise EgressCredentialDenied("bounded ASCII Bearer token required")
        return bytearray(token.encode("ascii"))

    @staticmethod
    def _identity(tenant_id: str,artifact: VerifiedArtifact,
                  generation: int,destination_id: str) -> ScopedInstallation:
        if (type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
            or not isinstance(artifact,VerifiedArtifact)
            or type(generation) is not int or not 1<=generation<=1_000_000
            or type(destination_id) is not str
            or not _DEST.fullmatch(destination_id)):
            raise EgressCredentialDenied("exact Core credential binding identity required")
        return ScopedInstallation.from_host(tenant_id,artifact,generation)

    @staticmethod
    def _key(identity:ScopedInstallation,destination_id:str):
        return (
            identity.tenant_id,identity.installation_id,
            identity.plugin_id,identity.artifact_sha256,
            identity.generation,destination_id,
        )

    @staticmethod
    def _wipe(value: bytearray) -> None:
        for i in range(len(value)):
            value[i]=0

    def _record(self,slot:_Credential,event:str) -> None:
        self._audit.append(CoreCredentialAudit(
            slot.identity.tenant_id,slot.identity.installation_id,
            slot.destination_id,slot.identity.generation,
            event,slot.revision,int(time.time()),
        ))
        if len(self._audit)>_MAX_AUDIT:
            del self._audit[:len(self._audit)-_MAX_AUDIT]

    def _check_expiry(self,expires_at:int) -> None:
        now=int(time.time())
        if (type(expires_at) is not int
            or expires_at<=now+1 or expires_at>now+_MAX_LIFETIME):
            raise EgressCredentialDenied("short-lived, bounded credential expiry required")

    def _active(self,identity:ScopedInstallation) -> None:
        artifact=VerifiedArtifact(
            identity.plugin_id,identity.installation_id,
            identity.artifact_sha256,
        )
        if not self._authority.is_active_installation(
            artifact,tenant_id=identity.tenant_id,
            generation=identity.generation,
        ):
            raise EgressCredentialDenied("signed installation unavailable for credential binding")

    def bind_by_host(
        self, *, tenant_id:str,artifact:VerifiedArtifact,generation:int,
        destination_id:str,bearer_token:str,expires_at:int,
        authorized_actor:str,user_confirmed:bool,
    ) -> int:
        """Register new credential only; existing binding needs explicit rotate."""
        self._approve(authorized_actor,user_confirmed)
        identity=self._identity(tenant_id,artifact,generation,destination_id)
        self._check_expiry(expires_at)
        self._active(identity)
        token=self._validate_token(bearer_token)
        key=self._key(identity,destination_id)
        with self._lock:
            self._active(identity)
            if key in self._slots:
                self._wipe(token)
                raise EgressCredentialDenied("credential already bound; explicit rotation required")
            if len(self._slots)>=_MAX_BINDINGS:
                self._wipe(token)
                raise EgressCredentialDenied("Core credential binding capacity exceeded")
            self._revision+=1
            slot=_Credential(identity,destination_id,token,expires_at,self._revision)
            self._slots[key]=slot
            self._record(slot,"bound")
            return slot.revision

    def rotate_by_host(
        self, *, tenant_id:str,artifact:VerifiedArtifact,generation:int,
        destination_id:str,expected_revision:int,
        bearer_token:str,expires_at:int,
        authorized_actor:str,user_confirmed:bool,
    ) -> int:
        """CAS rotation: stale admin cannot overwrite a newer secret."""
        self._approve(authorized_actor,user_confirmed)
        identity=self._identity(tenant_id,artifact,generation,destination_id)
        self._check_expiry(expires_at)
        self._active(identity)
        token=self._validate_token(bearer_token)
        with self._lock:
            self._active(identity)
            old=self._slots.get(self._key(identity,destination_id))
            if (old is None or type(expected_revision) is not int
                or old.revision!=expected_revision):
                self._wipe(token)
                raise EgressCredentialDenied("stale or absent credential revision")
            self._wipe(old.token)
            self._revision+=1
            slot=_Credential(identity,destination_id,token,expires_at,self._revision)
            self._slots[self._key(identity,destination_id)]=slot
            self._record(slot,"rotated")
            return slot.revision

    def revoke_by_host(
        self, *, tenant_id:str,artifact:VerifiedArtifact,generation:int,
        destination_id:str,expected_revision:int,
        authorized_actor:str,user_confirmed:bool,
    ) -> None:
        self._approve(authorized_actor,user_confirmed)
        identity=self._identity(tenant_id,artifact,generation,destination_id)
        with self._lock:
            key=self._key(identity,destination_id)
            slot=self._slots.get(key)
            if (slot is None or type(expected_revision) is not int
                or slot.revision!=expected_revision):
                raise EgressCredentialDenied("stale Core credential revocation")
            self._slots.pop(key)
            self._wipe(slot.token)
            self._record(slot,"revoked")

    def retire_generation_by_host(
        self, *, tenant_id:str,artifact:VerifiedArtifact,generation:int,
    ) -> int:
        """Trusted supervisor retires ONLY this exact signed incarnation."""
        # Destination is from the already installed scope, not from a guest.
        identity=self._identity(tenant_id,artifact,generation,"all_destinations")
        removed=0
        with self._lock:
            for key,slot in tuple(self._slots.items()):
                if slot.identity==identity:
                    self._slots.pop(key)
                    self._wipe(slot.token)
                    self._record(slot,"retired")
                    removed+=1
        return removed

    def _required_slot(self,pending:_Pending) -> _Credential:
        if not isinstance(pending,_Pending) or pending.endpoint.auth_mode!="bearer":
            raise EgressCredentialDenied("host-approved Bearer endpoint required")
        identity=self._identity(
            pending.caller.tenant_id,pending.artifact,
            pending.generation,pending.endpoint.resource_id,
        )
        key=self._key(identity,pending.endpoint.resource_id)
        slot=self._slots.get(key)
        if slot is None:
            raise EgressCredentialDenied("missing or expired Core Bearer credential")
        if slot.expires_at<=int(time.time()):
            self._slots.pop(key)
            self._wipe(slot.token)
            self._record(slot,"expired")
            raise EgressCredentialDenied("missing or expired Core Bearer credential")
        self._active(identity)
        return slot

    def _preflight_by_host(self,pending:_Pending) -> int:
        """No DNS/network may occur before the exact secret existence check."""
        with self._lock:
            return self._required_slot(pending).revision

    def _assert_current_by_host(
        self,pending:_Pending,expected_revision:int,
    ) -> None:
        """Recheck volatile secret revocation/rotation after DNS and before TCP."""
        if type(expected_revision) is not int:
            raise EgressCredentialDenied("invalid outbound secret revision")
        with self._lock:
            slot=self._required_slot(pending)
            if slot.revision!=expected_revision:
                raise EgressCredentialDenied("outbound credential changed during DNS")

    def _send_with_current_by_host(
        self,pending:_Pending,expected_revision:int,
        send:Callable[[str],_R],
    ) -> _R:
        """Serialize token rotation/revocation with this ONE HTTP send.

        send() is trusted Core transport only; it is called while the lock is
        held and must finish in the transport's bounded socket timeout.
        """
        if not callable(send) or type(expected_revision) is not int:
            raise EgressCredentialDenied("invalid Core credential send boundary")
        with self._lock:
            slot=self._required_slot(pending)
            if slot.revision!=expected_revision:
                raise EgressCredentialDenied("credential rotated since HTTPS preflight")
            # A temporary immutable Python string cannot be reliably wiped;
            # never expose this to guest objects, logs or exception messages.
            header="Bearer "+slot.token.decode("ascii")
            result=send(header)
            self._record(slot,"used")
            return result

    def audit_metadata_by_host(self) -> tuple[CoreCredentialAudit,...]:
        """Safe metadata-only host audit. No token, hash or request body."""
        with self._lock:
            return tuple(self._audit)

    def bindings_count_by_host(self) -> int:
        with self._lock:
            return len(self._slots)


__all__=[
    "CoreBearerCredentialVault","CoreCredentialAudit","EgressCredentialDenied",
]

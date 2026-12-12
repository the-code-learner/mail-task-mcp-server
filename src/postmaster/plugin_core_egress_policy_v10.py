"""Core-only, no-network HTTPS destination and exact permission planner (v10).

Designed to pair with a future independently reviewed DNS/TLS/HTTP transport.
This file deliberately does NOT open sockets, resolve DNS, fetch URLs or
inherit provider credentials. It validates host-registered API endpoints
and enforces the existing Core actor session/ACL/grant/installation ledger at
plan issue and at single-use finalization. A resulting plan is NOT permission
to skip revalidation immediately before a real remote effect.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import re
import secrets
import threading
from urllib.parse import urlsplit

from .plugin_authority_ledger_v10 import (
    CoreAuthorityLedger, AuthorityTicket, AuthorityDenied,
    verify_authority_under_broker_fence,
)
from .plugin_permissions_v10 import PermissionRequest, PluginPermissionDenied
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation, ScopedPermissionDecision,
)
from .plugin_tool_catalog_v10 import TrustedCaller, VerifiedArtifact, TENANT_RE

_DEST = re.compile(r"[a-z][a-z0-9_]{2,63}\Z")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PATH = re.compile(r"/[A-Za-z0-9_./~-]{0,255}\Z")
_BAD_TLD = frozenset({
    "local","localhost","lan","internal","test","example","invalid",
    "onion","home","corp","arpa",
})
_MAX_BODY = 16_384
_MAX_PLAN = 64
_MAX_DEPTH = 8


class EgressDenied(PermissionError):
    """A closed Core egress plan or permission gate: no remote attempt made."""


@dataclass(frozen=True)
class CoreHttpsDestination:
    """One exact host-approved outbound API endpoint; never guest-provided."""

    resource_id: str
    origin: str
    path: str
    method: str = "GET"
    max_body_bytes: int = 4096
    auth_mode: str = "none"  # host-reviewed: none or bearer; never plugin-selected

    def __post_init__(self) -> None:
        if type(self.resource_id) is not str or not _DEST.fullmatch(self.resource_id):
            raise ValueError("stable host-owned outbound destination ID required")
        if type(self.origin) is not str or len(self.origin)>253:
            raise ValueError("bounded HTTPS origin required")
        try:
            url=urlsplit(self.origin)
            host=url.hostname
            port=url.port
        except ValueError as exc:
            raise ValueError("invalid outbound origin") from exc
        if (
            url.scheme!="https" or not host
            or url.username is not None or url.password is not None
            or url.path or url.query or url.fragment or not self.origin.startswith("https://")
            or any(ch in self.origin for ch in ("@","%","\\"," ","\t","\r","\n","#","?"))
            or port not in (None,443) or url.netloc != host
        ):
            raise ValueError("only canonical HTTPS origin on standard 443 allowed")
        if (
            host != host.lower() or not host.isascii() or host.endswith(".")
            or len(host)>253 or ".." in host
        ):
            raise ValueError("canonical ASCII DNS host required")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("literal IP endpoints are not allowed")
        labels=host.split(".")
        if (len(labels)<2 or labels[-1] in _BAD_TLD
                or len(labels[-1])<2 or all(part.isdigit() for part in labels)
                or any(not _LABEL.fullmatch(part) or part.startswith("xn--")
                       for part in labels)):
            raise ValueError("public DNS name required, not internal/ambiguous host")
        if (type(self.path) is not str or not _PATH.fullmatch(self.path)
                or self.path.startswith("//")
                or any(p in (".","..") for p in self.path.split("/"))):
            raise ValueError("single fixed, unambiguous endpoint path required")
        if self.method not in ("GET","POST") or type(self.method) is not str:
            raise ValueError("fixed GET or POST operation required")
        if type(self.auth_mode) is not str or self.auth_mode not in ("none","bearer"):
            raise ValueError("fixed reviewed HTTPS authentication policy required")
        if (type(self.max_body_bytes) is not int
            or not 1<=self.max_body_bytes<=_MAX_BODY):
            raise ValueError("bounded outbound request body required")

    @property
    def url(self) -> str:
        return self.origin + self.path


def _check_json(node: object, depth: int=0) -> None:
    if depth>_MAX_DEPTH:
        raise EgressDenied("outbound JSON nesting limit exceeded")
    if type(node) is dict:
        if len(node)>32:
            raise EgressDenied("too many outbound JSON properties")
        for key,value in node.items():
            if (type(key) is not str or not 1<=len(key)<=64
                or any(ord(c)<32 or ord(c)>126 for c in key)):
                raise EgressDenied("invalid outbound JSON property")
            _check_json(value,depth+1)
    elif type(node) is list:
        if len(node)>128:
            raise EgressDenied("outbound JSON array too large")
        for item in node:
            _check_json(item,depth+1)
    elif type(node) is str:
        if len(node)>2048:
            raise EgressDenied("outbound JSON string too long")
    elif node is None or type(node) in (bool,int,float):
        if type(node) is int and abs(node)>2**53:
            raise EgressDenied("outbound JSON integer outside precise range")
    else:
        raise EgressDenied("unsupported outbound JSON type")


@dataclass(frozen=True, repr=False)
class CoreEgressPlan:
    """One bounded Core-only output; does NOT perform network I/O."""

    destination_id: str
    tenant_id: str
    method: str
    url: str
    body_json: bytes = field(repr=False)


@dataclass(frozen=True, repr=False)
class _Pending:
    caller: TrustedCaller
    artifact: VerifiedArtifact
    generation: int
    endpoint: CoreHttpsDestination
    ticket: AuthorityTicket = field(repr=False)
    decision: ScopedPermissionDecision = field(repr=False)
    body_json: bytes = field(repr=False)


class CoreEgressPolicyPlanner:
    """No direct HTTP transport, no guest-supplied host/URL/session/grant."""

    def __init__(self, *, authority: CoreAuthorityLedger,
                 scoped: ScopedPermissionBroker) -> None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(scoped,ScopedPermissionBroker)
            or authority._broker is not scoped._broker
        ):
            raise TypeError("paired Core authority and scoped grants required")
        self._authority=authority
        self._scoped=scoped
        self._broker=authority._broker
        self._lock=threading.RLock()
        self._destinations: dict[tuple[str,str],CoreHttpsDestination]={}
        self._pending: dict[str,_Pending]={}

    @staticmethod
    def _approve(actor: str, approved: bool) -> None:
        if (approved is not True or type(actor) is not str
            or not actor or actor.startswith("plugin:")):
            raise EgressDenied("authenticated Core administrator approval required")

    def register_by_host(self, endpoint: CoreHttpsDestination, *,
                         tenant_id: str, authorized_actor: str,
                         user_confirmed: bool) -> None:
        self._approve(authorized_actor,user_confirmed)
        if (not isinstance(endpoint,CoreHttpsDestination)
            or type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)):
            raise EgressDenied("trusted tenant-scoped HTTPS destination required")
        key=(tenant_id,endpoint.resource_id)
        with self._lock:
            if key in self._destinations:
                raise EgressDenied("destination replacement requires explicit retire")
            self._destinations[key]=endpoint

    def retire_by_host(self, *, tenant_id: str, destination_id: str,
                       authorized_actor: str, user_confirmed: bool) -> bool:
        self._approve(authorized_actor,user_confirmed)
        with self._lock:
            removed=self._destinations.pop((tenant_id,destination_id),None)
            if removed is None:
                return False
            # Releasing an endpoint also retires every unconsumed plan for
            # that exact tenant/resource, including all caller generations.
            for lease,pending in tuple(self._pending.items()):
                if (pending.caller.tenant_id==tenant_id
                    and pending.endpoint.resource_id==destination_id):
                    self._pending.pop(lease,None)
            return True

    def abort_by_host(self, lease: str) -> bool:
        """Trusted host cancels an unconsumed plan without any network side effect."""
        if type(lease) is not str or not re.fullmatch(r"[a-f0-9]{32}",lease):
            raise EgressDenied("invalid Core outbound plan lease")
        with self._lock:
            return self._pending.pop(lease,None) is not None

    def retire_installation_by_host(
        self, *, tenant_id: str, artifact: VerifiedArtifact, generation: int,
    ) -> int:
        """Trusted supervisor drops leases of one exact retired incarnation."""
        if (type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
            or not isinstance(artifact,VerifiedArtifact)
            or type(generation) is not int or generation<1):
            raise EgressDenied("exact Core egress installation retirement required")
        removed=0
        with self._lock:
            for lease,pending in tuple(self._pending.items()):
                if (pending.caller.tenant_id==tenant_id
                    and pending.artifact==artifact and pending.generation==generation):
                    self._pending.pop(lease,None)
                    removed+=1
        return removed

    def _recheck(self, pending: _Pending) -> None:
        try:
            request=PermissionRequest(
                "network.http","request",pending.endpoint.resource_id,
            )
            with self._broker._lock,self._broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                verify_authority_under_broker_fence(
                    db,pending.ticket,caller=pending.caller,
                    artifact=pending.artifact,
                    resource_id=pending.endpoint.resource_id,
                    capability="network.http.request",
                )
                self._scoped.verify_decision_under_broker_fence(
                    db,pending.decision,request,
                )
        except (AuthorityDenied,PluginPermissionDenied) as exc:
            raise EgressDenied("Core HTTPS destination authorization was revoked") from exc

    def prepare_by_host(self, *, caller: TrustedCaller,
                        artifact: VerifiedArtifact, runner_generation: int,
                        host_session_id: str, destination_id: str,
                        payload: dict | None = None) -> str:
        """Return opaque single-use Core lease; never a guest authority token."""
        if (not isinstance(caller,TrustedCaller)
            or not isinstance(artifact,VerifiedArtifact)
            or type(runner_generation) is not int or runner_generation<1
            or type(destination_id) is not str
            or not _DEST.fullmatch(destination_id)):
            raise EgressDenied("verified caller, installation and destination required")
        key=(caller.tenant_id,destination_id)
        with self._lock:
            endpoint=self._destinations.get(key)
        if endpoint is None:
            raise EgressDenied("unregistered outbound destination")
        if payload is None:
            raw=b""
        else:
            if endpoint.method!="POST" or type(payload) is not dict:
                raise EgressDenied("only fixed POST endpoint accepts bounded JSON object")
            _check_json(payload)
            try:
                raw=json.dumps(
                    payload,sort_keys=True,separators=(",",":"),
                    ensure_ascii=True,allow_nan=False,
                ).encode("ascii")
            except (TypeError,ValueError,RecursionError) as exc:
                raise EgressDenied("invalid outbound JSON payload") from exc
        if len(raw)>endpoint.max_body_bytes:
            raise EgressDenied("outbound payload exceeds approved endpoint budget")
        try:
            ticket=self._authority.issue_ticket(
                caller,artifact,host_session_id=host_session_id,
                resource_id=destination_id,capability="network.http.request",
            )
            if ticket.installation_generation != runner_generation:
                raise EgressDenied("stale signed Runner generation")
            decision=self._scoped.authorize(
                ScopedInstallation.from_host(caller.tenant_id,artifact,runner_generation),
                PermissionRequest("network.http","request",destination_id),
            )
            if decision.scope!="selected" or decision.visibility!="none":
                raise EgressDenied("exact selected destination with no identity visibility required")
        except (AuthorityDenied,PluginPermissionDenied,ValueError) as exc:
            raise EgressDenied("Core HTTPS egress preflight permission denied") from exc
        pending=_Pending(caller,artifact,runner_generation,endpoint,ticket,decision,raw)
        self._recheck(pending)
        with self._lock:
            if self._destinations.get(key) is not endpoint:
                raise EgressDenied("destination changed during egress preflight")
            if len(self._pending)>=_MAX_PLAN:
                raise EgressDenied("bounded Core egress plan quota reached")
            lease=secrets.token_hex(16)
            self._pending[lease]=pending
            return lease

    def _verify_live_transport_by_host(self, pending: _Pending) -> None:
        """Trusted Core transport gate immediately before connect/send.

        This cannot turn a remote HTTP effect into a SQLite transaction.
        The Core must still keep the actual transport exclusively trusted.
        """
        if not isinstance(pending, _Pending):
            raise EgressDenied("unknown Core HTTPS transport context")
        with self._lock:
            key=(pending.caller.tenant_id,pending.endpoint.resource_id)
            if self._destinations.get(key) is not pending.endpoint:
                raise EgressDenied("retired HTTPS destination")
            self._recheck(pending)

    def _snapshot_for_host_service_by_host(self, lease: str) -> _Pending:
        """Core-only snapshot of the ORIGINAL exact grant before HTTP send.

        This immutable context is retained solely for an independently
        approved typed WIT provider read and revalidated at guest finish.
        It is not a guest capability and cannot bypass single-use redemption.
        """
        if type(lease) is not str or not re.fullmatch(r"[a-f0-9]{32}",lease):
            raise EgressDenied("unknown Core HTTP service lease")
        with self._lock:
            pending=self._pending.get(lease)
            if pending is None:
                raise EgressDenied("expired Core HTTP service lease")
            key=(pending.caller.tenant_id,pending.endpoint.resource_id)
            if self._destinations.get(key) is not pending.endpoint:
                raise EgressDenied("Core HTTP service destination retired")
            self._recheck(pending)
            return pending

    def _redeem_for_transport_by_host(self, lease: str) -> _Pending:
        """Single-use host-only transport claim, not a guest capability."""
        if type(lease) is not str or not re.fullmatch(r"[a-f0-9]{32}",lease):
            raise EgressDenied("unknown Core HTTPS execution lease")
        with self._lock:
            pending=self._pending.pop(lease,None)
            if pending is None:
                raise EgressDenied("unknown or consumed HTTPS execution lease")
            self._verify_live_transport_by_host(pending)
            return pending

    def finalize_by_host(self, lease: str) -> CoreEgressPlan:
        """Consume once and revalidate under broker SQL fence. NO network I/O."""
        if type(lease) is not str or not re.fullmatch(r"[a-f0-9]{32}",lease):
            raise EgressDenied("unknown Core egress lease")
        with self._lock:
            pending=self._pending.pop(lease,None)
            if pending is None:
                raise EgressDenied("unknown or already consumed egress lease")
            key=(pending.caller.tenant_id,pending.endpoint.resource_id)
            if self._destinations.get(key) is not pending.endpoint:
                raise EgressDenied("retired outbound destination")
            self._recheck(pending)
            return CoreEgressPlan(
                destination_id=pending.endpoint.resource_id,
                tenant_id=pending.caller.tenant_id,
                method=pending.endpoint.method,
                url=pending.endpoint.url,
                body_json=pending.body_json,
            )

    def pending_count_by_host(self) -> int:
        with self._lock:
            return len(self._pending)


__all__=["CoreHttpsDestination","CoreEgressPolicyPlanner","CoreEgressPlan","EgressDenied"]

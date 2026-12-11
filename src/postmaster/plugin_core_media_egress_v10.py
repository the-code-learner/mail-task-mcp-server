"""Experimental Core-owned binary HTTPS egress for future v10 media plugins.

No plugin can open a socket, override a URL, create its own policy or obtain
a host credential through this module. The trusted Core issues a single-use,
session+artifact+generation scoped lease for ONE originally reviewed media
resource, and only the Core performs DNS-pinned TLS GET of bounded ciphertext.
The caller cannot supply an HTTP method, headers, remote POST body, redirect
target or substitute IP address. This is NOT wired to v9, MCP or WebGUI.

The first version is intentionally WhatsApp/Meta media CDN-only; production
still needs kernel-confined host egress and durable cross-process quotas.
"""
from __future__ import annotations

from dataclasses import dataclass,field
import hashlib
import hmac
import http.client
import ipaddress
import math
import os
import re
import secrets
import ssl
import threading
from urllib.parse import urlsplit

from .plugin_authority_ledger_v10 import (
    CoreAuthorityLedger,AuthorityTicket,AuthorityDenied,
    verify_authority_under_broker_fence,
)
from .plugin_core_egress_policy_v10 import (
    EgressDenied,_DEST,
)
from .plugin_core_pinned_https_v10 import (
    _validate_and_pin_dns_records,_PinnedHttpsConnection,CoreHttpsTransportDenied,
)
from .plugin_core_dns_deadline_v10 import (
    CoreHttpDeadlineExceeded,CoreIsolatedDnsDenied,
    CoreMonotonicHttpDeadline,resolve_records_in_subprocess,
)
from .plugin_permissions_v10 import PermissionRequest,PluginPermissionDenied
from .plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,ScopedPermissionDecision,
)
from .plugin_tool_catalog_v10 import (
    TrustedCaller,VerifiedArtifact,TENANT_RE,
)

_CDN_SUFFIXES=(".whatsapp.net",".fbcdn.net")
_LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HEX32=re.compile(r"[0-9a-f]{32}\Z")
_MAX_URL=8192
_MAX_MEDIA=64*1024*1024
_MAX_PLANS=32
_MAX_HEADERS=32
_MAX_HEADER_BYTES=8192
_MAX_OVERHEAD=1024
_MIME=frozenset((
    "application/octet-stream","image/jpeg","image/png","image/webp",
    "video/mp4","audio/mpeg","audio/ogg","audio/mp4",
))


class CoreMediaEgressDenied(EgressDenied):
    """Fixed redacted reason, no URL or metadata service disclosure."""


def _deny()->None:
    raise CoreMediaEgressDenied(
        "Core source-bound binary media egress denied"
    )


def _safe_media_url(value:str)->tuple[str,str]:
    """Strict Meta CDN HTTPS authority, preserve exact bounded path/query."""
    if (
        type(value) is not str
        or not 1<=len(value)<=_MAX_URL
        or not value.startswith("https://")
        or "\\" in value
        or any(ord(char)<=32 or ord(char)==127 for char in value)
    ):
        _deny()
    try:
        split=urlsplit(value)
        hostname=split.hostname
        port=split.port
        if (
            split.scheme!="https"
            or hostname is None
            or split.username is not None
            or split.password is not None
            or port is not None
            or split.fragment
            or split.netloc!=hostname
            or not hostname.isascii()
            or hostname.lower()!=hostname
            or not 1<=len(hostname)<=253
            or not any(hostname.endswith(s) for s in _CDN_SUFFIXES)
            or any(_LABEL.fullmatch(part) is None
                   for part in hostname.split("."))
        ):
            _deny()
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            _deny()
        path=split.path
        if (
            not path.startswith("/")
            or path.startswith("//")
            or any(part in (".","..") for part in path.split("/"))
            or len(path)<2
        ):
            _deny()
        target=path+("?" + split.query if split.query else "")
        if len(target)>_MAX_URL-128:
            _deny()
        return hostname,target
    except (ValueError,TypeError):
        _deny()


@dataclass(frozen=True)
class CoreMediaDestinationPolicy:
    """One exact host-approved tenant/resource, never plugin supplied."""

    resource_id:str
    max_ciphertext_bytes:int=8*1024*1024

    def __post_init__(self)->None:
        if (
            type(self.resource_id) is not str
            or _DEST.fullmatch(self.resource_id) is None
            or type(self.max_ciphertext_bytes) is not int
            or not 1024<=self.max_ciphertext_bytes<=_MAX_MEDIA
        ):
            raise ValueError("reviewed bounded WhatsApp media resource required")


@dataclass(frozen=True,repr=False)
class _MediaPending:
    caller:TrustedCaller
    artifact:VerifiedArtifact
    generation:int
    policy:CoreMediaDestinationPolicy
    ticket:AuthorityTicket=field(repr=False)
    decision:ScopedPermissionDecision=field(repr=False)
    hostname:str=field(repr=False)
    request_target:str=field(repr=False)
    expected_encrypted_sha256:bytes=field(repr=False)
    max_response_bytes:int


@dataclass(frozen=True,repr=False)
class CoreMediaResponse:
    """Trusted Core bytes, NOT a direct Wasm guest/agent response."""

    tenant_id:str
    resource_id:str
    status:int
    encrypted_content:bytes=field(repr=False)
    encrypted_sha256:str=field(repr=False)


class CoreMediaEgressPlanner:
    """Trusted one-use reviewed media lease; no socket in this class."""

    def __init__(
        self,*,authority:CoreAuthorityLedger,
        scoped:ScopedPermissionBroker,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(scoped,ScopedPermissionBroker)
            or authority._broker is not scoped._broker
        ):
            _deny()
        self._authority=authority
        self._scoped=scoped
        self._broker=authority._broker
        self._lock=threading.RLock()
        self._policies:dict[tuple[str,str],CoreMediaDestinationPolicy]={}
        self._pending:dict[str,_MediaPending]={}

    def register_by_host(
        self,policy:CoreMediaDestinationPolicy,*,tenant_id:str,
        authorized_actor:str,user_confirmed:bool,
    )->None:
        if (
            user_confirmed is not True
            or type(authorized_actor) is not str
            or not authorized_actor or authorized_actor.startswith("plugin:")
            or not isinstance(policy,CoreMediaDestinationPolicy)
            or type(tenant_id) is not str
            or TENANT_RE.fullmatch(tenant_id) is None
        ):
            _deny()
        with self._lock:
            key=(tenant_id,policy.resource_id)
            if key in self._policies:
                _deny()
            self._policies[key]=policy

    def retire_by_host(
        self,*,tenant_id:str,resource_id:str,
        authorized_actor:str,user_confirmed:bool,
    )->int:
        if (
            user_confirmed is not True
            or type(authorized_actor) is not str
            or not authorized_actor or authorized_actor.startswith("plugin:")
            or type(tenant_id) is not str
            or TENANT_RE.fullmatch(tenant_id) is None
            or type(resource_id) is not str
            or _DEST.fullmatch(resource_id) is None
        ):
            _deny()
        with self._lock:
            policy=self._policies.pop((tenant_id,resource_id),None)
            if policy is None:
                return 0
            count=0
            for key,entry in tuple(self._pending.items()):
                if (entry.caller.tenant_id==tenant_id
                    and entry.policy is policy):
                    del self._pending[key]
                    count+=1
            return count

    def _check(self,pending:_MediaPending)->None:
        if not isinstance(pending,_MediaPending):
            _deny()
        with self._lock:
            if (
                self._policies.get(
                    (pending.caller.tenant_id,pending.policy.resource_id)
                ) is not pending.policy
            ):
                _deny()
            try:
                request=PermissionRequest(
                    "network.http","request",pending.policy.resource_id,
                )
                with self._broker._lock,self._broker._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    verify_authority_under_broker_fence(
                        db,pending.ticket,caller=pending.caller,
                        artifact=pending.artifact,
                        resource_id=pending.policy.resource_id,
                        capability="network.http.request",
                    )
                    self._scoped.verify_decision_under_broker_fence(
                        db,pending.decision,request,
                    )
            except (AuthorityDenied,PluginPermissionDenied) as exc:
                raise CoreMediaEgressDenied(
                    "Core media permission or signed session revoked"
                ) from exc

    def prepare_by_host(
        self,*,caller:TrustedCaller,artifact:VerifiedArtifact,
        runner_generation:int,host_session_id:str,resource_id:str,
        source_media_url:str,expected_encrypted_sha256:bytes,
        expected_plaintext_length:int,
    )->str:
        """Trusted Core source, exact signed plugin installation + session.

        URL and expected media digest must be obtained by a *trusted host
        integration* from a verified provider descriptor; guest-supplied
        tool JSON must never mint host media leases.
        """
        if (
            not isinstance(caller,TrustedCaller)
            or not isinstance(artifact,VerifiedArtifact)
            or type(runner_generation) is not int or runner_generation<1
            or type(resource_id) is not str or _DEST.fullmatch(resource_id) is None
            or type(expected_encrypted_sha256) is not bytes
            or len(expected_encrypted_sha256)!=32
            or type(expected_plaintext_length) is not int
            or not 0<=expected_plaintext_length<=_MAX_MEDIA-_MAX_OVERHEAD
        ):
            _deny()
        hostname,target=_safe_media_url(source_media_url)
        with self._lock:
            policy=self._policies.get((caller.tenant_id,resource_id))
            if policy is None:
                _deny()
            limit=min(
                expected_plaintext_length+_MAX_OVERHEAD,
                policy.max_ciphertext_bytes,
            )
            if limit<1 or expected_plaintext_length+_MAX_OVERHEAD>policy.max_ciphertext_bytes:
                _deny()
        try:
            ticket=self._authority.issue_ticket(
                caller,artifact,host_session_id=host_session_id,
                resource_id=resource_id,capability="network.http.request",
            )
            if ticket.installation_generation!=runner_generation:
                _deny()
            decision=self._scoped.authorize(
                ScopedInstallation.from_host(
                    caller.tenant_id,artifact,runner_generation,
                ),
                PermissionRequest("network.http","request",resource_id),
            )
            if decision.scope!="selected" or decision.visibility!="none":
                _deny()
        except (AuthorityDenied,PluginPermissionDenied,ValueError) as exc:
            raise CoreMediaEgressDenied(
                "Core binary media source/grant admission denied"
            ) from exc
        pending=_MediaPending(
            caller,artifact,runner_generation,policy,ticket,decision,
            hostname,target,expected_encrypted_sha256,limit,
        )
        self._check(pending)
        with self._lock:
            if len(self._pending)>=_MAX_PLANS:
                _deny()
            if self._policies.get((caller.tenant_id,resource_id)) is not policy:
                _deny()
            lease=secrets.token_hex(16)
            self._pending[lease]=pending
            return lease

    def redeem_by_host(self,lease:str)->_MediaPending:
        if type(lease) is not str or _HEX32.fullmatch(lease) is None:
            _deny()
        with self._lock:
            pending=self._pending.pop(lease,None)
            if pending is None:
                _deny()
            self._check(pending)
            return pending

    def recheck_by_host(self,pending:_MediaPending)->None:
        self._check(pending)

    def abort_by_host(self,lease:str)->bool:
        if type(lease) is not str or _HEX32.fullmatch(lease) is None:
            _deny()
        with self._lock:
            return self._pending.pop(lease,None) is not None

    def pending_count_by_host(self)->int:
        with self._lock:
            return len(self._pending)


class CorePinnedMediaHttpsTransport:
    """Isolated DNS, pinned TLS and deadline-bounded encrypted-media GET.

    A source/grant-verified lease is consumed exactly once, even if DNS,
    TLS, HTTP or digest validation times out. There is NO retry or URL
    fallback and no plugin-controlled network authority.
    """

    def __init__(
        self,*,timeout_seconds:float=4.0,
        total_deadline_seconds:float=10.0,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or type(timeout_seconds) not in (int,float)
            or not math.isfinite(timeout_seconds)
            or not 0.1<=timeout_seconds<=15.0
            or type(total_deadline_seconds) not in (int,float)
            or not math.isfinite(total_deadline_seconds)
            or not 0.1<=total_deadline_seconds<=30.0
        ):
            _deny()
        self.timeout=float(timeout_seconds)
        self.total_deadline=float(total_deadline_seconds)

    def execute_by_host(
        self,*,planner:CoreMediaEgressPlanner,lease:str,
    )->CoreMediaResponse:
        if not isinstance(planner,CoreMediaEgressPlanner):
            _deny()
        pending=planner.redeem_by_host(lease)
        planner.recheck_by_host(pending)
        connection=None
        # The monotonic deadline begins before DNS. An isolated resolver
        # child is killed on timeout instead of blocking the Core process.
        try:
            with CoreMonotonicHttpDeadline(self.total_deadline) as deadline:
                records=resolve_records_in_subprocess(
                    pending.hostname,deadline.remaining(),
                )
                deadline.check()
                # Enforce public address and strict A/AAAA safety for ALL
                # returned records before opening any socket. The selected
                # numeric address is pinned; connection.connect() never
                # performs another DNS resolution.
                pinned_ip=_validate_and_pin_dns_records(records)
                planner.recheck_by_host(pending)
                deadline.check()
                ctx=ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
                ctx.minimum_version=ssl.TLSVersion.TLSv1_2
                ctx.check_hostname=True
                ctx.verify_mode=ssl.CERT_REQUIRED
                ctx.options|=ssl.OP_NO_COMPRESSION
                connection=_PinnedHttpsConnection(
                    hostname=pending.hostname,pinned_ip=pinned_ip,
                    timeout=min(self.timeout,deadline.remaining()),
                    context=ctx,
                )
                connection.connect()
                # The watchdog can terminate a stalled TLS socket while
                # waiting for remote headers or a slow body response.
                deadline.arm_socket(
                    getattr(connection,"sock",None),
                    idle_seconds=self.timeout,
                )
                planner.recheck_by_host(pending)
                deadline.check()
                connection.putrequest(
                    "GET",pending.request_target,
                    skip_host=True,skip_accept_encoding=True,
                )
                connection.putheader("Host",pending.hostname)
                connection.putheader("Accept","application/octet-stream")
                connection.putheader("Cache-Control","no-store")
                connection.putheader("Connection","close")
                planner.recheck_by_host(pending)
                deadline.check()
                connection.endheaders(None)
                deadline.arm_socket(
                    getattr(connection,"sock",None),
                    idle_seconds=self.timeout,
                )
                response=connection.getresponse()
                deadline.check()
                if type(response.status) is not int or response.status!=200:
                    _deny()
                headers=response.getheaders()
                if (
                    len(headers)>_MAX_HEADERS
                    or sum(len(k)+len(v) for k,v in headers)>_MAX_HEADER_BYTES
                ):
                    _deny()
                seen={}
                for key,value in headers:
                    name=key.lower()
                    if name in seen:
                        _deny()
                    seen[name]=value
                if seen.get("content-encoding","identity").lower()!="identity":
                    _deny()
                media=seen.get("content-type","").split(";",1)[0].strip().lower()
                if media not in _MIME:
                    _deny()
                advertised=seen.get("content-length")
                if (
                    advertised is not None and (
                        not advertised.isdecimal() or len(advertised)>10
                        or int(advertised)>pending.max_response_bytes
                    )
                ):
                    _deny()
                deadline.arm_socket(
                    getattr(connection,"sock",None),
                    idle_seconds=self.timeout,
                )
                # At most max_response_bytes + 1 untrusted bytes are read.
                # A hostile server trickling indefinitely is interrupted by
                # the monotonic TLS socket watchdog, not the idle timeout
                # resetting on every received byte.
                raw=response.read(pending.max_response_bytes+1)
                deadline.check()
                if (
                    type(raw) is not bytes
                    or not 1<=len(raw)<=pending.max_response_bytes
                    or not hmac.compare_digest(
                        hashlib.sha256(raw).digest(),
                        pending.expected_encrypted_sha256,
                    )
                ):
                    _deny()
                return CoreMediaResponse(
                    tenant_id=pending.caller.tenant_id,
                    resource_id=pending.policy.resource_id,
                    status=200,encrypted_content=raw,
                    encrypted_sha256=hashlib.sha256(raw).hexdigest(),
                )
        except EgressDenied:
            raise
        except (CoreHttpsTransportDenied,CoreHttpDeadlineExceeded,
                CoreIsolatedDnsDenied,ssl.SSLError,OSError,TimeoutError,
                http.client.HTTPException,ValueError,RuntimeError) as exc:
            raise CoreMediaEgressDenied(
                "Core pinned media HTTPS, DNS or total deadline denied"
            ) from exc
        finally:
            if connection is not None:
                connection.close()


__all__=[
    "CoreMediaDestinationPolicy","CoreMediaEgressPlanner",
    "CorePinnedMediaHttpsTransport","CoreMediaResponse","CoreMediaEgressDenied",
]

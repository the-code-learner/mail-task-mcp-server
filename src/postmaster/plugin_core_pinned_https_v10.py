"""Opt-in Core-only HTTPS transport with public-IP DNS pinning and strict TLS.

This is NOT wired to the deployed MCP/mail/WebGUI application. Only a host
issued, single-use, session/grant-fenced CoreEgressPolicyPlanner lease can
reach this module. The plugin cannot supply a URL, hostname, method, headers,
credentials, resolved IP or redirect target.

No proxies, no redirects, no cookies, no automatic retries and no dynamic
request headers. No credentials in this first transport slice.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import http.client
import ipaddress
import json
import math
import socket
import ssl

from .plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner, EgressDenied, _Pending, _check_json,
)
from .plugin_core_egress_credentials_v10 import (
    CoreBearerCredentialVault, EgressCredentialDenied,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .plugin_core_sealed_credentials_v10 import CoreAeadSealedCredentialStore
from .plugin_core_egress_quota_v10 import CoreEgressQuotaGate
from .plugin_core_shared_egress_quota_v10 import CoreSqliteSharedEgressQuotaGate
from .plugin_core_dns_deadline_v10 import (
    CoreMonotonicHttpDeadline, CoreHttpDeadlineExceeded,
    CoreIsolatedDnsDenied, resolve_records_in_subprocess,
)

_MAX_ADDRESSES=16
_MAX_HEADERS=32
_MAX_HEADER_BYTES=8192


class CoreHttpsTransportDenied(EgressDenied):
    """No trusted external result; failure details contain no credentials."""


def _public_ip(value: str) -> str:
    """Reject reserved, non-global, scope and embedded-IP addresses."""
    if type(value) is not str or "%" in value:
        raise CoreHttpsTransportDenied("DNS supplied invalid or scoped address")
    try:
        addr=ipaddress.ip_address(value)
    except ValueError as exc:
        raise CoreHttpsTransportDenied("DNS supplied non-IP result") from exc
    if isinstance(addr,ipaddress.IPv6Address) and (
        addr.ipv4_mapped is not None
        or addr.sixtofour is not None
        or addr.teredo is not None
    ):
        raise CoreHttpsTransportDenied("DNS supplied embedded IPv4 tunnel address")
    if not addr.is_global or addr.is_multicast or addr.is_unspecified:
        raise CoreHttpsTransportDenied("DNS supplied private or reserved destination")
    return addr.compressed


def _resolve_pinned(hostname: str) -> str:
    """Resolve exactly once, reject ALL unsafe records, pin one public IP.

    Real DNS may still have resolver-level timing/DoH complexities; no second
    resolver lookup is ever performed inside the TLS connection.
    """
    try:
        records=socket.getaddrinfo(
            hostname,443,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP,
        )
    except (OSError,ValueError) as exc:
        raise CoreHttpsTransportDenied("approved HTTPS endpoint DNS unavailable") from exc
    return _validate_and_pin_dns_records(records)


def _validate_and_pin_dns_records(records) -> str:
    """Shared public-unicast check for ordinary and isolated DNS results."""
    if not 1<=len(records)<=_MAX_ADDRESSES:
        raise CoreHttpsTransportDenied("invalid DNS destination address count")
    chosen=[]
    for item in records:
        try:
            family,kind,proto,_,sockaddr=item
            if (family not in (socket.AF_INET,socket.AF_INET6)
                or kind!=socket.SOCK_STREAM
                or proto!=socket.IPPROTO_TCP
                or type(sockaddr) is not tuple
                or len(sockaddr) not in (2,4)
                or sockaddr[1]!=443
                or (family==socket.AF_INET and len(sockaddr)!=2)
                or (family==socket.AF_INET6 and (
                    len(sockaddr)!=4 or sockaddr[2]!=0 or sockaddr[3]!=0
                ))):
                raise ValueError("unexpected DNS socket address")
            addr=_public_ip(sockaddr[0])
            parsed=ipaddress.ip_address(addr)
            if ((family==socket.AF_INET) != isinstance(parsed,ipaddress.IPv4Address)):
                raise ValueError("DNS family mismatch")
        except (ValueError,TypeError,IndexError) as exc:
            raise CoreHttpsTransportDenied("unsafe DNS socket address") from exc
        chosen.append(addr)
    # Strictly no fallback to another host or resolved IP after connection
    # failure. Future retry policy must repeat full auth+DNS validation.
    return chosen[0]


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    """Connect to a verified IP while using the approved DNS hostname for SNI."""

    def __init__(self, *, hostname: str, pinned_ip: str,
                 timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host=hostname,port=443,timeout=timeout,context=context)
        self._pinned_ip=pinned_ip

    def connect(self) -> None:
        # Never call HTTPSConnection.connect(): it would re-resolve host and
        # could select an attacker-rebound IP. No proxy/Tunnel path exists.
        raw=socket.create_connection((self._pinned_ip,443),self.timeout)
        try:
            self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except Exception:
            raw.close()
            raise


@dataclass(frozen=True, repr=False)
class CoreHttpsResponse:
    """Untrusted bounded network content retained inside the Core only."""

    destination_id: str
    tenant_id: str
    status: int
    json_value: object = field(repr=False)


class CorePinnedHttpsTransport:
    """Trusted Core transport: exact 1 request per host-issued one-use lease.

    Errors deliberately expose only generic categories; URLs, addresses and
    server responses never appear in exceptions or audit strings.
    """

    def __init__(self, *, timeout_seconds: float=4.0,
                 max_response_bytes: int=32_768,
                 total_deadline_seconds: float | None = None) -> None:
        if (
            type(timeout_seconds) not in (int,float)
            or not math.isfinite(timeout_seconds)
            or not 0.1<=timeout_seconds<=15
            or type(max_response_bytes) is not int
            or not 64<=max_response_bytes<=65_536
        ):
            raise ValueError("bounded Core HTTPS transport budgets required")
        if total_deadline_seconds is not None and (
            type(total_deadline_seconds) not in (int,float)
            or not math.isfinite(total_deadline_seconds)
            or not 0.1<=total_deadline_seconds<=30
        ):
            raise ValueError("invalid Core HTTPS network-phase total deadline")
        self.timeout=float(timeout_seconds)
        self.max_response_bytes=max_response_bytes
        # Default disabled preserves existing isolated development behavior;
        # production rollout must enable the reviewed strict resolver mode.
        self.total_deadline_seconds=(
            None if total_deadline_seconds is None else float(total_deadline_seconds)
        )

    @staticmethod
    def _checked_json(data: bytes) -> object:
        def reject_constant(_: str):
            raise ValueError("nonfinite JSON value")
        def no_duplicate_keys(pairs):
            obj={}
            for key,value in pairs:
                if key in obj:
                    raise ValueError("duplicate JSON key")
                obj[key]=value
            return obj
        try:
            result=json.loads(
                data.decode("utf-8"),parse_constant=reject_constant,
                object_pairs_hook=no_duplicate_keys,
            )
            if type(result) not in (dict,list):
                raise ValueError("nonobject JSON response")
            _check_json(result)
            def finite(v,depth=0):
                if type(v) is float and not math.isfinite(v):
                    raise ValueError("nonfinite parsed JSON float")
                if type(v) is dict:
                    for nested in v.values():
                        finite(nested,depth+1)
                if type(v) is list:
                    for nested in v:
                        finite(nested,depth+1)
            finite(result)
            return result
        except (ValueError,UnicodeDecodeError,EgressDenied,OverflowError,
                RecursionError,TypeError) as exc:
            raise CoreHttpsTransportDenied("invalid or unbounded external JSON") from exc

    def execute_by_host(self, *, planner: CoreEgressPolicyPlanner,
                        lease: str,
                        credential_vault: (CoreBearerCredentialVault | CoreAeadSealedCredentialStore | None) = None,
                        quota_gate: (CoreEgressQuotaGate | CoreSqliteSharedEgressQuotaGate | None) = None,
                        ) -> CoreHttpsResponse:
        """A trusted Core caller alone can authorize network effects.

        Transport execution is not atomic with remote effects: authority is
        rechecked before DNS, after DNS and after TLS immediately before send.
        """
        if not isinstance(planner,CoreEgressPolicyPlanner):
            raise TypeError("paired Core HTTPS permission planner required")
        pending=planner._redeem_for_transport_by_host(lease)
        if not isinstance(pending,_Pending):
            raise CoreHttpsTransportDenied("untrusted HTTPS execution scope")
        endpoint=pending.endpoint
        credential_revision=None
        # No DNS/TLS connection can be attempted if a host-reviewed Bearer
        # endpoint lacks its exact generation-bound Core credential.
        if endpoint.auth_mode=="bearer":
            if credential_vault is None:
                raise EgressCredentialDenied("Core credential required before network I/O")
            if not isinstance(credential_vault,CoreBearerCredentialVault):
                # AES-GCM persistence is an OPTIONAL Core-only integration.
                # Earlier volatile vault, missing credentials and anonymous
                # requests must not depend on importing cryptography.
                try:
                    from .plugin_core_sealed_credentials_v10 import CoreAeadSealedCredentialStore
                except ImportError as exc:
                    raise EgressCredentialDenied("Core sealed backend unavailable") from exc
                if not isinstance(credential_vault,CoreAeadSealedCredentialStore):
                    raise EgressCredentialDenied("Core credential required before network I/O")
            credential_revision=credential_vault._preflight_by_host(pending)
        elif credential_vault is not None:
            raise CoreHttpsTransportDenied("anonymous endpoint cannot receive credentials")
        # Reserve a bounded Core host attempt BEFORE any DNS or TCP action.
        # The reservation is released on every outcome, including an error
        # before creating the TLS socket. Attempts still count against rate.
        if quota_gate is not None:
            if not isinstance(quota_gate,(CoreEgressQuotaGate,CoreSqliteSharedEgressQuotaGate)):
                raise TypeError("trusted Core egress quota gate required")
            permit=quota_gate.acquire_by_host(pending)
            try:
                return self._execute_pending_after_quota_by_host(
                    planner=planner,pending=pending,
                    credential_vault=credential_vault,
                    credential_revision=credential_revision,
                )
            finally:
                quota_gate.release_by_host(permit)
        return self._execute_pending_after_quota_by_host(
            planner=planner,pending=pending,
            credential_vault=credential_vault,
            credential_revision=credential_revision,
        )

    def _execute_pending_after_quota_by_host(
        self, *,planner:CoreEgressPolicyPlanner,pending:_Pending,
        credential_vault:CoreBearerCredentialVault | CoreAeadSealedCredentialStore | None,
        credential_revision:int | None,
    ) -> CoreHttpsResponse:
        """Trusted single use; reserve total network deadline only if enabled."""
        if self.total_deadline_seconds is None:
            return self._perform_verified_https_by_host(
                planner=planner,pending=pending,
                credential_vault=credential_vault,
                credential_revision=credential_revision,deadline=None,
            )
        with CoreMonotonicHttpDeadline(self.total_deadline_seconds) as deadline:
            return self._perform_verified_https_by_host(
                planner=planner,pending=pending,
                credential_vault=credential_vault,
                credential_revision=credential_revision,deadline=deadline,
            )

    def _perform_verified_https_by_host(
        self, *,planner:CoreEgressPolicyPlanner,pending:_Pending,
        credential_vault:CoreBearerCredentialVault | CoreAeadSealedCredentialStore | None,
        credential_revision:int | None,
        deadline:CoreMonotonicHttpDeadline | None,
    ) -> CoreHttpsResponse:
        """Verified destination and signed grant; no automatic retry."""
        endpoint=pending.endpoint
        # The schema was host-validated at registration; never use arbitrary
        # guest URLs or an externally supplied plan struct.
        hostname=endpoint.origin.removeprefix("https://")
        if not hostname or ":" in hostname or "/" in hostname:
            raise CoreHttpsTransportDenied("invalid Core HTTPS endpoint policy")
        planner._verify_live_transport_by_host(pending)
        if deadline is None:
            pinned_ip=_resolve_pinned(hostname)
        else:
            # DNS in a bounded throwaway process. Its output receives EXACTLY
            # the same public A/AAAA/SSRF checks as the legacy resolver.
            try:
                records=resolve_records_in_subprocess(hostname,deadline.remaining())
            except CoreIsolatedDnsDenied as exc:
                raise CoreHttpsTransportDenied(
                    "isolated Core HTTPS DNS lookup refused destination"
                ) from exc
            deadline.check()
            pinned_ip=_validate_and_pin_dns_records(records)
        planner._verify_live_transport_by_host(pending)
        if deadline is not None:
            deadline.check()
        if credential_revision is not None:
            assert credential_vault is not None
            credential_vault._assert_current_by_host(pending,credential_revision)

        ctx=ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.check_hostname=True
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.options |= ssl.OP_NO_COMPRESSION

        connection=None
        try:
            connection=_PinnedHttpsConnection(
                hostname=hostname,pinned_ip=pinned_ip,
                timeout=(
                    self.timeout if deadline is None
                    else min(self.timeout,deadline.remaining())
                ),
                context=ctx,
            )
            # Performs DNS-PINNED TCP + certificate-checked TLS. We require
            # this handshake to complete before the final pre-send ACL check.
            connection.connect()
            if deadline is not None:
                deadline.arm_socket(
                    getattr(connection,"sock",None),idle_seconds=self.timeout,
                )
            planner._verify_live_transport_by_host(pending)
            def send_approved(authorization: str | None) -> None:
                # Final broker ACL/session/grant check at this exact
                # credential/send boundary. No guest-controlled headers.
                planner._verify_live_transport_by_host(pending)
                if deadline is not None:
                    deadline.check()
                connection.putrequest(
                    endpoint.method,endpoint.path,
                    skip_host=True,skip_accept_encoding=True,
                )
                connection.putheader("Host",hostname)
                connection.putheader("Accept","application/json")
                connection.putheader("Connection","close")
                connection.putheader("Cache-Control","no-store")
                body=pending.body_json if endpoint.method=="POST" else None
                if endpoint.method=="POST":
                    connection.putheader("Content-Type","application/json")
                    connection.putheader("Content-Length",str(len(pending.body_json)))
                if authorization is not None:
                    connection.putheader("Authorization",authorization)
                if deadline is not None:
                    deadline.check()
                connection.endheaders(body)
            if credential_revision is not None:
                assert credential_vault is not None
                # Holding the volatile vault lock across this one bounded
                # send prevents token rotation/revocation halfway through
                # HTTP header writing. Remote-effect atomicity still cannot
                # be guaranteed by a local SQLite transaction.
                credential_vault._send_with_current_by_host(
                    pending,credential_revision,send_approved,
                )
            else:
                send_approved(None)
            if deadline is not None:
                deadline.arm_socket(
                    getattr(connection,"sock",None),idle_seconds=self.timeout,
                )
            response=connection.getresponse()
            if deadline is not None:
                deadline.check()
            status=response.status
            headers=response.getheaders()
            if (type(status) is not int or not 200<=status<=299):
                # Includes all 3xx redirects; http.client never follows them.
                raise CoreHttpsTransportDenied("approved HTTPS endpoint returned non-success")
            if (
                len(headers)>_MAX_HEADERS
                or sum(len(k)+len(v) for k,v in headers)>_MAX_HEADER_BYTES
            ):
                raise CoreHttpsTransportDenied("HTTPS response headers too large")
            header={}
            for k,v in headers:
                key=k.lower()
                if key in header:
                    raise CoreHttpsTransportDenied("duplicate external response header")
                header[key]=v
            if header.get("content-encoding","identity").lower()!="identity":
                raise CoreHttpsTransportDenied("compressed external responses forbidden")
            media=header.get("content-type","").split(";",1)[0].strip().lower()
            if media!="application/json":
                raise CoreHttpsTransportDenied("external response must be JSON")
            length=header.get("content-length")
            if length is not None and (
                not length.isascii() or not length.isdigit()
                or len(length)>10 or int(length)>self.max_response_bytes
            ):
                raise CoreHttpsTransportDenied("external response exceeds length budget")
            if deadline is not None:
                deadline.arm_socket(
                    getattr(connection,"sock",None),idle_seconds=self.timeout,
                )
            raw=response.read(self.max_response_bytes+1)
            if deadline is not None:
                deadline.check()
            if len(raw)>self.max_response_bytes:
                raise CoreHttpsTransportDenied("external response exceeds bounded body")
            return CoreHttpsResponse(
                destination_id=endpoint.resource_id,
                tenant_id=pending.caller.tenant_id,
                status=status,
                json_value=self._checked_json(raw),
            )
        except CoreHttpDeadlineExceeded:
            raise
        except EgressDenied:
            # Credential/grant revocations subclass PermissionError/OSError.
            # Do NOT reclassify a denied authority as a network failure.
            raise
        except (OSError,TimeoutError,ssl.SSLError,http.client.HTTPException,
                ValueError,RuntimeError) as exc:
            if deadline is not None and deadline.expired():
                raise CoreHttpDeadlineExceeded(
                    "Core HTTPS total network deadline exceeded"
                ) from exc
            raise CoreHttpsTransportDenied(
                "Core HTTPS pinned transport or verified TLS failed"
            ) from exc
        finally:
            if connection is not None:
                connection.close()


__all__=[
    "CorePinnedHttpsTransport","CoreHttpsTransportDenied","CoreHttpsResponse",
]

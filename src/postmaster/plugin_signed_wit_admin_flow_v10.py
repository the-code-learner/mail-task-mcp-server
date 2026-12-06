"""Host-only two-step administrative review for signed v10 WIT contracts.

A human-readable review draft is NOT an approval token and creates no
permissions. The trusted administrator identity and revocable Core session
must be pinned to a preconfigured host allowlist and validated again at
commit/revoke/resume. A signed publisher cannot self-approve capabilities.

No HTTP handlers or MCP/WebGUI tools are registered by this module.
A production UI must source `TrustedCaller` and `session_id` from its
authenticated middleware, not request payloads or guest WIT arguments.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass,field
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Callable

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_core_sqlite_reviewed_wit_v10 import (
    CoreSqliteReviewedWitPolicy,
)
from .plugin_core_reviewed_wit_policy_v10 import ReviewedSignedWitContract
from .plugin_core_wit_import_catalog_v10 import WitImportManifest
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wasm_package_v10 import VerifiedSignedWasm
from .plugin_tool_catalog_v10 import TENANT_RE,TrustedCaller

_DOMAIN=b"postmaster.v10.signed-wit.host-admin-review.v1\0"
_MAX_PENDING=64


class AdminWitReviewDenied(SurfaceDenied):
    """Denied a stale, unconfirmed, unauthenticated admin decision."""


@dataclass(repr=False)
class _Pending:
    request_id:str
    digest:str
    caller:TrustedCaller
    session_id:str=field(repr=False)
    verified:VerifiedSignedWasm=field(repr=False)
    host_builds:str=field(repr=False)
    bindings:tuple[object,...]=field(repr=False)
    created_monotonic:float=field(repr=False)
    expires_monotonic:float=field(repr=False)


class CoreSignedWitAdminReviewFlow:
    """Two independent administrative phases, no automatic user-grants.

    Phase 1: stage a real signed manifest and show its reviewed services.
    Phase 2: authenticated, same-session human approval (one-shot digest)
    calls durable policy.review_by_host and records an authenticated audit.
    """

    def __init__(
        self,*,authority:CoreAuthorityLedger,
        policy:CoreSqliteReviewedWitPolicy,
        allowed_admin_principals:frozenset[tuple[str,str]],
        ttl_seconds:int=300,
        monotonic_clock:Callable[[],float]=time.monotonic,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(policy,CoreSqliteReviewedWitPolicy)
            or policy._catalog._authority is not authority
            or type(allowed_admin_principals) is not frozenset
            or not allowed_admin_principals
            or any(
                type(x) is not tuple or len(x)!=2
                or type(x[0]) is not str or not TENANT_RE.fullmatch(x[0])
                or type(x[1]) is not str
                or not x[1] or x[1].startswith("plugin:")
                for x in allowed_admin_principals
            )
            or type(ttl_seconds) is not int
            or not 30<=ttl_seconds<=900
            or not callable(monotonic_clock)
        ):
            raise TypeError("paired Core signed policy, exact admin allowlist and bounded TTL required")
        self._authority=authority
        self._policy=policy
        self._admins=allowed_admin_principals
        self._ttl=ttl_seconds
        self._clock=monotonic_clock
        self._lock=threading.RLock()
        self._pending:dict[str,_Pending]={}

    @contextmanager
    def _authenticated(
        self,caller:TrustedCaller,session_id:str,
    ):
        if (
            not isinstance(caller,TrustedCaller)
            or (caller.tenant_id,caller.principal_id) not in self._admins
            or type(session_id) is not str
            or not 12<=len(session_id)<=128
        ):
            raise AdminWitReviewDenied("host administrative actor/session unavailable")
        # Consistent lock order with the signed installer: trusted signing
        # publisher state, then Core authority/broker. A concurrent logout
        # or publisher revoke cannot commit during an approval transaction.
        with self._policy._verifier.trust._lock:
            broker=self._authority._broker
            with broker._lock,broker._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute(
                    "SELECT principal_id,tenant_id,expires_at,revoked_at "
                    "FROM v10_core_sessions WHERE session_id=?",
                    (session_id,),
                ).fetchone()
                if (
                    row is None
                    or row["principal_id"]!=caller.principal_id
                    or row["tenant_id"]!=caller.tenant_id
                    or type(row["expires_at"]) is not int
                    or row["expires_at"]<=int(time.time())
                    or row["revoked_at"] is not None
                ):
                    raise AdminWitReviewDenied(
                        "trusted Core authenticated admin session expired or revoked"
                    )
                yield

    def _fingerprint(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,request_id:str,
        builds:str,
    )->str:
        data={
            "v":1,"request_id":request_id,
            "tenant":caller.tenant_id,"actor":caller.principal_id,
            "session":session_id,
            "plugin":verified.artifact.plugin_id,
            "installation":verified.artifact.installation_id,
            "publisher":verified.manifest.publisher_id,
            "publisher_key_id":verified.manifest.publisher_key_id,
            "wasm_sha256":verified.artifact.artifact_sha256,
            "bundle_sha256":verified.bundle_sha256,
            "wit_manifest_sha256":verified.wit_contract.digest,
            "builds":json.loads(builds),
        }
        wire=json.dumps(
            data,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(
            self._policy._key_bytes,_DOMAIN+wire,hashlib.sha256,
        ).hexdigest()

    def _current(self,pending:_Pending,caller:TrustedCaller,
                 session_id:str)->None:
        if (
            pending.caller!=caller
            or pending.session_id!=session_id
            or self._clock()>=pending.expires_monotonic
        ):
            raise AdminWitReviewDenied("Core administrative review expired or changed actor")
        self._policy._verifier.assert_verified_current(pending.verified)
        self._policy.assert_publisher_key_available_by_host(
            tenant_id=caller.tenant_id,verified=pending.verified,
        )
        self._policy._catalog._check_services(pending.verified.wit_contract)
        if (
            self._policy._builds(pending.verified)!=pending.host_builds
            or self._fingerprint(
                caller=caller,session_id=session_id,
                verified=pending.verified,request_id=pending.request_id,
                builds=pending.host_builds,
            )!=pending.digest
        ):
            raise AdminWitReviewDenied(
                "Core signed WIT contract changed since administrative preview"
            )
        services=self._policy._catalog._services
        with services._lock:
            current=tuple(
                services._services.get((item.service,item.operation))
                for item in pending.verified.wit_contract.imports
            )
        if any(original is not now for original,now
               in zip(pending.bindings,current)):
            raise AdminWitReviewDenied(
                "trusted Core service implementation replaced during review"
            )

    def stage_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,
    )->str:
        """Create a short-lived review draft, never any permission/approval."""
        with self._authenticated(caller,session_id):
            if (
                not isinstance(verified,VerifiedSignedWasm)
                or verified.artifact.plugin_id!="com.postmaster.multi-service"
                or verified.wit_contract.contract_version!=2
                or not 3<=len(verified.wit_contract.imports)<=8
            ):
                raise AdminWitReviewDenied("unsupported signed WIT administrative review")
            self._policy._verifier.assert_verified_current(verified)
            self._policy.assert_publisher_key_available_by_host(
                tenant_id=caller.tenant_id,verified=verified,
            )
            self._policy._catalog._check_services(verified.wit_contract)
            builds=self._policy._builds(verified)
            services=self._policy._catalog._services
            with services._lock:
                bindings=tuple(
                    services._services.get((item.service,item.operation))
                    for item in verified.wit_contract.imports
                )
            request_id=secrets.token_hex(16)
            now=self._clock()
            digest=self._fingerprint(
                caller=caller,session_id=session_id,
                verified=verified,request_id=request_id,builds=builds,
            )
            pending=_Pending(
                request_id,digest,caller,session_id,verified,
                builds,bindings,now,now+self._ttl,
            )
            with self._lock:
                self._pending={
                    key:value for key,value in self._pending.items()
                    if self._clock()<value.expires_monotonic
                }
                if len(self._pending)>=_MAX_PENDING:
                    raise AdminWitReviewDenied("too many unsigned host review drafts")
                self._pending[request_id]=pending
            return request_id

    def preview_by_host(
        self,*,caller:TrustedCaller,session_id:str,request_id:str,
    )->dict:
        with self._authenticated(caller,session_id):
            with self._lock:
                pending=self._pending.get(request_id)
                if pending is None:
                    raise AdminWitReviewDenied("unknown or consumed signed WIT review")
                self._current(pending,caller,session_id)
                contract=pending.verified.wit_contract
                capabilities=tuple(
                    {
                        "slot":item.slot,"service":item.service,
                        "operation":item.operation,
                        "capability":item.required_capability,
                        "result_range":[item.min_value,item.max_value],
                        "requires_separate_user_grant":True,
                    }
                    for item in contract.imports
                )
                dependencies=tuple(sorted({
                    "network.http.request"
                    for item in contract.imports
                    if item.required_capability=="provider.read_scalar"
                }))
                return {
                    "request_id":pending.request_id,
                    "review_digest":pending.digest,
                    "tenant_id":caller.tenant_id,
                    "plugin_id":pending.verified.artifact.plugin_id,
                    "publisher_id":pending.verified.manifest.publisher_id,
                    "signed_wit_sha256":contract.digest,
                    "slot_count":len(capabilities),
                    "capabilities":capabilities,
                    "additional_permissions":dependencies,
                    "expires_in_seconds":max(
                        0,int(pending.expires_monotonic-self._clock()),
                    ),
                    "needs_explicit_host_confirmation":True,
                    "user_permissions_granted":False,
                    "plugin_installed":False,
                }

    def approve_by_host(
        self,*,caller:TrustedCaller,session_id:str,request_id:str,
        displayed_review_digest:str,user_confirmed:bool,
    )->ReviewedSignedWitContract:
        if user_confirmed is not True:
            raise AdminWitReviewDenied(
                "explicit signed WIT contract human approval required"
            )
        with self._authenticated(caller,session_id):
            with self._lock:
                pending=self._pending.get(request_id)
                if pending is None:
                    raise AdminWitReviewDenied("signed WIT approval request missing or replayed")
                if (
                    type(displayed_review_digest) is not str
                    or not hmac.compare_digest(
                        displayed_review_digest,pending.digest,
                    )
                ):
                    raise AdminWitReviewDenied(
                        "signed WIT preview digest differs from approved content"
                    )
                # Verify original actor/session, signer and live Core
                # bindings BEFORE consuming the stage. An unrelated valid
                # session cannot destroy another administrator's proposal.
                self._current(pending,caller,session_id)
                # The verified, one-use nonce is consumed BEFORE any
                # persistent policy write, including a rejected write.
                del self._pending[request_id]
                review=self._policy.review_by_host(
                    caller=caller,tenant_id=caller.tenant_id,
                    verified=pending.verified,host_authenticated=True,
                    host_is_administrator=True,user_confirmed=True,
                )
                return review

    def retire_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        review:ReviewedSignedWitContract,
        expected_review_id:str,user_confirmed:bool,
    )->bool:
        if user_confirmed is not True:
            raise AdminWitReviewDenied("explicit policy revocation approval required")
        with self._authenticated(caller,session_id):
            if (
                not isinstance(review,ReviewedSignedWitContract)
                or review.tenant_id!=caller.tenant_id
                or type(expected_review_id) is not str
                or not hmac.compare_digest(
                    review.review_id,expected_review_id,
                )
            ):
                raise AdminWitReviewDenied("original signed review changed since display")
            return self._policy.retire_by_host(
                review,caller=caller,host_authenticated=True,
                host_is_administrator=True,user_confirmed=True,
            )

    def resume_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,user_confirmed:bool,
    )->ReviewedSignedWitContract:
        if user_confirmed is not True:
            raise AdminWitReviewDenied("explicit signed policy restart re-attestation required")
        with self._authenticated(caller,session_id):
            return self._policy.resume_by_host(
                caller=caller,tenant_id=caller.tenant_id,
                verified=verified,host_authenticated=True,
                host_is_administrator=True,user_confirmed=True,
            )

    def block_publisher_key_for_tenant_by_host(
        self,*,caller:TrustedCaller,session_id:str,
        verified:VerifiedSignedWasm,user_confirmed:bool,
    )->bool:
        """Explicit authenticated administrative publisher-key retirement.

        A key is fenced for only this tenant; even a different Core worker
        with an unrevoked local signing key sees the shared HMAC tombstone.
        No user-grant, Core installation or WebUI login state is created.
        """
        if user_confirmed is not True:
            raise AdminWitReviewDenied(
                "explicit signed publisher-key blocking confirmation required"
            )
        with self._authenticated(caller,session_id):
            return self._policy.block_publisher_key_for_tenant_by_host(
                caller=caller,verified=verified,
                host_authenticated=True,host_is_administrator=True,
                user_confirmed=True,
            )

    def pending_count_by_host(self)->int:
        with self._lock:
            return sum(
                self._clock()<x.expires_monotonic
                for x in self._pending.values()
            )


__all__=["CoreSignedWitAdminReviewFlow","AdminWitReviewDenied"]

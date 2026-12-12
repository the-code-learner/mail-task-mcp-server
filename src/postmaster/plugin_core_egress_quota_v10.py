"""Host-only bounded request rate / concurrent egress gate for v10.

No network, no MCP tool, no standalone background thread. The policy scope
is exact tenant + plugin + installation + signed SHA256 + generation +
reviewed destination. It is an optional development integration for the
CorePinnedHttpsTransport and does not itself grant any permission.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import re
import secrets
import threading
import time

from .plugin_core_egress_policy_v10 import _Pending, EgressDenied
from .plugin_tool_catalog_v10 import VerifiedArtifact, TENANT_RE

_MAX_SCOPES=1024
_PERMIT = re.compile(r"[a-f0-9]{32}\Z")


class EgressQuotaDenied(EgressDenied):
    """Core has refused a request quota or concurrency reservation."""


@dataclass(frozen=True)
class CoreEgressQuotaPolicy:
    max_attempts: int = 20
    window_seconds: int = 60
    max_inflight: int = 2

    def __post_init__(self):
        if (type(self.max_attempts) is not int
            or not 1<=self.max_attempts<=600
            or type(self.window_seconds) is not int
            or not 1<=self.window_seconds<=3600
            or type(self.max_inflight) is not int
            or not 1<=self.max_inflight<=16):
            raise ValueError("bounded Core HTTPS quota policy required")


@dataclass(repr=False)
class _QuotaWindow:
    attempts: deque[float] = field(default_factory=deque,repr=False)
    active: set[str] = field(default_factory=set,repr=False)
    last_seen: float = 0


@dataclass(frozen=True)
class CoreQuotaStatus:
    tracked_scopes: int
    in_flight: int


class CoreEgressQuotaGate:
    """Host-owned single-process quota. No guest may choose its scope/limits."""

    def __init__(self, *, policy: CoreEgressQuotaPolicy=CoreEgressQuotaPolicy()):
        if not isinstance(policy,CoreEgressQuotaPolicy):
            raise TypeError("explicit trusted bounded Core quota policy required")
        self.policy=policy
        self._lock=threading.RLock()
        self._states:dict[tuple[str,str,str,str,int,str],_QuotaWindow]={}
        self._permits:dict[str,tuple[str,str,str,str,int,str]]={}

    @staticmethod
    def _key(pending:_Pending):
        if not isinstance(pending,_Pending):
            raise EgressQuotaDenied("trusted Core HTTPS scope required")
        artifact=pending.artifact
        caller=pending.caller
        endpoint=pending.endpoint
        if (
            not isinstance(artifact,VerifiedArtifact)
            or type(pending.generation) is not int or pending.generation<1
            or type(caller.tenant_id) is not str
            or not TENANT_RE.fullmatch(caller.tenant_id)
        ):
            raise EgressQuotaDenied("verified signed outbound scope required")
        return (
            caller.tenant_id, artifact.plugin_id,artifact.installation_id,
            artifact.artifact_sha256,pending.generation,endpoint.resource_id,
        )

    def _prune(self, state:_QuotaWindow, now:float) -> None:
        if now<state.last_seen:
            raise EgressQuotaDenied("monotonic egress quota clock regressed")
        state.last_seen=now
        cutoff=now-self.policy.window_seconds
        while state.attempts and state.attempts[0]<=cutoff:
            state.attempts.popleft()

    def _evict_unused(self,now:float) -> None:
        for key,state in tuple(self._states.items()):
            self._prune(state,now)
            if not state.active and not state.attempts:
                self._states.pop(key)

    def acquire_by_host(self, pending:_Pending) -> str:
        """Reserve one actual future socket attempt, NOT a permission grant."""
        key=self._key(pending)
        with self._lock:
            now=time.monotonic()
            state=self._states.get(key)
            if state is None:
                if len(self._states)>=_MAX_SCOPES:
                    self._evict_unused(now)
                if len(self._states)>=_MAX_SCOPES:
                    raise EgressQuotaDenied("Core outbound quota scope capacity reached")
                state=_QuotaWindow(last_seen=now)
                self._states[key]=state
            self._prune(state,now)
            if len(state.active)>=self.policy.max_inflight:
                raise EgressQuotaDenied("too many concurrent Core HTTPS effects")
            if len(state.attempts)>=self.policy.max_attempts:
                raise EgressQuotaDenied("Core HTTPS request window quota exceeded")
            token=secrets.token_hex(16)
            if token in self._permits:
                raise EgressQuotaDenied("Core quota token collision")
            state.attempts.append(now)
            state.active.add(token)
            self._permits[token]=key
            return token

    def release_by_host(self, token:str) -> bool:
        """Exactly one outstanding effect is released even after failure."""
        if type(token) is not str or not _PERMIT.fullmatch(token):
            raise EgressQuotaDenied("invalid Core quota reservation")
        with self._lock:
            key=self._permits.pop(token,None)
            if key is None:
                return False
            state=self._states.get(key)
            if state is not None:
                state.active.discard(token)
            return True

    def retire_generation_by_host(
        self, *, tenant_id:str,artifact:VerifiedArtifact,generation:int,
    ) -> int:
        """Supervisor retires all pending reservations of exact generation.

        This does not undo remote effects already started; the Core authority
        ledger must independently disable that installation/generation.
        """
        if (
            type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
            or not isinstance(artifact,VerifiedArtifact)
            or type(generation) is not int or generation<1
        ):
            raise EgressQuotaDenied("exact Core egress quota retirement required")
        target=(
            tenant_id,artifact.plugin_id,artifact.installation_id,
            artifact.artifact_sha256,generation,
        )
        removed=0
        with self._lock:
            for key in tuple(self._states):
                if key[:5]==target:
                    state=self._states.pop(key)
                    for token in tuple(state.active):
                        self._permits.pop(token,None)
                        removed+=1
        return removed

    def status_by_host(self) -> CoreQuotaStatus:
        """Only total scope/reservation counts; no user or URL metadata."""
        with self._lock:
            return CoreQuotaStatus(len(self._states),len(self._permits))


__all__=[
    "CoreEgressQuotaGate","CoreEgressQuotaPolicy",
    "CoreQuotaStatus","EgressQuotaDenied",
]

"""Host-owned, read-only v10 synthetic Core health gate.

A candidate's private READY message is only proof that the process ran. It is
NOT proof that Core subsystems, permission policy or outgoing mail are safe.
This stage requires independent trusted host probes and exact externally
supplied expected evidence for EVERY critical service. The candidate cannot
select, omit, relax or override those probes via MCP, HTTP or plugin output.

This is developer-only verification of disposable staging state, not actual
v10 service health: the FINAL signed OCI deployment must implement *real*
service-specific host observers, signed artifact provenance and runtime gates.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import time
from types import MappingProxyType
from typing import Callable, Mapping

_SHA=re.compile(r"[0-9a-f]{64}\Z")
# Stage-only: sending/dispatch/guest execution/egress MUST be fenced.
# The other probes may inspect a staged copy but may not mutate live state.
SERVICE_MODES=MappingProxyType({
    "access": "read_only",
    "core_broker": "read_only",
    "mcp": "read_only",
    "file_store": "read_only",
    "mail": "fenced",
    "scheduler": "fenced",
    "tracking": "read_only",
    "knowledge": "read_only",
    "plugin_runner": "fenced",
    "plugin_egress": "fenced",
})


class CandidateHealthDenied(RuntimeError):
    """Staged service evidence is missing, unverified, or unsafe."""


@dataclass(frozen=True)
class HostServiceEvidenceV10:
    """Host-probe result: never from an MCP/child supplied JSON response."""
    service: str
    observed_mode: str
    evidence_sha256: str

    def __post_init__(self):
        if (
            type(self.service) is not str
            or self.service not in SERVICE_MODES
            or type(self.observed_mode) is not str
            or self.observed_mode not in {"read_only", "fenced"}
            or type(self.evidence_sha256) is not str
            or not _SHA.fullmatch(self.evidence_sha256)
        ):
            raise CandidateHealthDenied("invalid independent service evidence")


@dataclass(frozen=True)
class HostHealthReceiptV10:
    """Receipt binds exact PID, code digest, settings revision and every probe.

    This digest summarizes locally observed host evidence. It is NOT a
    cryptographically signed release artifact, external anti-rollback anchor,
    proof of a real signed Core installation or authorization for promotion.
    """
    pid: int
    executable_sha256: str
    settings_revision: int
    service_count: int
    evidence_root_sha256: str
    verified_at_monotonic_ns: int
    synthetic_only: bool = True


HealthProbeV10 = Callable[[int, int, str], HostServiceEvidenceV10]


class CoreCandidateHostHealthV10:
    """Fail closed on absent, contradictory or stale external host observations.

    Probes are injected exclusively by a trusted future Core supervisor, not
    the child, tool arguments, plugins or HTTP transport. Each must collect
    independently attested real Core evidence in a production implementation.
    """

    def __init__(
        self, *, expected_revision: int, expected_executable_sha256: str,
        probes: Mapping[str, HealthProbeV10],
        expected_evidence_sha256: Mapping[str, str],
        max_probe_seconds: float = 6.0,
        explicit_development_opt_in: bool = False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or type(expected_revision) is not int or expected_revision < 0
            or type(expected_executable_sha256) is not str
            or not _SHA.fullmatch(expected_executable_sha256)
            or not isinstance(probes, Mapping)
            or not isinstance(expected_evidence_sha256, Mapping)
            or set(probes) != set(SERVICE_MODES)
            or set(expected_evidence_sha256) != set(SERVICE_MODES)
            or type(max_probe_seconds) not in {float, int}
            or not 0.1 <= max_probe_seconds <= 30.0
        ):
            raise CandidateHealthDenied("complete trusted host health plan required")
        if any(
            not callable(probes[name])
            or type(expected_evidence_sha256[name]) is not str
            or not _SHA.fullmatch(expected_evidence_sha256[name])
            for name in SERVICE_MODES
        ):
            raise CandidateHealthDenied("untrusted or invalid Core host probe")
        self._revision = expected_revision
        self._sha = expected_executable_sha256
        self._probes = MappingProxyType(dict(probes))
        self._expected = MappingProxyType(dict(expected_evidence_sha256))
        self._max_seconds = float(max_probe_seconds)

    @staticmethod
    def _check_process(pid: int, is_alive: Callable[[], bool]) -> None:
        if type(pid) is not int or pid < 2:
            raise CandidateHealthDenied("invalid Core candidate PID")
        try:
            if is_alive() is not True:
                raise CandidateHealthDenied("Core candidate exited during health")
            # Kernel-observed owner and session are not controlled by the
            # purported plugin/Core health JSON. The nonroot requirement
            # mirrors the final signed OCI Core's required host identity.
            stat_result = os.stat("/proc/" + str(pid))
            if (
                os.geteuid() == 0
                or stat_result.st_uid != os.geteuid()
                or os.getsid(pid) != pid
            ):
                raise CandidateHealthDenied("nonroot isolated candidate process required")
        except (OSError, PermissionError, ProcessLookupError) as exc:
            raise CandidateHealthDenied("candidate kernel health unavailable") from exc

    def verify(
        self, *, pid: int, settings_revision: int,
        executable_sha256: str, is_alive: Callable[[], bool],
    ) -> HostHealthReceiptV10:
        if (
            type(settings_revision) is not int or settings_revision != self._revision
            or type(executable_sha256) is not str
            or not hmac.compare_digest(executable_sha256, self._sha)
            or not callable(is_alive)
        ):
            raise CandidateHealthDenied("stale candidate health policy")
        self._check_process(pid, is_alive)
        deadline = time.monotonic() + self._max_seconds
        observations = []
        for name, mode in SERVICE_MODES.items():
            if time.monotonic() >= deadline:
                raise CandidateHealthDenied("candidate health deadline exceeded")
            self._check_process(pid, is_alive)
            try:
                evidence = self._probes[name](pid, settings_revision, executable_sha256)
            except Exception as exc:
                raise CandidateHealthDenied("trusted Core host health probe failed") from exc
            if type(evidence) is not HostServiceEvidenceV10:
                raise CandidateHealthDenied("invalid host health probe return")
            if (
                evidence.service != name or evidence.observed_mode != mode
                or not hmac.compare_digest(
                    evidence.evidence_sha256, self._expected[name]
                )
            ):
                raise CandidateHealthDenied("candidate service fence or expected evidence missing")
            observations.append({
                "service": name, "mode": mode,
                "evidence_sha256": evidence.evidence_sha256,
            })
            if time.monotonic() >= deadline:
                raise CandidateHealthDenied("candidate health deadline exceeded")
            self._check_process(pid, is_alive)
        self._check_process(pid, is_alive)
        root = hashlib.sha256(json.dumps({
            "domain": "postmaster-v10-host-readonly-health-v1",
            "pid": pid, "revision": settings_revision,
            "executable_sha256": executable_sha256,
            "services": observations,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
        return HostHealthReceiptV10(
            pid=pid, executable_sha256=executable_sha256,
            settings_revision=settings_revision, service_count=len(observations),
            evidence_root_sha256=root, verified_at_monotonic_ns=time.monotonic_ns(),
        )


__all__=[
    "SERVICE_MODES", "CandidateHealthDenied", "HostServiceEvidenceV10",
    "HostHealthReceiptV10", "HealthProbeV10", "CoreCandidateHostHealthV10",
]

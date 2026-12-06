"""Opt-in external monotonic anti-rollback witness for v10 signed WIT.

SQLite HMAC rows and chained audits detect partial tampering, but an
attacker who replaces the *entire* SQLite file with an older authentic
copy can otherwise restore an old publisher contract. A trusted, strongly
consistent witness in a DIFFERENT failure/security domain must remember
the latest (audit sequence, authenticated audit-chain head).

No default local witness is provided. Production integration must supply
a trusted remote KMS/HSM/transactional witness implementing compare-and-set
durably and linearly, including its own authentication/authorization.
The external provider must be strongly consistent across all Core workers.
Ordinary filesystem copies, a second SQLite file on the same host, or a
process-local dictionary are NOT production anti-rollback protection.

Design: with SQLite BEGIN IMMEDIATE still held, advance external witness
BEFORE SQLite COMMIT; on any external failure, abort. A crash between
successful remote CAS and local commit makes the witness AHEAD of SQLite,
which fails closed until an independently authorized recovery protocol.
Never silently reset the witness or advance SQLite based on guessed state.
"""
from __future__ import annotations

from abc import ABC,abstractmethod
from dataclasses import dataclass
import re
import sqlite3

from .plugin_core_sqlite_reviewed_wit_v10 import (
    CoreSqliteReviewedWitPolicy,DurableWitReviewDenied,
)
from .plugin_extension_surfaces_v10 import SurfaceDenied

_HEX64=re.compile(r"^[0-9a-f]{64}$")
_ZERO="0"*64


class WitnessWitDenied(DurableWitReviewDenied):
    """External monotonic witness unavailable, invalid or mismatched."""


@dataclass(frozen=True)
class WitAuditWitnessState:
    sequence:int
    chain_head:str

    def __post_init__(self):
        if (
            type(self.sequence) is not int
            or not 0<=self.sequence<=8192
            or type(self.chain_head) is not str
            or _HEX64.fullmatch(self.chain_head) is None
            or (self.sequence==0 and self.chain_head!=_ZERO)
        ):
            raise WitnessWitDenied("malformed external WIT witness state")


class CoreExternalMonotonicWitWitness(ABC):
    """Trusted Core-only interface to an independently durable CAS service.

    Implementations MUST:
      * atomically compare both old sequence and old chain head
      * allow only next.sequence == old.sequence + 1
      * NEVER forget/rewind successful transitions
      * serialize updates from ALL Core workers using the same review DB
      * authenticate host reads and writes and reject network uncertainty
      * never return success unless advancement is durably committed
    """

    @abstractmethod
    def read_by_host(self)->WitAuditWitnessState:
        raise NotImplementedError

    @abstractmethod
    def compare_and_set_by_host(
        self,*,expected:WitAuditWitnessState,
        next_state:WitAuditWitnessState,
    )->bool:
        raise NotImplementedError


class CoreExternallyWitnessedWitPolicy(CoreSqliteReviewedWitPolicy):
    """Existing SQLite WIT policy with fail-closed independent rollback fence.

    This subclasses the Core policy directly: signed installer, catalog,
    admin session UI, publisher tombstones and progressive MCP tool code
    use the same assert_current_by_host method with no new guest imports.
    """

    def __init__(
        self,*,witness:CoreExternalMonotonicWitWitness,
        **kwargs,
    ):
        if not isinstance(witness,CoreExternalMonotonicWitWitness):
            raise TypeError("independently trusted host monotonic WIT witness required")
        self._external_witness=witness
        super().__init__(**kwargs)

    def _read_external(self)->WitAuditWitnessState:
        try:
            state=self._external_witness.read_by_host()
        except Exception as exc:
            raise WitnessWitDenied(
                "trusted external WIT audit witness unavailable"
            ) from exc
        if not isinstance(state,WitAuditWitnessState):
            raise WitnessWitDenied(
                "trusted external WIT audit witness returned invalid state"
            )
        return state

    def _verify_database(self,db:sqlite3.Connection)->None:
        # Called ONLY with the current SQLite transaction started under
        # BEGIN IMMEDIATE by the original protected policy. The external
        # read must be linearizable with its CAS writes across Core workers.
        super()._verify_database(db)
        row=db.execute(
            "SELECT seq,head FROM v10_wit_policy_guard WHERE id=1"
        ).fetchone()
        if row is None:
            raise WitnessWitDenied("original signed WIT audit guard missing")
        local=WitAuditWitnessState(row["seq"],row["head"])
        remote=self._read_external()
        if remote!=local:
            raise WitnessWitDenied(
                "shared WIT audit database rolled back or external witness ahead"
            )

    def _witness_prepare_by_host(
        self,db:sqlite3.Connection,*,
        previous_seq:int,previous_head:str,
        next_seq:int,next_head:str,
    )->None:
        """CAS BEFORE COMMIT: fail-closed on crash or partial transaction."""
        old=WitAuditWitnessState(previous_seq,previous_head)
        next_state=WitAuditWitnessState(next_seq,next_head)
        if next_state.sequence!=old.sequence+1:
            raise WitnessWitDenied(
                "nonmonotonic WIT audit sequence transition"
            )
        # The local SQLite guard is already advanced within the active
        # transaction. Verify that even an internal coding error cannot
        # advance the external witness for unrelated content.
        row=db.execute(
            "SELECT seq,head FROM v10_wit_policy_guard WHERE id=1"
        ).fetchone()
        if (
            row is None
            or row["seq"]!=next_state.sequence
            or row["head"]!=next_state.chain_head
            or self._read_external()!=old
        ):
            raise WitnessWitDenied(
                "signed WIT audit state changed while preparing monotonic CAS"
            )
        try:
            applied=self._external_witness.compare_and_set_by_host(
                expected=old,next_state=next_state,
            )
        except Exception as exc:
            raise WitnessWitDenied(
                "monotonic WIT witness CAS unavailable; reject SQLite commit"
            ) from exc
        if applied is not True:
            raise WitnessWitDenied(
                "concurrent or stale monotonic WIT witness CAS refused"
            )
        # A supposedly successful but non-durable/mock implementation must
        # not allow a corresponding SQLite COMMIT through silently.
        if self._read_external()!=next_state:
            raise WitnessWitDenied(
                "external WIT audit witness did not durably advance"
            )


__all__=[
    "CoreExternallyWitnessedWitPolicy","CoreExternalMonotonicWitWitness",
    "WitAuditWitnessState","WitnessWitDenied",
]

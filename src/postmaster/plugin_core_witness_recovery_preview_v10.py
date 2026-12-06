"""Read-only, host-only incident diagnosis for independently witnessed v10 broker.

Inspection is NOT permission to run plugins and a matching offline candidate
is NOT permission to restore it. There are deliberately no reset, CAS,
reconciliation, grant-mutation or backup-application operations in this API.
Keep all information and file paths inside trusted Core/operator process.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import stat

from .plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, WitnessedPermissionBroker, _digest_database,
    _guard_state, _read_witness,
)

_MAX_CANDIDATE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class BrokerRecoveryInspection:
    """Safe host diagnostic, never an authorization or recovery token."""

    status: str
    local_sequence: int | None
    remote_sequence: int | None
    local_guard_valid: bool | None
    # Intentionally omit raw contact/grant/session records and credentials;
    # exact digests remain inside the trusted Core while comparing.
    explanation: str


@dataclass(frozen=True)
class BrokerCandidatePreview:
    """Read-only comparison of a stopped Core's OFFLINE single-file backup."""

    status: str
    candidate_sequence: int | None
    remote_sequence: int | None
    explanation: str


_INSPECTION_EXPLANATIONS = {
    "consistent_at_inspection":
        "A locked broker snapshot matched the remote witness at this instant; this is not runtime admission",
    "local_guard_invalid":
        "Local broker guard does not describe the current complete SQLite snapshot",
    "local_unavailable":
        "Broker snapshot could not be inspected without modifying files",
    "remote_unavailable":
        "The independently authenticated witness cannot be reached; all execution stays disabled",
    "remote_ahead":
        "Remote witness sequence is ahead of local SQLite; never rewind the remote witness",
    "remote_behind":
        "Local SQLite is ahead of the remote witness; never accept local authorization",
    "divergent_same_sequence":
        "Local and remote sequence agree but their whole-state digests differ",
}
_PREVIEW_EXPLANATIONS = {
    "candidate_matches_at_inspection":
        "Offline candidate and stable witness match at this instant; separate operator authorization is still mandatory",
    "candidate_stale_or_divergent":
        "Offline candidate is not the current authenticated witness state; do not restore",
    "candidate_invalid":
        "Offline SQLite candidate or its whole-state guard is invalid",
    "candidate_unavailable":
        "Candidate is missing, mutable, unsafe, too large or could not be read",
    "remote_unavailable":
        "The independent witness is not available; never restore without verification",
    "remote_changed_during_preview":
        "Witness changed while inspecting the candidate; preview cannot establish a stable match",
}


class CoreWitnessRecoveryPreview:
    """Original host-owned witness only. Never callable over guest WIT/RPC.

    This class cannot grant access, alter the remote witness, change the
    Permission Broker, edit a candidate file, or start a Runner process.
    """

    def __init__(self, *, broker: WitnessedPermissionBroker) -> None:
        if not isinstance(broker, WitnessedPermissionBroker):
            raise TypeError("original externally witnessed Core broker required")
        self._broker = broker

    @staticmethod
    def _inspection(status, local, remote, guard_valid):
        return BrokerRecoveryInspection(
            status,
            None if local is None else local.sequence,
            None if remote is None else remote.sequence,
            guard_valid, _INSPECTION_EXPLANATIONS[status],
        )

    @staticmethod
    def _candidate(status, local, remote):
        return BrokerCandidatePreview(
            status,
            None if local is None else local.sequence,
            None if remote is None else remote.sequence,
            _PREVIEW_EXPLANATIONS[status],
        )

    def inspect_locked_broker_by_host(self) -> BrokerRecoveryInspection:
        """Read-only diagnostic under original SQLite write reservation.

        BEGIN IMMEDIATE is used even though this method never writes:
        parallel Core worker grants cannot advance the witness while we
        correlate the local logical snapshot and the remote state.
        """
        target = self._broker._path
        if not target.is_file() or target.is_symlink():
            return self._inspection("local_unavailable", None, None, None)
        try:
            uri = target.resolve(strict=True).as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=10.0)) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    local = _guard_state(db)
                    digest = _digest_database(db)
                    guard_valid = digest == local.digest
                    if not guard_valid:
                        return self._inspection(
                            "local_guard_invalid", local, None, False,
                        )
                    try:
                        remote = _read_witness(self._broker._external_witness)
                    except Exception:
                        return self._inspection(
                            "remote_unavailable", local, None, True,
                        )
                    if local.sequence < remote.sequence:
                        status = "remote_ahead"
                    elif local.sequence > remote.sequence:
                        status = "remote_behind"
                    elif local.digest != remote.digest:
                        status = "divergent_same_sequence"
                    else:
                        status = "consistent_at_inspection"
                    return self._inspection(status, local, remote, True)
                finally:
                    db.rollback()
        except (OSError, sqlite3.Error, ValueError, TypeError):
            return self._inspection("local_unavailable", None, None, None)

    def preview_offline_candidate_by_host(
        self, *, candidate_path: Path,
    ) -> BrokerCandidatePreview:
        """Read an immutable, OWNER-ONLY copy without changing any state.

        This does not open or copy live broker files. Only a separate
        single-file, stopped SQLite snapshot with no WAL/journal is eligible.
        A double remote read detects concurrent witness changes and denies
        an inconclusive preview. A later update still invalidates this result.
        """
        if not isinstance(candidate_path, Path) or candidate_path.is_symlink():
            return self._candidate("candidate_unavailable", None, None)
        try:
            candidate = candidate_path.resolve(strict=True)
            data = candidate.stat()
            live = self._broker._path.resolve(strict=True).stat()
            if (
                not stat.S_ISREG(data.st_mode)
                or data.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
                or not 1 <= data.st_size <= _MAX_CANDIDATE_BYTES
                or (data.st_dev, data.st_ino) == (live.st_dev, live.st_ino)
                or any(candidate.with_name(candidate.name + suffix).exists()
                       for suffix in ("-wal", "-shm", "-journal"))
            ):
                return self._candidate("candidate_unavailable", None, None)
            try:
                first = _read_witness(self._broker._external_witness)
            except Exception:
                return self._candidate("remote_unavailable", None, None)
            uri = candidate.as_uri() + "?mode=ro&immutable=1"
            with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as db:
                db.execute("BEGIN")
                try:
                    local = _guard_state(db)
                    valid = _digest_database(db) == local.digest
                finally:
                    db.rollback()
            after = candidate.stat()
            if (
                (data.st_dev, data.st_ino, data.st_size, data.st_mtime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            ):
                return self._candidate("candidate_invalid", None, None)
            if not valid:
                return self._candidate("candidate_invalid", local, None)
            try:
                second = _read_witness(self._broker._external_witness)
            except Exception:
                return self._candidate("remote_unavailable", local, None)
            if first != second:
                return self._candidate(
                    "remote_changed_during_preview", local, second,
                )
            if local != second:
                return self._candidate(
                    "candidate_stale_or_divergent", local, second,
                )
            return self._candidate(
                "candidate_matches_at_inspection", local, second,
            )
        except (OSError, sqlite3.Error, ValueError, TypeError):
            return self._candidate("candidate_unavailable", None, None)


__all__ = [
    "CoreWitnessRecoveryPreview", "BrokerRecoveryInspection",
    "BrokerCandidatePreview",
]

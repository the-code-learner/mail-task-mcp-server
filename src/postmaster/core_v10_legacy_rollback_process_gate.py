"""Persistent original-v9 rollback process-fence; no autonomous mail.

Opt-in offline Core component ONLY. A real production rollback installer must
ensure its entrypoint is the exclusive way to start old v9 binaries. v10 code
cannot prevent an operator from independently running an unmodified old v9
entrypoint. One read-only recovery probe may be launched only after source-
pinned SMTP rollback quarantine and durable HOST-keyed WAL admission. A crash
leaves probe_running and cannot auto-respawn; mail mode always denied.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time
from typing import Iterator

from .core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
from .core_v10_smtp_rollback_mail_fence import (
    V10LegacyMailRollbackQuarantineReceipt,
    audit_v10_legacy_mail_rollback_quarantine,
    V10LegacyMailRollbackDenied,
)

_VERSION="postmaster.v10.original-v9-rollback-process-fence.v1"
_DB="v10-legacy-mail-rollback-process-fence.sqlite3"
_MAX=4*1024*1024


class V10LegacyRollbackProcessDenied(PermissionError):
    """Stop: neither autonomous v9 SMTP nor unsafe rollback process."""


@dataclass(frozen=True,repr=False)
class OriginalLegacyReadOnlyProbeTicketV10:
    private_nonce:str
    revision:int
    process_fence_row_hmac:str


@dataclass(frozen=True)
class OriginalLegacyRollbackProcessReceiptV10:
    phase:str
    revision:int
    source_pinned:bool
    original_journal_event_chain_sha256:str
    legacy_pending_original_jobs:int
    original_uncertain_or_accepted:int
    v9_autonomous_scheduler_restart_authorized:bool=False
    real_mail_socket_egress_authorized:bool=False
    v10_automatic_smtp_retry_authorized:bool=False
    full_original_v9_backup_verified_by_this_audit:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _deny(message:str):
    raise V10LegacyRollbackProcessDenied(message)


def _sha(value:object)->bool:
    return type(value) is str and len(value)==64 and set(value)<=set("0123456789abcdef")


def _root(path:Path):
    try:
        if (
            not isinstance(path,Path) or not path.is_absolute()
            or path.is_symlink() or not path.is_dir()
        ):
            _deny("original rollback launch fence requires existing private directory")
        st=path.stat()
        if (
            os.geteuid()==0 or st.st_uid!=os.geteuid()
            or not stat.S_ISDIR(st.st_mode)
            or stat.S_IMODE(st.st_mode)!=0o700
        ):
            _deny("unsafe original rollback parent owner or filesystem permissions")
        if Path("/data").exists() and os.getenv("POSTMASTER_V10_DEV_ONLY")=="1":
            _deny("developer rollback probe refuses any live v9 data mount")
    except OSError as exc:
        raise V10LegacyRollbackProcessDenied(
            "original rollback private process fence path unavailable"
        ) from exc


class OriginalLegacyRollbackProcessFenceV10:
    """A durable no-mail host process admission, with no v9 writer launcher."""

    def __init__(
        self,*,private_root:Path,
        original_scheduler:Path,
        expected_original_scheduler_sha256:str,
        original_v3_manifest_sha256:str,
        original_smtp_replay_sha256:str,
        journal:DurableSMTPHandoffJournalV10,
        host_hmac_key:bytes,
        explicit_development_opt_in:bool=False,
        initialize_only_from_verified_original:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not isinstance(journal,DurableSMTPHandoffJournalV10)
            or type(host_hmac_key) is not bytes
            or not 32<=len(host_hmac_key)<=64
            or not all(_sha(x) for x in (
                expected_original_scheduler_sha256,
                original_v3_manifest_sha256,original_smtp_replay_sha256,
            ))
            or type(initialize_only_from_verified_original) is not bool
        ):
            _deny("trusted original rollback process/SMTP evidence unavailable")
        _root(private_root)
        self.root=private_root
        self.path=private_root/_DB
        self.scheduler=original_scheduler
        self.scheduler_sha=expected_original_scheduler_sha256
        self.manifest=original_v3_manifest_sha256
        self.replay=original_smtp_replay_sha256
        self.journal=journal
        self._key=host_hmac_key
        self._inode=None
        self._allow_empty_bootstrap=False
        if initialize_only_from_verified_original:
            self._bootstrap()
        self._validate_file()
        self.audit()

    def _seal(self,*parts:object)->str:
        wire=(_VERSION+"\x00"+"\x00".join(str(p) for p in parts)).encode("utf-8")
        return hmac.new(self._key,wire,hashlib.sha256).hexdigest()

    def _original(self)->V10LegacyMailRollbackQuarantineReceipt:
        try:
            report=audit_v10_legacy_mail_rollback_quarantine(
                original_scheduler=self.scheduler,
                expected_original_scheduler_sha256=self.scheduler_sha,
                independently_pinned_original_v3_manifest_sha256=self.manifest,
                independently_verified_original_replay_sha256=self.replay,
                journal=self.journal,
            )
        except (V10LegacyMailRollbackDenied,OSError,sqlite3.Error) as exc:
            raise V10LegacyRollbackProcessDenied(
                "original v9 source/SMTP rollback quarantine cannot be audited"
            ) from exc
        if (
            report.original_scheduler_snapshot_sha256_verified is not True
            or report.v9_autonomous_scheduler_restart_authorized is not False
            or report.v10_automatic_smtp_retry_authorized is not False
            or not _sha(report.original_journal_event_chain_sha256)
        ):
            _deny("original rollback audit attempted unsafe mail restart")
        return report

    def _validate_file(self):
        try:
            if (
                self.path.is_symlink() or not self.path.is_file()
                or not 0<=self.path.stat().st_size<=_MAX
                or (self.path.stat().st_size==0 and not self._allow_empty_bootstrap)
            ):
                _deny("original rollback fence persisted state missing")
            st=self.path.stat()
            if (
                st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600
                or not stat.S_ISREG(st.st_mode)
            ):
                _deny("original rollback fence file owner/mode changed")
            if self._inode is not None and (st.st_dev,st.st_ino)!=self._inode:
                _deny("original rollback SQLite inode swapped")
            self._inode=(st.st_dev,st.st_ino)
        except OSError as exc:
            raise V10LegacyRollbackProcessDenied(
                "original rollback persisted fence unavailable"
            ) from exc

    @contextmanager
    def _connection(self)->Iterator[sqlite3.Connection]:
        self._validate_file()
        db=None
        try:
            db=sqlite3.connect(
                str(self.path),timeout=10.0,isolation_level=None,
                factory=OwnedSQLiteConnection,
            )
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        except sqlite3.Error as exc:
            raise V10LegacyRollbackProcessDenied(
                "original rollback SQLite WAL transaction unavailable"
            ) from exc
        finally:
            if db is not None:
                db.close()
            self._validate_file()

    def _bootstrap(self):
        report=self._original()
        flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW
        fd=None
        try:
            fd=os.open(str(self.path),flags,0o600)
        except FileExistsError:
            # NEVER reset an already-run process fence or clear a crash.
            pass
        except OSError as exc:
            raise V10LegacyRollbackProcessDenied(
                "original rollback host cannot create private process state"
            ) from exc
        finally:
            if fd is not None:
                os.close(fd)
        # A newly O_EXCL-created 0-byte file may be initialized exactly
        # once. Existing empty/tampered files must NEVER be silently reset.
        self._allow_empty_bootstrap=fd is not None
        try:
            self._bootstrap_transaction(report)
        finally:
            self._allow_empty_bootstrap=False

    def _bootstrap_transaction(self,report):
        self._validate_file()
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS original_mail_rollback_process(
                        id INTEGER PRIMARY KEY CHECK(id=1),
                        scheduler_sha TEXT NOT NULL,
                        manifest_sha TEXT NOT NULL,
                        replay_sha TEXT NOT NULL,
                        smtp_event_chain_sha TEXT NOT NULL,
                        phase TEXT NOT NULL
                            CHECK(phase IN ('sealed','probe_running','probe_stopped')),
                        revision INTEGER NOT NULL CHECK(revision>=0),
                        nonce_sha TEXT NOT NULL,
                        changed_utc INTEGER NOT NULL,
                        row_hmac TEXT NOT NULL
                    )
                """)
                row=db.execute(
                    "SELECT 1 FROM original_mail_rollback_process WHERE id=1"
                ).fetchone()
                if row is None:
                    values={
                        "scheduler_sha":self.scheduler_sha,
                        "manifest_sha":self.manifest,
                        "replay_sha":self.replay,
                        "smtp_event_chain_sha":report.original_journal_event_chain_sha256,
                        "phase":"sealed",
                        "revision":0,
                        "nonce_sha":"0"*64,
                        "changed_utc":int(time.time()),
                    }
                    values["row_hmac"]=self._row_mac(values)
                    db.execute(
                        "INSERT INTO original_mail_rollback_process"
                        "(id,scheduler_sha,manifest_sha,replay_sha,smtp_event_chain_sha,"
                        "phase,revision,nonce_sha,changed_utc,row_hmac)"
                        "VALUES(1,?,?,?,?,?,?,?,?,?)",
                        tuple(values[k] for k in (
                            "scheduler_sha","manifest_sha","replay_sha",
                            "smtp_event_chain_sha","phase","revision",
                            "nonce_sha","changed_utc","row_hmac",
                        )),
                    )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

    def _row_mac(self,row)->str:
        return self._seal(
            "process-state",row["scheduler_sha"],row["manifest_sha"],
            row["replay_sha"],row["smtp_event_chain_sha"],row["phase"],
            row["revision"],row["nonce_sha"],row["changed_utc"],
        )

    def _read(self,db,report):
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            _deny("original rollback process WAL integrity failed")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            _deny("original rollback process WAL relationships failed")
        row=db.execute(
            "SELECT * FROM original_mail_rollback_process WHERE id=1"
        ).fetchone()
        if (
            row is None or row["scheduler_sha"]!=self.scheduler_sha
            or row["manifest_sha"]!=self.manifest
            or row["replay_sha"]!=self.replay
            or row["smtp_event_chain_sha"]!=report.original_journal_event_chain_sha256
            or row["phase"] not in ("sealed","probe_running","probe_stopped")
            or type(row["revision"]) is not int
            or row["revision"]<0 or row["revision"]>1000000
            or not _sha(row["nonce_sha"]) or not _sha(row["row_hmac"])
            or not hmac.compare_digest(row["row_hmac"],self._row_mac(row))
        ):
            _deny("original signed rollback process state or SMTP evidence changed")
        return row

    def audit(self)->OriginalLegacyRollbackProcessReceiptV10:
        report=self._original()
        with self._connection() as db:
            row=self._read(db,report)
        return OriginalLegacyRollbackProcessReceiptV10(
            phase=row["phase"],revision=row["revision"],source_pinned=True,
            original_journal_event_chain_sha256=row["smtp_event_chain_sha"],
            legacy_pending_original_jobs=report.pending_original_scheduled_mail_jobs,
            original_uncertain_or_accepted=(
                report.joined_original_in_doubt+
                report.joined_original_accepted+
                report.joined_original_operator_review+
                report.orphan_v10_journal_operations
            ),
        )

    def reject_autonomous_v9_mail_worker(self,*,requested_mode:str="scheduled_email_send"):
        """Must run before any v9 process spawn; ALWAYS refuse SMTP."""
        self.audit()
        _deny("original v9 autonomous scheduler execution permanently barred")

    def arm_read_only_probe(
        self,*,host_explicitly_requested:bool=False,
        kernel_socket_denial_profile_verified_by_host:bool=False,
    )->OriginalLegacyReadOnlyProbeTicketV10:
        """One short-lived recovery-inspection PROCESS (never SMTP)."""
        if (
            host_explicitly_requested is not True
            or kernel_socket_denial_profile_verified_by_host is not True
        ):
            _deny("original recovery requires authenticated host and kernel socket fence")
        report=self._original()
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row=self._read(db,report)
                if row["phase"] not in ("sealed","probe_stopped"):
                    _deny("crashed rollback recovery process must not auto-restart")
                nonce=secrets.token_hex(32)
                values=dict(row)
                values["phase"]="probe_running"
                values["revision"]=row["revision"]+1
                values["nonce_sha"]=self._seal("probe-nonce",nonce)
                values["changed_utc"]=int(time.time())
                values["row_hmac"]=self._row_mac(values)
                updated=db.execute(
                    "UPDATE original_mail_rollback_process "
                    "SET phase=?,revision=?,nonce_sha=?,changed_utc=?,row_hmac=?"
                    " WHERE id=1 AND revision=? AND phase=?",
                    (values["phase"],values["revision"],values["nonce_sha"],
                     values["changed_utc"],values["row_hmac"],
                     row["revision"],row["phase"]),
                ).rowcount
                if updated!=1:
                    _deny("concurrent recovery process already claimed the rollback")
                db.execute("COMMIT")
                return OriginalLegacyReadOnlyProbeTicketV10(
                    nonce,values["revision"],values["row_hmac"],
                )
            except Exception:
                db.execute("ROLLBACK")
                raise

    def complete_read_only_probe(
        self,*,ticket:OriginalLegacyReadOnlyProbeTicketV10,
        kernel_child_exited_and_reaped_by_host:bool=False,
        child_reported_no_mail_egress:bool=False,
    )->OriginalLegacyRollbackProcessReceiptV10:
        if (
            not isinstance(ticket,OriginalLegacyReadOnlyProbeTicketV10)
            or kernel_child_exited_and_reaped_by_host is not True
            or child_reported_no_mail_egress is not True
        ):
            _deny("original safe Core process termination is not independently proven")
        report=self._original()
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row=self._read(db,report)
                if (
                    row["phase"]!="probe_running"
                    or row["revision"]!=ticket.revision
                    or not hmac.compare_digest(
                        row["nonce_sha"],self._seal("probe-nonce",ticket.private_nonce),
                    )
                    or not hmac.compare_digest(
                        row["row_hmac"],ticket.process_fence_row_hmac,
                    )
                ):
                    _deny("stale or foreign kernel probe cannot close original rollback")
                values=dict(row)
                values["phase"]="probe_stopped"
                values["changed_utc"]=int(time.time())
                values["row_hmac"]=self._row_mac(values)
                changed=db.execute(
                    "UPDATE original_mail_rollback_process "
                    "SET phase='probe_stopped',changed_utc=?,row_hmac=?"
                    " WHERE id=1 AND revision=? AND phase='probe_running'",
                    (values["changed_utc"],values["row_hmac"],row["revision"]),
                ).rowcount
                if changed!=1:
                    _deny("original rollback process was already reaped or replaced")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return self.audit()


__all__=[
    "V10LegacyRollbackProcessDenied","OriginalLegacyReadOnlyProbeTicketV10",
    "OriginalLegacyRollbackProcessReceiptV10",
    "OriginalLegacyRollbackProcessFenceV10",
]

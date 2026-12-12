"""v10 durable, crash-conservative SMTP handoff journal (NO transport implementation).

A PREPRODUCTION building block for a future operator-authorized Core mail
worker. Never initiates SMTP/IMAP/network or starts a scheduler. A committed
"in_doubt" row is written BEFORE any external SMTP DATA may be attempted.
No worker, restart, rollback or new generation can claim the same historical
original v9 scheduled job again, even if the process dies after commit.

All inputs must have been separately verified against the source-pinned v9
scheduler × ReliabilityStore cross-ledger preflight. This module DOES NOT
authenticate the owner, select a provider, restore v9 data, perform SMTP,
or authorize deployment. Nonroot, 0700 private directory, 0600 SQLite,
FULL synchronous WAL, BEGIN IMMEDIATE cross-process compare-and-swap.
"""
from __future__ import annotations

from contextlib import closing,contextmanager
from dataclasses import dataclass
from datetime import datetime,timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import stat
from typing import Iterator

_DB_NAME="v10-smtp-handoff-journal.sqlite3"
_VERSION="postmaster.v10.smtp-handoff-crash-conservative.v1"
_SHA_LEN=64
_STATES=frozenset({"held","in_doubt","accepted","operator_review"})
_EVENTS=("prepared","handoff_armed","server_accepted","operator_review")
_MAX_ROWS=150000


class V10SMTPHandoffDenied(RuntimeError):
    """Stop, do not replay, and never leak mail/account/credential inputs."""


@dataclass(frozen=True)
class SMTPHandoffReceiptV10:
    # No raw email, job ID, sender, envelope recipient or bearer in receipts.
    state:str
    operation_fingerprint:str
    attempt_count:int
    event_count:int
    source_manifest_sha256:str
    scheduled_replay_evidence_sha256:str
    durable_pretransport_commit_verified:bool
    auto_retry_permitted:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


@dataclass(frozen=True)
class SMTPHandoffTicketV10:
    """Ephemeral bearer ONLY for a single already-armed local process.

    Never place this in logs, backups, messages or a network response.
    On a crash it is lost; a new process MUST NOT recover or reissue it.
    """
    operation_fingerprint:str
    claim_token:str


def _deny(message:str)->None:
    raise V10SMTPHandoffDenied(message)


def _sha(value:str)->bool:
    return type(value) is str and len(value)==_SHA_LEN and all(
        c in "0123456789abcdef" for c in value
    )


def _identity(value:str)->bool:
    return (
        type(value) is str and 1<=len(value)<=180
        and value==value.strip() and all(32<=ord(c)<=126 for c in value)
        and "\x00" not in value
    )


def _private_directory(root:Path)->None:
    if (
        os.name!="posix" or not hasattr(os,"geteuid") or os.geteuid()==0
        or not isinstance(root,Path) or not root.is_absolute()
        or root.is_symlink() or not root.is_dir()
    ):
        _deny("durable SMTP journal requires an existing isolated nonroot directory")
    try:
        if root.resolve(strict=True)!=root:
            _deny("durable SMTP journal root redirects outside trusted directory")
        s=root.lstat()
        if (
            not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o700
        ):
            _deny("original mail journal directory owner or permissions changed")
    except OSError as exc:
        raise V10SMTPHandoffDenied("durable SMTP directory unavailable") from exc


class DurableSMTPHandoffJournalV10:
    """Atomic one-way receipt and pretransport WAL fence.

    The caller MUST bind these methods to real Core signed owner authority,
    signed source snapshot, non-reused generation, and provider policy in
    production. This library alone NEVER authorizes a send. No automatic
    retries or stale-worker takeover are exposed.
    """

    def __init__(self,root:Path,*,explicit_create:bool=False):
        _private_directory(root)
        if type(explicit_create) is not bool:
            _deny("explicit durable journal origin must be a bool")
        self.root=root
        self.path=root/_DB_NAME
        try:
            if explicit_create:
                try:
                    fd=os.open(str(self.path),
                        os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                except FileExistsError:
                    # An existing journal is NEVER silently reset.
                    pass
                else:
                    os.close(fd)
            if self.path.is_symlink() or not self.path.is_file():
                _deny("original durable SMTP journal has not been explicitly prepared")
            p=self.path.lstat()
            if (
                not stat.S_ISREG(p.st_mode)
                or p.st_uid!=os.geteuid()
                or stat.S_IMODE(p.st_mode)!=0o600
                or p.st_size>512*1024*1024
            ):
                _deny("durable SMTP journal inode permissions/source budget invalid")
        except OSError as exc:
            raise V10SMTPHandoffDenied("durable SMTP journal file unavailable") from exc
        if explicit_create:
            self._bootstrap()
        self._validate_meta()

    @contextmanager
    def _connect(self)->Iterator[sqlite3.Connection]:
        _private_directory(self.root)
        st=self.path.lstat()
        if (self.path.is_symlink() or not stat.S_ISREG(st.st_mode)
            or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600):
            _deny("original durable SMTP journal inode changed")
        connection=sqlite3.connect(
            "file:"+self.path.as_posix()+"?mode=rw",uri=True,
            timeout=10.0,isolation_level=None,
            factory=OwnedSQLiteConnection,
        )
        try:
            connection.row_factory=sqlite3.Row
            connection.execute("PRAGMA busy_timeout=10000")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            yield connection
        finally:
            connection.close()

    def _bootstrap(self)->None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS journal_meta(
                        id INTEGER PRIMARY KEY CHECK(id=1),
                        version TEXT NOT NULL,
                        salt TEXT NOT NULL
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS smtp_handoffs(
                        op_hash TEXT PRIMARY KEY,
                        composer_hash TEXT NOT NULL UNIQUE,
                        source_manifest TEXT NOT NULL,
                        original_replay_sha TEXT NOT NULL,
                        approved_payload_sha TEXT NOT NULL,
                        active_generation TEXT NOT NULL,
                        state TEXT NOT NULL
                          CHECK(state IN ('held','in_doubt','accepted','operator_review')),
                        attempt_count INTEGER NOT NULL
                          CHECK(attempt_count BETWEEN 0 AND 1),
                        token_sha TEXT NOT NULL DEFAULT '',
                        review_sha TEXT NOT NULL DEFAULT '',
                        created_utc TEXT NOT NULL,
                        last_transition_utc TEXT NOT NULL
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS smtp_handoff_events(
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        op_hash TEXT NOT NULL REFERENCES smtp_handoffs(op_hash),
                        kind TEXT NOT NULL
                          CHECK(kind IN ('prepared','handoff_armed',
                                         'server_accepted','operator_review')),
                        previous_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL,
                        occurred_utc TEXT NOT NULL
                    )
                """)
                row=db.execute("SELECT version,salt FROM journal_meta WHERE id=1").fetchone()
                if row is None:
                    db.execute("INSERT INTO journal_meta VALUES(1,?,?)",
                               (_VERSION,secrets.token_hex(32)))
                elif row["version"]!=_VERSION or not _sha(row["salt"]):
                    _deny("existing SMTP journal schema cannot be repurposed")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

    def _validate_meta(self)->None:
        try:
            with self._connect() as db:
                row=db.execute(
                    "SELECT version,salt FROM journal_meta WHERE id=1"
                ).fetchone()
                if (row is None or row["version"]!=_VERSION
                    or not _sha(row["salt"])):
                    _deny("unrecognized or uninitialized durable mail journal")
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied(
                "original durable SMTP journal cannot be opened safely"
            ) from exc

    @staticmethod
    def _now()->str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _hash(salt:str,domain:str,value:str)->str:
        # Salt is persisted in the private SQLite journal; this is a
        # privacy-preserving opaque identifier, NOT a cryptographic ACL.
        return hashlib.sha256(
            (domain+"\x00"+salt+"\x00"+value).encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _append(db:sqlite3.Connection,operation:str,kind:str)->None:
        if kind not in _EVENTS:
            _deny("unrecognized SMTP state machine event")
        last=db.execute(
            "SELECT event_hash FROM smtp_handoff_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev=last["event_hash"] if last else "0"*64
        now=DurableSMTPHandoffJournalV10._now()
        # This self-checking chain detects accidental truncation/reordering;
        # it is NOT signed and is NOT sufficient proof against an attacker
        # who can rewrite a compromised journal. External image+backup pins
        # and a host-owned deployment fence remain required.
        event_hash=hashlib.sha256(
            (_VERSION+"\x00"+prev+"\x00"+operation+"\x00"
             +kind+"\x00"+now).encode("utf-8")
        ).hexdigest()
        db.execute(
            "INSERT INTO smtp_handoff_events"
            "(op_hash,kind,previous_hash,event_hash,occurred_utc)"
            " VALUES(?,?,?,?,?)",(operation,kind,prev,event_hash,now),
        )

    def _receipt(self,db:sqlite3.Connection,op_hash:str)->SMTPHandoffReceiptV10:
        row=db.execute(
            "SELECT * FROM smtp_handoffs WHERE op_hash=?",(op_hash,),
        ).fetchone()
        if row is None:
            _deny("unknown original SMTP operation; never auto-create a claim")
        n=db.execute(
            "SELECT COUNT(*) AS n FROM smtp_handoff_events WHERE op_hash=?",
            (op_hash,),
        ).fetchone()["n"]
        expected={"held":(0,1),"in_doubt":(1,2),
                  "accepted":(1,3),"operator_review":(1,3)}
        if (
            row["state"] not in _STATES
            or (row["attempt_count"],n)!=expected[row["state"]]
            or not all(_sha(row[k]) for k in (
                "op_hash","composer_hash","source_manifest",
                "original_replay_sha","approved_payload_sha","active_generation"
            ))
            or (row["state"]=="held" and row["token_sha"]!="")
            or (row["state"]!="held" and not _sha(row["token_sha"]))
        ):
            _deny("original durable SMTP transitions inconsistent; quarantine")
        return SMTPHandoffReceiptV10(
            state=row["state"],operation_fingerprint=op_hash,
            attempt_count=row["attempt_count"],event_count=n,
            source_manifest_sha256=row["source_manifest"],
            scheduled_replay_evidence_sha256=row["original_replay_sha"],
            durable_pretransport_commit_verified=row["state"]!="held",
        )

    def prepare(
        self,*,original_job_id:str,composer_idempotency_key:str,
        source_manifest_sha256:str,scheduled_replay_evidence_sha256:str,
        approved_payload_sha256:str,generation_sha256:str,
    )->SMTPHandoffReceiptV10:
        # A caller cannot turn unverified snapshots into original source
        # evidence: the independent #341 preflight supplies signed/pinned
        # 64-character hashes, and the future Core must check owner grants.
        if (
            not _identity(original_job_id)
            or not _identity(composer_idempotency_key)
            or not all(_sha(x) for x in (
                source_manifest_sha256,scheduled_replay_evidence_sha256,
                approved_payload_sha256,generation_sha256,
            ))
        ):
            _deny("original SMTP operation provenance invalid")
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt=db.execute(
                        "SELECT salt FROM journal_meta WHERE id=1"
                    ).fetchone()["salt"]
                    op=self._hash(salt,"original-v9-scheduled-job",original_job_id)
                    composer=self._hash(salt,"composer-idempotency",composer_idempotency_key)
                    old=db.execute(
                        "SELECT * FROM smtp_handoffs WHERE op_hash=?",
                        (op,),
                    ).fetchone()
                    evidence=(
                        composer,source_manifest_sha256,
                        scheduled_replay_evidence_sha256,
                        approved_payload_sha256,generation_sha256,
                    )
                    if old is not None:
                        if tuple(old[k] for k in (
                            "composer_hash","source_manifest","original_replay_sha",
                            "approved_payload_sha","active_generation",
                        ))!=evidence:
                            _deny("original SMTP identity reused for changed payload or source")
                    else:
                        now=self._now()
                        db.execute(
                            "INSERT INTO smtp_handoffs("
                            "op_hash,composer_hash,source_manifest,original_replay_sha,"
                            "approved_payload_sha,active_generation,state,attempt_count,"
                            "created_utc,last_transition_utc)"
                            " VALUES(?,?,?,?,?,?,'held',0,?,?)",
                            (op,*evidence,now,now),
                        )
                        self._append(db,op,"prepared")
                    result=self._receipt(db,op)
                    db.execute("COMMIT")
                    return result
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied("durable SMTP prepare transaction denied") from exc

    def assert_prepared_original(
        self,*,original_job_id:str,composer_idempotency_key:str,
        source_manifest_sha256:str,scheduled_replay_evidence_sha256:str,
        approved_payload_sha256:str,generation_sha256:str,
    )->SMTPHandoffReceiptV10:
        """Read-only exact grant/source binding, NEVER create an unprepared job.

        The original v9 scheduler's claim is already persisted in a
        DIFFERENT SQLite database when this is called. No fabricated job,
        newly opened provider or new journal entry is permitted.
        """
        if (
            not _identity(original_job_id)
            or not _identity(composer_idempotency_key)
            or not all(_sha(x) for x in (
                source_manifest_sha256,scheduled_replay_evidence_sha256,
                approved_payload_sha256,generation_sha256,
            ))
        ):
            _deny("durable original send authorization provenance invalid")
        try:
            with self._connect() as db:
                salt=db.execute(
                    "SELECT salt FROM journal_meta WHERE id=1"
                ).fetchone()["salt"]
                op=self._hash(salt,"original-v9-scheduled-job",original_job_id)
                composer=self._hash(
                    salt,"composer-idempotency",composer_idempotency_key
                )
                row=db.execute(
                    "SELECT * FROM smtp_handoffs WHERE op_hash=?",(op,)
                ).fetchone()
                if (
                    row is None
                    or row["state"]!="held"
                    or not all(hmac.compare_digest(row[name],value)
                        for name,value in (
                            ("composer_hash",composer),
                            ("source_manifest",source_manifest_sha256),
                            ("original_replay_sha",scheduled_replay_evidence_sha256),
                            ("approved_payload_sha",approved_payload_sha256),
                            ("active_generation",generation_sha256),
                        ))
                ):
                    _deny("original send grant missing, already committed or source drifted")
                return self._receipt(db,op)
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied(
                "durable original pretransport binding cannot be verified"
            ) from exc

    def arm_before_any_transport(
        self,*,original_job_id:str,generation_sha256:str,
        explicit_owner_send_authorized:bool=False,
    )->SMTPHandoffTicketV10:
        # This API only grants a one-shot *journal transition*, NOT
        # permission to contact SMTP. The deployed Core/host must bind
        # genuine owner authorization + provider security separately.
        if (
            not _identity(original_job_id)
            or not _sha(generation_sha256)
            or explicit_owner_send_authorized is not True
        ):
            _deny("original SMTP grant or source generation unavailable")
        nonce=secrets.token_hex(32)
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    # An authenticated owner consent ledger installed on this
                    # actual SQLite source makes boolean assertions INVALID:
                    # only its SAME-TRANSACTION MAC-verified arm path can send.
                    if db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table'"
                        " AND name='v10_mail_owner_mode'"
                    ).fetchone():
                        _deny("durable SMTP requires signed original owner consent")
                    salt=db.execute(
                        "SELECT salt FROM journal_meta WHERE id=1"
                    ).fetchone()["salt"]
                    op=self._hash(salt,"original-v9-scheduled-job",original_job_id)
                    row=db.execute(
                        "SELECT state,active_generation FROM smtp_handoffs WHERE op_hash=?",
                        (op,),
                    ).fetchone()
                    if (
                        row is None or row["state"]!="held"
                        or not hmac.compare_digest(
                            row["active_generation"],generation_sha256,
                        )
                    ):
                        _deny("SMTP already handed off, stale generation or unknown operation")
                    token_sha=self._hash(salt,"ephemeral-claim",nonce)
                    result=db.execute(
                        "UPDATE smtp_handoffs SET state='in_doubt',"
                        "attempt_count=1,token_sha=?,last_transition_utc=?"
                        " WHERE op_hash=? AND state='held' AND attempt_count=0",
                        (token_sha,self._now(),op),
                    )
                    if result.rowcount!=1:
                        _deny("another original SMTP process already claimed the handoff")
                    self._append(db,op,"handoff_armed")
                    self._receipt(db,op)
                    db.execute("COMMIT")
                    # ONLY once FULL synchronous WAL commit has returned may
                    # the *separate* future provider policy consider SMTP.
                    return SMTPHandoffTicketV10(op,nonce)
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied("durable SMTP pretransport claim failed closed") from exc

    def confirm_server_accepted(
        self,*,ticket:SMTPHandoffTicketV10,generation_sha256:str,
    )->SMTPHandoffReceiptV10:
        # A remote 250 after DATA may be reflected by the SAME still-live
        # caller holding the unlogged nonce. Any crash instead remains
        # in_doubt and must be reconciled manually. No replay operation.
        if (
            not isinstance(ticket,SMTPHandoffTicketV10)
            or not _sha(ticket.operation_fingerprint)
            or not _sha(ticket.claim_token)
            or not _sha(generation_sha256)
        ):
            _deny("original SMTP completion cannot be authenticated")
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt=db.execute(
                        "SELECT salt FROM journal_meta WHERE id=1"
                    ).fetchone()["salt"]
                    row=db.execute(
                        "SELECT state,token_sha,active_generation FROM smtp_handoffs "
                        "WHERE op_hash=?",(ticket.operation_fingerprint,),
                    ).fetchone()
                    if (
                        row is None or row["state"]!="in_doubt"
                        or not hmac.compare_digest(
                            row["token_sha"],
                            self._hash(salt,"ephemeral-claim",ticket.claim_token),
                        )
                        or not hmac.compare_digest(
                            row["active_generation"],generation_sha256,
                        )
                    ):
                        _deny("stale claim cannot confirm SMTP acceptance")
                    db.execute(
                        "UPDATE smtp_handoffs SET state='accepted',last_transition_utc=?"
                        " WHERE op_hash=? AND state='in_doubt'",
                        (self._now(),ticket.operation_fingerprint),
                    )
                    self._append(db,ticket.operation_fingerprint,"server_accepted")
                    result=self._receipt(db,ticket.operation_fingerprint)
                    db.execute("COMMIT")
                    return result
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied("original SMTP completion update denied") from exc

    def hold_for_operator_review(
        self,*,original_job_id:str,manual_evidence_sha256:str,
        explicit_operator_review:bool=False,
    )->SMTPHandoffReceiptV10:
        # This is an IRREVERSIBLE no-requeue quarantine. The caller must
        # separately authenticate the original operator, and a real SMTP
        # server reconciliation cannot be inferred merely from a digest.
        if (
            not _identity(original_job_id)
            or not _sha(manual_evidence_sha256)
            or explicit_operator_review is not True
        ):
            _deny("operator reconciliation provenance missing")
        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt=db.execute(
                        "SELECT salt FROM journal_meta WHERE id=1"
                    ).fetchone()["salt"]
                    op=self._hash(salt,"original-v9-scheduled-job",original_job_id)
                    row=db.execute(
                        "SELECT state FROM smtp_handoffs WHERE op_hash=?",(op,),
                    ).fetchone()
                    if row is None or row["state"]!="in_doubt":
                        _deny("only ambiguous previously armed SMTP may be quarantined")
                    db.execute(
                        "UPDATE smtp_handoffs SET state='operator_review',"
                        "review_sha=?,last_transition_utc=?"
                        " WHERE op_hash=? AND state='in_doubt'",
                        (manual_evidence_sha256,self._now(),op),
                    )
                    self._append(db,op,"operator_review")
                    result=self._receipt(db,op)
                    db.execute("COMMIT")
                    return result
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied("durable SMTP operator hold denied") from exc

    def lookup_original(
        self,*,original_job_id:str,
    )->SMTPHandoffReceiptV10|None:
        """Read an existing original job without creating a new mail claim.

        Absent operation is only a fact for a separately sourced rollback
        audit: it does NOT make the original job safe to auto-send.
        """
        if not _identity(original_job_id):
            _deny("original historical SMTP identity invalid")
        try:
            with self._connect() as db:
                salt=db.execute(
                    "SELECT salt FROM journal_meta WHERE id=1"
                ).fetchone()["salt"]
                op=self._hash(salt,"original-v9-scheduled-job",original_job_id)
                row=db.execute(
                    "SELECT 1 FROM smtp_handoffs WHERE op_hash=?",(op,)
                ).fetchone()
                return self._receipt(db,op) if row is not None else None
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied(
                "original SMTP journal lookup unavailable"
            ) from exc

    def read_original(self,*,original_job_id:str)->SMTPHandoffReceiptV10:
        if not _identity(original_job_id):
            _deny("original SMTP identity unavailable")
        with self._connect() as db:
            salt=db.execute("SELECT salt FROM journal_meta WHERE id=1").fetchone()["salt"]
            return self._receipt(
                db,self._hash(salt,"original-v9-scheduled-job",original_job_id),
            )

    def audit_all(self,*,expected_source_manifest_sha256:str,
                  max_rows:int=_MAX_ROWS)->dict[str,object]:
        """Source-bound, no-send restart/rollback witness; NEVER grants replay."""
        if not _sha(expected_source_manifest_sha256) or (
            type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS
        ):
            _deny("independently pinned source or journal budget missing")
        try:
            with self._connect() as db:
                if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                    _deny("durable SMTP journal integrity corrupted")
                if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    _deny("durable SMTP journal foreign keys corrupted")
                n=db.execute("SELECT COUNT(*) FROM smtp_handoffs").fetchone()[0]
                events=db.execute("SELECT COUNT(*) FROM smtp_handoff_events").fetchone()[0]
                if n>max_rows or events>max_rows*3:
                    _deny("unbounded SMTP handoff ledger")
                source={}
                for row in db.execute(
                    "SELECT op_hash,source_manifest FROM smtp_handoffs"
                    " ORDER BY op_hash"
                ):
                    if not hmac.compare_digest(
                        row["source_manifest"],expected_source_manifest_sha256,
                    ):
                        _deny("SMTP journal references unapproved original source")
                    receipt=self._receipt(db,row["op_hash"])
                    source[receipt.state]=source.get(receipt.state,0)+1
                prev="0"*64
                chain_count=0
                for event in db.execute(
                    "SELECT op_hash,kind,previous_hash,event_hash,occurred_utc "
                    "FROM smtp_handoff_events ORDER BY seq"
                ):
                    if event["kind"] not in _EVENTS or event["previous_hash"]!=prev:
                        _deny("SMTP journal append-only chain missing transition")
                    digest=hashlib.sha256(
                        (_VERSION+"\x00"+prev+"\x00"+event["op_hash"]+"\x00"
                         +event["kind"]+"\x00"+event["occurred_utc"]).encode("utf-8")
                    ).hexdigest()
                    if not hmac.compare_digest(digest,event["event_hash"]):
                        _deny("SMTP journal original transition chain diverged")
                    prev=digest
                    chain_count+=1
                if chain_count!=events:
                    _deny("SMTP journal transition history incomplete")
                if any(state not in _STATES for state in source):
                    _deny("new SMTP state not recognized; no cutover")
                return {
                    "journal_version":_VERSION,
                    "original_source_pinned":True,
                    "operation_count":n,
                    "event_count":events,
                    "held":source.get("held",0),
                    "in_doubt":source.get("in_doubt",0),
                    "accepted":source.get("accepted",0),
                    "operator_review":source.get("operator_review",0),
                    "journal_event_chain_sha256":prev,
                    "auto_retry_allowed":False,
                    "real_smtp_imap_transport_implemented":False,
                    "production_ready":False,
                    "live_cutover_authorized":False,
                }
        except sqlite3.Error as exc:
            raise V10SMTPHandoffDenied("original SMTP durable restart audit denied") from exc


__all__=[
    "V10SMTPHandoffDenied","SMTPHandoffReceiptV10","SMTPHandoffTicketV10",
    "DurableSMTPHandoffJournalV10",
]

"""Original v9 scheduled email -> v10 SEALED NO-SEND ledger (offline only).

A real, source-backed v9->v10 DATA transformation, not an installer:
- original v3 DATA+CODE backup SHA is independently pinned and reverified;
- every source scheduled-email job is accounted for, with ORIGINAL v9
  runtime SMTP identity ("scheduled-"+job_id) AND original composer key;
- original Scheduler × ReliabilityStore × suppressions are reconciled
  before any derived state is written, using first-party original gates;
- only opaque HMAC identities and status/disposition are stored, never
  recipient, sender, payload, account, subject, body, credentials or email;
- EVERY imported state is either HELD or HISTORICAL. There is intentionally
  NO sending/claiming API and no worker: converting a job into a runnable
  v10 task requires separate future signed owner review and generation
  fencing, after the complete v10 production stack is verified.

This preserves the original exact source payload unchanged under data/
and creates a physically disjoint SQLite FULL-WAL source-bound read-only
admission ledger under candidate-v10/v10-mail-adapter/. One-use mkdir,
O_EXCL/O_NOFOLLOW, fd+directory fsync and no crash auto-recovery.
Never touch a user's actual v9 instance, SMTP, Portainer or host volume.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime,timezone
import hashlib
import hmac
import json
import os
from pathlib import Path,PurePosixPath
import re
import socket
import sqlite3
import stat
from typing import Any

from v10_state_transition import _validate_backup,verify_upgrade_stage
from v10_scheduled_mail_cutover_audit import audit_legacy_scheduled_mail_handoff
from v10_original_smtp_replay_fence import (
    _readonly_original,audit_original_smtp_replay_fence_v10,
)

_VERSION="postmaster.v10.offline-original-v9-scheduled-mail-no-send.v1"
_DIR="v10-mail-adapter"
_DB="original-v9-mail-holds.sqlite3"
_MAX_ROWS=150000
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_REL=re.compile(r"[A-Za-z0-9_.-]+\Z")
_HOLD={
    "scheduled": "future_or_due_owner_review_hold",
    "paused": "paused_owner_review_hold",
    "waiting_approval": "approval_missing_hold",
    "completed": "historical_closed",
    "failed": "historical_closed",
    "cancelled": "historical_closed",
}
_UNSAFE=frozenset({"sending"})


class V10OriginalScheduledMailAdapterDenied(RuntimeError):
    """Stop: no SMTP claim, and never leak historical email or secrets."""


def _deny()->None:
    raise V10OriginalScheduledMailAdapterDenied(
        "original scheduled-mail versioned offline adapter denied"
    )


def _host(key:bytes)->None:
    if (
        os.name!="posix" or os.geteuid()==0
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not hasattr(os,"O_NOFOLLOW")
        or type(key) is not bytes or len(key)!=32
        or Path("/data").exists()
        or Path("/var/run/docker.sock").exists()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or any(os.getenv(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()


def _mac(key:bytes,*fields:object)->str:
    blob=json.dumps(
        [_VERSION,*fields],separators=(",",":"),ensure_ascii=True,
    ).encode("ascii")
    return hmac.new(key,blob,hashlib.sha256).hexdigest()


def _sha(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()


def _rel_file(name:str)->str:
    if type(name) is not str or len(name)>240 or name.startswith("/"):
        _deny()
    parts=PurePosixPath(name).parts
    if not parts or any(
        p in ("",".","..") or not _REL.fullmatch(p) for p in parts
    ):
        _deny()
    return "/".join(parts)


def _owned_dir(path:Path,*,required:bool=True)->None:
    if not required and not path.exists():
        return
    if path.is_symlink() or not path.is_dir():
        _deny()
    s=path.lstat()
    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode)!=0o700
    ):
        _deny()


def _sync(path:Path)->None:
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _input(
    backup:Path,stage:Path,digest:str,
    scheduler_rel:str,reliability_rel:str,
)->tuple[Path,Path,str,str]:
    if (
        not isinstance(backup,Path) or not isinstance(stage,Path)
        or not backup.is_absolute() or not stage.is_absolute()
        or (
            # Preserve the original standalone disposable adapter test
            # path AND a verified nested transaction's exact candidate.
            (stage.parent.parent!=Path("/tmp")
             or not stage.parent.name.startswith("postmaster-v10-mail-adapter-ci-"))
            and not (
                stage.parent.parent.parent==Path("/tmp")
                and stage.parent.parent.name.startswith("postmaster-v10-offline-ci-")
                and stage.name=="candidate-v10"
                and re.fullmatch(r"[a-z][a-z0-9-]{0,39}",stage.parent.name)
            )
        )
        or type(digest) is not str or not _SHA.fullmatch(digest)
        or backup==stage or backup in stage.parents or stage in backup.parents
        or backup.is_symlink() or stage.is_symlink()
    ):
        _deny()
    sr=_rel_file(scheduler_rel)
    rr=_rel_file(reliability_rel)
    if sr==rr:
        _deny()
    meta=_validate_backup(backup,digest)
    report=verify_upgrade_stage(
        backup,stage,expected_manifest_sha256=digest,
    )
    if report.get("ok") is not True or report.get("activation_allowed") is not False:
        _deny()
    records={
        (r["scope"],r["path"])
        for r in meta["backup_manifest"] if r["kind"]=="sqlite"
    }
    if ("data",sr) not in records or ("data",rr) not in records:
        _deny()
    data=stage/"data"
    sched=data/sr
    reliability=data/rr
    for target in (sched,reliability):
        # Do not let a path redirect to another stage, v9 volume, symlink,
        # or an unpinned external runtime database at any path component.
        if target.is_symlink() or not target.is_file():
            _deny()
        for parent in target.parents:
            if parent==data:
                break
            if parent.is_symlink():
                _deny()
        if target.resolve(strict=True)!=target:
            _deny()
    return sched,reliability,sr,rr


def _source(
    backup:Path,stage:Path,digest:str,
    key:bytes,scheduler_rel:str,reliability_rel:str,
    frozen_review_utc:str,
)->tuple[list[tuple[str,...]],dict[str,int|str],str]:
    # The 0700/HMAC-sealed original adoption clock is frozen at first
    # commit. Re-verification DAYS after a due date must not reclassify
    # rows or make an otherwise intact, non-runnable backup unreadable.
    try:
        frozen=datetime.fromisoformat(frozen_review_utc)
        if (
            frozen.tzinfo is None or frozen.utcoffset() is None
            or frozen.utcoffset().total_seconds()!=0
            or frozen.isoformat()!=frozen_review_utc
        ):
            _deny()
    except Exception:
        _deny()
    sched,rel,sr,rr=_input(backup,stage,digest,scheduler_rel,reliability_rel)
    # First-party original v9 journal gates are mandatory; mere file
    # hashes or a 'scheduled' status never imply a safe SMTP handoff.
    old={"SCHEDULER_DB_PATH":("/data/"+sr).encode("ascii")}
    handoff=audit_legacy_scheduled_mail_handoff(old,old,stage/"data")
    if handoff["legacy_scheduler_schema_needs_adapter"] is True:
        _deny()
    proof=audit_original_smtp_replay_fence_v10(
        scheduler=sched,reliability=rel,
    )
    try:
        with closing(_readonly_original(sched,512*1024*1024)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            rows=db.execute(
                "SELECT id,status,approval_mode,schedule_type,next_run_utc,"
                "payload_json FROM jobs WHERE action_type=? ORDER BY id",
                ("scheduled_email_send",),
            ).fetchall()
        if len(rows)>_MAX_ROWS:
            _deny()
        imported=[]
        counts={
            "future_or_due_owner_review_hold":0,
            "paused_owner_review_hold":0,
            "approval_missing_hold":0,
            "historical_closed":0,
            "past_due_owner_review_hold":0,
        }
        seen_job=set()
        seen_composer=set()
        for job,status,approval,schedule,due,payload in rows:
            if (
                type(job) is not str or not 1<=len(job)<=180
                or type(status) is not str or status in _UNSAFE
                or status not in _HOLD or type(payload) is not str
                or len(payload)>1024*1024
                or job in seen_job
            ):
                _deny()
            seen_job.add(job)
            msg=json.loads(payload)
            if type(msg) is not dict:
                _deny()
            composer=msg.get("idempotency_key")
            if (
                type(composer) is not str or not 1<=len(composer)<=180
                or composer in seen_composer
            ):
                _deny()
            seen_composer.add(composer)
            disposition=_HOLD[status]
            if status=="scheduled":
                if (
                    approval!="automatic" or schedule!="once"
                    or type(due) is not str
                ):
                    _deny()
                at=datetime.fromisoformat(due.replace("Z","+00:00"))
                if at.tzinfo is None or at.utcoffset() is None:
                    _deny()
                if at.astimezone(timezone.utc)<=frozen:
                    disposition="past_due_owner_review_hold"
            # Every source-identity is keyed. A bare unsalted sha of a
            # recipient, job, composer key or payload would be vulnerable
            # to offline dictionary attacks.
            job_hash=_mac(key,"v9-original-job",job)
            runtime_hash=_mac(key,"v9-original-smtp-runtime-key","scheduled-"+job)
            composer_hash=_mac(key,"v9-composer-key",composer)
            payload_hash=_mac(key,"opaque-original-payload",payload)
            row=(
                job_hash,runtime_hash,composer_hash,status,disposition,
                payload_hash,
            )
            row_mac=_mac(key,"source-row",*row,digest,
                         proof.replay_fence_evidence_sha256)
            imported.append((*row,row_mac))
            counts[disposition]+=1
        if sum(counts.values())!=len(rows):
            _deny()
        if (
            counts["future_or_due_owner_review_hold"]+
            counts["past_due_owner_review_hold"]
            != proof.pending_scheduled_mail_jobs
            or len(rows)!=handoff["pending_scheduled_mail_count"]+
                          handoff["historical_nonpending_mail_count"]
        ):
            _deny()
        source_fingerprint=_mac(
            key,"original-sources",digest,frozen_review_utc,
            _sha(sched.read_bytes()),_sha(rel.read_bytes()),
            proof.replay_fence_evidence_sha256,
            *[str(v) for v in counts.values()],
        )
        return imported,counts,source_fingerprint
    except Exception:
        _deny()


def _path(stage:Path)->tuple[Path,Path]:
    if not isinstance(stage,Path) or not stage.is_absolute():
        _deny()
    root=stage/_DIR
    return root,root/_DB


def _db_open(db_path:Path)->sqlite3.Connection:
    if db_path.is_symlink() or not db_path.is_file():
        _deny()
    meta=db_path.lstat()
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid!=os.geteuid()
        or stat.S_IMODE(meta.st_mode)!=0o600
        or meta.st_nlink!=1
        or meta.st_size>100*1024*1024
    ):
        _deny()
    db=sqlite3.connect(
        "file:"+db_path.as_posix()+"?mode=rw",uri=True,
        isolation_level=None,timeout=10,
    )
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    return db


def _receipt(counts:dict[str,int|str])->dict[str,Any]:
    return {
        "kind":_VERSION,
        "original_scheduler_mail_jobs_accounted_for":sum(counts.values()),
        "future_scheduled_jobs_held_for_owner_review":
            counts["future_or_due_owner_review_hold"],
        "past_due_jobs_quarantined":
            counts["past_due_owner_review_hold"],
        "paused_or_unapproved_jobs_held":
            counts["paused_owner_review_hold"]+
            counts["approval_missing_hold"],
        "historical_jobs_retained_not_requeued":counts["historical_closed"],
        "original_smtp_replay_and_suppressions_checked":True,
        "original_runtime_and_composer_idempotency_both_fenced":True,
        "opaque_authenticated_rows_only":True,
        "source_backup_and_whole_v9_code_preserved":True,
        "automatic_delivery_allowed":False,
        "smtp_or_scheduler_worker_launched":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def create_original_scheduled_mail_holds(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    host_integrity_key:bytes,scheduler_relative:str="scheduler.db",
    reliability_relative:str="email-analytics.db",
)->dict[str,Any]:
    """One-use signed original backup -> HMAC-sealed no-send ledger."""
    _host(host_integrity_key)
    try:
        frozen_review_utc=datetime.now(timezone.utc).isoformat()
        rows,counts,source_hash=_source(
            backup,stage,expected_manifest_sha256,host_integrity_key,
            scheduler_relative,reliability_relative,frozen_review_utc,
        )
        root,path=_path(stage)
        # One process wins the only 0700 directory claim. Never reopen
        # after a crash/tamper, even when it contains an empty file.
        root.mkdir(mode=0o700)
        _sync(stage)
        _owned_dir(root)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        os.close(fd)
        _sync(root)
        with closing(_db_open(path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                CREATE TABLE sealed_original_v9_mail(
                    job_hmac TEXT PRIMARY KEY,
                    runtime_smtp_key_hmac TEXT NOT NULL UNIQUE,
                    composer_key_hmac TEXT NOT NULL UNIQUE,
                    source_status TEXT NOT NULL,
                    no_send_disposition TEXT NOT NULL
                      CHECK(no_send_disposition IN (
                        'future_or_due_owner_review_hold',
                        'past_due_owner_review_hold',
                        'paused_owner_review_hold',
                        'approval_missing_hold','historical_closed')),
                    payload_hmac TEXT NOT NULL,
                    row_hmac TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE sealed_original_v9_source(
                    only_one INTEGER PRIMARY KEY CHECK(only_one=1),
                    schema_version TEXT NOT NULL,
                    externally_pinned_v9_manifest_sha TEXT NOT NULL,
                    original_source_hmac TEXT NOT NULL,
                    sealed_rows INTEGER NOT NULL,
                    frozen_review_utc TEXT NOT NULL,
                    meta_hmac TEXT NOT NULL
                )
            """)
            db.executemany(
                "INSERT INTO sealed_original_v9_mail VALUES(?,?,?,?,?,?,?)",rows,
            )
            meta_mac=_mac(host_integrity_key,"meta",expected_manifest_sha256,
                          source_hash,len(rows),frozen_review_utc)
            db.execute(
                "INSERT INTO sealed_original_v9_source VALUES(1,?,?,?,?,?,?)",
                (_VERSION,expected_manifest_sha256,source_hash,
                 len(rows),frozen_review_utc,meta_mac),
            )
            db.execute("COMMIT")
            # FULL WAL checkpoint after committed inserts. After close, no
            # retained -wal/-shm source sidecar may become a new send.
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        _sync(root)
        result=verify_original_scheduled_mail_holds(
            backup=backup,stage=stage,
            expected_manifest_sha256=expected_manifest_sha256,
            host_integrity_key=host_integrity_key,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        return result
    except Exception:
        _deny()


def verify_original_scheduled_mail_holds(
    *,backup:Path,stage:Path,expected_manifest_sha256:str,
    host_integrity_key:bytes,scheduler_relative:str="scheduler.db",
    reliability_relative:str="email-analytics.db",
)->dict[str,Any]:
    """Readback always reaudits ORIGINAL v9 DATA+CODE and SMTP sources."""
    _host(host_integrity_key)
    try:
        # Validate ORIGINAL backup+stage before reading an untrusted
        # derived ledger's frozen timestamp. No external send is possible.
        _input(backup,stage,expected_manifest_sha256,
               scheduler_relative,reliability_relative)
        root,path=_path(stage)
        _owned_dir(root)
        if any(f.name not in {_DB} for f in root.iterdir()):
            _deny()
        with closing(_db_open(path)) as db:
            clock=db.execute(
                "SELECT frozen_review_utc FROM sealed_original_v9_source"
            ).fetchall()
            if len(clock)!=1 or type(clock[0][0]) is not str:
                _deny()
            frozen_review_utc=clock[0][0]
        rows,counts,source_hash=_source(
            backup,stage,expected_manifest_sha256,host_integrity_key,
            scheduler_relative,reliability_relative,frozen_review_utc,
        )
        with closing(_db_open(path)) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                _deny()
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                _deny()
            tables={r[0] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if tables!={"sealed_original_v9_mail","sealed_original_v9_source"}:
                _deny()
            actual=db.execute(
                "SELECT job_hmac,runtime_smtp_key_hmac,composer_key_hmac,"
                "source_status,no_send_disposition,payload_hmac,row_hmac "
                "FROM sealed_original_v9_mail ORDER BY job_hmac"
            ).fetchall()
            expected=sorted(rows,key=lambda r:r[0])
            if actual!=expected:
                _deny()
            meta=db.execute(
                "SELECT schema_version,externally_pinned_v9_manifest_sha,"
                "original_source_hmac,sealed_rows,frozen_review_utc,"
                "meta_hmac FROM sealed_original_v9_source"
            ).fetchall()
            if meta!=[(
                _VERSION,expected_manifest_sha256,source_hash,len(rows),
                frozen_review_utc,
                _mac(host_integrity_key,"meta",expected_manifest_sha256,
                     source_hash,len(rows),frozen_review_utc),
            )]:
                _deny()
        return _receipt(counts)
    except Exception:
        _deny()

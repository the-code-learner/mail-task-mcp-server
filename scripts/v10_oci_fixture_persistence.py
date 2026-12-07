#!/usr/bin/env python3
"""CI-ONLY original v9 application state persisted into a new OCI mount.

Runs inside the prototype Python OCI image, never on a real Postmaster
installation. Guarded by an explicit test-only variable and exact /data
mount path. --seed creates ONLY a new empty synthetic data volume with
example.invalid fixtures. --check reads exact original IDs/keys/queue
through immutable read-only SQLite on an offline clone with NO networking.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from urllib.parse import quote

MAIL_ID="ci-original-v9-account"
FILE_ID="ci-original-v9-file-id"
CAMPAIGN_ID="ci-original-v9-campaign"
JOB_ID="ci-original-v9-scheduled-send"
BLOB=b"synthetic preserved attachment\x00\xff"
IMAP_SECRET="synthetic-ci-imap-password-never-real"
SMTP_SECRET="synthetic-ci-smtp-password-never-real"


def _require_test_container(data: Path) -> None:
    if (
        data != Path("/data")
        or os.environ.get("POSTMASTER_V10_CI_SYNTHETIC_FIXTURE") != "1"
        or os.geteuid() != 10001
    ):
        raise RuntimeError("only disposable nonroot CI data mounts are allowed")


def _database_readonly(path: Path) -> sqlite3.Connection:
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("synthetic original database not found in clone")
    uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
    connection=sqlite3.connect(uri,uri=True,timeout=3)
    connection.execute("PRAGMA query_only=ON")
    return connection


def seed(data:Path) -> dict:
    _require_test_container(data)
    if not data.is_dir() or any(data.iterdir()):
        raise RuntimeError("refusing to write a nonempty or unknown volume")
    from postmaster.account_store import MailAccountStore
    from postmaster.file_store import FileStore
    from postmaster.email_analytics import EmailAnalyticsStore
    from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
    accounts=MailAccountStore(
        db_path=str(data/"mail_accounts.db"),
        key_path=str(data/"mail_accounts.key"),
    )
    accounts.save_account(
        account_id=MAIL_ID,label="Synthetic v9 account",
        email_address="ci@example.invalid",
        imap_host="imap.example.invalid",imap_port=993,
        imap_security="ssl",imap_username="ci@example.invalid",
        imap_password=IMAP_SECRET,
        smtp_host="smtp.example.invalid",smtp_port=465,
        smtp_security="ssl",smtp_username="ci@example.invalid",
        smtp_password=SMTP_SECRET,
        sent_mailbox="Sent",draft_mailbox="Drafts",
        inbox_mailbox="INBOX",junk_mailbox="Junk",
        enabled=True,make_default=True,
    )
    stored=FileStore(db_path=str(data/"files.db"),root=str(data/"files"))
    stored.save_bytes(
        owner_id="ci-original-owner",project_id="ci-original-project",
        filename="legacy-synthetic.bin",data=BLOB,file_id=FILE_ID,
    )
    tracking=EmailAnalyticsStore(
        db_path=str(data/"email_analytics.db"),
        key_path=str(data/"email_analytics.key"),
    )
    tracking.create_campaign(
        account_id=MAIL_ID,sender="ci@example.invalid",subject="synthetic",
        track_opens=True,amp_used=False,campaign_id=CAMPAIGN_ID,
    )
    tracking.create_delivery(
        campaign_id=CAMPAIGN_ID,account_id=MAIL_ID,
        recipient="recipient@example.invalid",recipient_role="to",
    )
    scheduler=SchedulerEngine(SchedulerSettings(
        db_path=str(data/"scheduler.db"),
        seed_tinkerer_project=False,seed_tinkerer_profile=False,
        allow_automatic_email_jobs=False,
    ))
    with scheduler._connect() as db:
        db.execute(
            "INSERT INTO projects(id,owner_id,name,created_at) VALUES (?,?,?,?)",
            ("ci-original-project","default","Synthetic",
             "2999-01-01T10:00:00+00:00"),
        )
        payload={
            "account_id":MAIL_ID,"sender_address":"ci@example.invalid",
            "authorization":"explicit_schedule",
            "idempotency_key":"ci-original-smtp-idempotency-key",
            "send_at":"2999-01-01T10:00:00+00:00",
            "message":{"to":["recipient@example.invalid"],
                       "subject":"Synthetic future schedule","body":"fixture"},
        }
        db.execute(
            "INSERT INTO jobs("
            "id,owner_id,project_id,title,action_type,payload_json,"
            "schedule_type,schedule_value,timezone,approval_mode,status,"
            "next_run_utc,created_at,updated_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (JOB_ID,"default","ci-original-project","Future fixture",
             "scheduled_email_send",json.dumps(payload),
             "once","2999-01-01T10:00:00+00:00","Europe/Rome",
             "automatic","scheduled","2999-01-01T10:00:00+00:00",
             "2999-01-01T10:00:00+00:00","2999-01-01T10:00:00+00:00"),
        )
        db.execute(
            "INSERT INTO job_history(job_id,occurred_at_utc,event_type,"
            "result_json) VALUES (?,?,?,?)",
            (JOB_ID,"2999-01-01T10:00:00+00:00","email_send_scheduled",
             json.dumps({"next_run_utc":"2999-01-01T10:00:00+00:00"})),
        )
    db.close()
    return {"ok":True,"test_only":True,"synthetic_v9_data_seeded":True}


def check(data:Path) -> dict:
    _require_test_container(data)
    from cryptography.fernet import Fernet
    account_db=_database_readonly(data/"mail_accounts.db")
    try:
        row=account_db.execute(
            "SELECT id,imap_password_enc,smtp_password_enc "
            "FROM mail_accounts WHERE id=?",(MAIL_ID,),
        ).fetchone()
        if not row or row[0]!=MAIL_ID:
            raise RuntimeError("original mail account identity missing")
        key=Fernet((data/"mail_accounts.key").read_bytes().strip())
        if (key.decrypt(row[1].encode("ascii")).decode()!=IMAP_SECRET
            or key.decrypt(row[2].encode("ascii")).decode()!=SMTP_SECRET):
            raise RuntimeError("original mail credential decrypt failed")
    finally:
        account_db.close()
    with _database_readonly(data/"files.db") as db:
        row=db.execute(
            "SELECT owner_id,project_id,sha256,size_bytes "
            "FROM stored_files WHERE id=?",(FILE_ID,),
        ).fetchone()
        expected_hash=hashlib.sha256(BLOB).hexdigest()
        if (not row or row[0]!="ci-original-owner"
            or row[1]!="ci-original-project"
            or row[2]!=expected_hash or row[3]!=len(BLOB)):
            raise RuntimeError("legacy Stored File identity/data altered")
        blob=data/"files"/"blobs"/expected_hash[:2]/expected_hash[2:]
        if not blob.is_file() or blob.read_bytes()!=BLOB:
            raise RuntimeError("original binary Stored File missing")
    with _database_readonly(data/"email_analytics.db") as db:
        campaign=db.execute(
            "SELECT account_id FROM tracking_campaigns WHERE id=?",
            (CAMPAIGN_ID,),
        ).fetchone()
        delivery=db.execute(
            "SELECT tracking_token FROM tracking_deliveries WHERE campaign_id=?",
            (CAMPAIGN_ID,),
        ).fetchone()
        if (not campaign or campaign[0]!=MAIL_ID
            or not delivery or not delivery[0]):
            raise RuntimeError("legacy tracking identity/token changed")
    if len((data/"email_analytics.key").read_bytes().strip())<32:
        raise RuntimeError("original analytics key missing")
    with _database_readonly(data/"scheduler.db") as db:
        row=db.execute(
            "SELECT status,payload_json FROM jobs WHERE id=?",(JOB_ID,),
        ).fetchone()
        if not row or row[0]!="scheduled":
            raise RuntimeError("pending original job lost")
        payload=json.loads(row[1])
        if (payload.get("account_id")!=MAIL_ID
            or payload.get("idempotency_key")!="ci-original-smtp-idempotency-key"
            or payload.get("authorization")!="explicit_schedule"):
            raise RuntimeError("original scheduled email identity altered")
        if db.execute(
            "SELECT COUNT(*) FROM job_history WHERE job_id=? AND "
            "event_type='email_send_claimed'",(JOB_ID,),
        ).fetchone()[0]:
            raise RuntimeError("synthetic future job was unexpectedly sent")
    return {
        "ok":True,"test_only":True,
        "original_account_tokens_decrypt":True,
        "original_file_id_and_owner_preserved":True,
        "original_tracking_token_preserved":True,
        "original_queued_email_not_sent":True,
    }


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    opts=parser.add_mutually_exclusive_group(required=True)
    opts.add_argument("--seed",type=Path)
    opts.add_argument("--check",type=Path)
    args=parser.parse_args(argv)
    try:
        out=seed(args.seed) if args.seed is not None else check(args.check)
        print(json.dumps(out,sort_keys=True))
        return 0
    except Exception as exc:
        # Never output real paths, account credentials or tracking tokens.
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "test_only":True,"synthetic_restore_not_verified":True,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    sys.exit(main())

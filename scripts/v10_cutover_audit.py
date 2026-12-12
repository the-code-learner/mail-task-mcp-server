#!/usr/bin/env python3
"""Read-only v10 pre-cutover audit for staged fresh and migrated installs.

Validate logical SQLite content, Fernet account credentials, content-addressed
Stored Files and effective filesystem owner/mode for a future nonroot OCI UID.
Read ONLY; never creates a key, opens a network socket, starts workers, changes
the deployment or marks a staged dataset authorized for activation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from urllib.parse import quote

from v10_state_transition import (
    V10StageDenied, MARKER, CODE_ARCHIVE, verify_upgrade_stage, verify_fresh,
)
from v10_migration_safety import DB_SUFFIXES, _fingerprint, _walk
from v10_settings_preflight import audit_v10_settings_stage, V10SettingsAuditDenied

class V10DataAuditDenied(V10StageDenied):
    pass


def _db_readonly(path: Path) -> sqlite3.Connection:
    # URI uses immutable SQLite snapshot only, never creates a missing DB.
    # No WAL replay or accidental sidecar writes on an offline v10 target.
    if path.is_symlink() or not path.is_file():
        raise V10DataAuditDenied("offline SQLite snapshot unavailable")
    uri="file:"+quote(str(path.resolve(strict=True)),safe="/")+"?mode=ro&immutable=1"
    db=sqlite3.connect(uri,uri=True,timeout=3)
    db.execute("PRAGMA query_only=ON")
    return db


def semantic_sqlite_digest(path: Path) -> tuple[str,int]:
    """Full logical SQL digest, integrity_check and FK integrity, no data output."""
    try:
        with _db_readonly(path) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise V10DataAuditDenied("SQLite full integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise V10DataAuditDenied("SQLite foreign key consistency check failed")
            digest=hashlib.sha256()
            statements=0
            db.execute("BEGIN")
            try:
                for statement in db.iterdump():
                    digest.update(statement.encode("utf-8"))
                    digest.update(b"\x00")
                    statements+=1
            finally:
                db.execute("ROLLBACK")
        return digest.hexdigest(),statements
    except (sqlite3.Error,UnicodeError,ValueError) as exc:
        raise V10DataAuditDenied("cannot independently validate complete SQLite rows") from exc


def compare_all_databases(backup: Path, staged_data: Path) -> dict:
    try:
        manifest=json.loads(
            (backup/"postmaster-v9-backup-manifest.json").read_text(encoding="utf-8")
        )
        records=manifest["backup_manifest"]
        paths=[
            item["path"] for item in records
            if item["scope"]=="data" and item["kind"]=="sqlite"
        ]
        for relative in paths:
            src=backup/"data"/relative
            dst=staged_data/relative
            if semantic_sqlite_digest(src)!=semantic_sqlite_digest(dst):
                raise V10DataAuditDenied("logical SQLite table/row content altered")
        return {"sqlite_full_content_matches":True,"sqlite_databases":len(paths)}
    except (OSError,ValueError,TypeError,KeyError) as exc:
        raise V10DataAuditDenied("untrusted SQLite migration inventory") from exc


def audit_encrypted_accounts(data_root: Path) -> dict:
    """Decrypt every stored IMAP/SMTP token *in memory*, without printing it.

    Never instantiate MailAccountStore: its constructor may migrate or create
    state. Direct read-only decryption is the only safe offline acceptance.
    """
    inspected=0
    verified=0
    for db_name,key_name in (
        ("mail-accounts.db","mail-accounts.key"),
        ("mail_accounts.db","mail_accounts.key"),
    ):
        db_path=data_root/db_name
        key_path=data_root/key_name
        if not db_path.exists() and not key_path.exists():
            continue
        if not db_path.exists():
            # A standalone key may precede the first account; preserve it but
            # never claim a cryptographic account/DB pairing was verified.
            continue
        if not key_path.is_file() or key_path.is_symlink():
            raise V10DataAuditDenied("mail account encryption key missing")
        try:
            from cryptography.fernet import Fernet, InvalidToken
            key=key_path.read_bytes().strip()
            fernet=Fernet(key)
            with _db_readonly(db_path) as db:
                tables={row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )}
                if "mail_accounts" not in tables:
                    raise V10DataAuditDenied("stored account schema unavailable")
                for imap, smtp in db.execute(
                    "SELECT imap_password_enc,smtp_password_enc FROM mail_accounts"
                ):
                    for token in (imap,smtp):
                        if type(token) is not str or not token:
                            raise V10DataAuditDenied("stored mail password token missing")
                        # Decrypt without exporting, storing or logging the result.
                        password=fernet.decrypt(token.encode("ascii"))
                        if not password:
                            raise V10DataAuditDenied("empty decrypted mail account credential")
                        verified+=1
                inspected+=1
        except (ImportError,ValueError,TypeError,sqlite3.Error,UnicodeError,InvalidToken) as exc:
            raise V10DataAuditDenied("stored mail credentials could not be decrypted") from exc
    return {"account_stores_verified":inspected,"encrypted_account_tokens_verified":verified}


def audit_stored_files(data_root: Path) -> dict:
    """Prove every stored_files metadata row resolves to its exact blob."""
    database=data_root/"files.db"
    if not database.exists():
        return {"stored_files_verified":0,"default_store_present":False}
    count=0
    try:
        with _db_readonly(database) as db:
            tables={row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if "stored_files" not in tables:
                raise V10DataAuditDenied("stored files schema incompatible")
            for digest,length in db.execute(
                "SELECT sha256,size_bytes FROM stored_files"
            ):
                if (type(digest) is not str
                    or not re.fullmatch(r"[a-f0-9]{64}",digest)
                    or type(length) is not int or length<0):
                    raise V10DataAuditDenied("invalid stored file identity")
                path=data_root/"files"/"blobs"/digest[:2]/digest[2:]
                if path.is_symlink() or not path.is_file():
                    raise V10DataAuditDenied("stored file blob missing")
                actual,size=_fingerprint(path)
                if actual!=digest or size!=length:
                    raise V10DataAuditDenied("stored file content/length mismatch")
                count+=1
    except (sqlite3.Error,OSError,ValueError,TypeError) as exc:
        raise V10DataAuditDenied("stored file metadata verification unavailable") from exc
    return {"stored_files_verified":count,"default_store_present":True}


def audit_runtime_identity(data_root: Path, *, runtime_uid: int) -> dict:
    """Conservative POSIX-mode preflight for nonroot image. Never calls chown."""
    if type(runtime_uid) is not int or runtime_uid <= 0:
        raise V10DataAuditDenied("future v10 runtime UID must be nonroot")
    if data_root.is_symlink() or not data_root.is_dir():
        raise V10DataAuditDenied("v10 data volume is not a real directory")
    dirs=0
    files=0
    for folder, folder_names, filenames in os.walk(
        data_root, followlinks=False,
        onerror=lambda exc: (_ for _ in ()).throw(
            V10DataAuditDenied("staged runtime volume inaccessible")
        ),
    ):
        for path in [Path(folder),*[
            Path(folder)/name for name in folder_names+filenames
        ]]:
            if path.is_symlink():
                continue
            mode=path.lstat()
            if mode.st_uid != runtime_uid:
                raise V10DataAuditDenied("nonroot v10 cannot own/access staged dataset")
            if stat.S_ISDIR(mode.st_mode):
                if stat.S_IMODE(mode.st_mode)&0o700 != 0o700:
                    raise V10DataAuditDenied("staged v10 directory not owner-rwx")
                dirs+=1
            elif stat.S_ISREG(mode.st_mode):
                if stat.S_IMODE(mode.st_mode)&0o400 != 0o400:
                    raise V10DataAuditDenied("staged v10 file not owner-readable")
                # All original application SQLite DBs must permit writing
                # after cutover, but the archived legacy code is read-only.
                rel=path.relative_to(data_root).as_posix()
                if (
                    not rel.startswith(CODE_ARCHIVE+"/")
                    and path.suffix.lower() in DB_SUFFIXES
                    and stat.S_IMODE(mode.st_mode)&0o200 != 0o200
                ):
                    raise V10DataAuditDenied("v10 runtime cannot write state database")
                files+=1
            else:
                raise V10DataAuditDenied("special filesystem entry not safe to mount")
    return {"nonroot_runtime_posix_owner_access_verified":True,
            "runtime_uid":runtime_uid,"checked_files":files,"checked_directories":dirs}


def audit_upgrade(
    backup: Path, stage: Path, *, expected_manifest_sha256: str,
    runtime_uid: int,
) -> dict:
    """Meaningful read-only checks beyond stage copy hashes."""
    verified=verify_upgrade_stage(
        backup,stage,expected_manifest_sha256=expected_manifest_sha256,
    )
    root=stage/"data"
    result={
        "ok":True,"install_mode":"upgrade",
        **compare_all_databases(backup,root),
        **audit_encrypted_accounts(root),
        **audit_stored_files(root),
        **audit_v10_settings_stage(root),
        **audit_runtime_identity(root,runtime_uid=runtime_uid),
        "requires_external_stack_environment_reconciliation":True,
        "requires_real_v10_application_restore_test":True,
        "requires_scheduler_send_idempotency_test":True,
        "authorized_for_live_cutover":False,
    }
    return result


def audit_fresh(stage: Path, *, runtime_uid: int) -> dict:
    verify_fresh(stage)
    result=audit_runtime_identity(stage/"data",runtime_uid=runtime_uid)
    config=audit_v10_settings_stage(stage/"data")
    return {
        "ok":True,"install_mode":"fresh",**result,**config,
        "requires_v10_oci_runtime_activation":True,
        "authorized_for_live_cutover":False,
    }


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--audit-fresh",type=Path)
    mode.add_argument("--audit-upgrade",type=Path)
    parser.add_argument("--backup",type=Path)
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument("--runtime-uid",type=int,required=True)
    args=parser.parse_args(argv)
    try:
        if args.audit_fresh is not None:
            if args.backup or args.expected_manifest_sha256:
                raise V10DataAuditDenied("fresh install cannot be an upgrade")
            result=audit_fresh(args.audit_fresh,runtime_uid=args.runtime_uid)
        else:
            if args.backup is None:
                raise V10DataAuditDenied("original verified v9 backup required")
            result=audit_upgrade(
                args.backup,args.audit_upgrade,
                expected_manifest_sha256=args.expected_manifest_sha256,
                runtime_uid=args.runtime_uid,
            )
        print(json.dumps(result,sort_keys=True))
        return 0
    except (V10StageDenied,V10SettingsAuditDenied,OSError,ValueError,TypeError,sqlite3.Error) as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "message":"v10 data compatibility/ownership not proven; live cutover denied",
        },sort_keys=True))
        return 2


if __name__=="__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Verify custom legacy v9 application stores on the staged v10 data COPY.

Previous default-location audits did NOT inspect encrypted mail accounts,
tracking HMAC keys or Stored Files when configured in custom directories.
This Core-adjacent offline check uses the exact original/candidate private
Portainer env mapping, NO writer constructors and NO plaintext logs.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import sqlite3

from v10_cutover_audit import V10DataAuditDenied, _db_readonly
from v10_state_transition import CODE_ARCHIVE
from v10_state_path_audit import _parse_legacy_path, expected_migrated_setting
from v10_migration_safety import _fingerprint, _inside

ACCOUNT_KEYS = frozenset({"MAIL_ACCOUNTS_DB_PATH","MAIL_ACCOUNTS_KEY_PATH"})
STORE_KEYS = frozenset({"FILE_STORE_DB_PATH","FILE_STORE_ROOT"})
ANALYTICS_KEYS = frozenset({"EMAIL_ANALYTICS_DB_PATH","EMAIL_ANALYTICS_KEY_PATH"})


def _path_on_staged_data(
    old: dict[str,bytes], proposed: dict[str,bytes], key: str,
    default: bytes, root: Path,
) -> Path:
    raw=old.get(key,default)
    if type(raw) is not bytes:
        raise V10DataAuditDenied("configured data path not literal")
    if key in old and proposed.get(key)!=expected_migrated_setting(key,raw):
        raise V10DataAuditDenied("configured private application path changed")
    scope,relative=_parse_legacy_path(raw)
    target=(root/relative if scope=="data"
            else root/CODE_ARCHIVE/relative)
    if not _inside(target.resolve(strict=False),root.resolve(strict=True)):
        raise V10DataAuditDenied("configured service path escapes new v10 data")
    return target


def _mail_account_tokens(db_path: Path, key_path: Path) -> tuple[bool,int]:
    if not db_path.exists():
        if key_path.exists() and not key_path.is_file():
            raise V10DataAuditDenied("invalid stored mail-account encryption key")
        return False,0
    if key_path.is_symlink() or not key_path.is_file():
        raise V10DataAuditDenied("encrypted mail account database has no original key")
    try:
        from cryptography.fernet import Fernet, InvalidToken
        fernet=Fernet(key_path.read_bytes().strip())
        with _db_readonly(db_path) as db:
            if "mail_accounts" not in {
                str(row[0]) for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }:
                raise V10DataAuditDenied("custom account store schema missing")
            verified=0
            for imap, smtp in db.execute(
                "SELECT imap_password_enc,smtp_password_enc FROM mail_accounts"
            ):
                for token in (imap,smtp):
                    if type(token) is not str or not token:
                        raise V10DataAuditDenied("encrypted custom mail token missing")
                    secret=fernet.decrypt(token.encode("ascii"))
                    if not secret:
                        raise V10DataAuditDenied("empty custom encrypted mail token")
                    verified+=1
        return True,verified
    except (ImportError,sqlite3.Error,UnicodeError,ValueError,TypeError,InvalidToken) as exc:
        raise V10DataAuditDenied(
            "custom stored IMAP/SMTP account credentials cannot be decrypted"
        ) from exc


def _stored_file_references(db_path: Path, store_root: Path) -> tuple[bool,int]:
    if not db_path.exists():
        return False,0
    try:
        count=0
        with _db_readonly(db_path) as db:
            if "stored_files" not in {
                str(row[0]) for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }:
                raise V10DataAuditDenied("custom Stored File metadata schema missing")
            for digest,length in db.execute("SELECT sha256,size_bytes FROM stored_files"):
                if (
                    type(digest) is not str
                    or not re.fullmatch(r"[a-f0-9]{64}",digest)
                    or type(length) is not int or length<0
                ):
                    raise V10DataAuditDenied("invalid custom file digest or length")
                path=store_root/"blobs"/digest[:2]/digest[2:]
                if path.is_symlink() or not path.is_file():
                    raise V10DataAuditDenied("custom Stored File blob missing")
                actual,size=_fingerprint(path)
                if actual!=digest or size!=length:
                    raise V10DataAuditDenied("custom Stored File blob corrupted")
                count+=1
        return True,count
    except (sqlite3.Error,OSError,ValueError,TypeError) as exc:
        raise V10DataAuditDenied("custom Stored File consistency unavailable") from exc


def _analytics_key(db_path: Path, key_path: Path) -> bool:
    if not db_path.exists():
        return False
    if key_path.is_symlink() or not key_path.is_file():
        raise V10DataAuditDenied("custom tracking HMAC key missing")
    try:
        raw=key_path.read_bytes().strip()
        if len(raw)<32:
            raise V10DataAuditDenied("custom tracking HMAC key too short")
        with _db_readonly(db_path) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise V10DataAuditDenied("custom tracking database corrupt")
        return True
    except (OSError,sqlite3.Error,ValueError,TypeError) as exc:
        raise V10DataAuditDenied("custom tracking key cannot be read") from exc


def audit_configured_application_stores(
    old: dict[str,bytes], proposed: dict[str,bytes], data_root: Path,
) -> dict:
    if not isinstance(old,dict) or not isinstance(proposed,dict):
        raise V10DataAuditDenied("original and v10 application env unavailable")
    accounts_present=False
    token_count=0
    files_present=False
    files_count=0
    tracking_verified=False
    if ACCOUNT_KEYS & old.keys():
        accounts_present,token_count=_mail_account_tokens(
            _path_on_staged_data(
                old,proposed,"MAIL_ACCOUNTS_DB_PATH",
                b"/data/mail-accounts.db",data_root,
            ),
            _path_on_staged_data(
                old,proposed,"MAIL_ACCOUNTS_KEY_PATH",
                b"/data/mail-accounts.key",data_root,
            ),
        )
    if STORE_KEYS & old.keys():
        files_present,files_count=_stored_file_references(
            _path_on_staged_data(
                old,proposed,"FILE_STORE_DB_PATH",b"/data/files.db",data_root,
            ),
            _path_on_staged_data(
                old,proposed,"FILE_STORE_ROOT",b"/data/files",data_root,
            ),
        )
    if ANALYTICS_KEYS & old.keys():
        tracking_verified=_analytics_key(
            _path_on_staged_data(
                old,proposed,"EMAIL_ANALYTICS_DB_PATH",
                b"/data/email-analytics.db",data_root,
            ),
            _path_on_staged_data(
                old,proposed,"EMAIL_ANALYTICS_KEY_PATH",
                b"/data/email-analytics.key",data_root,
            ),
        )
    return {
        "ok":True,
        "configured_account_store_present":accounts_present,
        "configured_account_password_tokens_verified":token_count,
        "configured_stored_file_metadata_present":files_present,
        "configured_stored_file_references_verified":files_count,
        "configured_analytics_key_verified":tracking_verified,
        "live_cutover_authorized":False,
    }

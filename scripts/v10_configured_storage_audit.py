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
from v10_state_transition import CODE_ARCHIVE, V10StageDenied
from v10_state_path_audit import _parse_legacy_path, expected_migrated_setting
from v10_migration_safety import _fingerprint, _inside
from v10_settings_preflight import (
    V10SettingsAuditDenied, audit_settings_database,
    audit_file_store_resumability,
)

ACCOUNT_KEYS = frozenset({"MAIL_ACCOUNTS_DB_PATH","MAIL_ACCOUNTS_KEY_PATH"})
STORE_KEYS = frozenset({"FILE_STORE_DB_PATH","FILE_STORE_ROOT"})
ANALYTICS_KEYS = frozenset({"EMAIL_ANALYTICS_DB_PATH","EMAIL_ANALYTICS_KEY_PATH"})

# These are the ACTUAL v9 runtime defaults from account_store.py,
# email_analytics.py and file_store.py, not inferred filename variants.
# Their correspondence to the real source is enforced by CI AST tests.
LEGACY_DEFAULTS = {
    "MAIL_ACCOUNTS_DB_PATH": b"/data/mail_accounts.db",
    "MAIL_ACCOUNTS_KEY_PATH": b"/data/mail_accounts.key",
    "FILE_STORE_DB_PATH": b"/data/files.db",
    "FILE_STORE_ROOT": b"/data/files",
    "EMAIL_ANALYTICS_DB_PATH": b"/data/email_analytics.db",
    "EMAIL_ANALYTICS_KEY_PATH": b"/data/email_analytics.key",
    "SCHEDULER_DB_PATH": b"/data/scheduler.db",
    # Original KnowledgeStore / KnowledgeScopeStore share CONTEXT_DB_PATH.
    # This is explicitly inventoried rather than silently accepting
    # a missing default knowledge database as an empty replacement.
    "CONTEXT_DB_PATH": b"/data/knowledge.db",
    # Original v9 MailboxCacheStore and UnsubscribeManager are configured
    # through these exact runtime environment variables.
    "MAILBOX_CACHE_DB_PATH": b"/data/mailbox_cache.db",
    "UNSUBSCRIBE_KEY_PATH": b"/data/unsubscribe.key",
}


def _refuse_shadowed_default(
    data_root: Path, configured_db: Path, candidates: tuple[str, ...],
) -> None:
    """Never claim an empty custom DB while a real default store was skipped."""
    if configured_db.exists():
        return
    for name in candidates:
        candidate = data_root / name
        if candidate != configured_db and candidate.exists():
            raise V10DataAuditDenied(
                "configured application store unavailable but legacy default data remains"
            )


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


def load_exact_original_tracking_hmac_key(key_path: Path) -> bytes:
    """Preserve all original v9 binary HMAC bytes without normalization.

    v9 creates 32 cryptographically random bytes, *not text*. Calling
    bytes.strip() can destroy a leading/trailing TAB/LF/SPACE and turn
    a valid original key into a different key or an invalid short key.
    No generated replacement or implicit key rotation is permitted.
    """
    if key_path.is_symlink() or not key_path.is_file():
        raise V10DataAuditDenied("original tracking HMAC key missing")
    try:
        raw = key_path.read_bytes()
    except OSError as exc:
        raise V10DataAuditDenied("original tracking HMAC key unavailable") from exc
    if not 32 <= len(raw) <= 4096:
        raise V10DataAuditDenied("original tracking HMAC key length invalid")
    return raw


def _analytics_key(db_path: Path, key_path: Path) -> bool:
    if not db_path.exists():
        return False
    raw=load_exact_original_tracking_hmac_key(key_path)
    try:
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
        account_db=_path_on_staged_data(
            old,proposed,"MAIL_ACCOUNTS_DB_PATH",
            LEGACY_DEFAULTS["MAIL_ACCOUNTS_DB_PATH"],data_root,
        )
        account_key=_path_on_staged_data(
            old,proposed,"MAIL_ACCOUNTS_KEY_PATH",
            LEGACY_DEFAULTS["MAIL_ACCOUNTS_KEY_PATH"],data_root,
        )
        _refuse_shadowed_default(
            data_root,account_db,("mail_accounts.db","mail-accounts.db"),
        )
        accounts_present,token_count=_mail_account_tokens(account_db,account_key)
    if STORE_KEYS & old.keys():
        files_db=_path_on_staged_data(
            old,proposed,"FILE_STORE_DB_PATH",
            LEGACY_DEFAULTS["FILE_STORE_DB_PATH"],data_root,
        )
        files_root=_path_on_staged_data(
            old,proposed,"FILE_STORE_ROOT",
            LEGACY_DEFAULTS["FILE_STORE_ROOT"],data_root,
        )
        _refuse_shadowed_default(data_root,files_db,("files.db",))
        files_present,files_count=_stored_file_references(files_db,files_root)
        try:
            audit_file_store_resumability(
                data_root,file_db_path=files_db,file_root=files_root,
            )
        except V10SettingsAuditDenied as exc:
            raise V10DataAuditDenied(
                "configured File Store has unfinished or untrusted v10 state"
            ) from exc
    if ANALYTICS_KEYS & old.keys():
        tracking_db=_path_on_staged_data(
            old,proposed,"EMAIL_ANALYTICS_DB_PATH",
            LEGACY_DEFAULTS["EMAIL_ANALYTICS_DB_PATH"],data_root,
        )
        tracking_key=_path_on_staged_data(
            old,proposed,"EMAIL_ANALYTICS_KEY_PATH",
            LEGACY_DEFAULTS["EMAIL_ANALYTICS_KEY_PATH"],data_root,
        )
        _refuse_shadowed_default(
            data_root,tracking_db,("email_analytics.db","email-analytics.db"),
        )
        tracking_verified=_analytics_key(tracking_db,tracking_key)
    # New v10 settings registry may have its own DATA-relative path. This
    # value was not present in legacy v9; never allow it to resolve outside
    # the frozen staged data copy or hide an existing default registry.
    settings_path=data_root/"postmaster-system-settings-v10.db"
    raw_settings=proposed.get("POSTMASTER_SETTINGS_DB_PATH")
    if raw_settings is not None:
        if type(raw_settings) is not bytes:
            raise V10DataAuditDenied("v10 settings path must be literal bytes")
        try:
            scope,relative=_parse_legacy_path(raw_settings)
        except V10StageDenied as exc:
            raise V10DataAuditDenied(
                "v10 settings path outside original persistent volumes"
            ) from exc
        if scope!="data":
            raise V10DataAuditDenied("v10 settings must reside in the persistent data volume")
        settings_path=data_root/relative
        if not _inside(settings_path.resolve(strict=False),data_root.resolve(strict=True)):
            raise V10DataAuditDenied("v10 settings path escapes staged data")
        _refuse_shadowed_default(
            data_root,settings_path,("postmaster-system-settings-v10.db",),
        )
    try:
        settings_report=audit_settings_database(
            data_root,settings_db_path=settings_path,
        )
    except V10SettingsAuditDenied as exc:
        raise V10DataAuditDenied(
            "configured v10 Core settings snapshot could not be validated"
        ) from exc
    return {
        "ok":True,
        "configured_system_settings_present":settings_report["system_settings_present"],
        "configured_system_settings_revision":settings_report["system_settings_revision"],
        "configured_account_store_present":accounts_present,
        "configured_account_password_tokens_verified":token_count,
        "configured_stored_file_metadata_present":files_present,
        "configured_stored_file_references_verified":files_count,
        "configured_analytics_key_verified":tracking_verified,
        "live_cutover_authorized":False,
    }

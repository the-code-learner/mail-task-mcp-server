"""Offline FOUR-store lossless parity plus exact original mail/tracking keys.

This is strictly a HOST-OWNED diagnostic for WAL-consistent, separately
frozen source and staged copies. It is not a running Core credential importer,
a v9 mutation, an SMTP/IMAP/network permission or a deployment controller.

Three stores (FileStore, Scheduler, Tracking) are proven by the existing
independent host parity gate. This adds the original MailAccountStore SQLite
database, its Fernet key and the EmailAnalyticsStore binary HMAC key.
Neither original credential/key is ever returned or logged.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Mapping
from urllib.parse import quote

from .core_candidate_copy_parity_v10 import (
    FrozenMigrationParityDenied,
    _check_frozen,
    _compare_one,
    prove_frozen_three_store_parity_v10,
)
from .core_candidate_file_store_probe_v10 import (
    FrozenFileStoreDenied, _path, _hash_inode,
)
from .core_candidate_operational_probes_v10 import (
    FrozenOperationalStateDenied,
)
from .core_v10_tracking_hmac_restart_v10 import (
    TrackingHmacRestartContinuityDenied,
    validate_original_tracking_hmac_v10,
)

_FOUR=("file_store","scheduler","tracking","mail_accounts")
_KEY_NAMES=("mail_accounts","tracking")
_MAX_ROWS=150000
_MAX_BYTES=512*1024*1024
_MAX_KEY_BYTES=4096
_IDENTITY_COLUMNS=frozenset({
    "id","email_address","enabled","is_default",
    "imap_password_enc","smtp_password_enc",
    "imap_host","smtp_host","imap_username","smtp_username",
})
_PRESERVATION_DOMAIN=b"postmaster.v10.four-store-mail-identity-parity.v1\n"


class FrozenMailIdentityParityDenied(RuntimeError):
    """Original email credential, key or cross-store identity not preserved."""


@dataclass(frozen=True)
class FrozenFourStoreParityV10:
    parity_root_sha256: str
    original_account_count: int
    original_encrypted_secrets_decrypted: int
    original_default_account_count: int
    pending_scheduled_mail_accounts_reconciled: int
    original_database_tables_compared: int
    original_database_rows_compared: int
    original_stored_file_blobs_verified: int
    tracking_original_hmac_bytes_preserved: bool
    smtp_or_imap_connections_attempted: bool = False
    production_migration_authorized: bool = False
    four_store_only: bool = True


def _private_bytes(path:Path, *, key_type:str) -> bytes:
    """Open canonical private snapshot inode; never call mutable key loaders."""
    if not isinstance(path,Path) or not path.is_absolute():
        raise FrozenMailIdentityParityDenied("trusted absolute private key copy required")
    try:
        _path(path,directory=False)
        fd=os.open(str(path),os.O_RDONLY | getattr(os,"O_CLOEXEC",0)
                   | getattr(os,"O_NOFOLLOW",0))
        try:
            start=os.fstat(fd)
            if (
                not stat.S_ISREG(start.st_mode)
                or start.st_nlink!=1
                or start.st_mode & 0o077
                or not 1<=start.st_size<=_MAX_KEY_BYTES
            ):
                raise FrozenMailIdentityParityDenied("original private key permissions or size invalid")
            raw=bytearray()
            while chunk:=os.read(fd,4096):
                raw.extend(chunk)
                if len(raw)>_MAX_KEY_BYTES:
                    raise FrozenMailIdentityParityDenied("original key exceeds bounded audit")
            finish=os.fstat(fd)
            if (
                (start.st_dev,start.st_ino,start.st_size,start.st_mtime_ns,
                 start.st_ctime_ns) !=
                (finish.st_dev,finish.st_ino,finish.st_size,finish.st_mtime_ns,
                 finish.st_ctime_ns)
            ):
                raise FrozenMailIdentityParityDenied("original key changed during read")
        finally:
            os.close(fd)
    except (OSError,FrozenFileStoreDenied) as exc:
        raise FrozenMailIdentityParityDenied("private offline key missing or unsafe") from exc
    if key_type=="tracking" and not 32<=len(raw)<=4096:
        raise FrozenMailIdentityParityDenied("original binary tracking HMAC key invalid")
    if key_type=="mail_accounts":
        # v9 Fernet key format is 44 base64 bytes and permits the originally
        # persisted final newline. Validate using the real cryptography API.
        if len(raw)>128:
            raise FrozenMailIdentityParityDenied("invalid legacy mail Fernet key length")
        try:
            from cryptography.fernet import Fernet
            Fernet(bytes(raw).strip())
        except (ImportError,ValueError,TypeError) as exc:
            raise FrozenMailIdentityParityDenied("original mail encryption key invalid") from exc
    return bytes(raw)


def _mail_database(
    db_path:Path,key_bytes:bytes, *, max_accounts:int,
) -> tuple[int,int,int]:
    try:
        from cryptography.fernet import Fernet, InvalidToken
        decryptor=Fernet(key_bytes.strip())
        uri="file:"+quote(str(db_path),safe="/")+"?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri,uri=True,timeout=3)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise FrozenMailIdentityParityDenied("original mail account SQLite invalid")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise FrozenMailIdentityParityDenied("original mail account relations invalid")
            columns={
                str(row[1]) for row in db.execute("PRAGMA table_info(mail_accounts)")
            }
            if not _IDENTITY_COLUMNS<=columns:
                raise FrozenMailIdentityParityDenied("mail account schema requires explicit legacy adapter")
            if not {"key","value"}<={
                str(row[1]) for row in db.execute("PRAGMA table_info(mail_accounts_meta)")
            }:
                raise FrozenMailIdentityParityDenied("mail account migration metadata missing")
            count=0
            defaults=0
            seen=0
            for aid,email,enabled,is_default,imap_enc,smtp_enc in db.execute(
                "SELECT id,email_address,enabled,is_default,"
                "imap_password_enc,smtp_password_enc FROM mail_accounts ORDER BY id"
            ):
                count+=1
                if count>max_accounts:
                    raise FrozenMailIdentityParityDenied("mail account audit capacity exceeded")
                if (
                    type(aid) is not str or not aid or len(aid)>64
                    or type(email) is not str or not email
                    or type(enabled) is not int or enabled not in (0,1)
                    or type(is_default) is not int or is_default not in (0,1)
                ):
                    raise FrozenMailIdentityParityDenied("original mail account identity corrupted")
                defaults+=is_default
                if defaults>1:
                    raise FrozenMailIdentityParityDenied("multiple conflicting original default accounts")
                for encrypted in (imap_enc,smtp_enc):
                    if type(encrypted) is not str or not 1<=len(encrypted)<=256*1024:
                        raise FrozenMailIdentityParityDenied("original IMAP/SMTP ciphertext invalid")
                    # The verified key is used only in memory. Never return
                    # decrypted bytes or fingerprint low entropy passwords.
                    try:
                        plain=decryptor.decrypt(encrypted.encode("ascii"))
                        if not plain or len(plain)>65536:
                            raise FrozenMailIdentityParityDenied("empty/oversized original mail credential")
                        plain.decode("utf-8","strict")
                    except (InvalidToken,UnicodeError,ValueError,TypeError) as exc:
                        raise FrozenMailIdentityParityDenied("original mail ciphertext cannot be decrypted") from exc
                    seen+=1
            return count,defaults,seen
    except (sqlite3.Error,ImportError) as exc:
        raise FrozenMailIdentityParityDenied("original mail account read-only audit unavailable") from exc


def _pending_mail_accounts(
    scheduler_db:Path,accounts_db:Path, *, limit:int,
) -> int:
    """Require only retry-eligible mail to keep its original exact sender.

    Historical tracking and completed/failed jobs MAY reference deleted
    accounts; do not falsely demand that a removed historical account be
    recreated in an otherwise lossless migration.
    """
    sched_uri="file:"+quote(str(scheduler_db),safe="/")+"?mode=ro&immutable=1"
    acct_uri="file:"+quote(str(accounts_db),safe="/")+"?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(sched_uri,uri=True,timeout=3)) as sched:
            with closing(sqlite3.connect(acct_uri,uri=True,timeout=3)) as accounts:
                sched.execute("PRAGMA query_only=ON")
                accounts.execute("PRAGMA query_only=ON")
                number=0
                for (raw,) in sched.execute(
                    "SELECT payload_json FROM jobs "
                    "WHERE action_type='scheduled_email_send' "
                    "AND status IN ('scheduled','paused','waiting_approval')"
                ):
                    number+=1
                    if number>limit:
                        raise FrozenMailIdentityParityDenied("too many suspended original mail jobs")
                    try:
                        payload=json.loads(raw)
                    except (ValueError,TypeError) as exc:
                        raise FrozenMailIdentityParityDenied("unreadable original scheduled mail identity") from exc
                    if type(payload) is not dict:
                        raise FrozenMailIdentityParityDenied("invalid scheduled mail identity object")
                    aid=payload.get("account_id")
                    address=payload.get("sender_address")
                    if (
                        type(aid) is not str or not aid
                        or type(address) is not str or not address
                    ):
                        raise FrozenMailIdentityParityDenied("original pending mail sender missing")
                    row=accounts.execute(
                        "SELECT email_address,enabled FROM mail_accounts WHERE id=?",
                        (aid,),
                    ).fetchone()
                    if (
                        row is None or row[1]!=1
                        or type(row[0]) is not str
                        or not hmac.compare_digest(row[0].casefold(),address.casefold())
                    ):
                        raise FrozenMailIdentityParityDenied(
                            "original pending mail account disabled, missing or different"
                        )
                return number
    except sqlite3.Error as exc:
        raise FrozenMailIdentityParityDenied("original pending mail sender audit unavailable") from exc


def prove_frozen_four_store_mail_identity_parity_v10(
    *,original:Mapping[str,Path],staged:Mapping[str,Path],
    expected_original_database_sha256:Mapping[str,str],
    original_keys:Mapping[str,Path],staged_keys:Mapping[str,Path],
    expected_original_key_sha256:Mapping[str,str],
    original_file_root:Path,staged_file_root:Path,
    max_db_bytes:int=_MAX_BYTES,max_rows:int=_MAX_ROWS,
) -> FrozenFourStoreParityV10:
    """Prove exact source-to-target mail encryption and identity continuity.

    Precondition: each source DB/key SHA pin must be obtained independently
    BEFORE migration, from an external host-trusted offline backup. This
    cannot establish that the copied secret mount is usable in a real OCI
    guest; full private Portainer config parity is a SEPARATE release gate.
    """
    if (
        set(original)!=set(_FOUR) or set(staged)!=set(_FOUR)
        or set(expected_original_database_sha256)!=set(_FOUR)
        or set(original_keys)!=set(_KEY_NAMES)
        or set(staged_keys)!=set(_KEY_NAMES)
        or set(expected_original_key_sha256)!=set(_KEY_NAMES)
        or type(max_rows) is not int or not 1<=max_rows<=2_000_000
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=2**40
    ):
        raise FrozenMailIdentityParityDenied("complete four-store and two private-key host pins required")
    original_key_bytes={}
    try:
        for name in _KEY_NAMES:
            raw=_private_bytes(original_keys[name],key_type=name)
            expected=expected_original_key_sha256[name]
            if (
                type(expected) is not str or len(expected)!=64
                or any(c not in "0123456789abcdef" for c in expected)
                or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected)
            ):
                raise FrozenMailIdentityParityDenied("independent original key digest pin invalid")
            staged_raw=_private_bytes(staged_keys[name],key_type=name)
            if not hmac.compare_digest(raw,staged_raw):
                raise FrozenMailIdentityParityDenied("original encryption/tracking key bytes changed")
            if name=="tracking":
                # V9 generated random 32-byte keys unmodified but loaded
                # existing keys via .strip(). Leading/trailing whitespace
                # changes the effective historical HMAC at first restart.
                # Never silently reinterpret or rewrite a migrated key.
                validate_original_tracking_hmac_v10(
                    raw,independently_pinned_original_sha256=expected,
                )
            original_key_bytes[name]=raw
        account_old=_check_frozen(
            original["mail_accounts"],expected_original_database_sha256["mail_accounts"],
            limit=max_db_bytes,
        )
        staged_account_sha,_=_hash_inode(
            _path(staged["mail_accounts"],directory=False),max_bytes=max_db_bytes,
        )
        _check_frozen(staged["mail_accounts"],staged_account_sha,limit=max_db_bytes)
        old_count,old_default,old_tokens=_mail_database(
            original["mail_accounts"],original_key_bytes["mail_accounts"],
            max_accounts=max_rows,
        )
        new_count,new_default,new_tokens=_mail_database(
            staged["mail_accounts"],original_key_bytes["mail_accounts"],
            max_accounts=max_rows,
        )
        if (old_count,old_default,old_tokens)!=(new_count,new_default,new_tokens):
            raise FrozenMailIdentityParityDenied("migrated account identity/secret count changed")
        three_keys=tuple(name for name in _FOUR if name!="mail_accounts")
        three=prove_frozen_three_store_parity_v10(
            original={name:original[name] for name in three_keys},
            staged={name:staged[name] for name in three_keys},
            expected_original_database_sha256={
                name:expected_original_database_sha256[name] for name in three_keys
            },
            original_file_root=original_file_root,
            staged_file_root=staged_file_root,
            max_db_bytes=max_db_bytes,max_rows=max_rows,
        )
        tables,rows,account_root=_compare_one(
            store="mail_accounts",
            source=original["mail_accounts"],target=staged["mail_accounts"],
            max_rows=max_rows-three.compared_rows,
        )
        expected_pending=_pending_mail_accounts(
            original["scheduler"],original["mail_accounts"],limit=max_rows,
        )
        target_pending=_pending_mail_accounts(
            staged["scheduler"],staged["mail_accounts"],limit=max_rows,
        )
        if expected_pending!=target_pending:
            raise FrozenMailIdentityParityDenied("original pending SMTP account binding lost")
        # No secret bytes or raw key hashes leave this function.
        root=hashlib.sha256(_PRESERVATION_DOMAIN)
        root.update(bytes.fromhex(three.logical_parity_sha256))
        root.update(bytes.fromhex(account_root))
        for name in _KEY_NAMES:
            root.update(name.encode("ascii")+b"\0")
            root.update(hashlib.sha256(original_key_bytes[name]).digest())
        # Recheck source keys and each source/target DB/key after the audit
        # rather than returning a receipt after a racing offline writer.
        for name in _KEY_NAMES:
            if (
                not hmac.compare_digest(
                    original_key_bytes[name],
                    _private_bytes(original_keys[name],key_type=name),
                )
                or not hmac.compare_digest(
                    original_key_bytes[name],
                    _private_bytes(staged_keys[name],key_type=name),
                )
            ):
                raise FrozenMailIdentityParityDenied("key changed during four-store parity")
        _check_frozen(original["mail_accounts"],account_old,limit=max_db_bytes)
        _check_frozen(staged["mail_accounts"],staged_account_sha,limit=max_db_bytes)
        return FrozenFourStoreParityV10(
            parity_root_sha256=root.hexdigest(),
            original_account_count=old_count,
            original_encrypted_secrets_decrypted=old_tokens,
            original_default_account_count=old_default,
            pending_scheduled_mail_accounts_reconciled=expected_pending,
            original_database_tables_compared=three.compared_tables+tables,
            original_database_rows_compared=three.compared_rows+rows,
            original_stored_file_blobs_verified=three.verified_original_file_blobs,
            tracking_original_hmac_bytes_preserved=True,
        )
    except (
        FrozenMigrationParityDenied,FrozenFileStoreDenied,
        FrozenOperationalStateDenied,TrackingHmacRestartContinuityDenied,
        sqlite3.Error
    ) as exc:
        raise FrozenMailIdentityParityDenied(
            "four-store original mail/key migration parity cannot be proven"
        ) from exc


__all__=[
    "FrozenMailIdentityParityDenied","FrozenFourStoreParityV10",
    "prove_frozen_four_store_mail_identity_parity_v10",
]

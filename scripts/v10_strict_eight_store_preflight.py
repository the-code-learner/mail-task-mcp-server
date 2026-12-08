#!/usr/bin/env python3
"""Source-pinned original v9 eight-store OFFLINE no-loss migration verifier.

Extends mandatory FIVE original FileStore/Scheduler/Tracking/MailAccount/
Knowledge full-v3-backup parity with THREE previously unaccounted original
persistent SQLite stores: v9.6.3 MailboxCacheStore (headers/raw bodies/
remote-resources/metadata), v9.8.4 ContactBook (saved/ignored contacts,
owner/project/account notes) and v9.9 TrackingApprovalStore (one-use
approval intent, consumed/revoked history). Also requires exact original
binary UnsubscribeManager HMAC key raw bytes.

The original v3 backup manifest SHA MUST be pinned externally BEFORE the
stage exists. NO user email, private raw key, message or persistent path
leaves this verification. This NEVER constructs a v9 mutating writer,
contacts an SMTP/IMAP/network endpoint or authorizes a live cutover.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
from pathlib import Path
import sqlite3
import typing
from typing import Mapping
from urllib.parse import quote

from postmaster.core_candidate_copy_parity_v10 import (
    _check_frozen,_compare_one,FrozenMigrationParityDenied,
)
from postmaster.core_candidate_file_store_probe_v10 import (
    _hash_inode,_path,FrozenFileStoreDenied,
)
from postmaster.core_candidate_mail_identity_parity_v10 import (
    _private_bytes,FrozenMailIdentityParityDenied,
)
from v10_cutover_audit import V10DataAuditDenied
from v10_strict_five_store_preflight import (
    V10StrictFiveStoreDenied,audit_strict_five_store_v10_backup,
)
from v10_strict_four_store_preflight import (
    V10StrictFourStoreDenied,_resolve,_pinned_backup_records,_require_record,
)

_NEW_DATABASES=("mailbox_cache","contacts","tracking_approvals")
_KEY="unsubscribe"
_LEGACY_DEFAULT_ONLY={
    "contacts":"contacts-v984.db",
    "tracking_approvals":"tracking-approvals-v990.db",
}
_COLUMNS={
    "mailbox_cache":{
        "mailbox_cache_state":{
            "account_id","mailbox","uidvalidity","highest_uid",
            "message_count","last_sync_at",
        },
        "mailbox_cache_mailboxes":{
            "account_id","name","role","flags_json",
        },
        "mailbox_cache_messages":{
            "account_id","mailbox","uid","uid_int","header_bytes",
            "raw_bytes","body_text","body_html","seen","flags_json",
            "content_truncated","cached_at",
        },
        "mailbox_cache_remote_resources":{
            "cache_key","account_id","mailbox","uid","url_hash",
            "body","classification","tracking_score","fetched_at",
        },
        "mailbox_cache_meta":{"key","value"},
    },
    "contacts":{
        "contacts_v984":{
            "email","name","note","source_account_id","owner_id",
            "project_id","status","created_at","updated_at",
        },
    },
    "tracking_approvals":{
        "tracking_disable_approvals":{
            "id","intent_hash","operation","created_at","expires_at",
            "consumed_at","intent_summary",
        },
    },
}
_MAX_ROWS=150000
_MAX_BYTES=512*1024*1024


class V10StrictEightStoreDenied(V10DataAuditDenied):
    """Additional original v9 user mail/contacts/approval data cannot be proven."""


@dataclass(frozen=True)
class ExtraOriginalStateEvidenceV10:
    source_digest_sha256: str
    tables_compared: int
    original_rows_compared: int
    mailbox_messages: int
    mailbox_raw_bodies: int
    mailbox_remote_resources: int
    saved_contacts: int
    ignored_contacts: int
    tracking_approvals: int
    consumed_tracking_approvals: int
    unsubscribe_original_key_preserved: bool
    fully_source_pinned_offline_only: bool = True
    production_ready: bool = False


def _db_read(path:Path,max_bytes:int)->sqlite3.Connection:
    _check_frozen(
        path,_hash_inode(_path(path,directory=False),
                         max_bytes=max_bytes)[0],
        limit=max_bytes,
    )
    uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
    db=sqlite3.connect(uri,uri=True,timeout=4)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("BEGIN")
    if (
        db.execute("PRAGMA integrity_check").fetchone()[0]!="ok"
        or db.execute("PRAGMA foreign_key_check").fetchone() is not None
    ):
        db.close()
        raise V10StrictEightStoreDenied("original mailbox/contact/approval database corrupt")
    return db


def _audit_one(
    *,source:Path,target:Path,name:str,expected_sha:str,
    max_rows:int,max_bytes:int,
)->tuple[int,int,dict[str,int],str]:
    if name not in _NEW_DATABASES:
        raise V10StrictEightStoreDenied("unexpected original store type")
    original_digest=_check_frozen(source,expected_sha,limit=max_bytes)
    target_digest,_=_hash_inode(_path(target,directory=False),max_bytes=max_bytes)
    _check_frozen(target,target_digest,limit=max_bytes)
    if source.stat().st_ino==target.stat().st_ino and source.stat().st_dev==target.stat().st_dev:
        raise V10StrictEightStoreDenied("source and target are not independent stores")
    counts={}
    for path in (source,target):
        with closing(_db_read(path,max_bytes)) as db:
            tables={str(row[0]) for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if not set(_COLUMNS[name])<=tables:
                raise V10StrictEightStoreDenied(
                    "missing original store version/schema requires explicit legacy adapter"
                )
            for table,required in _COLUMNS[name].items():
                columns={str(row[1]) for row in db.execute(
                    "PRAGMA table_info("+table+")"
                )}
                if not required<=columns:
                    raise V10StrictEightStoreDenied(
                        "original persistent state column was dropped"
                    )
            if name=="mailbox_cache":
                if db.execute("""
                    SELECT 1 FROM mailbox_cache_messages
                    WHERE uid_int<0 OR account_id='' OR mailbox='' OR uid=''
                       OR (raw_bytes IS NOT NULL AND typeof(raw_bytes)!='blob')
                       OR (header_bytes IS NOT NULL AND typeof(header_bytes)!='blob')
                       OR seen NOT IN (0,1)
                       OR content_truncated NOT IN (0,1)
                    LIMIT 1
                """).fetchone():
                    raise V10StrictEightStoreDenied(
                        "original raw/parsed mailbox message data invalid"
                    )
                if db.execute("""
                    SELECT 1 FROM mailbox_cache_remote_resources
                    WHERE account_id='' OR mailbox='' OR uid=''
                       OR (body IS NOT NULL AND typeof(body)!='blob')
                    LIMIT 1
                """).fetchone():
                    raise V10StrictEightStoreDenied(
                        "original cached remote email resources invalid"
                    )
            elif name=="contacts":
                if db.execute(
                    "SELECT 1 FROM contacts_v984 "
                    "WHERE status NOT IN ('saved','ignored') OR email='' LIMIT 1"
                ).fetchone():
                    raise V10StrictEightStoreDenied(
                        "original ignored/saved contact identity invalid"
                    )
            elif name=="tracking_approvals":
                if db.execute(
                    "SELECT 1 FROM tracking_disable_approvals "
                    "WHERE id='' OR intent_hash='' OR operation='' "
                    "OR created_at='' OR expires_at='' LIMIT 1"
                ).fetchone():
                    raise V10StrictEightStoreDenied(
                        "original one-use tracking approval identity missing"
                    )
            if path==source:
                if name=="mailbox_cache":
                    counts["mailbox_messages"]=db.execute(
                        "SELECT COUNT(*) FROM mailbox_cache_messages"
                    ).fetchone()[0]
                    counts["mailbox_raw_bodies"]=db.execute(
                        "SELECT COUNT(*) FROM mailbox_cache_messages "
                        "WHERE raw_bytes IS NOT NULL"
                    ).fetchone()[0]
                    counts["mailbox_remote_resources"]=db.execute(
                        "SELECT COUNT(*) FROM mailbox_cache_remote_resources"
                    ).fetchone()[0]
                elif name=="contacts":
                    counts["saved_contacts"]=db.execute(
                        "SELECT COUNT(*) FROM contacts_v984 WHERE status='saved'"
                    ).fetchone()[0]
                    counts["ignored_contacts"]=db.execute(
                        "SELECT COUNT(*) FROM contacts_v984 WHERE status='ignored'"
                    ).fetchone()[0]
                else:
                    counts["tracking_approvals"]=db.execute(
                        "SELECT COUNT(*) FROM tracking_disable_approvals"
                    ).fetchone()[0]
                    counts["consumed_tracking_approvals"]=db.execute(
                        "SELECT COUNT(*) FROM tracking_disable_approvals "
                        "WHERE consumed_at IS NOT NULL"
                    ).fetchone()[0]
    tables,rows,typed_root=_compare_one(
        store=name,source=source,target=target,max_rows=max_rows,
    )
    _check_frozen(source,original_digest,limit=max_bytes)
    _check_frozen(target,target_digest,limit=max_bytes)
    if rows>max_rows:
        raise V10StrictEightStoreDenied("original mailbox/contacts audit partial")
    return tables,rows,counts,typed_root


def audit_strict_eight_store_v10_backup(
    *, backup:Path,stage:Path,expected_manifest_sha256:str,
    old_environment:Mapping[str,bytes],
    candidate_environment:Mapping[str,bytes],
    max_rows:int=_MAX_ROWS,max_db_bytes:int=_MAX_BYTES,
) -> dict[str,object]:
    """Full V3 source+target parity for FIVE original stores + THREE extras."""
    if (
        not isinstance(backup,Path) or not backup.is_absolute()
        or not isinstance(stage,Path) or not stage.is_absolute()
        or type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS
        or type(max_db_bytes) is not int or not 1<=max_db_bytes<=_MAX_BYTES
    ):
        raise V10StrictEightStoreDenied("bounded host-pinned full v9 backup required")
    try:
        # Never permit a partial (only new mail stores) proof to replace
        # the established five old Core/knowledge source checks.
        previous=audit_strict_five_store_v10_backup(
            backup=backup,stage=stage,
            expected_manifest_sha256=expected_manifest_sha256,
            old_environment=old_environment,
            candidate_environment=candidate_environment,
            max_rows=max_rows,max_db_bytes=max_db_bytes,
        )
        if (
            not previous.get("strict_five_store_source_pinned")
            or previous["live_cutover_authorized"]
        ):
            raise V10StrictEightStoreDenied("first five original source proofs absent")
        index=_pinned_backup_records(
            backup=backup,manifest_sha256=expected_manifest_sha256,
        )
        roots={}
        for name in _NEW_DATABASES:
            if name=="mailbox_cache":
                source,target,relative=_resolve(
                    key="MAILBOX_CACHE_DB_PATH",
                    old=old_environment,new=candidate_environment,
                    backup=backup,stage=stage,
                )
            else:
                # The ORIGINAL v9 constructors use these exact default
                # path parameters; neither class has an env-backed storage
                # setting. Custom injection requires an explicit adapter.
                relative=_LEGACY_DEFAULT_ONLY[name]
                source=backup/"data"/relative
                target=stage/"data"/relative
            original_sha=_require_record(
                index=index,relative=relative,kind="sqlite",
            )
            roots[name]=(source,target,original_sha)
        source_key,target_key,key_relative=_resolve(
            key="UNSUBSCRIBE_KEY_PATH",
            old=old_environment,new=candidate_environment,
            backup=backup,stage=stage,
        )
        trusted_key_sha=_require_record(
            index=index,relative=key_relative,kind="file",
        )
        old_key=_private_bytes(source_key,key_type="tracking")
        new_key=_private_bytes(target_key,key_type="tracking")
        if (
            len(old_key.strip())<32
            or not hmac.compare_digest(old_key,new_key)
            or not hmac.compare_digest(
                hashlib.sha256(old_key).hexdigest(),trusted_key_sha
            )
        ):
            raise V10StrictEightStoreDenied(
                "original unsubscribe HMAC capabilities lost after migration"
            )
        digests=[]
        all_counts={}
        total_tables=0
        total_rows=0
        for name in _NEW_DATABASES:
            source,target,pin=roots[name]
            tables,rows,counts,root=_audit_one(
                source=source,target=target,name=name,
                expected_sha=pin,max_rows=max_rows-total_rows,
                max_bytes=max_db_bytes,
            )
            total_tables+=tables
            total_rows+=rows
            all_counts.update(counts)
            digests.append((name,root))
        # Detect changes to any original source or key during proof, not
        # just before it. This still does not guarantee kernel-level
        # isolation of an actual production cutover.
        for name,(source,target,pin) in roots.items():
            _check_frozen(source,pin,limit=max_db_bytes)
        if (
            not hmac.compare_digest(
                _private_bytes(source_key,key_type="tracking"),old_key
            )
            or not hmac.compare_digest(
                _private_bytes(target_key,key_type="tracking"),old_key
            )
        ):
            raise V10StrictEightStoreDenied("original unsub key changed during audit")
        domain=hashlib.sha256(b"postmaster.v10.eight-store-original-mail-state.v1\0")
        for name,digest in digests:
            domain.update(name.encode("ascii")+bytes.fromhex(digest))
        domain.update(hashlib.sha256(old_key).digest())
        evidence=ExtraOriginalStateEvidenceV10(
            source_digest_sha256=domain.hexdigest(),
            tables_compared=total_tables,
            original_rows_compared=total_rows,
            mailbox_messages=all_counts.get("mailbox_messages",0),
            mailbox_raw_bodies=all_counts.get("mailbox_raw_bodies",0),
            mailbox_remote_resources=all_counts.get("mailbox_remote_resources",0),
            saved_contacts=all_counts.get("saved_contacts",0),
            ignored_contacts=all_counts.get("ignored_contacts",0),
            tracking_approvals=all_counts.get("tracking_approvals",0),
            consumed_tracking_approvals=all_counts.get("consumed_tracking_approvals",0),
            unsubscribe_original_key_preserved=True,
        )
        return {
            **previous,
            "strict_eight_store_source_pinned":True,
            "mailbox_original_messages":evidence.mailbox_messages,
            "mailbox_original_raw_bodies":evidence.mailbox_raw_bodies,
            "mailbox_original_remote_resources":evidence.mailbox_remote_resources,
            "contacts_original_saved":evidence.saved_contacts,
            "contacts_original_ignored":evidence.ignored_contacts,
            "tracking_original_one_use_approvals":evidence.tracking_approvals,
            "tracking_original_consumed_approvals":evidence.consumed_tracking_approvals,
            "unsubscribe_original_key_bytes_preserved":
                evidence.unsubscribe_original_key_preserved,
            "additional_original_tables_compared":evidence.tables_compared,
            "additional_original_rows_compared":evidence.original_rows_compared,
            "requires_any_other_original_store_or_secret_adapter":True,
            "live_cutover_authorized":False,
        }
    except (
        V10StrictFiveStoreDenied,V10StrictFourStoreDenied,
        FrozenMigrationParityDenied,FrozenFileStoreDenied,
        FrozenMailIdentityParityDenied,sqlite3.Error,OSError,
        UnicodeError,TypeError,
    ) as exc:
        raise V10StrictEightStoreDenied(
            "original v9 mailbox, contacts, tracking approval or unsubscribe data not preserved"
        ) from exc


__all__=[
    "V10StrictEightStoreDenied",
    "ExtraOriginalStateEvidenceV10",
    "audit_strict_eight_store_v10_backup",
]

"""Lossless original-v9 instance-global ContactBook evidence archive in native Core.

"ignored" is a candidate-discovery preference, NOT an unsubscribe or
an outbound consent signal. Never join these records to project grants,
MCP write permissions, SMTP policy or original v9 mail constructors.

Only the original local operator may import exact original state from a
separately verified v9-to-v10 immutable staging snapshot. All names,
notes, addresses and scope labels remain encrypted in new Core-only
SQLite, with immutable per-source snapshots and original-key HMAC.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import time
from typing import Any

from cryptography.fernet import InvalidToken
from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import NativeV10MailDrafts,_ADDRESS,_bytes
from .v10_core_migrated_read import NativeV10MigratedReader

_MAX_ROWS=2000
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_STATES=frozenset({"saved","ignored"})
_DOMAIN=b"original-v9-contacts-v984-v1"
_KEYS=frozenset({
    "email","name","note","source_account_id","owner_id",
    "project_id","status","created_at","updated_at",
})


class NativeV10LegacyContactsDenied(PermissionError):
    """Original ContactBook evidence is incomplete, unsafe or unavailable."""


def _check_value(value:Any,*,limit:int,control:bool=True)->str:
    if (
        not isinstance(value,str) or len(value)>limit
        or "\x00" in value or "\r" in value
        or (control and any(ord(c)<32 or ord(c)==127 for c in value))
    ):
        raise NativeV10LegacyContactsDenied(
            "original v9 ContactBook record cannot be authenticated"
        )
    return value


def _document(*,source_sha256:str,items:Any)->dict:
    if (
        not isinstance(source_sha256,str)
        or not _DIGEST.fullmatch(source_sha256)
        or not isinstance(items,list)
        or len(items)>_MAX_ROWS
    ):
        raise NativeV10LegacyContactsDenied(
            "complete bounded original ContactBook snapshot required"
        )
    validated=[]
    seen=set()
    for item in items:
        if not isinstance(item,dict) or set(item)!=_KEYS:
            raise NativeV10LegacyContactsDenied(
                "invalid original contact record schema"
            )
        email=item["email"]
        if (
            not isinstance(email,str) or not _ADDRESS.fullmatch(email)
            or email!=email.casefold() or email in seen
            or item["status"] not in _STATES
        ):
            raise NativeV10LegacyContactsDenied(
                "unsupported or duplicate original contact identity"
            )
        seen.add(email)
        clean={"email":email,"status":item["status"]}
        for key,maximum,control in (
            ("name",200,False),("note",2000,False),
            ("source_account_id",128,True),("owner_id",128,True),
            ("project_id",128,True),("created_at",100,True),
            ("updated_at",100,True),
        ):
            clean[key]=_check_value(
                item[key],limit=maximum,control=control,
            )
        validated.append(clean)
    return {
        "format":1,
        "semantics":"original_v9_contacts_are_organizational_not_send_permission",
        "original_v9_scope":"instance_global",
        "source_sha256":source_sha256,
        "items":sorted(validated,key=lambda x:x["email"]),
    }


class NativeV10LegacyContactsArchive:
    """Immutable original-v9 contact snapshots, operator-only, never SMTP."""

    def __init__(
        self,*,broker:PermissionBroker,drafts:NativeV10MailDrafts,
        reader:NativeV10MigratedReader,caller:TrustedCaller,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(caller,TrustedCaller)
            or drafts._caller!=caller or reader._caller!=caller
            or drafts._reader is not reader or drafts._broker is not broker
        ):
            raise NativeV10LegacyContactsDenied(
                "original ContactBook snapshot requires matching native Core authority"
            )
        reader._require_local_instance_mail_operator()
        self._broker=broker
        self._drafts=drafts
        self._reader=reader
        self._caller=caller
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_original_contacts_snapshots (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL CHECK(generation>=1),
                    entries_ciphertext BLOB NOT NULL,
                    entries_hmac TEXT NOT NULL,
                    saved_count INTEGER NOT NULL CHECK(saved_count>=0),
                    ignored_count INTEGER NOT NULL CHECK(ignored_count>=0),
                    imported_unix INTEGER NOT NULL,
                    PRIMARY KEY(owner_id,tenant_id,source_sha256),
                    UNIQUE(owner_id,tenant_id,generation)
                );
            """)
            for row in db.execute(
                "SELECT * FROM v10_core_original_contacts_snapshots"
            ):
                self._validated_row(row)

    def _tag(
        self,*,owner:str,tenant:str,source_sha256:str,
        generation:int,plaintext:bytes,
    )->str:
        return self._drafts._review_hmac(_DOMAIN,_bytes({
            "owner_id":owner,"tenant_id":tenant,
            "source_sha256":source_sha256,
            "generation":generation,
            "content_sha256":hashlib.sha256(plaintext).hexdigest(),
        }))

    def _validated_row(self,row:sqlite3.Row)->dict:
        if (
            not isinstance(row["owner_id"],str) or not row["owner_id"]
            or not isinstance(row["tenant_id"],str) or not row["tenant_id"]
            or not isinstance(row["source_sha256"],str)
            or not _DIGEST.fullmatch(row["source_sha256"])
            or type(row["generation"]) is not int or row["generation"]<1
        ):
            raise NativeV10LegacyContactsDenied(
                "original contact snapshot scope or generation corrupted"
            )
        try:
            plaintext=self._drafts._cipher.decrypt(bytes(row["entries_ciphertext"]))
            expected=self._tag(
                owner=row["owner_id"],tenant=row["tenant_id"],
                source_sha256=row["source_sha256"],
                generation=row["generation"],plaintext=plaintext,
            )
            if (
                not isinstance(row["entries_hmac"],str)
                or not hmac.compare_digest(expected,row["entries_hmac"])
            ):
                raise NativeV10LegacyContactsDenied(
                    "original contact snapshot scope/HMAC mismatch"
                )
            payload=json.loads(plaintext)
            if not isinstance(payload,dict) or set(payload)!={
                "format","semantics","original_v9_scope",
                "source_sha256","items",
            }:
                raise NativeV10LegacyContactsDenied(
                    "noncanonical original contact evidence format"
                )
            canonical=_document(
                source_sha256=payload["source_sha256"],items=payload["items"],
            )
            if (
                canonical!=payload or _bytes(canonical)!=plaintext
                or canonical["source_sha256"]!=row["source_sha256"]
                or sum(x["status"]=="saved" for x in canonical["items"])
                    !=row["saved_count"]
                or sum(x["status"]=="ignored" for x in canonical["items"])
                    !=row["ignored_count"]
            ):
                raise NativeV10LegacyContactsDenied(
                    "original contact payload or counts do not authenticate"
                )
            return canonical
        except (InvalidToken,KeyError,ValueError,TypeError,
                UnicodeDecodeError) as exc:
            raise NativeV10LegacyContactsDenied(
                "original ContactBook cannot be decrypted"
            ) from exc

    def _source_sha(self)->str:
        self._reader._require_local_instance_mail_operator()
        self._reader._check()
        path=self._reader._paths["contacts"]
        try:
            fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
            try:
                entry=os.fstat(fd)
                if (
                    not stat.S_ISREG(entry.st_mode)
                    or entry.st_nlink!=1
                    or entry.st_uid!=self._reader._evidence.runtime_uid
                ):
                    raise NativeV10LegacyContactsDenied(
                        "original verified contact inode unavailable"
                    )
                sha=hashlib.sha256()
                while True:
                    data=os.read(fd,131072)
                    if not data:
                        break
                    sha.update(data)
                return sha.hexdigest()
            finally:
                os.close(fd)
        except OSError as exc:
            raise NativeV10LegacyContactsDenied(
                "original migrated v9 contacts file not available"
            ) from exc

    def _inventory(self)->dict:
        self._reader._require_local_instance_mail_operator()
        source_sha=self._source_sha()
        with self._reader._database("contacts") as db:
            if db is None:
                raise NativeV10LegacyContactsDenied(
                    "original v9 contacts source missing; do not claim empty/reconciled"
                )
            columns={str(x["name"]) for x in db.execute(
                "PRAGMA table_info(contacts_v984)"
            )}
            if not _KEYS.issubset(columns):
                raise NativeV10LegacyContactsDenied(
                    "original ContactBook schema not fully available"
                )
            rows=db.execute(
                "SELECT email,name,note,source_account_id,owner_id,"
                "project_id,status,created_at,updated_at "
                "FROM contacts_v984 ORDER BY email LIMIT ?",
                (_MAX_ROWS+1,),
            ).fetchall()
            if len(rows)>_MAX_ROWS:
                raise NativeV10LegacyContactsDenied(
                    "original global contacts exceed bounded proof snapshot"
                )
            items=[dict(row) for row in rows]
        document=_document(source_sha256=source_sha,items=items)
        # Re-authenticate the exact original inode after the read; any
        # concurrent original stage mutation refuses before any writes.
        if self._source_sha()!=source_sha:
            raise NativeV10LegacyContactsDenied(
                "staged original contacts changed during immutable inventory"
            )
        return document

    @staticmethod
    def _receipt(document:dict)->dict:
        rows=document["items"]
        return {
            "ok":True,
            "original_v9_contacts_source_sha256":document["source_sha256"],
            "original_v9_global_contact_rows":len(rows),
            "original_v9_global_saved_count":sum(
                x["status"]=="saved" for x in rows
            ),
            "original_v9_global_ignored_count":sum(
                x["status"]=="ignored" for x in rows
            ),
            "original_v9_scope_is_instance_global":True,
            "original_contact_owner_project_labels_not_acl":True,
            "ignored_is_discovery_preference_not_unsubscribe":True,
            "original_contacts_do_not_authorize_sending":True,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "smtp_send_possible":False,
            "approved_to_send":False,
            "live_cutover_authorized":False,
        }

    def audit(self)->dict:
        """Counts-only original source inventory; no Core-private append."""
        return self._receipt(self._inventory())

    def archive_by_host(
        self,*,expected_generation:int,authorized_operator:str,
        operator_confirmed:bool,
    )->dict:
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_generation) is not int
            or expected_generation<0
        ):
            raise NativeV10LegacyContactsDenied(
                "exact original host scope and revision required"
            )
        document=self._inventory()
        digest=document["source_sha256"]
        encoded=_bytes(document)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute(
                "SELECT * FROM v10_core_original_contacts_snapshots "
                "WHERE owner_id=? AND tenant_id=? AND source_sha256=?",
                (self._caller.principal_id,self._caller.tenant_id,digest),
            ).fetchone()
            version=db.execute(
                "SELECT COALESCE(MAX(generation),0) AS generation "
                "FROM v10_core_original_contacts_snapshots "
                "WHERE owner_id=? AND tenant_id=?",
                (self._caller.principal_id,self._caller.tenant_id),
            ).fetchone()["generation"]
            if version!=expected_generation:
                raise NativeV10LegacyContactsDenied(
                    "stale original-v9 ContactBook snapshot generation"
                )
            if existing is not None:
                original=self._validated_row(existing)
                if _bytes(original)!=encoded:
                    raise NativeV10LegacyContactsDenied(
                        "original ContactBook digest collision"
                    )
                imported=False
            else:
                version+=1
                ciphertext=self._drafts._cipher.encrypt(encoded)
                tag=self._tag(
                    owner=self._caller.principal_id,
                    tenant=self._caller.tenant_id,
                    source_sha256=digest,generation=version,
                    plaintext=encoded,
                )
                counts=self._receipt(document)
                db.execute(
                    "INSERT INTO v10_core_original_contacts_snapshots("
                    "owner_id,tenant_id,source_sha256,generation,"
                    "entries_ciphertext,entries_hmac,saved_count,"
                    "ignored_count,imported_unix) VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        self._caller.principal_id,self._caller.tenant_id,
                        digest,version,ciphertext,tag,
                        counts["original_v9_global_saved_count"],
                        counts["original_v9_global_ignored_count"],
                        int(time.time()),
                    ),
                )
                imported=True
        return {
            **self._receipt(document),
            "original_v9_contacts_archived":True,
            "new_private_snapshot_added":imported,
            "original_contact_snapshot_generation":version,
            "all_staged_original_v9_rows_intact":True,
            "separate_encrypted_original_contact_history":True,
            "not_a_recipient_suppression_or_sender_consent":True,
        }


__all__=["NativeV10LegacyContactsArchive","NativeV10LegacyContactsDenied"]

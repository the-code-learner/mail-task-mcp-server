"""Encrypted, Core-local OSS v10 mail DRAFTS; absolutely no SMTP/IMAP.

Original v9 MailAccountStore is only accessed through the independently
admitted, read-only native Core metadata reader. No v9 constructor or mail
client is imported. This distinct v10 private security database stores
only Fernet ciphertext for message content; the separate 0600 key never
appears in SQLite, MCP output or logs.

This is NOT a hosted provider Drafts folder and NEVER authorizes sending.
Only the trusted local Core owner process, explicitly opted in to
instance-global mail accounts, may create/retrieve/modify these drafts.
Plugins, WIT guests and unauthenticated remote callers get no entrypoint.
"""
from __future__ import annotations

import hashlib
import hmac
from email.message import EmailMessage
from .smtp_charset_compat import prepare_smtp_mime
from email.policy import SMTP
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
from typing import Any

from cryptography.fernet import Fernet,InvalidToken

from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_migrated_read import NativeV10MigratedReader

_ADDRESS=re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}\Z")
_KEY=re.compile(r"[A-Za-z0-9_.:@-]{12,128}\Z")
_DRAFT=re.compile(r"dft_[a-f0-9]{32}\Z")
_MAX_BODY=200000
_MAX_DRAFTS=1000


class NativeV10MailDraftDenied(PermissionError):
    """No mutation or plaintext is allowed outside the exact owner/group."""


def _text(value:Any,*,max_chars:int,allow_empty:bool=False)->str:
    if not isinstance(value,str) or len(value)>max_chars:
        raise NativeV10MailDraftDenied("invalid email draft text size")
    if not allow_empty and not value.strip():
        raise NativeV10MailDraftDenied("required draft field missing")
    if "\x00" in value or "\r" in value:
        raise NativeV10MailDraftDenied("unsafe original email content")
    return value


def _addresses(value:Any,*,required:bool=False)->list[str]:
    if not isinstance(value,list) or len(value)>50:
        raise NativeV10MailDraftDenied("bounded recipient array required")
    result=[]
    unique=set()
    for addr in value:
        if not isinstance(addr,str) or not _ADDRESS.fullmatch(addr):
            raise NativeV10MailDraftDenied("invalid recipient address")
        normalized=addr.casefold()
        if normalized in unique:
            continue
        unique.add(normalized)
        result.append(addr)
    if required and not result:
        raise NativeV10MailDraftDenied("at least one recipient required")
    return result


def _draft_payload(
    *,account_id:str,to:list[str],cc:list[str]|None,
    bcc:list[str]|None,subject:str,text_body:str,
    html_body:str,
)->dict[str,Any]:
    if (
        not isinstance(account_id,str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",account_id)
    ):
        raise NativeV10MailDraftDenied("existing original sender account ID required")
    subject=_text(subject,max_chars=255)
    if "\n" in subject or any(ord(c)<32 or ord(c)==127 for c in subject):
        raise NativeV10MailDraftDenied("header injection in draft subject denied")
    text_body=_text(text_body,max_chars=_MAX_BODY,allow_empty=True)
    html_body=_text(html_body,max_chars=_MAX_BODY,allow_empty=True)
    if not text_body and not html_body:
        raise NativeV10MailDraftDenied("draft requires actual text or HTML content")
    recipients={
        "to":_addresses(to,required=True),
        "cc":_addresses([] if cc is None else cc),
        "bcc":_addresses([] if bcc is None else bcc),
    }
    total=sum(len(v) for v in recipients.values())
    if total>50:
        raise NativeV10MailDraftDenied("too many original draft recipients")
    ids=[v.casefold() for a in recipients.values() for v in a]
    if len(set(ids))!=len(ids):
        raise NativeV10MailDraftDenied(
            "same recipient in multiple To/Cc/Bcc categories"
        )
    return {
        "account_id":account_id,
        **recipients,
        "subject":subject,
        "text_body":text_body,
        "html_body":html_body,
    }


def _bytes(value:dict[str,Any])->bytes:
    return json.dumps(
        value,sort_keys=True,ensure_ascii=False,
        separators=(",",":"),
    ).encode("utf-8")


class NativeV10MailDrafts:
    """Atomic encrypted draft store on original private Core Broker SQLite."""

    def __init__(
        self, *,broker:PermissionBroker,
        reader:NativeV10MigratedReader,
        caller:TrustedCaller,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(caller,TrustedCaller)
        ):
            raise NativeV10MailDraftDenied("host trusted original Core draft store required")
        if reader._caller!=caller:
            raise NativeV10MailDraftDenied("caller context does not match Core reader")
        reader._require_local_instance_mail_operator()
        self._broker=broker
        self._reader=reader
        self._caller=caller
        key_path=broker._path.parent/"v10-mail-drafts-fernet.key"
        parent=key_path.parent
        owner=parent.stat()
        if (
            parent.is_symlink() or not stat.S_ISDIR(owner.st_mode)
            or owner.st_uid!=os.geteuid()
            or stat.S_IMODE(owner.st_mode)&0o077
            or key_path.is_symlink()
        ):
            raise NativeV10MailDraftDenied("nonprivate original Core key directory")
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_mail_drafts (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    payload_ciphertext BLOB NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('draft','discarded')),
                    revision INTEGER NOT NULL,
                    created_unix INTEGER NOT NULL,
                    updated_unix INTEGER NOT NULL,
                    UNIQUE(tenant_id,owner_id,idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS idx_v10_core_mail_drafts_scope
                  ON v10_core_mail_drafts(tenant_id,owner_id,state,updated_unix);
            """)
            existing=int(db.execute(
                "SELECT COUNT(*) FROM v10_core_mail_drafts"
            ).fetchone()[0])
            # The SAME Fernet key authenticates private recipient policy,
            # local opt-out evidence, review receipts and HMAC migration
            # markers, even when NO draft row has ever been created.
            # Restoring only SQLite while silently minting a new key
            # would orphan this material. Never create that false state.
            protected_tables={
                "v10_core_mail_draft_key_format",
                "v10_core_recipient_policy",
                "v10_core_local_optouts",
                "v10_core_original_contacts_snapshots",
                "v10_core_original_suppression_manifests",
                "v10_core_original_suppression_pages",
                "v10_core_original_suppression_bindings",
                "v10_core_signed_provider_batches",
                "v10_mail_send_review_requests",
            }
            known_tables={
                str(row[0]) for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            original_key_references=0
            for table in sorted(protected_tables & known_tables):
                original_key_references+=int(db.execute(
                    "SELECT COUNT(*) FROM "+table,
                ).fetchone()[0])
        if not key_path.exists():
            if existing or original_key_references:
                raise NativeV10MailDraftDenied(
                    "original Core key missing but encrypted/HMAC state remains; "
                    "restore the exact original key, never replace it"
                )
            # O_EXCL means concurrent Core boot cannot overwrite an
            # existing key; never follow a key-file symlink.
            try:
                fd=os.open(
                    key_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|
                    getattr(os,"O_NOFOLLOW",0),0o600,
                )
            except FileExistsError:
                fd=None
            if fd is not None:
                try:
                    key=Fernet.generate_key()
                    os.write(fd,key)
                    os.fsync(fd)
                finally:
                    os.close(fd)
        try:
            fd=os.open(key_path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
            try:
                s=os.fstat(fd)
                if (
                    not stat.S_ISREG(s.st_mode)
                    or s.st_nlink!=1
                    or s.st_uid!=os.geteuid()
                    or stat.S_IMODE(s.st_mode)&0o077
                    or s.st_size!=44
                ):
                    raise NativeV10MailDraftDenied(
                        "original Core encrypted draft key owner/format invalid"
                    )
                with os.fdopen(fd,"rb",closefd=False) as stream:
                    material=stream.read(45)
            finally:
                os.close(fd)
            if len(material)!=44:
                raise NativeV10MailDraftDenied("invalid Core mail draft key")
            self._cipher=Fernet(material)
            # Derive a distinct keyed commitment domain for frozen
            # send-review intents. Only the original Core ever knows
            # this key; no plaintext idempotency or recipient fingerprint
            # is stored in the publicly inspectable review table.
            self._review_secret=hmac.new(
                material,b"postmaster-v10-private-review-key-v1",
                hashlib.sha256,
            ).digest()
            self._migrate_original_idempotency_keys_if_needed()
        except (OSError,ValueError) as exc:
            raise NativeV10MailDraftDenied(
                "encrypted draft key unavailable; restore previous key"
            ) from exc

    def _check(self)->None:
        self._reader._require_local_instance_mail_operator()

    def _review_hmac(self,domain:bytes,raw:bytes)->str:
        self._check()
        if (
            not isinstance(domain,bytes) or not isinstance(raw,bytes)
            or len(domain)>80 or len(raw)>1024*1024
        ):
            raise NativeV10MailDraftDenied(
                "invalid private send review commitment"
            )
        return hmac.new(
            self._review_secret,
            b"postmaster-v10-review-v1\x00"+domain+b"\x00"+raw,
            hashlib.sha256,
        ).hexdigest()

    def _migrate_original_idempotency_keys_if_needed(self)->None:
        """One-time lossless schema-tagged native draft key privacy upgrade.

        Earlier DEVELOPMENT v10 draft prototypes stored client-provided
        idempotency keys in a plaintext SQLite column. The immutable
        sender/draft identity, complete Fernet ciphertext and revision
        must NEVER change. For an existing draft table with no schema
        marker, transform ONLY the key column into keyed HMACs under one
        original Core Broker BEGIN IMMEDIATE transaction. A singleton
        schema marker records completion atomically with the changes;
        never interpret a guessed h1: key value as already migrated.
        """
        with self._broker._lock,self._broker._connect() as db:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS v10_core_mail_draft_key_format (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    version INTEGER NOT NULL CHECK(version=1)
                )
            """)
            markers=db.execute(
                "SELECT id,version FROM v10_core_mail_draft_key_format"
            ).fetchall()
            if not markers:
                records=db.execute(
                    "SELECT id,idempotency_key FROM v10_core_mail_drafts"
                ).fetchall()
                for record in records:
                    original=record["idempotency_key"]
                    if (
                        not isinstance(original,str)
                        or not _KEY.fullmatch(original)
                        or re.fullmatch(r"h1:[0-9a-f]{64}",original)
                    ):
                        raise NativeV10MailDraftDenied(
                            "original native draft idempotency key invalid"
                        )
                    encrypted_hash="h1:"+self._review_hmac(
                        b"draft-client-idempotency",original.encode("utf-8"),
                    )
                    db.execute(
                        "UPDATE v10_core_mail_drafts SET idempotency_key=? "
                        "WHERE id=? AND idempotency_key=?",
                        (encrypted_hash,record["id"],original),
                    )
                db.execute(
                    "INSERT INTO v10_core_mail_draft_key_format(id,version) "
                    "VALUES(1,1)"
                )
            elif len(markers)!=1 or markers[0]["id"]!=1 or markers[0]["version"]!=1:
                raise NativeV10MailDraftDenied(
                    "unrecognized original private draft key format"
                )
            for item in db.execute(
                "SELECT idempotency_key FROM v10_core_mail_drafts"
            ):
                stored=item["idempotency_key"]
                if (
                    not isinstance(stored,str)
                    or not re.fullmatch(r"h1:[0-9a-f]{64}",stored)
                ):
                    raise NativeV10MailDraftDenied(
                        "native draft idempotency must be HMAC protected"
                    )

    def _load(self,row:sqlite3.Row)->dict:
        try:
            data=self._cipher.decrypt(bytes(row["payload_ciphertext"]))
            if hashlib.sha256(data).hexdigest()!=row["payload_sha256"]:
                raise NativeV10MailDraftDenied("encrypted draft metadata mismatch")
            payload=json.loads(data)
            if not isinstance(payload,dict):
                raise ValueError("invalid payload")
            return payload
        except (InvalidToken,ValueError,TypeError,UnicodeDecodeError) as exc:
            raise NativeV10MailDraftDenied(
                "encrypted mail draft cannot be authenticated"
            ) from exc

    def _view(self,row:sqlite3.Row,*,full:bool=False)->dict:
        item={
            "draft_id":row["id"],
            "state":row["state"],
            "revision":row["revision"],
            "created_unix":row["created_unix"],
            "updated_unix":row["updated_unix"],
            "read_only_original_v9":True,
            "smtp_send_authorized":False,
            "smtp_send_possible":False,
        }
        if row["state"]!="draft":
            return item
        payload=self._load(row)
        if full:
            item["message"]=payload
        else:
            item.update({
                "account_id":payload["account_id"],
                "subject":payload["subject"],
                "recipient_count":sum(len(payload[k]) for k in ("to","cc","bcc")),
            })
        return item

    def _existing(self,db:sqlite3.Connection,draft_id:str)->sqlite3.Row:
        if not isinstance(draft_id,str) or not _DRAFT.fullmatch(draft_id):
            raise NativeV10MailDraftDenied("invalid native Core draft ID")
        row=db.execute(
            "SELECT * FROM v10_core_mail_drafts "
            "WHERE id=? AND tenant_id=? AND owner_id=?",
            (draft_id,self._caller.tenant_id,self._caller.principal_id),
        ).fetchone()
        if row is None:
            raise NativeV10MailDraftDenied("mail draft not found in current project")
        return row

    def create(
        self, *,account_id:str,to:list[str],subject:str,text_body:str,
        html_body:str="",cc:list[str]|None=None,bcc:list[str]|None=None,
        idempotency_key:str,
    )->dict:
        self._check()
        if not isinstance(idempotency_key,str) or not _KEY.fullmatch(idempotency_key):
            raise NativeV10MailDraftDenied("explicit stable draft idempotency key required")
        payload=_draft_payload(
            account_id=account_id,to=to,cc=cc,bcc=bcc,
            subject=subject,text_body=text_body,html_body=html_body,
        )
        self._reader.assert_mail_account_for_draft(account_id)
        plaintext=_bytes(payload)
        digest=hashlib.sha256(plaintext).hexdigest()
        private_idempotency="h1:"+self._review_hmac(
            b"draft-client-idempotency",
            idempotency_key.encode("utf-8"),
        )
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute(
                "SELECT * FROM v10_core_mail_drafts "
                "WHERE tenant_id=? AND owner_id=? AND idempotency_key=?",
                (self._caller.tenant_id,self._caller.principal_id,private_idempotency),
            ).fetchone()
            if existing is not None:
                if existing["state"]!="draft" or existing["payload_sha256"]!=digest:
                    raise NativeV10MailDraftDenied(
                        "draft idempotency key reused for different content/state"
                    )
                # Inspect ciphertext in case stored row/owner was tampered.
                self._load(existing)
                return self._view(existing)
            count=db.execute(
                "SELECT COUNT(*) FROM v10_core_mail_drafts "
                "WHERE tenant_id=? AND owner_id=? AND state='draft'",
                (self._caller.tenant_id,self._caller.principal_id),
            ).fetchone()[0]
            if count>=_MAX_DRAFTS:
                raise NativeV10MailDraftDenied("owner has too many staged drafts")
            now=int(time.time())
            draft_id="dft_"+secrets.token_hex(16)
            db.execute(
                "INSERT INTO v10_core_mail_drafts("
                "id,owner_id,tenant_id,idempotency_key,payload_sha256,"
                "payload_ciphertext,state,revision,created_unix,updated_unix)"
                " VALUES(?,?,?,?,?,?,'draft',1,?,?)",
                (
                    draft_id,self._caller.principal_id,self._caller.tenant_id,
                    private_idempotency,digest,self._cipher.encrypt(plaintext),
                    now,now,
                ),
            )
            return {
                "draft_id":draft_id,"state":"draft","revision":1,
                "account_id":account_id,"subject":payload["subject"],
                "recipient_count":sum(len(payload[x]) for x in ("to","cc","bcc")),
                "read_only_original_v9":True,
                "smtp_send_authorized":False,
                "smtp_send_possible":False,
            }

    def list(self,*,limit:int=20,offset:int=0)->dict:
        self._check()
        if (
            type(limit) is not int or not 1<=limit<=100
            or type(offset) is not int or not 0<=offset<=10000
        ):
            raise NativeV10MailDraftDenied("bounded drafts pagination required")
        with self._broker._lock,self._broker._connect() as db:
            rows=db.execute(
                "SELECT * FROM v10_core_mail_drafts "
                "WHERE tenant_id=? AND owner_id=? AND state='draft' "
                "ORDER BY updated_unix DESC,id DESC LIMIT ? OFFSET ?",
                (self._caller.tenant_id,self._caller.principal_id,limit,offset),
            ).fetchall()
            return {
                "ok":True,"drafts":[self._view(x) for x in rows],
                "limit":limit,"offset":offset,
                "more_possible":len(rows)==limit,
                "smtp_send_possible":False,
            }

    def get(self,*,draft_id:str)->dict:
        self._check()
        with self._broker._lock,self._broker._connect() as db:
            row=self._existing(db,draft_id)
            if row["state"]!="draft":
                raise NativeV10MailDraftDenied("discarded draft cannot be retrieved")
            return self._view(row,full=True)

    def preview_mime(self,*,draft_id:str)->dict:
        """Deterministic, local RFC 5322/MIME preview; NEVER SMTP delivery.

        The From address is derived from the verified original account,
        not agent input. Bcc recipients intentionally remain absent from
        RFC message headers (visible separately only in the owning
        encrypted draft). Date/Message-ID are not generated because
        this is NOT a frozen or authorized outbound transmission.
        """
        self._check()
        record=self.get(draft_id=draft_id)
        payload=record["message"]
        sender=self._reader.assert_mail_account_for_draft(
            payload["account_id"],
        )
        if not isinstance(sender,str) or not _ADDRESS.fullmatch(sender):
            raise NativeV10MailDraftDenied(
                "original sender header is not a validated email address"
            )
        # Validate this decrypted payload again: modified/corrupt legacy
        # state must not escape the MIME preview boundary.
        validated=_draft_payload(
            account_id=payload["account_id"],
            to=payload["to"],cc=payload["cc"],bcc=payload["bcc"],
            subject=payload["subject"],text_body=payload["text_body"],
            html_body=payload["html_body"],
        )
        msg=EmailMessage(policy=SMTP)
        msg["From"]=sender
        msg["To"]=", ".join(validated["to"])
        if validated["cc"]:
            msg["Cc"]=", ".join(validated["cc"])
        msg["Subject"]=validated["subject"]
        if validated["text_body"] and validated["html_body"]:
            msg.set_content(validated["text_body"],charset="utf-8")
            msg.add_alternative(
                validated["html_body"],subtype="html",
                charset="utf-8",
            )
            # Python's email flattening otherwise generates a random
            # MIME boundary. A stable boundary makes preview digests
            # reproducible WITHOUT claiming a delivery Message-ID.
            digest=hashlib.sha256(_bytes(validated)).hexdigest()
            msg.set_boundary("=_postmaster_v10_preview_"+digest[:32])
        elif validated["html_body"]:
            msg.set_content(
                validated["html_body"],subtype="html",charset="utf-8",
            )
        else:
            msg.set_content(validated["text_body"],charset="utf-8")
        # Even with Unicode Subject/display names, standard RFC2047
        # and MIME CTE must be fully ASCII-safe. Ordinary original v9
        # sender/recipient mailboxes never need SMTPUTF8, which the
        # real configured Hostinger EHLO does NOT advertise.
        compat=prepare_smtp_mime(
            msg,sender=sender,
            recipients=(
                validated["to"]+validated["cc"]+validated["bcc"]
            ),features={},
        )
        raw=compat.wire
        if b"\r\nBcc:" in raw or b"\nBcc:" in raw:
            raise NativeV10MailDraftDenied("Bcc leaked into MIME preview")
        return {
            "ok":True,"draft_id":draft_id,
            "revision":record["revision"],
            "subject":validated["subject"],
            "account_id":validated["account_id"],
            "to":validated["to"],
            "cc":validated["cc"],
            "bcc_recipient_count":len(validated["bcc"]),
            "mime_sha256":hashlib.sha256(raw).hexdigest(),
            "mime_seven_bit_transport_compatible":compat.seven_bit_wire,
            "smtp_utf8_envelope_required":compat.smtputf8_required,
            "body_8bitmime_required":compat.body_8bitmime_required,
            "mime_only_compatibility_is_not_send_authorization":True,
            "mime_octets":len(raw),
            "mime_text_excerpt":raw[:4096].decode("utf-8",errors="replace"),
            "excerpt_is_not_safe_html":True,
            "has_html_alternative":bool(validated["html_body"]),
            "preview_only":True,
            "smtp_send_authorized":False,
            "smtp_send_possible":False,
        }

    def revise(
        self, *,draft_id:str,expected_revision:int,account_id:str,
        to:list[str],subject:str,text_body:str,html_body:str="",
        cc:list[str]|None=None,bcc:list[str]|None=None,
    )->dict:
        self._check()
        if type(expected_revision) is not int or expected_revision<1:
            raise NativeV10MailDraftDenied("exact earlier revision required")
        payload=_draft_payload(
            account_id=account_id,to=to,cc=cc,bcc=bcc,
            subject=subject,text_body=text_body,html_body=html_body,
        )
        self._reader.assert_mail_account_for_draft(account_id)
        raw=_bytes(payload)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._existing(db,draft_id)
            if row["state"]!="draft" or row["revision"]!=expected_revision:
                raise NativeV10MailDraftDenied("draft revision stale or discarded")
            self._load(row)
            result=db.execute(
                "UPDATE v10_core_mail_drafts "
                "SET payload_sha256=?,payload_ciphertext=?,"
                "revision=revision+1,updated_unix=? "
                "WHERE id=? AND owner_id=? AND tenant_id=? "
                "AND revision=? AND state='draft'",
                (
                    hashlib.sha256(raw).hexdigest(),
                    self._cipher.encrypt(raw),int(time.time()),draft_id,
                    self._caller.principal_id,self._caller.tenant_id,
                    expected_revision,
                ),
            )
            if result.rowcount!=1:
                raise NativeV10MailDraftDenied("draft compare-and-swap failed")
        return {
            "draft_id":draft_id,"state":"draft",
            "revision":expected_revision+1,
            "smtp_send_authorized":False,"smtp_send_possible":False,
        }

    def discard(self,*,draft_id:str,expected_revision:int)->dict:
        self._check()
        if type(expected_revision) is not int or expected_revision<1:
            raise NativeV10MailDraftDenied("exact earlier draft revision required")
        tombstone=_bytes({"discarded":True})
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._existing(db,draft_id)
            if row["state"]!="draft" or row["revision"]!=expected_revision:
                raise NativeV10MailDraftDenied("draft revision stale or discarded")
            self._load(row)
            changed=db.execute(
                "UPDATE v10_core_mail_drafts "
                "SET state='discarded',payload_sha256=?,payload_ciphertext=?,"
                "revision=revision+1,updated_unix=? "
                "WHERE id=? AND owner_id=? AND tenant_id=? "
                "AND revision=? AND state='draft'",
                (
                    hashlib.sha256(tombstone).hexdigest(),
                    self._cipher.encrypt(tombstone),
                    int(time.time()),draft_id,
                    self._caller.principal_id,self._caller.tenant_id,
                    expected_revision,
                ),
            )
            if changed.rowcount!=1:
                raise NativeV10MailDraftDenied("draft discard compare-and-swap failed")
        # No retry of original key, no retained plaintext payload. Host
        # can later separately implement a safe GDPR purge of tombstones.
        return {
            "ok":True,"draft_id":draft_id,"state":"discarded",
            "smtp_send_authorized":False,"smtp_send_possible":False,
        }


__all__=["NativeV10MailDrafts","NativeV10MailDraftDenied"]

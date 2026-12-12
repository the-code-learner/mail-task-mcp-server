"""Host-only ORIGINAL v9 scheduled mail inventory + inert exact-source preview.

NEVER reads an active v9 DB or starts a worker; only a separate frozen,
independently SHA-pinned V3 source snapshot with no SQLite WAL sidecars.
The owner is verified from the original authenticated Core host mapping,
not a query, guessed ID, guest request or plugin. Host MUST separately
audit entire V3 manifest + v9 ReliabilityStore/SMTP/suppression source.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any
from urllib.parse import quote

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
from .plugin_access_jwt_v10 import CoreRequestIdentity
from .core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,
    grant_from_source_pinned_original_job,
    _hash_message,
)

_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_SOURCE=64*1024*1024
_MAX_JOBS=32
_MAX_BODY=32768
_MAX_FIELD=2048
# Suppress URLs inside source-backed preview: no remote tracking, no
# extension-visible literal link in rendered HTML or page source.
_LINK=re.compile(r"(?i)(?:https?://|ftp://|www\.)[^\s<>\"']+")
_CONTROL=re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class V10OriginalMailSourceInventoryDenied(RuntimeError):
    """No authoritative original owner mail source or safe rendered preview."""


def _deny(message:str):
    raise V10OriginalMailSourceInventoryDenied(message)


def _sha(value:object)->bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _display(value:object,limit:int)->str:
    if type(value) is not str:
        _deny("source preview field type denied")
    text=_LINK.sub("[external link hidden]",value)
    text=_CONTROL.sub(" ",text)
    if len(text)>limit:
        return text[:limit]+"\n[preview truncated]"
    return text


@dataclass(frozen=True)
class OriginalScheduledMailSafePreviewV10:
    """Visible ONLY after real signed original owner POST /preview."""
    subject:str
    sender:str
    to:str
    cc:str
    bcc:str
    body_text:str
    html_source_as_text:str
    source_message_sha256:str
    html_is_escaped_not_rendered:bool=True
    external_links_hidden:bool=True
    attachments_not_loaded:bool=True
    no_remote_tracking_requests:bool=True
    production_ready:bool=False


class SourcePinnedOriginalScheduledMailInventoryV10:
    """An authenticated HOST INVENTORY over actual frozen original v9 jobs.

    The instance is callable and intended to be the EXACT same object the
    signed WSGI reads. Never supply an arbitrary lambda to a production
    owner browser; the private host login/group mapping controls selection.
    """

    def __init__(
        self,*,authority:AuthenticatedOriginalMailOwnerConsentV10,
        scheduler_snapshot:Path,expected_original_scheduler_sha256:str,
        original_v3_manifest_sha256:str,
        original_smtp_replay_evidence_sha256:str,
        current_generation_sha256:str,
        explicit_development_opt_in:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not isinstance(authority,AuthenticatedOriginalMailOwnerConsentV10)
            or not isinstance(scheduler_snapshot,Path)
            or not scheduler_snapshot.is_absolute()
            or not all(_sha(x) for x in (
                expected_original_scheduler_sha256,
                original_v3_manifest_sha256,
                original_smtp_replay_evidence_sha256,
                current_generation_sha256,
            ))
        ):
            _deny("host-only original pinned mail inventory not configured")
        self.authority=authority
        self.snapshot=scheduler_snapshot
        self.expected_scheduler_sha=expected_original_scheduler_sha256
        self.original_manifest_sha=original_v3_manifest_sha256
        self.original_replay_sha=original_smtp_replay_evidence_sha256
        self.generation=current_generation_sha256
        self._check_path()

    def _check_path(self):
        try:
            path=self.snapshot
            if (
                path.is_symlink() or not path.is_file()
                or not 1<=path.stat().st_size<=_MAX_SOURCE
                or any(path.with_name(path.name+s).exists()
                       for s in ("-wal","-shm","-journal"))
            ):
                _deny("original mail snapshot unsafe or contains SQLite sidecar")
            if not hmac.compare_digest(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                self.expected_scheduler_sha,
            ):
                _deny("original source-pinned scheduler physical SHA mismatch")
        except OSError as exc:
            raise V10OriginalMailSourceInventoryDenied(
                "original scheduler frozen source cannot be authenticated"
            ) from exc

    def _db(self)->sqlite3.Connection:
        self._check_path()
        uri="file:"+quote(
            str(self.snapshot.resolve(strict=True)),safe="/",
        )+"?mode=ro&immutable=1"
        db=None
        try:
            db=sqlite3.connect(
                uri,uri=True,timeout=3.0,factory=OwnedSQLiteConnection,
            )
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                _deny("original v9 mail snapshot failed SQLite integrity")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                _deny("original v9 mail snapshot failed original relationships")
            columns={r["name"] for r in db.execute("PRAGMA table_info(jobs)")}
            if not {
                "id","owner_id","action_type","status","approval_mode",
                "schedule_type","payload_json",
            }.issubset(columns):
                _deny("original scheduler identity schema has unsupported version")
            return db
        except BaseException as exc:
            # Even a trusted frozen-source validation refusal must never
            # leave a SQLite FD that can outlive the source byte pin.
            if db is not None:
                db.close()
            if isinstance(exc,(sqlite3.Error,OSError)):
                raise V10OriginalMailSourceInventoryDenied(
                    "original v9 immutable scheduled source unavailable"
                ) from exc
            raise

    def _owner(self,ctx:CoreRequestIdentity)->str:
        if not isinstance(ctx,CoreRequestIdentity):
            _deny("unverified signed original owner request")
        try:
            owner=self.authority._owner(ctx)
        except Exception as exc:
            raise V10OriginalMailSourceInventoryDenied(
                "host original owner/group mapping unavailable"
            ) from exc
        if (
            type(owner) is not str or not 1<=len(owner)<=180
            or any(ord(char)<32 or ord(char)>126 for char in owner)
        ):
            _deny("unmapped original scheduled mail owner/group")
        return owner

    def __call__(
        self,ctx:CoreRequestIdentity,
    )->tuple[OriginalScheduledSMTPSourceGrantV10,...]:
        """Actual original v9 source inventory, no client-provided IDs."""
        owner=self._owner(ctx)
        db=self._db()
        try:
            rows=db.execute(
                "SELECT id FROM jobs WHERE owner_id=? "
                "AND action_type='scheduled_email_send' "
                "AND status='scheduled' AND approval_mode='automatic' "
                "AND schedule_type='once' ORDER BY id LIMIT ?",
                (owner,_MAX_JOBS+1),
            ).fetchall()
        finally:
            db.close()
        if len(rows)>_MAX_JOBS:
            _deny("too many original source-pinned scheduled mail grants")
        grants=[]
        for row in rows:
            grant=grant_from_source_pinned_original_job(
                scheduler_snapshot=self.snapshot,
                expected_original_scheduler_sha256=self.expected_scheduler_sha,
                original_job_id=row["id"],
                original_manifest_sha256=self.original_manifest_sha,
                original_replay_sha256=self.original_replay_sha,
                original_generation_sha256=self.generation,
            )
            if grant.original_owner_id!=owner:
                _deny("original mail changed owner after immutable source read")
            grants.append(grant)
        self._check_path()
        return tuple(grants)

    def preview_from_original_source(
        self,*,ctx:CoreRequestIdentity,
        grant:OriginalScheduledSMTPSourceGrantV10,
    )->OriginalScheduledMailSafePreviewV10:
        """Unprivileged source NEVER chooses the owner or job from wire data.

        The signed mail browser has already verified the HMAC session-bound
        selection. This method REVERIFIES the owner and physical source.
        Text and HTML are returned INERT; the browser MUST HTML-ESCAPE them.
        Every external URL is hidden before any HTTP response bytes exist.
        """
        owner=self._owner(ctx)
        if (
            not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
            or grant.original_owner_id!=owner
            or grant.original_manifest_sha256!=self.original_manifest_sha
            or grant.original_replay_sha256!=self.original_replay_sha
            or grant.original_generation_sha256!=self.generation
        ):
            _deny("original signed owner source preview is unrelated to grant")
        db=self._db()
        try:
            row=db.execute(
                "SELECT owner_id,action_type,status,payload_json FROM jobs "
                "WHERE id=?",(grant.original_job_id,),
            ).fetchone()
        finally:
            db.close()
        if (
            row is None
            or row["owner_id"]!=owner
            or row["action_type"]!="scheduled_email_send"
            or row["status"]!="scheduled"
            or type(row["payload_json"]) is not str
            or len(row["payload_json"])>1024*1024
        ):
            _deny("original source mail to preview is unavailable or mutated")
        try:
            payload=json.loads(row["payload_json"])
            message=payload["message"]
            if (
                not isinstance(message,dict)
                or not hmac.compare_digest(
                    _hash_message(message),grant.original_message_sha256,
                )
                or not hmac.compare_digest(
                    hashlib.sha256(
                        json.dumps(payload,sort_keys=True).encode("utf-8")
                    ).hexdigest(),
                    grant.original_approved_payload_sha256,
                )
                or payload.get("sender_address")!=grant.original_sender_address
                or payload.get("idempotency_key")!=(
                    grant.original_composer_idempotency_key
                )
            ):
                _deny("original preview differs from approved exact mail")
            for name in ("to","cc","bcc"):
                values=message.get(name,[])
                if type(values) is not list or any(type(v) is not str for v in values):
                    _deny("invalid original owner preview recipients")
            recipient_fields={
                name:_display(", ".join(message.get(name,[])),_MAX_FIELD)
                for name in ("to","cc","bcc")
            }
            result=OriginalScheduledMailSafePreviewV10(
                subject=_display(message.get("subject",""),_MAX_FIELD),
                sender=_display(payload["sender_address"],_MAX_FIELD),
                to=recipient_fields["to"],
                cc=recipient_fields["cc"],
                bcc=recipient_fields["bcc"],
                body_text=_display(message.get("body",""),_MAX_BODY),
                html_source_as_text=_display(
                    message.get("body_html") or "",_MAX_BODY,
                ),
                source_message_sha256=grant.original_message_sha256,
            )
            self._check_path()
            return result
        except (TypeError,KeyError,ValueError,UnicodeError) as exc:
            raise V10OriginalMailSourceInventoryDenied(
                "original message source cannot be safely previewed"
            ) from exc


__all__=[
    "V10OriginalMailSourceInventoryDenied",
    "OriginalScheduledMailSafePreviewV10",
    "SourcePinnedOriginalScheduledMailInventoryV10",
]

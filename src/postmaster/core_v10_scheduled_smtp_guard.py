"""v10 guarded ACTUAL v9 ScheduledEmailService SMTP execution adapter.

Unlike a paper migration gate, this is a real mail-client proxy that the
original ScheduledEmailService.process_once() calls at its exact old
client.send_email(**message, idempotency_key="scheduled-"+job_id) boundary.

Every attempted transport is preceded by a source/owner binding check and
a FULL synchronous SQLite WAL durable in_doubt transition. On a lost SMTP
response, timeout, crash or opaque provider error: NEVER auto-retry.

The provider client is injected by a trusted host and is used only AFTER
the durable claim. This is intentionally opt-in development-only until
production Cloudflare Access/owner authority, origin secrets and egress
security are independently integrated; do NOT expose as a new MCP tool.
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
from types import MappingProxyType
from typing import Any,Callable,Mapping

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
from .core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)

_SHA=re.compile(r"^[0-9a-f]{64}$")
_EMAIL=re.compile(r"^[^@\s,<>]+@[^@\s,<>]+\.[^@\s,<>]+$")
_MAX_PAYLOAD=1024*1024
_MAX_RECIPIENTS=1000


class V10ProtectedSMTPDenied(RuntimeError):
    """Stop: original owner/SMTP intent or durable provider receipt unproven."""


def _deny(message:str)->None:
    # Constant non-PII text only, not the underlying SMTP exception.
    raise V10ProtectedSMTPDenied(message)


def _sha(s:object)->bool:
    return type(s) is str and _SHA.fullmatch(s) is not None


def _hash_message(value:object)->str:
    try:
        # Original ScheduledEmailService deep-freezes the message in
        # payload_json; JSON object key order must not affect its binding.
        if type(value) is not dict:
            _deny("original scheduled SMTP body has no exact typed message")
        canonical=json.dumps(
            value,sort_keys=True,ensure_ascii=False,
            separators=(",",":"),allow_nan=False,
        ).encode("utf-8")
        if len(canonical)>_MAX_PAYLOAD:
            _deny("original scheduled SMTP payload exceeds bound")
        return hashlib.sha256(canonical).hexdigest()
    except (TypeError,ValueError,UnicodeError,OverflowError) as exc:
        raise V10ProtectedSMTPDenied(
            "original scheduled SMTP body cannot be canonically attested"
        ) from exc


@dataclass(frozen=True)
class OriginalScheduledSMTPSourceGrantV10:
    """Host-provided *verified original* job fingerprint, never owner grant.

    A real host must independently verify the full backup V3 manifest and
    original #341 scheduler×reliability/suppression cross-ledger first.
    This immutable grant alone MUST NOT be construed as external owner
    consent or a way for a plugin to add an autonomous mail action.
    """
    original_job_id:str
    original_owner_id:str
    original_account_id:str
    original_sender_address:str
    original_composer_idempotency_key:str
    original_message_sha256:str
    original_approved_payload_sha256:str
    original_manifest_sha256:str
    original_replay_sha256:str
    original_generation_sha256:str


def grant_from_source_pinned_original_job(
    *,scheduler_snapshot:Path,expected_original_scheduler_sha256:str,
    original_job_id:str,original_manifest_sha256:str,
    original_replay_sha256:str,original_generation_sha256:str,
)->OriginalScheduledSMTPSourceGrantV10:
    """Read an original v9 scheduled job with a physical pinned SHA.

    NOT a replacement for #341: its full original v3 backup and nine-service
    shared suppression and SMTP attempt audit must already have passed.
    Does not open live v9, create a scheduled job or mutate original bytes.
    """
    if (
        not isinstance(scheduler_snapshot,Path)
        or not scheduler_snapshot.is_absolute()
        or scheduler_snapshot.is_symlink()
        or not scheduler_snapshot.is_file()
        or not all(_sha(x) for x in (
            expected_original_scheduler_sha256,original_manifest_sha256,
            original_replay_sha256,original_generation_sha256,
        ))
        or type(original_job_id) is not str
        or not 1<=len(original_job_id)<=180
        or any(ord(c)<32 or ord(c)>126 for c in original_job_id)
        or scheduler_snapshot.stat().st_size>512*1024*1024
        or any(scheduler_snapshot.with_name(
            scheduler_snapshot.name+suffix
        ).exists() for suffix in ("-wal","-shm","-journal"))
    ):
        _deny("original read-only source-pinned scheduled SMTP database unavailable")
    try:
        raw=scheduler_snapshot.read_bytes()
        if not hmac.compare_digest(
            hashlib.sha256(raw).hexdigest(),expected_original_scheduler_sha256,
        ):
            _deny("original scheduled SMTP source physical pin changed")
        db=sqlite3.connect(
            "file:"+scheduler_snapshot.resolve(strict=True).as_posix()
            +"?mode=ro&immutable=1",uri=True,timeout=3.0,
            factory=OwnedSQLiteConnection,
        )
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                _deny("original scheduled SMTP database corrupted")
            row=db.execute(
                "SELECT owner_id,action_type,status,approval_mode,schedule_type,"
                "payload_json FROM jobs WHERE id=?",(original_job_id,),
            ).fetchone()
        finally:
            db.close()
        if row is None or tuple(row[1:5])!=(
            "scheduled_email_send","scheduled","automatic","once",
        ):
            _deny("only original one-time explicitly scheduled SMTP may be armed")
        if (
            type(row[0]) is not str or not 1<=len(row[0])<=180
            or any(ord(char)<32 or ord(char)>126 for char in row[0])
        ):
            _deny("source-pinned original job owner identity unavailable")
        raw_payload=row[5]
        if type(raw_payload) is not str or len(raw_payload)>_MAX_PAYLOAD:
            _deny("original scheduled mail payload missing or unbounded")
        payload=json.loads(raw_payload)
        if (
            type(payload) is not dict
            or payload.get("authorization")!="explicit_schedule"
            or type(payload.get("account_id")) is not str
            or not payload["account_id"] or len(payload["account_id"])>180
            or type(payload.get("sender_address")) is not str
            or _EMAIL.fullmatch(payload["sender_address"]) is None
            or type(payload.get("idempotency_key")) is not str
            or not 1<=len(payload["idempotency_key"])<=180
        ):
            _deny("original authorized sender and composer key unavailable")
        message=payload.get("message")
        if type(message) is not dict:
            _deny("original approved SMTP message missing")
        recipients=[]
        for field in ("to","cc","bcc"):
            values=message.get(field,[])
            if type(values) is not list:
                _deny("invalid original SMTP recipient type")
            if field=="to" and not values:
                _deny("original SMTP requires primary recipient")
            recipients.extend(values)
            if len(recipients)>_MAX_RECIPIENTS:
                _deny("unbounded original recipient fanout")
        for value in recipients:
            if type(value) is not str or _EMAIL.fullmatch(value) is None:
                _deny("original SMTP recipient identity invalid")
        # Match ORIGINAL #341 source fingerprint serialization (sorted keys,
        # default separators) for the source-bound durable journal row.
        approved_sha=hashlib.sha256(
            json.dumps(payload,sort_keys=True).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(
            hashlib.sha256(scheduler_snapshot.read_bytes()).hexdigest(),
            expected_original_scheduler_sha256,
        ):
            _deny("original scheduled SMTP source changed during immutable read")
        return OriginalScheduledSMTPSourceGrantV10(
            original_job_id=original_job_id,
            original_owner_id=row[0],
            original_account_id=payload["account_id"],
            original_sender_address=payload["sender_address"],
            original_composer_idempotency_key=payload["idempotency_key"],
            original_message_sha256=_hash_message(message),
            original_approved_payload_sha256=approved_sha,
            original_manifest_sha256=original_manifest_sha256,
            original_replay_sha256=original_replay_sha256,
            original_generation_sha256=original_generation_sha256,
        )
    except (sqlite3.Error,OSError,TypeError,ValueError,UnicodeError) as exc:
        raise V10ProtectedSMTPDenied(
            "original source-pinned scheduled SMTP grant cannot be recovered"
        ) from exc


class _OriginalScheduledV10Client:
    """A real proxy for the ORIGINAL ScheduledEmailService mail_client API."""

    def __init__(
        self,*,account_id:str,provider:Any,
        grants:Mapping[str,OriginalScheduledSMTPSourceGrantV10],
        journal:DurableSMTPHandoffJournalV10,
        owner_authorization:Callable[[OriginalScheduledSMTPSourceGrantV10],bool],
        generation_sha256:str,
        authenticated_owner_consent:Any|None=None,
    ):
        self._account=account_id
        self._provider=provider
        self._grants=grants
        self._journal=journal
        self._owner=owner_authorization
        self._generation=generation_sha256
        self._authenticated_consent=authenticated_owner_consent
        # Must expose only what the original v9 scheduler expects:
        # settings.email_address, _validate_recipients and suppressions.
        self.settings=provider.settings

    def _validate_recipients(self,recipients:list[str])->Any:
        return self._provider._validate_recipients(recipients)

    def suppressed_recipients(self,recipients:list[str])->Any:
        return self._provider.suppressed_recipients(recipients)

    def send_email(self,**kwargs:Any)->dict[str,Any]:
        """Actual exact v9 send interception; full WAL commit before provider."""
        key=kwargs.pop("idempotency_key",None)
        if type(key) is not str or not key.startswith("scheduled-"):
            _deny("original scheduled SMTP operation identity missing")
        original_job_id=key[len("scheduled-"):]
        grant=self._grants.get(original_job_id)
        if grant is None:
            _deny("original SMTP operation not admitted from pinned source")
        if (
            not hmac.compare_digest(
                key,"scheduled-"+grant.original_job_id,
            )
            or self._account!=grant.original_account_id
            or not hmac.compare_digest(
                self._generation,grant.original_generation_sha256,
            )
            or not hmac.compare_digest(
                _hash_message(kwargs),grant.original_message_sha256,
            )
            or str(getattr(self.settings,"email_address","") or "").strip().casefold()
                !=grant.original_sender_address.casefold()
        ):
            _deny("original SMTP sender, source generation or exact body changed")
        recipients=kwargs.get("to",[])+kwargs.get("cc",[])+kwargs.get("bcc",[])
        if (
            type(recipients) is not list
            or not recipients
            or self._provider.suppressed_recipients(recipients)
        ):
            _deny("original SMTP recipient became suppressed before durable handoff")
        try:
            # The FULL recorded event chain and original manifest are checked
            # BEFORE a provider object is permitted to send any byte.
            snapshot=self._journal.audit_all(
                expected_source_manifest_sha256=grant.original_manifest_sha256,
            )
            if snapshot["live_cutover_authorized"] is not False:
                _deny("original durable mail journal cannot authorize promotion")
            self._journal.assert_prepared_original(
                original_job_id=grant.original_job_id,
                composer_idempotency_key=grant.original_composer_idempotency_key,
                source_manifest_sha256=grant.original_manifest_sha256,
                scheduled_replay_evidence_sha256=grant.original_replay_sha256,
                approved_payload_sha256=grant.original_approved_payload_sha256,
                generation_sha256=grant.original_generation_sha256,
            )
            # This callback is a HOST-PROVIDED assertion ONLY. It is not
            # a real Core owner authentication implementation; an actual
            # host integration must inspect trusted owner/session revocation
            # immediately before the durable commit, not accept MCP args.
            if self._authenticated_consent is not None:
                # The actual original Cloudflare RS256 JWT was already
                # authenticated when explicit owner consent was recorded.
                # This same-DB BEGIN IMMEDIATE tests a HOST-KEYED approval
                # and locks revocation + durable SMTP handoff together.
                # A Python True callback CANNOT bypass this mode.
                ticket=self._authenticated_consent.arm_from_active_original_owner_consent(
                    grant=grant,
                )
            else:
                try:
                    owner_allowed=self._owner(grant)
                except Exception:
                    _deny("authenticated original owner consent unavailable")
                if owner_allowed is not True:
                    _deny("original SMTP owner permission missing or revoked")
                ticket=self._journal.arm_before_any_transport(
                    original_job_id=grant.original_job_id,
                    generation_sha256=grant.original_generation_sha256,
                    explicit_owner_send_authorized=True,
                )
        except V10SMTPHandoffDenied as exc:
            raise V10ProtectedSMTPDenied(
                "original SMTP operation is already uncertain or no longer admissible"
            ) from exc
        # After this point, ANY exception is possibly a delivered SMTP DATA:
        # leave journal IN_DOUBT forever. Never retry under this key.
        try:
            # A source-pinned first-party OS broker must receive the REAL
            # ephemeral one-use claim AFTER signed owner consent and the
            # in_doubt WAL COMMIT. Never pass this ticket to ordinary plugin,
            # legacy provider or user-substituted send_email methods.
            from .core_v10_mail_egress_broker import (
                OriginalMailBrokerIPCProviderV10,
            )
            if isinstance(self._provider,OriginalMailBrokerIPCProviderV10):
                outcome=self._provider.send_original_handoff(
                    grant=grant,ticket=ticket,message=kwargs,idempotency_key=key,
                )
            else:
                outcome=self._provider.send_email(
                    **kwargs,idempotency_key=key,
                )
        except Exception:
            _deny("SMTP provider outcome uncertain; handoff permanently held")
        if (
            type(outcome) is not dict
            or outcome.get("sent") is not True
            or outcome.get("ok") is not True
        ):
            _deny("SMTP provider did not definitively confirm acceptance")
        try:
            self._journal.confirm_server_accepted(
                ticket=ticket,
                generation_sha256=grant.original_generation_sha256,
            )
        except V10SMTPHandoffDenied as exc:
            raise V10ProtectedSMTPDenied(
                "SMTP accepted but durable final receipt not proven; do not retry"
            ) from exc
        return outcome


class OriginalScheduledV10GuardedMailClientFactory:
    """Opt-in Core-only adapter for ORIGINAL ScheduledEmailService.

    Use ScheduledEmailService(scheduler, factory) in a future separately
    authenticated Core. This factory intentionally DOES NOT start a
    scheduler thread, create grants/journal rows, emit real SMTP traffic
    on import or create a deployable service.
    """
    def __init__(
        self,*,provider_factory:Callable[[str],Any],
        journal:DurableSMTPHandoffJournalV10,
        original_grants:Mapping[str,OriginalScheduledSMTPSourceGrantV10],
        owner_authorization:Callable[[OriginalScheduledSMTPSourceGrantV10],bool],
        original_generation_sha256:str,
        authenticated_owner_consent:Any|None=None,
        explicit_development_opt_in:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not isinstance(journal,DurableSMTPHandoffJournalV10)
            or not callable(provider_factory)
            or not callable(owner_authorization)
            or not _sha(original_generation_sha256)
            or not isinstance(original_grants,Mapping)
            or len(original_grants)>10000
        ):
            _deny("trusted original Core SMTP source and explicit development mode required")
        frozen={}
        for job,grant in original_grants.items():
            if (
                type(job) is not str
                or not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
                or job!=grant.original_job_id
                or not all(_sha(value) for value in (
                    grant.original_message_sha256,
                    grant.original_approved_payload_sha256,
                    grant.original_manifest_sha256,
                    grant.original_replay_sha256,
                    grant.original_generation_sha256,
                ))
                or not hmac.compare_digest(
                    original_generation_sha256,
                    grant.original_generation_sha256,
                )
            ):
                _deny("original source-pinned scheduled SMTP grant list invalid")
            frozen[job]=grant
        self._grants=MappingProxyType(frozen)
        self._provider_factory=provider_factory
        self._journal=journal
        self._owner=owner_authorization
        self._generation=original_generation_sha256
        if authenticated_owner_consent is not None:
            from .core_v10_authenticated_mail_consent import (
                AuthenticatedOriginalMailOwnerConsentV10,
            )
            if (
                not isinstance(
                    authenticated_owner_consent,AuthenticatedOriginalMailOwnerConsentV10
                )
                or authenticated_owner_consent.journal is not journal
            ):
                _deny("signed original owner approval ledger must share SMTP WAL")
        self._authenticated_consent=authenticated_owner_consent

    def __call__(self,account_id:str)->_OriginalScheduledV10Client:
        if type(account_id) is not str or not account_id:
            _deny("unknown original SMTP sender account")
        # The real provider_factory must itself be a signed/trusted Core
        # component, not a guest-controlled plugin. No transport is called.
        provider=self._provider_factory(account_id)
        for method in ("_validate_recipients","suppressed_recipients","send_email"):
            if not callable(getattr(provider,method,None)):
                _deny("original provider lacks required sender/recipient policy")
        if not hasattr(provider,"settings"):
            _deny("original provider has no sender identity")
        return _OriginalScheduledV10Client(
            account_id=account_id,provider=provider,
            grants=self._grants,journal=self._journal,
            owner_authorization=self._owner,
            generation_sha256=self._generation,
            authenticated_owner_consent=self._authenticated_consent,
        )


__all__=[
    "V10ProtectedSMTPDenied","OriginalScheduledSMTPSourceGrantV10",
    "grant_from_source_pinned_original_job",
    "OriginalScheduledV10GuardedMailClientFactory",
]

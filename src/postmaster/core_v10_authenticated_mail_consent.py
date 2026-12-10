"""v10 authenticated original owner consent + atomic durable SMTP claim.

The REAL CloudflareAccessVerifier / CoreAccessSessionBridge verifies RS256
issuer, audience, audience type and signature; original CoreAuthorityLedger
binds a locally revocable host login session. The trusted HTTP/Core adapter
must independently enforce CSRF, explicit UI click and *owner group* mapping.
Neither untrusted MCP/guest fields nor forged e-mail headers grant consent.

Consent is HMAC sealed with a HOST-OWNED SECRET NOT STORED IN SQLITE, and
written into the SAME private SQLite WAL as the SMTP handoff. Revocation and
the pretransport handoff serialize via BEGIN IMMEDIATE on that SAME database:
whoever COMMITs first wins. A revoked grant can never arm an SMTP provider.

Only CI test providers are supported until the production signed host owner
resolver and network egress broker are fully integrated. NO SMTP/IMAP API.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from typing import Any,Callable,Mapping

from .plugin_access_jwt_v10 import (
    AccessAuthenticationDenied,CoreAccessSessionBridge,CoreRequestIdentity,
)
from .core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,SMTPHandoffTicketV10,
    SMTPHandoffReceiptV10,V10SMTPHandoffDenied,
)
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,
)

_VERSION="postmaster.v10.authenticated-original-mail-consent.v1"
_SHA_LEN=64
_TAG="original-owner-scheduled-smtp-grants"


class V10OwnerMailConsentDenied(RuntimeError):
    """No externally verifiable original owner SMTP send permission."""


@dataclass(frozen=True)
class OriginalOwnerConsentReceiptV10:
    operation_fingerprint:str
    grant_status:str
    owner_grant_revision:int
    signed_access_jwt_verified_at_grant:bool
    original_source_pinned:bool
    confidential_hmac_sealed:bool
    original_mail_auto_retry_permitted:bool=False
    real_mail_transport_implemented:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _deny(message:str):
    # All diagnostics are constant: never leak subject/recipient/token/header.
    raise V10OwnerMailConsentDenied(message)


def _sha(value:str)->bool:
    return type(value) is str and len(value)==_SHA_LEN and all(
        x in "0123456789abcdef" for x in value
    )


def _safe_owner(value:object)->bool:
    return (
        type(value) is str and 1<=len(value)<=180
        and all(32<=ord(c)<=126 for c in value)
    )


class AuthenticatedOriginalMailOwnerConsentV10:
    """Host-authenticated Core owner approval stored in actual SMTP journal.

    All protected SQL claims/revocations happen in the same journal's WAL.
    Approval is explicitly opt-in developer-only; this is not a production
    identity/permission bridge. The host-owned HMAC key is NOT in the database
    and must be guarded from plugins and brokered calls in deployment.
    """

    def __init__(
        self,*,journal:DurableSMTPHandoffJournalV10,
        access_bridge:CoreAccessSessionBridge,
        original_owner_for_verified_identity:Callable[[CoreRequestIdentity],str|None],
        host_hmac_key:bytes,
        explicit_development_opt_in:bool=False,
        initialize_mode:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not isinstance(journal,DurableSMTPHandoffJournalV10)
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or not callable(original_owner_for_verified_identity)
            or type(host_hmac_key) is not bytes
            or len(host_hmac_key)<32
            or len(host_hmac_key)>64
            or type(initialize_mode) is not bool
        ):
            _deny("trusted Core owner JWT verifier and private consent key required")
        self.journal=journal
        self._bridge=access_bridge
        self._owner=original_owner_for_verified_identity
        self._key=host_hmac_key
        if initialize_mode:
            self._initialize_mode()
        self._validate_mode()

    def _seal(self,*parts:object)->str:
        material=(_VERSION+"\x00"+ "\x00".join(str(p) for p in parts)
                 ).encode("utf-8")
        return hmac.new(self._key,material,hashlib.sha256).hexdigest()

    @staticmethod
    def _operation(db:sqlite3.Connection,grant:OriginalScheduledSMTPSourceGrantV10):
        salt=db.execute(
            "SELECT salt FROM journal_meta WHERE id=1"
        ).fetchone()["salt"]
        operation=DurableSMTPHandoffJournalV10._hash(
            salt,"original-v9-scheduled-job",grant.original_job_id,
        )
        composer=DurableSMTPHandoffJournalV10._hash(
            salt,"composer-idempotency",
            grant.original_composer_idempotency_key,
        )
        return salt,operation,composer

    @staticmethod
    def _digest_grant(grant:OriginalScheduledSMTPSourceGrantV10)->str:
        if not isinstance(grant,OriginalScheduledSMTPSourceGrantV10):
            _deny("trusted frozen original v9 mail grant required")
        fields=(
            grant.original_job_id,grant.original_owner_id,
            grant.original_account_id,grant.original_sender_address,
            grant.original_composer_idempotency_key,
            grant.original_message_sha256,grant.original_approved_payload_sha256,
            grant.original_manifest_sha256,grant.original_replay_sha256,
            grant.original_generation_sha256,
        )
        if (
            any(type(x) is not str or not x or "\x00" in x for x in fields)
            or not all(_sha(x) for x in fields[-5:])
            or not _safe_owner(grant.original_owner_id)
        ):
            _deny("original mail owner permit not bound to complete source")
        return hashlib.sha256("\x00".join(fields).encode()).hexdigest()

    def _mode_mac(self,salt:str)->str:
        return self._seal(_TAG,salt,"mandatory")

    def _initialize_mode(self)->None:
        # Only a trusted Core original installer may create this table.
        # Its presence permanently disables the old boolean-only arm path.
        try:
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt=db.execute(
                        "SELECT salt FROM journal_meta WHERE id=1"
                    ).fetchone()["salt"]
                    db.execute("""
                        CREATE TABLE IF NOT EXISTS v10_mail_owner_mode(
                            id INTEGER PRIMARY KEY CHECK(id=1),
                            mandatory_hmac TEXT NOT NULL
                        )
                    """)
                    db.execute("""
                        CREATE TABLE IF NOT EXISTS v10_mail_owner_consents(
                            op_hash TEXT PRIMARY KEY
                              REFERENCES smtp_handoffs(op_hash),
                            source_grant_hash TEXT NOT NULL,
                            owner_hash TEXT NOT NULL,
                            principal_hash TEXT NOT NULL,
                            tenant_hash TEXT NOT NULL,
                            signed_session_hash TEXT NOT NULL,
                            approval_nonce_hash TEXT NOT NULL,
                            status TEXT NOT NULL
                              CHECK(status IN ('approved','revoked')),
                            revision INTEGER NOT NULL
                              CHECK(revision BETWEEN 1 AND 2),
                            issued_at INTEGER NOT NULL,
                            changed_at INTEGER NOT NULL,
                            row_hmac TEXT NOT NULL
                        )
                    """)
                    db.execute(
                        "INSERT OR IGNORE INTO v10_mail_owner_mode"
                        "(id,mandatory_hmac) VALUES(1,?)",
                        (self._mode_mac(salt),),
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10OwnerMailConsentDenied(
                "durable original owner-consent SQLite initialization denied"
            ) from exc

    def _validate_mode(self)->None:
        try:
            with self.journal._connect() as db:
                salt=db.execute(
                    "SELECT salt FROM journal_meta WHERE id=1"
                ).fetchone()["salt"]
                row=db.execute(
                    "SELECT mandatory_hmac FROM v10_mail_owner_mode WHERE id=1"
                ).fetchone()
                if (
                    row is None
                    or not hmac.compare_digest(
                        row["mandatory_hmac"],self._mode_mac(salt),
                    )
                ):
                    _deny("owner consent hard-enforcement marker absent or forged")
                for name in ("v10_mail_owner_mode","v10_mail_owner_consents"):
                    if not db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (name,),
                    ).fetchone():
                        _deny("original owner mail permit schema missing")
        except sqlite3.Error as exc:
            raise V10OwnerMailConsentDenied(
                "original owner consent mode not available"
            ) from exc

    def _auth(
        self,headers:Mapping[str,str],
        original:OriginalScheduledSMTPSourceGrantV10,
    )->CoreRequestIdentity:
        try:
            ctx=self._bridge.authenticate_headers(headers)
            owner=self._owner(ctx)
        except (AccessAuthenticationDenied,Exception) as exc:
            raise V10OwnerMailConsentDenied(
                "real signed Access owner session or mapping invalid"
            ) from exc
        if (
            not isinstance(ctx,CoreRequestIdentity)
            or not _safe_owner(owner)
            or not hmac.compare_digest(owner,original.original_owner_id)
        ):
            _deny("verified signed owner identity is not original scheduled job owner")
        return ctx

    def _row_mac(self,row:Mapping[str,Any])->str:
        return self._seal(
            "consent",row["op_hash"],row["source_grant_hash"],row["owner_hash"],
            row["principal_hash"],row["tenant_hash"],row["signed_session_hash"],
            row["approval_nonce_hash"],row["status"],row["revision"],
            row["issued_at"],row["changed_at"],
        )

    def _check(self,row:sqlite3.Row|None,*,operation:str,grant_hash:str,
               owner_hash:str|None=None)->None:
        if (
            row is None or row["op_hash"]!=operation
            or not hmac.compare_digest(row["source_grant_hash"],grant_hash)
            or row["status"] not in ("approved","revoked")
            or type(row["revision"]) is not int
            or row["revision"] not in (1,2)
            or (row["status"]=="approved") != (row["revision"]==1)
            or (owner_hash is not None
                and not hmac.compare_digest(row["owner_hash"],owner_hash))
            or not all(_sha(row[k]) for k in (
                "source_grant_hash","owner_hash","principal_hash","tenant_hash",
                "signed_session_hash","approval_nonce_hash","row_hmac",
            ))
            or not hmac.compare_digest(row["row_hmac"],self._row_mac(row))
        ):
            _deny("original owner consent invalid, rewritten or revoked")

    def _inspect_handoff(
        self,db:sqlite3.Connection,
        grant:OriginalScheduledSMTPSourceGrantV10,
        operation:str,composer:str,
        *,require_held:bool=True,
    )->None:
        row=db.execute(
            "SELECT * FROM smtp_handoffs WHERE op_hash=?",(operation,),
        ).fetchone()
        if (
            row is None
            or (require_held and row["state"]!="held")
            or not all(hmac.compare_digest(row[k],v) for k,v in (
                ("composer_hash",composer),
                ("source_manifest",grant.original_manifest_sha256),
                ("original_replay_sha",grant.original_replay_sha256),
                ("approved_payload_sha",grant.original_approved_payload_sha256),
                ("active_generation",grant.original_generation_sha256),
            ))
        ):
            _deny("authenticated owner grant not bound to exact prepared SMTP handoff")

    def approve_from_signed_access(
        self,*,headers:Mapping[str,str],
        grant:OriginalScheduledSMTPSourceGrantV10,
        verified_original_csrf:bool=False,
        owner_clicked_exact_send:bool=False,
        trusted_ui_event_id:str="",
    )->OriginalOwnerConsentReceiptV10:
        """Local RS256-verified owner approves one ORIGINAL exact scheduled job.

        CSRF/UI assertion MUST be set by the authenticated Core browser
        handler, NEVER by a plugin or body-provided boolean.
        """
        grant_hash=self._digest_grant(grant)
        if (
            verified_original_csrf is not True
            or owner_clicked_exact_send is not True
            or type(trusted_ui_event_id) is not str
            or not 16<=len(trusted_ui_event_id)<=128
            or not all(x.isalnum() or x in "_-" for x in trusted_ui_event_id)
        ):
            _deny("verified original browser owner consent action missing")
        ctx=self._auth(headers,grant)
        try:
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt,op,composer=self._operation(db,grant)
                    self._inspect_handoff(db,grant,op,composer)
                    owner_hash=self._seal(
                        "opaque-original-owner",salt,grant.original_owner_id,
                    )
                    principal_hash=self._seal(
                        "opaque-access-principal",salt,ctx.caller.principal_id,
                    )
                    tenant_hash=self._seal(
                        "opaque-access-tenant",salt,ctx.caller.tenant_id,
                    )
                    session_hash=self._seal(
                        "opaque-access-session",salt,ctx.host_session_id,
                    )
                    event_hash=self._seal(
                        "opaque-browser-event",salt,trusted_ui_event_id,
                    )
                    old=db.execute(
                        "SELECT * FROM v10_mail_owner_consents WHERE op_hash=?",
                        (op,),
                    ).fetchone()
                    if old is not None:
                        self._check(
                            old,operation=op,grant_hash=grant_hash,
                            owner_hash=owner_hash,
                        )
                        if (
                            old["status"]!="approved"
                            or old["principal_hash"]!=principal_hash
                            or old["tenant_hash"]!=tenant_hash
                            or old["approval_nonce_hash"]!=event_hash
                        ):
                            _deny("original verified owner consent cannot be reassigned")
                        record=dict(old)
                    else:
                        now=int(time.time())
                        record={
                            "op_hash":op,"source_grant_hash":grant_hash,
                            "owner_hash":owner_hash,
                            "principal_hash":principal_hash,
                            "tenant_hash":tenant_hash,
                            "signed_session_hash":session_hash,
                            "approval_nonce_hash":event_hash,
                            "status":"approved","revision":1,
                            "issued_at":now,"changed_at":now,
                        }
                        record["row_hmac"]=self._row_mac(record)
                        db.execute(
                            "INSERT INTO v10_mail_owner_consents("
                            "op_hash,source_grant_hash,owner_hash,principal_hash,"
                            "tenant_hash,signed_session_hash,approval_nonce_hash,"
                            "status,revision,issued_at,changed_at,row_hmac)"
                            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            tuple(record[k] for k in (
                                "op_hash","source_grant_hash","owner_hash",
                                "principal_hash","tenant_hash",
                                "signed_session_hash","approval_nonce_hash",
                                "status","revision","issued_at","changed_at",
                                "row_hmac",
                            )),
                        )
                    db.execute("COMMIT")
                    return self._receipt(record)
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10OwnerMailConsentDenied(
                "durable original owner approval transaction denied"
            ) from exc

    @staticmethod
    def _receipt(row:Mapping[str,Any])->OriginalOwnerConsentReceiptV10:
        return OriginalOwnerConsentReceiptV10(
            operation_fingerprint=row["op_hash"],
            grant_status=row["status"],owner_grant_revision=row["revision"],
            signed_access_jwt_verified_at_grant=True,
            original_source_pinned=True,confidential_hmac_sealed=True,
        )

    def revoke_from_signed_access(
        self,*,headers:Mapping[str,str],
        grant:OriginalScheduledSMTPSourceGrantV10,
        verified_original_csrf:bool=False,
        owner_clicked_revoke:bool=False,
    )->OriginalOwnerConsentReceiptV10:
        """Same genuinely signed original owner can permanently revoke.

        Session revocation alone DOES NOT automatically cancel explicit
        scheduled messages; owner must invoke this authenticated revocation.
        """
        grant_hash=self._digest_grant(grant)
        if verified_original_csrf is not True or owner_clicked_revoke is not True:
            _deny("verified original owner revocation action missing")
        ctx=self._auth(headers,grant)
        try:
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt,op,composer=self._operation(db,grant)
                    row=db.execute(
                        "SELECT * FROM v10_mail_owner_consents WHERE op_hash=?",(op,)
                    ).fetchone()
                    owner_hash=self._seal(
                        "opaque-original-owner",salt,grant.original_owner_id,
                    )
                    self._check(
                        row,operation=op,grant_hash=grant_hash,
                        owner_hash=owner_hash,
                    )
                    principal_hash=self._seal(
                        "opaque-access-principal",salt,ctx.caller.principal_id,
                    )
                    tenant_hash=self._seal(
                        "opaque-access-tenant",salt,ctx.caller.tenant_id,
                    )
                    if (
                        row["status"]!="approved"
                        or row["principal_hash"]!=principal_hash
                        or row["tenant_hash"]!=tenant_hash
                    ):
                        _deny("only original signed owner may revoke unspent consent")
                    updated=dict(row)
                    updated["status"]="revoked"
                    updated["revision"]=2
                    updated["changed_at"]=int(time.time())
                    updated["row_hmac"]=self._row_mac(updated)
                    changed=db.execute(
                        "UPDATE v10_mail_owner_consents SET status='revoked',"
                        "revision=2,changed_at=?,row_hmac=?"
                        " WHERE op_hash=? AND status='approved' AND revision=1",
                        (updated["changed_at"],updated["row_hmac"],op),
                    ).rowcount
                    if changed!=1:
                        _deny("previous original consent revocation already committed")
                    db.execute("COMMIT")
                    return self._receipt(updated)
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10OwnerMailConsentDenied(
                "durable original owner revocation transaction denied"
            ) from exc

    def arm_from_active_original_owner_consent(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
    )->SMTPHandoffTicketV10:
        """ATOMIC revocation vs SMTP handoff in exactly one SQLite WAL DB.

        A formerly approved owner may have revoked consent after scheduling;
        the original v9 client MUST NOT reach its provider on such a job.
        This returns a bearer only AFTER SQL COMMIT durably recorded in_doubt.
        """
        grant_hash=self._digest_grant(grant)
        try:
            self.journal.audit_all(
                expected_source_manifest_sha256=grant.original_manifest_sha256,
            )
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt,op,composer=self._operation(db,grant)
                    mode=db.execute(
                        "SELECT mandatory_hmac FROM v10_mail_owner_mode WHERE id=1"
                    ).fetchone()
                    if (
                        mode is None
                        or not hmac.compare_digest(
                            mode["mandatory_hmac"],self._mode_mac(salt),
                        )
                    ):
                        _deny("original owner authenticated-only SMTP mode invalid")
                    self._inspect_handoff(db,grant,op,composer)
                    owner_hash=self._seal(
                        "opaque-original-owner",salt,grant.original_owner_id,
                    )
                    row=db.execute(
                        "SELECT * FROM v10_mail_owner_consents WHERE op_hash=?",
                        (op,),
                    ).fetchone()
                    self._check(
                        row,operation=op,grant_hash=grant_hash,
                        owner_hash=owner_hash,
                    )
                    if row["status"]!="approved":
                        _deny("original signed owner revoked SMTP consent")
                    # Locks grant and handoff in SAME BEGIN IMMEDIATE: owner
                    # revocation cannot COMMIT between this check and arm.
                    nonce=secrets.token_hex(32)
                    token_sha=DurableSMTPHandoffJournalV10._hash(
                        salt,"ephemeral-claim",nonce,
                    )
                    updated=db.execute(
                        "UPDATE smtp_handoffs SET state='in_doubt',"
                        "attempt_count=1,token_sha=?,last_transition_utc=?"
                        " WHERE op_hash=? AND state='held' AND attempt_count=0",
                        (token_sha,DurableSMTPHandoffJournalV10._now(),op),
                    ).rowcount
                    if updated!=1:
                        _deny("another original SMTP process already armed this job")
                    DurableSMTPHandoffJournalV10._append(
                        db,op,"handoff_armed",
                    )
                    self.journal._receipt(db,op)
                    db.execute("COMMIT")
                    return SMTPHandoffTicketV10(op,nonce)
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except (sqlite3.Error,V10SMTPHandoffDenied) as exc:
            raise V10OwnerMailConsentDenied(
                "authenticated original owner SMTP handoff failed closed"
            ) from exc

    def hold_uncertain_for_signed_owner_review(
        self,*,headers:Mapping[str,str],
        grant:OriginalScheduledSMTPSourceGrantV10,
        verified_original_csrf:bool=False,
        owner_clicked_review:bool=False,
        trusted_ui_event_id:str="",
    )->SMTPHandoffReceiptV10:
        """Verified original owner may *only quarantine*, never resend mail.

        The trusted Core browser independently verifies same-session HMAC
        CSRF and an exact selected original source claim before setting
        verified_original_csrf/owner_clicked_review; agent/plugin arguments
        cannot supply these assertions. This is irreversible and only legal
        for genuinely in_doubt handoffs, never held or accepted mail.
        """
        grant_hash=self._digest_grant(grant)
        if (
            verified_original_csrf is not True
            or owner_clicked_review is not True
            or not _sha(trusted_ui_event_id)
        ):
            _deny("original owner browser SMTP uncertainty review denied")
        ctx=self._auth(headers,grant)
        try:
            self.journal.audit_all(
                expected_source_manifest_sha256=grant.original_manifest_sha256,
            )
            with self.journal._connect() as db:
                salt,op,composer=self._operation(db,grant)
                self._inspect_handoff(
                    db,grant,op,composer,require_held=False,
                )
                consent=db.execute(
                    "SELECT * FROM v10_mail_owner_consents WHERE op_hash=?",
                    (op,),
                ).fetchone()
                self._check(
                    consent,operation=op,grant_hash=grant_hash,
                    owner_hash=self._seal(
                        "opaque-original-owner",salt,grant.original_owner_id,
                    ),
                )
                if not db.execute(
                    "SELECT 1 FROM smtp_handoffs "
                    "WHERE op_hash=? AND state='in_doubt'",
                    (op,),
                ).fetchone():
                    _deny("only already uncertain original SMTP can be reviewed")
            evidence=self._seal(
                "explicit-signed-original-owner-uncertain-review",
                ctx.caller.tenant_id,ctx.caller.principal_id,
                ctx.host_session_id,grant.original_job_id,
                grant.original_generation_sha256,grant_hash,
                trusted_ui_event_id,
            )
            return self.journal.hold_for_operator_review(
                original_job_id=grant.original_job_id,
                manual_evidence_sha256=evidence,
                explicit_operator_review=True,
            )
        except (sqlite3.Error,V10SMTPHandoffDenied) as exc:
            raise V10OwnerMailConsentDenied(
                "original signed SMTP review transaction denied"
            ) from exc

    def status_for_grant(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
    )->str:
        """Read a single original owner grant, never create or modify one.

        May be called only after an independently authenticated Core browser
        resolves the exact original source-pinned owner inventory.
        """
        grant_hash=self._digest_grant(grant)
        try:
            self.journal.audit_all(
                expected_source_manifest_sha256=grant.original_manifest_sha256,
            )
            with self.journal._connect() as db:
                salt,op,composer=self._operation(db,grant)
                self._inspect_handoff(
                    db,grant,op,composer,require_held=False,
                )
                mode=db.execute(
                    "SELECT mandatory_hmac FROM v10_mail_owner_mode WHERE id=1"
                ).fetchone()
                if mode is None or not hmac.compare_digest(
                    mode["mandatory_hmac"],self._mode_mac(salt),
                ):
                    _deny("original mail consent mode lost host authentication")
                row=db.execute(
                    "SELECT * FROM v10_mail_owner_consents WHERE op_hash=?",
                    (op,),
                ).fetchone()
                if row is None:
                    return "not-approved"
                owner_hash=self._seal(
                    "opaque-original-owner",salt,grant.original_owner_id,
                )
                self._check(
                    row,operation=op,grant_hash=grant_hash,
                    owner_hash=owner_hash,
                )
                if row["status"]=="revoked":
                    return "revoked"
                op_state=db.execute(
                    "SELECT state FROM smtp_handoffs WHERE op_hash=?",
                    (op,),
                ).fetchone()["state"]
                return "approved" if op_state=="held" else "already-claimed"
        except (sqlite3.Error,V10SMTPHandoffDenied) as exc:
            raise V10OwnerMailConsentDenied(
                "original owner schedule consent state not authenticated"
            ) from exc

    def audit_all(self,*,expected_source_manifest_sha256:str)->dict[str,Any]:
        """Check the HOST-KEYED per-job grants; no recipient or owner PII."""
        if not _sha(expected_source_manifest_sha256):
            _deny("original source-pinned consent audit missing trusted V3 digest")
        try:
            journal=self.journal.audit_all(
                expected_source_manifest_sha256=expected_source_manifest_sha256,
            )
            with self.journal._connect() as db:
                salt=db.execute(
                    "SELECT salt FROM journal_meta WHERE id=1"
                ).fetchone()["salt"]
                mode=db.execute(
                    "SELECT mandatory_hmac FROM v10_mail_owner_mode WHERE id=1"
                ).fetchone()
                if mode is None or not hmac.compare_digest(
                    mode["mandatory_hmac"],self._mode_mac(salt),
                ):
                    _deny("original owner mode HMAC cannot be authenticated")
                counts={"approved":0,"revoked":0}
                rows=db.execute(
                    "SELECT * FROM v10_mail_owner_consents ORDER BY op_hash"
                ).fetchall()
                if len(rows)>150000:
                    _deny("unbounded original owner scheduled mail grant count")
                for row in rows:
                    self._check(
                        row,operation=row["op_hash"],
                        grant_hash=row["source_grant_hash"],
                    )
                    if not db.execute(
                        "SELECT 1 FROM smtp_handoffs "
                        "WHERE op_hash=? AND source_manifest=?",
                        (row["op_hash"],expected_source_manifest_sha256),
                    ).fetchone():
                        _deny("signed owner consent detached from original SMTP source")
                    counts[row["status"]]+=1
                return {
                    "source_bound_original_journal":True,
                    "real_rs256_access_verifier_required":True,
                    "host_hmac_owner_authority_checked":True,
                    "owner_grant_count":len(rows),
                    "approved":counts["approved"],
                    "revoked":counts["revoked"],
                    "smtp_in_doubt":journal["in_doubt"],
                    "smtp_accepted":journal["accepted"],
                    "real_smtp_imap_transport_calls":0,
                    "production_ready":False,
                    "live_cutover_authorized":False,
                }
        except (sqlite3.Error,V10SMTPHandoffDenied) as exc:
            raise V10OwnerMailConsentDenied(
                "original signed SMTP owner ledger integrity denied"
            ) from exc


__all__=[
    "V10OwnerMailConsentDenied","OriginalOwnerConsentReceiptV10",
    "AuthenticatedOriginalMailOwnerConsentV10",
]

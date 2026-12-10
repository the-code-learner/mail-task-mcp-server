"""Host-only v10 synthetic SMTP secret lease sealed to ORIGINAL signed mail WAL.

No real account secrets, provider egress, live migration, general secrets
manager, MCP/plugin tools, env credentials or remote network access.

The existing RS256-authenticated original v9 owner + source-pinned consent,
Core SQLite FULL in_doubt claim, and separately HMAC-authenticated broker
SQLite FULL in_doubt claim are MANDATORY before a provider secret may be
sealed or unsealed. A host-supplied AES-256 master key (NEVER persisted)
derives a fresh per-lease AEAD key via HKDF SHA-256 + random 256-bit salt.
Each lease has its own 96-bit AES-GCM nonce and authenticates owner, original
source, one-use claim ticket and fixed synthetic provider identity as AAD.
A separate host MAC key HMAC-authenticates the entire durable lease row.

The spent/revision2 transition is committed with BEGIN IMMEDIATE and
synchronous=FULL BEFORE AES-GCM decryption/credential release. No durable
path resets a spent/expired/tampered ticket; crashes fail closed and neither
provider credentials nor ciphertext can re-arm the original SMTP send.

Intentionally CI-only; real OS/KMS key provisioning, rotation, secret
zeroization and remote provider capabilities are NOT implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from .core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from .core_v10_mail_egress_broker import (
    OriginalMailBrokerDispatchAdmissionV10,
)
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,
)
from .core_v10_smtp_handoff_journal import SMTPHandoffTicketV10

_VERSION="postmaster.v10.original-smtp-offline-host-secret-lease.v1"
_HOST="smtp.postmaster-v10-offline.invalid"
_ID=re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\Z")
_AUTH_USER=re.compile(r"[A-Za-z0-9._+@-]{1,100}\Z")
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_STATUSES=("sealed","spent")
_FIELDS=(
    "op_hash","source_hash","ticket_hash","provider_hash","key_epoch",
    "issued_at","expires_at","salt","nonce","sealed","status",
    "revision",
)


class V10ProviderSecretLeaseDenied(RuntimeError):
    """Fixed redacted rejection; never includes encrypted or plaintext data."""


def _deny() -> None:
    raise V10ProviderSecretLeaseDenied(
        "original SMTP provider credential lease denied; never replay"
    )


def _sha(value:object)->bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


@dataclass(frozen=True)
class OriginalSyntheticSMTPProviderIdentityV10:
    """Explicit synthetic account+provider identity, never an egress target."""

    profile_id:str
    original_account_id:str=field(repr=False)
    tls_server_name:str=_HOST
    submission_port:int=587
    transport_mode:str="starttls"
    trust_anchor_sha256:str=""

    def fingerprint(self)->str:
        if (
            type(self.profile_id) is not str
            or _ID.fullmatch(self.profile_id) is None
            or type(self.original_account_id) is not str
            or not 1<=len(self.original_account_id)<=180
            or self.original_account_id!=self.original_account_id.strip()
            or any(ord(char)<33 or ord(char)>126
                   for char in self.original_account_id)
            or type(self.tls_server_name) is not str
            or self.tls_server_name!=_HOST
            or type(self.transport_mode) is not str
            or type(self.submission_port) is not int
            or (self.transport_mode,self.submission_port) not in (
                ("starttls",587),("implicit_tls",465),
            )
            or not _sha(self.trust_anchor_sha256)
        ):
            _deny()
        payload=json.dumps(
            (
                _VERSION,self.profile_id,self.original_account_id,
                self.tls_server_name,self.submission_port,
                self.transport_mode,self.trust_anchor_sha256,
            ),separators=(",",":"),ensure_ascii=True,
        ).encode("ascii")
        return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class OriginalSyntheticSMTPSealedLeaseReceiptV10:
    """Confidential success acknowledgement with no key/secret/ticket."""

    phase:str
    revision:int
    original_signed_owner_and_two_wals_verified:bool
    original_smtp_secret_sealed_at_rest:bool=True
    immutable_provider_identity_bound:bool=True
    automatic_retry_authorized:bool=False
    real_smtp_imap_transport_calls:int=0
    production_ready:bool=False
    live_cutover_authorized:bool=False


@dataclass(frozen=True)
class OriginalHostOnlySMTPCredentialV10:
    """Host-only ephemeral secret; never return it as MCP/plugin data."""

    username:str=field(repr=False)
    password:str=field(repr=False)
    provider_fingerprint:str=field(repr=False)
    original_operation_fingerprint:str=field(repr=False)
    synthetic_only:bool=True
    automatic_retry_authorized:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


class OriginalSyntheticSMTPHostSecretVaultV10:
    """Private credential lease transitions inside existing original WAL.

    A Python instance is NOT a security boundary against arbitrary code in
    the host interpreter. Only the isolated, trusted host may instantiate
    this class and supply private keys. Do not mount this ledger into any
    guest, plugin, MCP process or user UI. Not a real provider secret vault.
    """

    def __init__(
        self,*,broker:OriginalMailBrokerDispatchAdmissionV10,
        host_master_key:bytes,host_row_hmac_key:bytes,
        host_key_epoch:int=1,explicit_development_opt_in:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.name!="posix" or not hasattr(os,"geteuid")
            or os.geteuid()==0
            or not isinstance(broker,OriginalMailBrokerDispatchAdmissionV10)
            or type(host_master_key) is not bytes
            or len(host_master_key)!=32
            or type(host_row_hmac_key) is not bytes
            or len(host_row_hmac_key)!=32
            or hmac.compare_digest(host_master_key,host_row_hmac_key)
            or type(host_key_epoch) is not int
            or not 1<=host_key_epoch<=65535
            or not isinstance(broker.journal.root,Path)
            or not broker.journal.root.is_absolute()
            or not broker.journal.root.is_relative_to(Path("/tmp"))
        ):
            _deny()
        self._broker=broker
        self._master=host_master_key
        self._mac_key=host_row_hmac_key
        self._epoch=host_key_epoch
        self._initialize()

    def _initialize(self)->None:
        # The source-owned FULL WAL checks permission, ownership and
        # symlinks. Never create a separate unfenced credential database.
        try:
            self._broker._verify_owner_mode()
            with self._broker.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""
                    CREATE TABLE IF NOT EXISTS v10_original_smtp_secret_leases(
                        op_hash TEXT PRIMARY KEY NOT NULL,
                        source_hash TEXT NOT NULL,
                        ticket_hash TEXT NOT NULL,
                        provider_hash TEXT NOT NULL,
                        key_epoch INTEGER NOT NULL,
                        issued_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        salt BLOB NOT NULL,
                        nonce BLOB NOT NULL,
                        sealed BLOB NOT NULL,
                        status TEXT NOT NULL CHECK(status IN ('sealed','spent')),
                        revision INTEGER NOT NULL CHECK(revision IN (1,2)),
                        row_hmac TEXT NOT NULL
                    )
                """)
                db.execute("COMMIT")
        except (sqlite3.Error,ValueError,TypeError):
            _deny()

    def _row_mac(self,row:dict[str,Any])->str:
        # Canonical binary-safe deterministic representation, authenticated
        # with a completely separate key from AES256 HKDF root and broker.
        try:
            parts=[
                row[k].hex() if k in ("salt","nonce","sealed") else row[k]
                for k in _FIELDS
            ]
            raw=json.dumps(
                [_VERSION,*parts],ensure_ascii=True,
                separators=(",",":"),allow_nan=False,
            ).encode("ascii")
            return hmac.new(self._mac_key,raw,hashlib.sha256).hexdigest()
        except (KeyError,AttributeError,TypeError,ValueError):
            _deny()

    def _validate_row(self,raw:Any,*,expected:tuple[str,str,str,str])->dict:
        try:
            row=dict(raw)
            if (
                tuple(row[k] for k in (
                    "op_hash","source_hash","ticket_hash","provider_hash",
                ))!=expected
                or type(row["key_epoch"]) is not int
                or row["key_epoch"]!=self._epoch
                or type(row["issued_at"]) is not int
                or type(row["expires_at"]) is not int
                or not 1<=row["expires_at"]-row["issued_at"]<=300
                or type(row["salt"]) is not bytes
                or len(row["salt"])!=32
                or type(row["nonce"]) is not bytes
                or len(row["nonce"])!=12
                or type(row["sealed"]) is not bytes
                or not 32<=len(row["sealed"])<=1024
                or row["status"] not in _STATUSES
                or row["revision"] not in (1,2)
                or (row["status"]=="sealed")!=(row["revision"]==1)
                or not _sha(row["row_hmac"])
                or not hmac.compare_digest(
                    row["row_hmac"],self._row_mac(row)
                )
            ):
                _deny()
            return row
        except (KeyError,TypeError,ValueError,IndexError):
            _deny()

    def _bound(
        self,db:sqlite3.Connection,*,
        grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
        provider:OriginalSyntheticSMTPProviderIdentityV10,
    )->tuple[str,str,str,str]:
        if (
            not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
            or not isinstance(ticket,SMTPHandoffTicketV10)
            or not isinstance(provider,OriginalSyntheticSMTPProviderIdentityV10)
            or provider.original_account_id!=grant.original_account_id
            or grant.original_manifest_sha256!=self._broker.manifest
        ):
            _deny()
        # The already-reviewed original signed owner/WAL broker raises
        # its own internal denial class. At this strictly host-only lease
        # boundary ALL authentication failures must be one uniform,
        # redacted V10ProviderSecretLeaseDenied. Never expose source,
        # signed owner, ticket or broker HMAC error detail to a caller.
        try:
            self._broker._verify_owner_mode()
            op,source,claim=self._broker._claim(
                db,grant,ticket,must_approve=True,
            )
            verified=self._broker._checked_dispatch(db,op,source,claim)
            if (
                verified is None
                or verified["status"]!="in_doubt"
                or verified["revision"]!=1
                or not hmac.compare_digest(
                    source,AuthenticatedOriginalMailOwnerConsentV10._digest_grant(
                        grant
                    )
                )
            ):
                _deny()
            return op,source,claim,provider.fingerprint()
        except V10ProviderSecretLeaseDenied:
            raise
        except Exception:
            _deny()

    @staticmethod
    def _aad(expected:tuple[str,str,str,str],epoch:int)->bytes:
        return json.dumps(
            [_VERSION,"bound-original-provider-sealed-once",*expected,epoch],
            ensure_ascii=True,separators=(",",":"),
        ).encode("ascii")

    def _aes(self,salt:bytes,op_hash:str):
        # Even if the same 96-bit random nonce is generated accidentally,
        # independently random 256-bit HKDF salt derives a DIFFERENT AEAD
        # key per record. Same key+nonce cannot be reissued for this op
        # because its primary key is uniquely inserted only once.
        return AESGCM(HKDF(
            algorithm=hashes.SHA256(),length=32,salt=salt,
            info=(_VERSION+"\x00"+op_hash+"\x00"+
                  str(self._epoch)).encode("ascii"),
        ).derive(self._master))

    def seal_for_original_signed_handoff(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
        provider:OriginalSyntheticSMTPProviderIdentityV10,
        synthetic_auth_username:str,synthetic_auth_password:str,
        lease_lifetime_seconds:int=90,
    )->OriginalSyntheticSMTPSealedLeaseReceiptV10:
        if (
            type(synthetic_auth_username) is not str
            or _AUTH_USER.fullmatch(synthetic_auth_username) is None
            or type(synthetic_auth_password) is not str
            or not 16<=len(synthetic_auth_password)<=256
            or any(ord(char)<33 or ord(char)>126
                   for char in synthetic_auth_password)
            or type(lease_lifetime_seconds) is not int
            or not 1<=lease_lifetime_seconds<=300
        ):
            _deny()
        try:
            with self._broker.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    expected=self._bound(
                        db,grant=grant,ticket=ticket,provider=provider,
                    )
                    if db.execute(
                        "SELECT 1 FROM v10_original_smtp_secret_leases "
                        "WHERE op_hash=?",(expected[0],),
                    ).fetchone() is not None:
                        _deny()
                    now=int(time.time())
                    salt=secrets.token_bytes(32)
                    nonce=secrets.token_bytes(12)
                    plaintext=json.dumps(
                        [synthetic_auth_username,synthetic_auth_password],
                        ensure_ascii=True,separators=(",",":"),
                    ).encode("ascii")
                    if not 16<=len(plaintext)<=768:
                        _deny()
                    sealed=self._aes(salt,expected[0]).encrypt(
                        nonce,plaintext,self._aad(expected,self._epoch),
                    )
                    row={
                        "op_hash":expected[0],
                        "source_hash":expected[1],
                        "ticket_hash":expected[2],
                        "provider_hash":expected[3],
                        "key_epoch":self._epoch,
                        "issued_at":now,
                        "expires_at":now+lease_lifetime_seconds,
                        "salt":salt,"nonce":nonce,"sealed":sealed,
                        "status":"sealed","revision":1,
                    }
                    row["row_hmac"]=self._row_mac(row)
                    db.execute(
                        "INSERT INTO v10_original_smtp_secret_leases("
                        +",".join((*_FIELDS,"row_hmac"))+
                        ") VALUES("+",".join("?" for _ in range(
                            len(_FIELDS)+1
                        ))+")",
                        tuple(row[k] for k in (*_FIELDS,"row_hmac")),
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except (sqlite3.Error,ValueError,TypeError):
            _deny()
        return OriginalSyntheticSMTPSealedLeaseReceiptV10(
            phase="sealed",revision=1,
            original_signed_owner_and_two_wals_verified=True,
        )

    def consume_once_after_durable_commit(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
        provider:OriginalSyntheticSMTPProviderIdentityV10,
    )->OriginalHostOnlySMTPCredentialV10:
        """COMMIT spent revision2 FIRST, then decrypt, no rearm after crash."""
        try:
            with self._broker.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    expected=self._bound(
                        db,grant=grant,ticket=ticket,provider=provider,
                    )
                    raw=db.execute(
                        "SELECT * FROM v10_original_smtp_secret_leases "
                        "WHERE op_hash=?",(expected[0],),
                    ).fetchone()
                    if raw is None:
                        _deny()
                    old=self._validate_row(raw,expected=expected)
                    now=int(time.time())
                    if (
                        old["status"]!="sealed"
                        or now<old["issued_at"]-5
                        or now>old["expires_at"]
                    ):
                        _deny()
                    changed=dict(old)
                    changed["status"]="spent"
                    changed["revision"]=2
                    changed["row_hmac"]=self._row_mac(changed)
                    count=db.execute(
                        "UPDATE v10_original_smtp_secret_leases SET "
                        "status='spent',revision=2,row_hmac=? "
                        "WHERE op_hash=? AND status='sealed' AND revision=1",
                        (changed["row_hmac"],expected[0]),
                    ).rowcount
                    if count!=1:
                        _deny()
                    # A process killed AFTER this COMMIT must never be
                    # able to recover the credential for the same operation.
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except (sqlite3.Error,ValueError,TypeError):
            _deny()
        try:
            unsealed=self._aes(
                old["salt"],old["op_hash"],
            ).decrypt(
                old["nonce"],old["sealed"],self._aad(expected,self._epoch),
            )
            decoded=json.loads(unsealed)
            if (
                type(decoded) is not list
                or len(decoded)!=2
                or type(decoded[0]) is not str
                or _AUTH_USER.fullmatch(decoded[0]) is None
                or type(decoded[1]) is not str
                or not 16<=len(decoded[1])<=256
                or any(ord(char)<33 or ord(char)>126 for char in decoded[1])
            ):
                _deny()
            return OriginalHostOnlySMTPCredentialV10(
                username=decoded[0],password=decoded[1],
                provider_fingerprint=expected[3],
                original_operation_fingerprint=expected[0],
            )
        except (Exception,):
            # AESGCM InvalidTag and malformed ciphertext never disclose
            # anything. A bad key STILL burns the ticket permanently.
            _deny()

    def audit_nonsecret_state(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
        provider:OriginalSyntheticSMTPProviderIdentityV10,
    )->OriginalSyntheticSMTPSealedLeaseReceiptV10:
        try:
            with self._broker.journal._connect() as db:
                expected=self._bound(
                    db,grant=grant,ticket=ticket,provider=provider,
                )
                row=db.execute(
                    "SELECT * FROM v10_original_smtp_secret_leases "
                    "WHERE op_hash=?",(expected[0],),
                ).fetchone()
                if row is None:
                    _deny()
                checked=self._validate_row(row,expected=expected)
        except (sqlite3.Error,ValueError,TypeError):
            _deny()
        return OriginalSyntheticSMTPSealedLeaseReceiptV10(
            phase=checked["status"],revision=checked["revision"],
            original_signed_owner_and_two_wals_verified=True,
        )


__all__=[
    "V10ProviderSecretLeaseDenied",
    "OriginalSyntheticSMTPProviderIdentityV10",
    "OriginalSyntheticSMTPSealedLeaseReceiptV10",
    "OriginalHostOnlySMTPCredentialV10",
    "OriginalSyntheticSMTPHostSecretVaultV10",
]

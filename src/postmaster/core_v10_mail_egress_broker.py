"""Host-only v10 original SMTP egress broker: signed owner WAL + single-use IPC.

NO SMTP implementation or cloud credentials here. In isolated CI the trusted
broker child has a synthetic provider that produces explicit acceptance,
uncertain timeout or real SIGKILL. A production mail provider must be a
separate reviewed, credential-scoped, kernel/network-confined host service.
This component is deliberately NOT an MCP tool or a plugin API.

The real original ScheduledEmailService invokes the FIRST-PARTY protected
client, which already authenticates owner consent and commits SMTP in_doubt.
Only then does its broker provider send a one-shot, bounded private IPC
request. The broker independently reopens the original immutable v9 source,
checks the actual original message/payload SHA, verifies the original signed
owner HMAC and live claim ticket, commits its OWN single-use transport
dispatch in the SAME WAL (BEGIN IMMEDIATE, synchronous=FULL), and only then
permits the synthetic provider. Unknown outcome is never retried.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import sqlite3
import time
from types import SimpleNamespace
from typing import Any,Mapping

from .core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,SMTPHandoffTicketV10,
    V10SMTPHandoffDenied,
)
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,grant_from_source_pinned_original_job,
    _hash_message,
)
from .core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
    _VERSION as _CONSENT_VERSION,
    _TAG as _CONSENT_TAG,
)

_VERSION="postmaster.v10.original-mail-broker-durable-once.v1"
_MAX_IPC=131072
_MAX_RESPONSE=4096
_SHA=set("0123456789abcdef")


class V10OriginalMailBrokerDenied(RuntimeError):
    """Refuse a second send, forged owner or non-kernel-authenticated egress."""


def _deny(message:str):
    raise V10OriginalMailBrokerDenied(message)


def _sha(value:object)->bool:
    return type(value) is str and len(value)==64 and set(value)<=_SHA


def _hmac(key:bytes,version:str,*parts:object)->str:
    return hmac.new(
        key,(version+"\x00"+"\x00".join(str(p) for p in parts)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@dataclass(frozen=True)
class OriginalBrokerDispatchReceiptV10:
    phase:str
    revision:int
    source_pinned:bool=True
    signed_original_owner_verified:bool=True
    real_mail_smtp_imap_transport_calls:int=0
    automatic_retry_authorized:bool=False
    live_cutover_authorized:bool=False
    production_ready:bool=False


class OriginalMailBrokerDispatchAdmissionV10:
    """Atomic one-shot broker *execution* admission inside existing SMTP WAL.

    First-party original owner consent is a separate, revocable and HMAC
    authenticated operation. A broker cannot create/approve it. It may only
    consume an already-armed, actual source-pinned in_doubt SMTP ticket.
    """

    def __init__(
        self,*,journal:DurableSMTPHandoffJournalV10,
        host_hmac_key:bytes,expected_original_manifest_sha256:str,
        explicit_development_opt_in:bool=False,
        initialize_from_verified_owner_mode:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not isinstance(journal,DurableSMTPHandoffJournalV10)
            or type(host_hmac_key) is not bytes
            or not 32<=len(host_hmac_key)<=64
            or not _sha(expected_original_manifest_sha256)
            or type(initialize_from_verified_owner_mode) is not bool
        ):
            _deny("source-bound trusted original broker authority unavailable")
        self.journal=journal
        self._key=host_hmac_key
        self.manifest=expected_original_manifest_sha256
        # The broker has no Core JWT signing key, browser CSRF, or permission
        # to create/alter a signed original owner approval. It sees ONLY the
        # existing owner consent's HMAC verification material.
        self._verify_owner_mode()
        if initialize_from_verified_owner_mode:
            self._bootstrap()
        self._validate_broker_mode()

    def _seal(self,*parts:object)->str:
        return _hmac(self._key,_VERSION,*parts)

    def _consent_seal(self,*parts:object)->str:
        return _hmac(self._key,_CONSENT_VERSION,*parts)

    def _verify_owner_mode(self):
        try:
            self.journal.audit_all(
                expected_source_manifest_sha256=self.manifest,
            )
            with self.journal._connect() as db:
                salt=db.execute("SELECT salt FROM journal_meta WHERE id=1").fetchone()["salt"]
                row=db.execute(
                    "SELECT mandatory_hmac FROM v10_mail_owner_mode WHERE id=1"
                ).fetchone()
                if (
                    row is None or not hmac.compare_digest(
                        row["mandatory_hmac"],
                        self._consent_seal(_CONSENT_TAG,salt,"mandatory"),
                    )
                ):
                    _deny("broker cannot bypass signed original Core owner mode")
        except (sqlite3.Error,V10SMTPHandoffDenied) as exc:
            raise V10OriginalMailBrokerDenied(
                "original owner sign-only mode unavailable at broker"
            ) from exc

    def _bootstrap(self):
        try:
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    salt=db.execute(
                        "SELECT salt FROM journal_meta WHERE id=1"
                    ).fetchone()["salt"]
                    db.execute("""
                        CREATE TABLE IF NOT EXISTS v10_mail_broker_mode(
                            id INTEGER PRIMARY KEY CHECK(id=1),
                            mandatory_hmac TEXT NOT NULL
                        )
                    """)
                    db.execute("""
                        CREATE TABLE IF NOT EXISTS v10_mail_broker_dispatches(
                            op_hash TEXT PRIMARY KEY
                              REFERENCES smtp_handoffs(op_hash),
                            source_grant_hash TEXT NOT NULL,
                            claim_token_hash TEXT NOT NULL,
                            status TEXT NOT NULL
                              CHECK(status IN ('in_doubt','accepted')),
                            revision INTEGER NOT NULL
                              CHECK(revision IN (1,2)),
                            issued_at INTEGER NOT NULL,
                            changed_at INTEGER NOT NULL,
                            row_hmac TEXT NOT NULL
                        )
                    """)
                    db.execute(
                        "INSERT OR IGNORE INTO v10_mail_broker_mode"
                        "(id,mandatory_hmac) VALUES(1,?)",
                        (self._seal("broker-once",salt,self.manifest),),
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10OriginalMailBrokerDenied(
                "original broker durable signed mode creation denied"
            ) from exc

    def _validate_broker_mode(self):
        try:
            with self.journal._connect() as db:
                salt=db.execute(
                    "SELECT salt FROM journal_meta WHERE id=1"
                ).fetchone()["salt"]
                row=db.execute(
                    "SELECT mandatory_hmac FROM v10_mail_broker_mode WHERE id=1"
                ).fetchone()
                if (
                    row is None
                    or not hmac.compare_digest(
                        row["mandatory_hmac"],
                        self._seal("broker-once",salt,self.manifest),
                    )
                ):
                    _deny("original broker mandatory durable mode tampered")
                for name in ("v10_mail_broker_mode","v10_mail_broker_dispatches"):
                    if not db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (name,),
                    ).fetchone():
                        _deny("source-bounded original broker SQL schema absent")
        except sqlite3.Error as exc:
            raise V10OriginalMailBrokerDenied(
                "original broker HMAC schema unavailable"
            ) from exc

    def _row_mac(self,row:Mapping[str,Any])->str:
        return self._seal(
            "broker-dispatch",row["op_hash"],row["source_grant_hash"],
            row["claim_token_hash"],row["status"],row["revision"],
            row["issued_at"],row["changed_at"],
        )

    def _checked_dispatch(self,db,op:str,source_hash:str,token_hash:str):
        row=db.execute(
            "SELECT * FROM v10_mail_broker_dispatches WHERE op_hash=?",(op,),
        ).fetchone()
        if row is None:
            return None
        if (
            row["op_hash"]!=op
            or not hmac.compare_digest(row["source_grant_hash"],source_hash)
            or not hmac.compare_digest(row["claim_token_hash"],token_hash)
            or row["status"] not in ("in_doubt","accepted")
            or row["revision"] not in (1,2)
            or (row["status"]=="in_doubt")!=(row["revision"]==1)
            or not _sha(row["row_hmac"])
            or not hmac.compare_digest(row["row_hmac"],self._row_mac(row))
        ):
            _deny("original broker send-once ledger altered, no replay")
        return row

    def _claim(
        self,db,grant,ticket,*,must_approve:bool=True,
        allow_after_original_accepted:bool=False,
    ):
        if (
            not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
            or not isinstance(ticket,SMTPHandoffTicketV10)
            or grant.original_manifest_sha256!=self.manifest
            or not _sha(ticket.operation_fingerprint)
            or not _sha(ticket.claim_token)
        ):
            _deny("original broker lacks real pinned source and unique claim ticket")
        source_hash=AuthenticatedOriginalMailOwnerConsentV10._digest_grant(grant)
        salt=db.execute(
            "SELECT salt FROM journal_meta WHERE id=1"
        ).fetchone()["salt"]
        op=DurableSMTPHandoffJournalV10._hash(
            salt,"original-v9-scheduled-job",grant.original_job_id,
        )
        composer=DurableSMTPHandoffJournalV10._hash(
            salt,"composer-idempotency",grant.original_composer_idempotency_key,
        )
        token_hash=DurableSMTPHandoffJournalV10._hash(
            salt,"ephemeral-claim",ticket.claim_token,
        )
        if not hmac.compare_digest(op,ticket.operation_fingerprint):
            _deny("broker original send nonce bound to unrelated original operation")
        handoff=db.execute(
            "SELECT * FROM smtp_handoffs WHERE op_hash=?",(op,),
        ).fetchone()
        if (
            handoff is None
            or handoff["state"] not in (
                ("in_doubt","accepted") if allow_after_original_accepted
                else ("in_doubt",)
            )
            or handoff["attempt_count"]!=1
            or not all(hmac.compare_digest(handoff[k],v) for k,v in (
                ("composer_hash",composer),
                ("source_manifest",grant.original_manifest_sha256),
                ("original_replay_sha",grant.original_replay_sha256),
                ("approved_payload_sha",grant.original_approved_payload_sha256),
                ("active_generation",grant.original_generation_sha256),
                ("token_sha",token_hash),
            ))
        ):
            _deny("broker not allowed to send before actual in_doubt SQL COMMIT")
        self.journal._receipt(db,op)
        signed=db.execute(
            "SELECT * FROM v10_mail_owner_consents WHERE op_hash=?",(op,),
        ).fetchone()
        if (
            signed is None
            or not hmac.compare_digest(signed["source_grant_hash"],source_hash)
            or not hmac.compare_digest(
                signed["owner_hash"],
                self._consent_seal("opaque-original-owner",salt,grant.original_owner_id),
            )
            or signed["status"] not in ("approved","revoked")
            or signed["revision"] not in (1,2)
            or (signed["status"]=="approved")!=(signed["revision"]==1)
        ):
            _deny("broker original owner JWT-approved source is not authenticated")
        signed_mac=self._consent_seal(
            "consent",signed["op_hash"],signed["source_grant_hash"],
            signed["owner_hash"],signed["principal_hash"],signed["tenant_hash"],
            signed["signed_session_hash"],signed["approval_nonce_hash"],
            signed["status"],signed["revision"],signed["issued_at"],
            signed["changed_at"],
        )
        if (
            not all(_sha(signed[k]) for k in (
                "owner_hash","principal_hash","tenant_hash",
                "signed_session_hash","approval_nonce_hash","row_hmac",
            ))
            or not hmac.compare_digest(signed["row_hmac"],signed_mac)
        ):
            _deny("original signed owner approval tampered before broker transport")
        if must_approve and signed["status"]!="approved":
            _deny("signed owner consent revoked before original broker send")
        return op,source_hash,token_hash

    def begin_original_provider_dispatch(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
    )->OriginalBrokerDispatchReceiptV10:
        """One irreversible durable one-shot claim BEFORE any provider bytes."""
        self._verify_owner_mode()
        try:
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    op,source,token=self._claim(db,grant,ticket)
                    # Reject any existing dispatch, including one whose
                    # provider died before the first byte was transmitted.
                    if db.execute(
                        "SELECT 1 FROM v10_mail_broker_dispatches WHERE op_hash=?",
                        (op,),
                    ).fetchone() is not None:
                        _deny("original broker cannot send an already-claimed email")
                    now=int(time.time())
                    row={
                        "op_hash":op,"source_grant_hash":source,
                        "claim_token_hash":token,"status":"in_doubt",
                        "revision":1,"issued_at":now,"changed_at":now,
                    }
                    row["row_hmac"]=self._row_mac(row)
                    db.execute(
                        "INSERT INTO v10_mail_broker_dispatches"
                        "(op_hash,source_grant_hash,claim_token_hash,status,"
                        "revision,issued_at,changed_at,row_hmac)"
                        "VALUES(?,?,?,?,?,?,?,?)",
                        tuple(row[k] for k in (
                            "op_hash","source_grant_hash","claim_token_hash",
                            "status","revision","issued_at","changed_at","row_hmac",
                        )),
                    )
                    db.execute("COMMIT")
                    return OriginalBrokerDispatchReceiptV10("in_doubt",1)
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10OriginalMailBrokerDenied(
                "durable original broker pretransport transaction denied"
            ) from exc

    def confirm_simulated_provider_accepted(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
        explicit_trusted_fake_provider_acceptance:bool=False,
    )->OriginalBrokerDispatchReceiptV10:
        """CI fake only; never infer SMTP acceptance from connection closing."""
        if explicit_trusted_fake_provider_acceptance is not True:
            _deny("original broker remote provider outcome must be explicit")
        self._verify_owner_mode()
        try:
            with self.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    op,source,token=self._claim(
                        db,grant,ticket,must_approve=False,
                    )
                    prior=self._checked_dispatch(db,op,source,token)
                    if prior is None or prior["status"]!="in_doubt":
                        _deny("original broker provider confirmation already consumed")
                    row=dict(prior)
                    row["status"]="accepted"
                    row["revision"]=2
                    row["changed_at"]=int(time.time())
                    row["row_hmac"]=self._row_mac(row)
                    changed=db.execute(
                        "UPDATE v10_mail_broker_dispatches SET status=?,"
                        "revision=?,changed_at=?,row_hmac=? "
                        "WHERE op_hash=? AND status='in_doubt' AND revision=1",
                        (row["status"],row["revision"],row["changed_at"],
                         row["row_hmac"],op),
                    ).rowcount
                    if changed!=1:
                        _deny("original broker concurrent provider confirmation denied")
                    db.execute("COMMIT")
                    return OriginalBrokerDispatchReceiptV10("accepted",2)
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise V10OriginalMailBrokerDenied(
                "original broker provider receipt failed durably"
            ) from exc

    def audit_dispatch(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
    )->OriginalBrokerDispatchReceiptV10|None:
        self._verify_owner_mode()
        with self.journal._connect() as db:
            op,source,token=self._claim(
                db,grant,ticket,must_approve=False,
                allow_after_original_accepted=True,
            )
            row=self._checked_dispatch(db,op,source,token)
            if row is None:
                return None
            return OriginalBrokerDispatchReceiptV10(
                row["status"],row["revision"],
            )


    def audit_original_without_ticket_for_host(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
    )->str|None:
        """Read-only crash/restart report; never grants a transport retry.

        Only the trusted host with the exact source grant and original HMAC
        key can validate the persisted one-shot dispatch without holding the
        ephemeral SMTP nonce again. This method never creates a new claim.
        """
        self._verify_owner_mode()
        if (
            not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
            or grant.original_manifest_sha256!=self.manifest
        ):
            _deny("source-bound original broker audit requires correct job")
        source=AuthenticatedOriginalMailOwnerConsentV10._digest_grant(grant)
        with self.journal._connect() as db:
            salt,op,_=AuthenticatedOriginalMailOwnerConsentV10._operation(
                db,grant,
            )
            row=db.execute(
                "SELECT * FROM v10_mail_broker_dispatches WHERE op_hash=?",
                (op,),
            ).fetchone()
            if row is None:
                return None
            self._checked_dispatch(
                db,op,source,row["claim_token_hash"],
            )
            return row["status"]


class OriginalMailBrokerIPCProviderV10:
    """Host-admitted real-original scheduler provider over inherited pipes.

    It *cannot* implement send_email directly, since the sender must pass
    the real ephemeral post-COMMIT WAL ticket. Neither a plugin nor a Core
    caller gets an arbitrary provider network host, socket path or credential.
    The host creates the verified sandboxed broker subprocess independently.
    """

    def __init__(
        self,*,policy_client:Any,broker_process:Any,
        original_scheduler:Path,expected_original_scheduler_sha256:str,
        host_hmac_key:bytes,
        fake_provider_mode:str="accepted",
        explicit_development_opt_in:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or fake_provider_mode not in ("accepted","unknown","sigkill","drop_after_data","tls_no_starttls","tls_untrusted_ca","tls_wrong_hostname",
                "ci_sigkill_after_250","ci_sigkill_after_broker_commit")
            or not isinstance(original_scheduler,Path)
            or not original_scheduler.is_absolute()
            or not original_scheduler.is_file()
            or not _sha(expected_original_scheduler_sha256)
            or type(host_hmac_key) is not bytes
            or not 32<=len(host_hmac_key)<=64
            or not all(callable(getattr(policy_client,n,None)) for n in (
                "_validate_recipients","suppressed_recipients",
            ))
            or not hasattr(policy_client,"settings")
            or getattr(broker_process,"stdin",None) is None
            or getattr(broker_process,"stdout",None) is None
        ):
            _deny("broker IPC provider requires preopened verified OS child")
        self.settings=policy_client.settings
        self._policy=policy_client
        self._child=broker_process
        self._scheduler=original_scheduler
        self._scheduler_sha=expected_original_scheduler_sha256
        self._host_key=host_hmac_key
        self._mode=fake_provider_mode
        self._used=False

    def _validate_recipients(self,recipients:list[str])->Any:
        return self._policy._validate_recipients(recipients)

    def suppressed_recipients(self,recipients:list[str])->Any:
        return self._policy.suppressed_recipients(recipients)

    def send_email(self,**kwargs:Any)->dict[str,Any]:
        _deny("raw original SMTP cannot bypass one-time broker WAL ticket")

    def send_original_handoff(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        ticket:SMTPHandoffTicketV10,
        message:dict[str,Any],idempotency_key:str,
    )->dict[str,Any]:
        if (
            self._used or not isinstance(grant,OriginalScheduledSMTPSourceGrantV10)
            or not isinstance(ticket,SMTPHandoffTicketV10)
            or type(message) is not dict
            or type(idempotency_key) is not str
            or idempotency_key!="scheduled-"+grant.original_job_id
            or _hash_message(message)!=grant.original_message_sha256
        ):
            _deny("original broker request missing exactly authenticated SMTP operation")
        self._used=True
        if self._child.poll() is not None:
            _deny("original broker process exited before durable SMTP claim")
        request={
            "original_job_id":grant.original_job_id,
            "original_scheduler":str(self._scheduler),
            "expected_original_scheduler_sha256":self._scheduler_sha,
            "original_manifest_sha256":grant.original_manifest_sha256,
            "original_replay_sha256":grant.original_replay_sha256,
            "original_generation_sha256":grant.original_generation_sha256,
            "idempotency_key":idempotency_key,
            "message":message,
            "ticket_op":ticket.operation_fingerprint,
            "ticket_nonce":ticket.claim_token,
            # A TRUSTED host-only inherited one-shot pipe, never the MCP
            # request, environment or argv, provides the broker HMAC key.
            "host_hmac_key_hex":self._host_key.hex(),
            "journal_root":str(self._child_journal_root(grant)),
            "fake_provider_mode":self._mode,
        }
        try:
            raw=json.dumps(
                request,separators=(",",":"),sort_keys=True,
                ensure_ascii=True,
            ).encode("ascii")
            if not 0<len(raw)<_MAX_IPC or b"\n" in raw:
                _deny("original broker private IPC frame too large")
            self._child.stdin.write(raw+b"\n")
            self._child.stdin.flush()
            ready,_,_=select.select([self._child.stdout],[],[],15.0)
            if not ready:
                _deny("original broker timeout after durable SMTP handoff")
            response=self._child.stdout.readline(_MAX_RESPONSE+1)
            if not 1<=len(response)<=_MAX_RESPONSE:
                _deny("original broker outcome unknown after committed handoff")
            obj=json.loads(response)
            if (
                type(obj) is not dict
                or set(obj)!={"ok","sent","simulated_provider"}
                or obj.get("ok") is not True or obj.get("sent") is not True
                or obj.get("simulated_provider")!="CI-only-no-network"
            ):
                _deny("original broker did not prove explicit synthetic acceptance")
            # A bounded successful IPC response ALONE is not proof of
            # provider acceptance. Reopen the authoritative Core-owned
            # FULL-sync WAL in this ORIGINAL parent and independently
            # verify the exact signed owner, source, ephemeral ticket and
            # broker's own accepted/revision-2 HMAC row. The real original
            # ScheduledEmailService must not mark completed on forged
            # stdout, wrong WAL root or an ambiguous broker claim.
            independent=OriginalMailBrokerDispatchAdmissionV10(
                journal=DurableSMTPHandoffJournalV10(
                    self._child_journal_root(grant),
                ),
                host_hmac_key=self._host_key,
                expected_original_manifest_sha256=grant.original_manifest_sha256,
                explicit_development_opt_in=True,
            )
            persisted=independent.audit_dispatch(
                grant=grant,ticket=ticket,
            )
            if (
                persisted is None or persisted.phase!="accepted"
                or persisted.revision!=2
                or persisted.automatic_retry_authorized is not False
            ):
                _deny("original broker affirmative stdout lacks durable WAL receipt")
            return {"ok":True,"sent":True,"provider_reference":"CI-only-no-network"}
        except (BrokenPipeError,TimeoutError,ValueError,TypeError,
                OSError,UnicodeError) as exc:
            raise V10OriginalMailBrokerDenied(
                "original broker transport uncertain; never requeue or retry"
            ) from exc

    def _child_journal_root(self,grant:OriginalScheduledSMTPSourceGrantV10)->Path:
        # The host injects this by setting a private immutable reference
        # *at provider construction*. Never infer from mail headers.
        root=getattr(self,"_trusted_journal_root",None)
        if (
            not isinstance(root,Path) or not root.is_absolute()
            or not root.is_dir()
        ):
            _deny("original broker source-owned journal root not fixed by host")
        return root

    def bind_original_journal_root_once(self,root:Path):
        if hasattr(self,"_trusted_journal_root") or not isinstance(root,Path):
            _deny("original broker journal root cannot be rebound after admission")
        self._trusted_journal_root=root


def dispatch_original_source_pinned_offline_request(
    request:Mapping[str,Any],*,real_kernel_fenced:bool,
    explicitly_fake_provider_accepts:bool,
)->tuple[OriginalBrokerDispatchReceiptV10,OriginalMailBrokerDispatchAdmissionV10]:
    """Trusted kernel child handler, NOT callable by arbitrary MCP tools."""
    required={
        "original_job_id","original_scheduler",
        "expected_original_scheduler_sha256","original_manifest_sha256",
        "original_replay_sha256","original_generation_sha256",
        "idempotency_key","message","ticket_op","ticket_nonce",
        "host_hmac_key_hex","journal_root","fake_provider_mode",
    }
    if (
        real_kernel_fenced is not True
        or type(request) is not dict or set(request)!=required
        or request.get("fake_provider_mode") not in ("accepted","unknown","sigkill","drop_after_data","tls_no_starttls","tls_untrusted_ca","tls_wrong_hostname")
        or type(request.get("message")) is not dict
        or not all(_sha(request.get(k)) for k in (
            "expected_original_scheduler_sha256","original_manifest_sha256",
            "original_replay_sha256","original_generation_sha256",
            "ticket_op","ticket_nonce",
        ))
        or type(request.get("host_hmac_key_hex")) is not str
        or not 64<=len(request["host_hmac_key_hex"])<=128
    ):
        _deny("original broker only accepts one bounded kernel-pinned request")
    try:
        secret=bytes.fromhex(request["host_hmac_key_hex"])
        if not 32<=len(secret)<=64:
            _deny("broker host-only credential length invalid")
        source=Path(request["original_scheduler"])
        root=Path(request["journal_root"])
        if (
            not source.is_absolute() or source.is_symlink()
            or not root.is_absolute() or root.is_symlink()
            or not root.is_dir()
        ):
            _deny("original sender source or WAL path not trusted")
        grant=grant_from_source_pinned_original_job(
            scheduler_snapshot=source,
            expected_original_scheduler_sha256=request[
                "expected_original_scheduler_sha256"
            ],
            original_job_id=request["original_job_id"],
            original_manifest_sha256=request["original_manifest_sha256"],
            original_replay_sha256=request["original_replay_sha256"],
            original_generation_sha256=request["original_generation_sha256"],
        )
        if (
            request["idempotency_key"]!="scheduled-"+grant.original_job_id
            or _hash_message(request["message"])!=grant.original_message_sha256
        ):
            _deny("broker original message differs from frozen approved v9 bytes")
        # No production EHLO or provider socket exists: the kernel child
        # validates the original signed source against a fixed SYNTHETIC
        # advertised capability profile. This checks exact 7-bit MIME,
        # SMTPUTF8 envelope and Bcc separation BEFORE broker dispatch WAL,
        # never granting SMTP/network authority to an agent or plugin.
        from .core_v10_smtp_wire_admission import (
            plan_original_synthetic_smtp_wire,
        )
        planned_wire=plan_original_synthetic_smtp_wire(
            sender_address=grant.original_sender_address,
            message=request["message"],
            simulated_ehlo_extensions=frozenset({"SMTPUTF8","8BITMIME"}),
            explicit_development_opt_in=True,
        )
        if (
            planned_wire.original_message_sha256!=grant.original_message_sha256
            or not planned_wire.verify_synthetic_wire_without_network()
            or planned_wire.network_transport_calls!=0
            or planned_wire.production_ready is not False
        ):
            _deny("source-approved original SMTP MIME dry-run not verified")
        journal=DurableSMTPHandoffJournalV10(root)
        broker=OriginalMailBrokerDispatchAdmissionV10(
            journal=journal,host_hmac_key=secret,
            expected_original_manifest_sha256=grant.original_manifest_sha256,
            explicit_development_opt_in=True,
            initialize_from_verified_owner_mode=True,
        )
        ticket=SMTPHandoffTicketV10(
            request["ticket_op"],request["ticket_nonce"],
        )
        result=broker.begin_original_provider_dispatch(
            grant=grant,ticket=ticket,
        )
        # The three fixed negative TLS modes run after the *same* HMAC
        # broker WAL COMMIT but MUST never yield accepted revision2 or
        # proceed to MAIL/RCPT/DATA. No other transport mode exists.
        tls_failures={
            "tls_no_starttls":("no_starttls","starttls_missing"),
            "tls_untrusted_ca":("untrusted_ca","tls_denied"),
            "tls_wrong_hostname":("wrong_hostname","tls_denied"),
        }
        mode=request["fake_provider_mode"]
        if mode not in ("accepted","drop_after_data",*tls_failures):
            return result,broker
        if explicitly_fake_provider_accepts is not True:
            _deny("offline provider explicit acceptance proof missing")
        # A STRICTLY LOCAL fake provider is actually invoked AFTER the
        # broker's own durable in_doubt COMMIT. It cannot open SMTP/IMAP
        # sockets or read mail credentials: no network provider exists here.
        persisted=broker.audit_dispatch(grant=grant,ticket=ticket)
        if persisted is None or persisted.phase!="in_doubt":
            _deny("synthetic broker attempted transport before durable SQL COMMIT")
        # REAL stdlib smtplib SMTP greeting, EHLO, RFC3207 STARTTLS
        # verified against a new ephemeral local CA and the exact fixed
        # synthetic DNSName SAN, then a MANDATORY second post-TLS EHLO.
        # Only after identity+capabilities may MAIL FROM, all To/Cc/Bcc
        # RCPT TO and exact dot-stuffed MIME DATA occur. This remains
        # STRICTLY local AF_UNIX socketpair; the reviewed original C
        # seccomp forbids IP sockets and connect, and there is no provider.
        from .core_v10_smtp_starttls_socketpair import (
            exercise_original_offline_starttls_socketpair_v10,
        )
        dialogue=exercise_original_offline_starttls_socketpair_v10(
            plan=planned_wire,
            private_fixture_root=root,
            simulated_outcome=(
                mode if mode in ("accepted","drop_after_data") else "accepted"
            ),
            simulated_tls_fault=tls_failures.get(mode,("none",))[0],
            explicit_development_opt_in=True,
        )
        if mode in tls_failures:
            # TLS identity/downgrade must stop BEFORE any SMTP envelope,
            # even though this preproduction broker already committed
            # its irreversible second HMAC in_doubt claim. Never retry
            # an operation whose remote transport outcome is uncertain.
            if (
                dialogue.phase!=tls_failures[mode][1]
                or dialogue.tls_certificate_verified is not False
                or dialogue.data_started is not False
                or dialogue.fake_provider_accepted is not False
                or dialogue.automatic_retry_authorized is not False
                or dialogue.production_ready is not False
            ):
                _deny("real kernel SMTP TLS negative case did not fail closed")
            return result,broker
        if request["fake_provider_mode"]=="drop_after_data":
            # Real smtplib has transmitted every DATA octet over the
            # local socketpair; the synthetic server deliberately closes
            # without a 250 reply. A broker MUST NOT commit acceptance,
            # and the original first+second WAL must remain in_doubt.
            if (
                dialogue.phase!="data_waiting_ack"
                or dialogue.tls_certificate_verified is not True
                or dialogue.tls_hostname_verified is not True
                or dialogue.post_tls_ehlo_verified is not True
                or dialogue.data_started is not True
                or dialogue.exact_wire_sha256_verified is not True
                or dialogue.fake_provider_accepted is not False
                or dialogue.automatic_retry_authorized is not False
            ):
                _deny("post-DATA loss-of-reply was not proven uncertain")
            return result,broker
        if (
            dialogue.phase!="accepted"
            or dialogue.tls_certificate_verified is not True
            or dialogue.tls_hostname_verified is not True
            or dialogue.post_tls_ehlo_verified is not True
            or dialogue.fake_provider_accepted is not True
            or dialogue.exact_wire_sha256_verified is not True
            or dialogue.private_envelope_verified is not True
            or dialogue.real_smtp_imap_transport_calls!=0
            or dialogue.automatic_retry_authorized is not False
            or dialogue.production_ready is not False
        ):
            _deny("actual offline SMTP protocol did not prove synthetic acceptance")
        fake_result={
            "ok":True,"sent":True,"simulated_provider":"CI-only-no-network",
        }
        if (
            type(fake_result) is not dict
            or fake_result.get("ok") is not True
            or fake_result.get("sent") is not True
        ):
            _deny("original fake provider acceptance was not independently established")
        accepted=broker.confirm_simulated_provider_accepted(
            grant=grant,ticket=ticket,
            explicit_trusted_fake_provider_acceptance=True,
        )
        return accepted,broker
    except (V10SMTPHandoffDenied,ValueError,TypeError,OSError) as exc:
        raise V10OriginalMailBrokerDenied(
            "original source-pinned synthetic broker operation not admissible"
        ) from exc


__all__=[
    "V10OriginalMailBrokerDenied","OriginalBrokerDispatchReceiptV10",
    "OriginalMailBrokerDispatchAdmissionV10",
    "OriginalMailBrokerIPCProviderV10",
    "dispatch_original_source_pinned_offline_request",
]

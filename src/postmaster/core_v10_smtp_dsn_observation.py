"""Host-only signed RFC3464 DSN evidence for ORIGINAL v9 scheduled SMTP.

Do not trust an inbound MIME report as proof of delivery. Only a separate
trusted HOST-attested synthetic mailbox observation, sealed with an
independent volatile 256-bit HMAC key, can be appended to the original
source-pinned v10 SQLite FULL WAL. No message content, sender, Bcc, DNS
address, credential, email text or original tracking URL is stored.

A DSN "delivered" action is an observation about a Reporting-MTA and
recipient, NOT proof the human read it. In particular NO DSN can mutate
either irreversible original Core/broker handoff, reissue an AES credential,
set "completed", authorize retry, or resolve missing SMTP final 250.

A future live DSN importer MUST verify receiving-mailbox provenance,
provider/service authorization, account routing, and anti-spoof signals
BEFORE trusted host attestation. This is intentionally only source-backed
CI proof, with NO incoming IMAP/SMTP/provider traffic or live KMS.
"""
from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

from .core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,
)
from .core_v10_mail_egress_broker import OriginalMailBrokerDispatchAdmissionV10
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,grant_from_source_pinned_original_job,
    _hash_message,
)
from .core_v10_smtp_provider_secret_vault import (
    OriginalSyntheticSMTPHostSecretVaultV10,
    OriginalSyntheticSMTPProviderIdentityV10,
)
from .core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from .core_v10_smtp_wire_admission import (
    plan_original_synthetic_smtp_wire,_mailbox,
)

_VERSION="postmaster.v10.original-smtp-offline-rfc3464-dsn-observation.v1"
_MAX_REPORT=65536
_MAX_RECIPIENTS=100
_STAT=re.compile(r"[245]\.[0-9]{1,3}\.[0-9]{1,3}\Z")
_HEX=re.compile(r"[a-f0-9]{64}\Z")
_ACTION={"failed":"5","delayed":"4","delivered":"2","relayed":"2",
         "expanded":"2"}
_CAPS=frozenset({"SMTPUTF8","8BITMIME"})


class V10OriginalDSNObservationDenied(RuntimeError):
    """Fixed redacted no-trust/no-retry error, never a body or address."""


def _deny()->None:
    raise V10OriginalDSNObservationDenied(
        "original SMTP DSN observation denied; never resend or retry"
    )


def _hex(value:object)->bool:
    return type(value) is str and _HEX.fullmatch(value) is not None


@dataclass(frozen=True)
class OriginalSyntheticDSNHostAttestationV10:
    """HMAC proof host-only; no transport/status/recipient authorization."""

    report_sha256:str
    one_way_host_attestation_hmac:str


@dataclass(frozen=True)
class OriginalDSNAppendOnlyReceiptV10:
    """Redacted evidence only; NOT actual confirmed delivery or reading."""

    observation_state:str
    smtp_core_handoff_state_unchanged:str
    smtp_broker_handoff_state_unchanged:str
    recipient_observations:int
    reported_failed:int
    reported_delayed:int
    reported_delivered_or_relayed:int
    original_source_pinned:bool=True
    host_report_hmac_verified:bool=True
    automatic_retry_authorized:bool=False
    real_smtp_imap_transport_calls:int=0
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _extract_report(raw:bytes,approved_recipients:tuple[str,...])->tuple[tuple[str,str,str],...]:
    """Strict bounded RFC3464/6522 MIME: no payload/header rendering."""
    if (
        type(raw) is not bytes
        or not 1<=len(raw)<=_MAX_REPORT
        or b"\x00" in raw
        or b"\n" in raw.replace(b"\r\n",b"")
        or b"\r" in raw.replace(b"\r\n",b"")
        or type(approved_recipients) is not tuple
        or not approved_recipients
    ):
        _deny()
    try:
        msg=BytesParser(policy=policy.default).parsebytes(raw)
        if (
            msg.defects
            or msg.get_content_type()!="multipart/report"
            or msg.get_param("report-type")!="delivery-status"
            or len(msg.get_all("Content-Type",[]))!=1
            or msg.get("MIME-Version")!="1.0"
            or not msg.is_multipart()
        ):
            _deny()
        parts=list(msg.iter_parts())
        if (
            len(parts) not in (2,3)
            or parts[0].get_content_type()!="text/plain"
            or parts[1].get_content_type()!="message/delivery-status"
            or parts[0].defects or parts[1].defects
            or any(p.get("Content-Transfer-Encoding","7bit").lower()
                   not in ("7bit","8bit") for p in parts)
            or len(parts)==3 and parts[2].get_content_type() not in (
                "text/rfc822-headers","message/rfc822",
            )
        ):
            _deny()
        blocks=parts[1].get_payload()
        if (
            type(blocks) is not list
            or not 2<=len(blocks)<=_MAX_RECIPIENTS+1
            or blocks[0].defects
            or len(blocks[0].get_all("Reporting-MTA",[]))!=1
        ):
            _deny()
        # A Reporting-MTA field is structural evidence, never authority.
        mta=str(blocks[0]["Reporting-MTA"])
        if not mta.lower().startswith("dns; ") or len(mta)>254:
            _deny()
        seen=set()
        records=[]
        for block in blocks[1:]:
            if block.defects or len(block.items())>12:
                _deny()
            values=[]
            for field in ("Final-Recipient","Action","Status"):
                got=block.get_all(field,[])
                if len(got)!=1 or not isinstance(got[0],str):
                    _deny()
                values.append(got[0].strip())
            recipient,action,status=values
            kind,semicolon,mailbox=recipient.partition(";")
            if (
                not semicolon or kind.strip().lower()!="rfc822"
                or not mailbox.strip()
                or action not in _ACTION
                or _STAT.fullmatch(status) is None
                or status[0]!=_ACTION[action]
            ):
                _deny()
            canonical,_=_mailbox(mailbox.strip())
            if (
                canonical not in approved_recipients
                or canonical in seen
            ):
                _deny()
            seen.add(canonical)
            records.append((canonical,action,status))
        if not records:
            _deny()
        return tuple(sorted(records))
    except (UnicodeError,TypeError,ValueError,KeyError,AttributeError):
        _deny()


class OriginalSignedSMTPDSNObservationLedgerV10:
    """Add-only audited DSN observations, no sender/worker mutation APIs."""

    def __init__(
        self,*,broker:OriginalMailBrokerDispatchAdmissionV10,
        vault:OriginalSyntheticSMTPHostSecretVaultV10,
        host_mailbox_attestation_key:bytes,
        host_row_hmac_key:bytes,
        explicit_development_opt_in:bool=False,
    ):
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.name!="posix" or os.geteuid()==0
            or type(broker) is not OriginalMailBrokerDispatchAdmissionV10
            or type(vault) is not OriginalSyntheticSMTPHostSecretVaultV10
            or vault._broker is not broker
            or type(host_mailbox_attestation_key) is not bytes
            or len(host_mailbox_attestation_key)!=32
            or type(host_row_hmac_key) is not bytes
            or len(host_row_hmac_key)!=32
            or hmac.compare_digest(host_mailbox_attestation_key,host_row_hmac_key)
            or hmac.compare_digest(host_row_hmac_key,broker._key)
            or hmac.compare_digest(host_mailbox_attestation_key,broker._key)
            or not broker.journal.root.is_relative_to(Path("/tmp"))
        ):
            _deny()
        self._broker=broker
        self._vault=vault
        self._mailbox_key=host_mailbox_attestation_key
        self._row_key=host_row_hmac_key
        self._initialize()

    def _initialize(self)->None:
        try:
            self._broker._verify_owner_mode()
            with self._broker.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""
                    CREATE TABLE IF NOT EXISTS v10_original_smtp_dsn_reports(
                        event_hash TEXT PRIMARY KEY NOT NULL,
                        op_hash TEXT NOT NULL,
                        source_hash TEXT NOT NULL,
                        provider_hash TEXT NOT NULL,
                        report_sha256 TEXT NOT NULL,
                        broker_phase TEXT NOT NULL,
                        core_phase TEXT NOT NULL,
                        reported_failed INTEGER NOT NULL,
                        reported_delayed INTEGER NOT NULL,
                        reported_positive INTEGER NOT NULL,
                        recipient_count INTEGER NOT NULL,
                        issued_at INTEGER NOT NULL,
                        row_hmac TEXT NOT NULL
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS v10_original_smtp_dsn_recipients(
                        event_hash TEXT NOT NULL REFERENCES
                            v10_original_smtp_dsn_reports(event_hash),
                        original_mailbox_hmac TEXT NOT NULL,
                        action TEXT NOT NULL,
                        status TEXT NOT NULL,
                        row_hmac TEXT NOT NULL,
                        PRIMARY KEY(event_hash,original_mailbox_hmac)
                    )
                """)
                db.execute("COMMIT")
        except Exception:
            _deny()

    def _mac(self,label:str,*fields:object)->str:
        raw=json.dumps(
            [_VERSION,label,*fields],separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        return hmac.new(self._row_key,raw,hashlib.sha256).hexdigest()

    def _authenticated_binding(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        profile:OriginalSyntheticSMTPProviderIdentityV10,
        frozen_original_scheduler:Path,
        expected_original_scheduler_sha256:str,
        original_message:dict[str,Any],
    )->tuple[str,str,str,tuple[str,...],str,str]:
        if (
            type(grant) is not OriginalScheduledSMTPSourceGrantV10
            or type(profile) is not OriginalSyntheticSMTPProviderIdentityV10
            or type(original_message) is not dict
            or profile.original_account_id!=grant.original_account_id
        ):
            _deny()
        pinned=grant_from_source_pinned_original_job(
            scheduler_snapshot=frozen_original_scheduler,
            expected_original_scheduler_sha256=expected_original_scheduler_sha256,
            original_job_id=grant.original_job_id,
            original_manifest_sha256=grant.original_manifest_sha256,
            original_replay_sha256=grant.original_replay_sha256,
            original_generation_sha256=grant.original_generation_sha256,
        )
        if (
            pinned!=grant
            or _hash_message(original_message)!=grant.original_message_sha256
            or grant.original_manifest_sha256!=self._broker.manifest
        ):
            _deny()
        plan=plan_original_synthetic_smtp_wire(
            sender_address=grant.original_sender_address,
            message=original_message,simulated_ehlo_extensions=_CAPS,
            explicit_development_opt_in=True,
        )
        if (
            not plan.verify_synthetic_wire_without_network()
            or plan.original_message_sha256!=grant.original_message_sha256
        ):
            _deny()
        broker_phase=self._broker.audit_original_without_ticket_for_host(
            grant=grant,
        )
        core=self._broker.journal.read_original(
            original_job_id=grant.original_job_id,
        )
        if (
            broker_phase not in ("accepted","in_doubt")
            or core.state not in ("accepted","in_doubt")
            or core.attempt_count!=1
            or core.auto_retry_permitted is not False
        ):
            _deny()
        source=AuthenticatedOriginalMailOwnerConsentV10._digest_grant(grant)
        with self._broker.journal._connect() as db:
            salt=db.execute("SELECT salt FROM journal_meta WHERE id=1").fetchone()["salt"]
            op=DurableSMTPHandoffJournalV10._hash(
                salt,"original-v9-scheduled-job",grant.original_job_id,
            )
            dispatched=db.execute(
                "SELECT * FROM v10_mail_broker_dispatches WHERE op_hash=?",
                (op,),
            ).fetchone()
            lease=db.execute(
                "SELECT * FROM v10_original_smtp_secret_leases WHERE op_hash=?",
                (op,),
            ).fetchone()
            if dispatched is None or lease is None:
                _deny()
            self._vault._validate_row(
                lease,expected=(
                    op,source,dispatched["claim_token_hash"],
                    profile.fingerprint(),
                ),
            )
            if (
                lease["status"]!="spent"
                or lease["revision"]!=2
            ):
                _deny()
        return op,source,profile.fingerprint(),plan._recipients,broker_phase,core.state

    def _host_only_attest_synthetic_mailbox_report(
        self,*,operation_hash:str,source_hash:str,provider_hash:str,
        raw_report:bytes,
    )->OriginalSyntheticDSNHostAttestationV10:
        """CI-host attestation, NOT proof an arbitrary incoming email is real.

        Only the trusted host test fixture has this object and the volatile
        signing key. An actual future inbound provider integration MUST
        validate provider/mailbox origin before invoking a host-only signer.
        """
        if not all(_hex(v) for v in (
            operation_hash,source_hash,provider_hash,
        )) or type(raw_report) is not bytes or len(raw_report)>_MAX_REPORT:
            _deny()
        digest=hashlib.sha256(raw_report).hexdigest()
        return OriginalSyntheticDSNHostAttestationV10(
            digest,
            hmac.new(
                self._mailbox_key,(
                    _VERSION+"\x00"+operation_hash+"\x00"+source_hash
                    +"\x00"+provider_hash+"\x00"+digest
                ).encode("ascii"),hashlib.sha256,
            ).hexdigest(),
        )

    def observe_host_attested_original_dsn(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        profile:OriginalSyntheticSMTPProviderIdentityV10,
        frozen_original_scheduler:Path,
        expected_original_scheduler_sha256:str,
        original_message:dict[str,Any],
        raw_dsn_mime:bytes,
        attestation:OriginalSyntheticDSNHostAttestationV10,
    )->OriginalDSNAppendOnlyReceiptV10:
        """One append-only observation, never modify original send status."""
        try:
            op,source,provider,recipients,broker_before,core_before=(
                self._authenticated_binding(
                    grant=grant,profile=profile,
                    frozen_original_scheduler=frozen_original_scheduler,
                    expected_original_scheduler_sha256=expected_original_scheduler_sha256,
                    original_message=original_message,
                )
            )
            if type(attestation) is not OriginalSyntheticDSNHostAttestationV10:
                _deny()
            signed=self._host_only_attest_synthetic_mailbox_report(
                operation_hash=op,source_hash=source,provider_hash=provider,
                raw_report=raw_dsn_mime,
            )
            if (
                not hmac.compare_digest(signed.report_sha256,
                                        attestation.report_sha256)
                or not hmac.compare_digest(
                    signed.one_way_host_attestation_hmac,
                    attestation.one_way_host_attestation_hmac,
                )
            ):
                _deny()
            observed=_extract_report(raw_dsn_mime,recipients)
            reported_failed=sum(1 for _,a,_ in observed if a=="failed")
            reported_delayed=sum(1 for _,a,_ in observed if a=="delayed")
            reported_positive=len(observed)-reported_failed-reported_delayed
            digest=hashlib.sha256(raw_dsn_mime).hexdigest()
            event=hashlib.sha256(
                (_VERSION+"\x00"+op+"\x00"+provider+"\x00"+digest).encode("ascii")
            ).hexdigest()
            row=(
                event,op,source,provider,digest,
                broker_before,core_before,
                reported_failed,reported_delayed,reported_positive,
                len(observed),int(time.time()),
            )
            with self._broker.journal._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    if db.execute(
                        "SELECT 1 FROM v10_original_smtp_dsn_reports WHERE "
                        "event_hash=?",(event,),
                    ).fetchone() is not None:
                        _deny()
                    # The immutable signed original/broker WAL and the
                    # spent credential are audited BEFORE any DSN insert.
                    # They cannot be mutated by this DB transaction.
                    row_mac=self._mac("report",*row)
                    db.execute(
                        "INSERT INTO v10_original_smtp_dsn_reports VALUES("
                        +",".join("?" for _ in range(13))+")",
                        (*row,row_mac),
                    )
                    for recipient,action,status in observed:
                        # Independent HMAC instead of unsalted SHA avoids
                        # offline dictionary disclosure of private Bcc.
                        masked=self._mac("private-original-mailbox",op,recipient)
                        entry=(event,masked,action,status)
                        db.execute(
                            "INSERT INTO v10_original_smtp_dsn_recipients "
                            "VALUES(?,?,?,?,?)",
                            (*entry,self._mac("recipient",*entry)),
                        )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
            if (
                self._broker.audit_original_without_ticket_for_host(
                    grant=grant,
                )!=broker_before
                or self._broker.journal.read_original(
                    original_job_id=grant.original_job_id,
                ).state!=core_before
            ):
                _deny()
            return OriginalDSNAppendOnlyReceiptV10(
                observation_state="host_attested_dsn_recorded",
                smtp_core_handoff_state_unchanged=core_before,
                smtp_broker_handoff_state_unchanged=broker_before,
                recipient_observations=len(observed),
                reported_failed=reported_failed,
                reported_delayed=reported_delayed,
                reported_delivered_or_relayed=reported_positive,
            )
        except Exception:
            _deny()

    def audit_host_only_original_dsn_counts(
        self,*,grant:OriginalScheduledSMTPSourceGrantV10,
        profile:OriginalSyntheticSMTPProviderIdentityV10,
        frozen_original_scheduler:Path,
        expected_original_scheduler_sha256:str,
        original_message:dict[str,Any],
    )->OriginalDSNAppendOnlyReceiptV10:
        try:
            op,source,provider,_,broker_phase,core_phase=(
                self._authenticated_binding(
                    grant=grant,profile=profile,
                    frozen_original_scheduler=frozen_original_scheduler,
                    expected_original_scheduler_sha256=expected_original_scheduler_sha256,
                    original_message=original_message,
                )
            )
            counts=[0,0,0,0]
            with self._broker.journal._connect() as db:
                reports=db.execute(
                    "SELECT * FROM v10_original_smtp_dsn_reports "
                    "WHERE op_hash=?",(op,),
                ).fetchall()
                for r in reports:
                    row=tuple(r[k] for k in (
                        "event_hash","op_hash","source_hash",
                        "provider_hash","report_sha256",
                        "broker_phase","core_phase","reported_failed",
                        "reported_delayed","reported_positive",
                        "recipient_count","issued_at",
                    ))
                    if (
                        r["source_hash"]!=source
                        or r["provider_hash"]!=provider
                        or not hmac.compare_digest(
                            r["row_hmac"],self._mac("report",*row)
                        )
                    ):
                        _deny()
                    recipients=db.execute(
                        "SELECT * FROM v10_original_smtp_dsn_recipients "
                        "WHERE event_hash=?",(r["event_hash"],),
                    ).fetchall()
                    if len(recipients)!=r["recipient_count"]:
                        _deny()
                    for entry in recipients:
                        fields=tuple(entry[k] for k in (
                            "event_hash","original_mailbox_hmac",
                            "action","status",
                        ))
                        if (
                            not _hex(fields[1]) or fields[2] not in _ACTION
                            or not _STAT.fullmatch(fields[3])
                            or fields[3][0]!=_ACTION[fields[2]]
                            or not hmac.compare_digest(
                                entry["row_hmac"],self._mac("recipient",*fields)
                            )
                        ):
                            _deny()
                    if (
                        sum(1 for e in recipients if e["action"]=="failed")
                          !=r["reported_failed"]
                        or sum(1 for e in recipients if e["action"]=="delayed")
                          !=r["reported_delayed"]
                        or sum(1 for e in recipients if e["action"] not in (
                            "failed","delayed",
                        ))!=r["reported_positive"]
                    ):
                        _deny()
                    counts[0]+=r["recipient_count"]
                    counts[1]+=r["reported_failed"]
                    counts[2]+=r["reported_delayed"]
                    counts[3]+=r["reported_positive"]
            return OriginalDSNAppendOnlyReceiptV10(
                observation_state="host_attested_dsn_audit",
                smtp_core_handoff_state_unchanged=core_phase,
                smtp_broker_handoff_state_unchanged=broker_phase,
                recipient_observations=counts[0],
                reported_failed=counts[1],
                reported_delayed=counts[2],
                reported_delivered_or_relayed=counts[3],
            )
        except Exception:
            _deny()


__all__=[
    "V10OriginalDSNObservationDenied",
    "OriginalSyntheticDSNHostAttestationV10",
    "OriginalDSNAppendOnlyReceiptV10",
    "OriginalSignedSMTPDSNObservationLedgerV10",
]

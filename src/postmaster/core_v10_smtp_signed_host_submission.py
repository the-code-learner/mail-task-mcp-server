"""Development-only v10 ORIGINAL v9 owner -> double WAL -> AEAD -> TLS SMTP.

Pure host-side rehearsal across the genuine independent existing first-party
components, not a production mail provider, plugin/MCP API, or live sender.

The ORIGINAL signed owner must have already approved and armed a single-use
Core SQLite FULL/HMAC WAL ticket. This host-only coordinator:
1) independently reopens the original immutable v9 scheduled source (SHA);
2) matches the exact original signed owner/message/sender/recipient/Bcc;
3) pins a fixed test X509 CA digest and immutable provider identity;
4) commits the independently authenticated broker in_doubt WAL;
5) encrypts a test-only provider credential in that same FULL WAL;
6) commits the credential spent before AES-256-GCM decryption;
7) submits via preconnected 127.0.0.1 TCP, CA/SAN verified TLS,
   post-TLS EHLO and AUTH PLAIN then original MIME DATA;
8) only after actual synthetic 250 persists broker accepted revision2
   AND original Core accepted state, independently auditing both.
No automatic retry for negative, error, crash or DATA-without-250.

The original kernel C broker must remain socketless (AF_UNIX only) and the
SMTP-auth TCP proof runs ONLY inside --network none offline nonroot OCI.
There is no networked provider implementation, no real KMS/secrets and no
integration with the production scheduled worker yet.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import socket
from typing import Any

from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,
    grant_from_source_pinned_original_job,
    _hash_message,
)
from .core_v10_smtp_handoff_journal import SMTPHandoffTicketV10
from .core_v10_mail_egress_broker import OriginalMailBrokerDispatchAdmissionV10
from .core_v10_smtp_provider_secret_vault import (
    OriginalSyntheticSMTPHostSecretVaultV10,
    OriginalSyntheticSMTPProviderIdentityV10,
)
from .core_v10_smtp_wire_admission import plan_original_synthetic_smtp_wire
from .core_v10_smtp_authenticated_submission import (
    exercise_original_preconnected_submission_v10,
)

_CAPS=frozenset({"SMTPUTF8","8BITMIME"})
_FIXED_ERROR="original signed host SMTP submission denied or uncertain; no replay"


class V10OriginalSignedHostSubmissionDenied(RuntimeError):
    """Fixed no-secret refusal; never embeds original mail or credentials."""


def _deny() -> None:
    raise V10OriginalSignedHostSubmissionDenied(_FIXED_ERROR)


@dataclass(frozen=True)
class OriginalSignedHostSubmissionReceiptV10:
    phase:str
    broker_wal_phase:str
    original_core_wal_phase:str
    original_source_sha_verified:bool
    original_owner_signed_wal_verified:bool
    exact_original_bcc_envelope_bound:bool
    original_provider_credential_spent_before_auth:bool
    x509_tls_postehlo_auth_verified:bool
    synthetic_final_250_accepted:bool
    external_smtp_imap_transport_calls:int=0
    automatic_retry_authorized:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def exercise_original_signed_host_aeadauth_submission_v10(
    *,
    grant:OriginalScheduledSMTPSourceGrantV10,
    ticket:SMTPHandoffTicketV10,
    broker:OriginalMailBrokerDispatchAdmissionV10,
    vault:OriginalSyntheticSMTPHostSecretVaultV10,
    profile:OriginalSyntheticSMTPProviderIdentityV10,
    original_scheduler_snapshot:Path,
    expected_original_scheduler_sha256:str,
    original_message:dict[str,Any],
    trusted_synthetic_ca:Path,
    synthetic_auth_username:str,
    synthetic_auth_password:str,
    preconnected_loopback_socket:socket.socket,
    explicit_development_opt_in:bool=False,
)->OriginalSignedHostSubmissionReceiptV10:
    """One host-owned original source-bound fake provider operation.

    The caller must pass the actual already-armed, authenticated original
    Core HMAC journal ticket. The broker and credential vault must refer
    to the SAME original SQLite journal and signed owner. The coordinator
    deliberately cannot prepare or grant a job, mint a ticket, select a
    remote SMTP endpoint or recover a spent ticket.
    """
    try:
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.name!="posix" or os.geteuid()==0
            or type(grant) is not OriginalScheduledSMTPSourceGrantV10
            or type(ticket) is not SMTPHandoffTicketV10
            or type(broker) is not OriginalMailBrokerDispatchAdmissionV10
            or type(vault) is not OriginalSyntheticSMTPHostSecretVaultV10
            or vault._broker is not broker
            or type(profile) is not OriginalSyntheticSMTPProviderIdentityV10
            or type(original_message) is not dict
            or not isinstance(trusted_synthetic_ca,Path)
            or not trusted_synthetic_ca.is_absolute()
            or trusted_synthetic_ca.is_symlink()
            or not trusted_synthetic_ca.is_file()
            or type(preconnected_loopback_socket) is not socket.socket
            or preconnected_loopback_socket.family!=socket.AF_INET
            or preconnected_loopback_socket.type & 0xF!=socket.SOCK_STREAM
        ):
            _deny()
        # Independently pin actual original v9 frozen scheduler and require
        # exact full grant match. Not even a host-supplied changed Bcc,
        # sender, owner, job, generation or MIME is admissible.
        source=grant_from_source_pinned_original_job(
            scheduler_snapshot=original_scheduler_snapshot,
            expected_original_scheduler_sha256=expected_original_scheduler_sha256,
            original_job_id=grant.original_job_id,
            original_manifest_sha256=grant.original_manifest_sha256,
            original_replay_sha256=grant.original_replay_sha256,
            original_generation_sha256=grant.original_generation_sha256,
        )
        if (
            source!=grant
            or _hash_message(original_message)!=grant.original_message_sha256
            or profile.original_account_id!=grant.original_account_id
            or profile.trust_anchor_sha256!=hashlib.sha256(
                trusted_synthetic_ca.read_bytes()
            ).hexdigest()
            or not hmac.compare_digest(
                broker.manifest,grant.original_manifest_sha256
            )
            or broker.journal.path!=vault._broker.journal.path
        ):
            _deny()
        plan=plan_original_synthetic_smtp_wire(
            sender_address=grant.original_sender_address,
            message=original_message,
            simulated_ehlo_extensions=_CAPS,
            explicit_development_opt_in=True,
        )
        if (
            plan.original_message_sha256!=grant.original_message_sha256
            or not plan.verify_synthetic_wire_without_network()
            or plan.production_ready is not False
            or plan.network_transport_calls!=0
        ):
            _deny()
        # One and only one additional broker FULL-sync signed WAL claim,
        # then a fresh AEAD credential lease cannot be spent more than once.
        # All TLS/SMTP bytes occur strictly AFTER these durable commits.
        committed=broker.begin_original_provider_dispatch(
            grant=grant,ticket=ticket,
        )
        if committed.phase!="in_doubt" or committed.revision!=1:
            _deny()
        sealed=vault.seal_for_original_signed_handoff(
            grant=grant,ticket=ticket,provider=profile,
            synthetic_auth_username=synthetic_auth_username,
            synthetic_auth_password=synthetic_auth_password,
        )
        if sealed.phase!="sealed" or sealed.revision!=1:
            _deny()
        host_only=vault.consume_once_after_durable_commit(
            grant=grant,ticket=ticket,provider=profile,
        )
        spent=vault.audit_nonsecret_state(
            grant=grant,ticket=ticket,provider=profile,
        )
        if (
            spent.phase!="spent" or spent.revision!=2
            or host_only.provider_fingerprint!=profile.fingerprint()
            or host_only.original_operation_fingerprint
               !=ticket.operation_fingerprint
            or host_only.synthetic_only is not True
            or host_only.automatic_retry_authorized is not False
        ):
            _deny()
        # This real stdlib smtplib TLS submission can use ONLY a host
        # preconnected 127.0.0.1 socket. Never DNS, connect, use SMTP host
        # settings or pass provider secrets to WIT/MCP/guest/plugin calls.
        dialogue=exercise_original_preconnected_submission_v10(
            plan=plan,
            connected_loopback_socket=preconnected_loopback_socket,
            trusted_synthetic_ca=trusted_synthetic_ca,
            trusted_auth_username=host_only.username,
            trusted_auth_password=host_only.password,
            mode=profile.transport_mode,
            explicit_development_opt_in=True,
        )
        # The credential is no longer referenced beyond this statement;
        # Python does not guarantee in-memory secret zeroization.
        # A missing SMTP final 250 is permanently uncertain even if the
        # fake peer received all DATA bytes.
        if dialogue.synthetic_submission_accepted:
            if (
                dialogue.phase!="accepted"
                or dialogue.auth_plain_over_verified_tls is not True
                or dialogue.post_tls_ehlo_verified is not True
                or dialogue.tls_peer_ca_and_san_verified is not True
                or dialogue.data_command_armed is not True
            ):
                _deny()
            broker.confirm_simulated_provider_accepted(
                grant=grant,ticket=ticket,
                explicit_trusted_fake_provider_acceptance=True,
            )
            independent=OriginalMailBrokerDispatchAdmissionV10(
                journal=broker.journal,
                host_hmac_key=broker._key,
                expected_original_manifest_sha256=grant.original_manifest_sha256,
                explicit_development_opt_in=True,
            )
            if (
                independent.audit_dispatch(
                    grant=grant,ticket=ticket,
                ).phase!="accepted"
            ):
                _deny()
            broker.journal.confirm_server_accepted(
                ticket=ticket,
                generation_sha256=grant.original_generation_sha256,
            )
        # Neither the original Core WAL nor broker WAL may be green based
        # only on AUTH 235 or on an SMTP DATA 354 without final 250.
        broker_phase=broker.audit_dispatch(
            grant=grant,ticket=ticket,
        ).phase
        core_phase=broker.journal.read_original(
            original_job_id=grant.original_job_id,
        ).state
        success=dialogue.synthetic_submission_accepted
        if (
            broker_phase!=("accepted" if success else "in_doubt")
            or core_phase!=("accepted" if success else "in_doubt")
        ):
            _deny()
        return OriginalSignedHostSubmissionReceiptV10(
            phase=dialogue.phase,
            broker_wal_phase=broker_phase,
            original_core_wal_phase=core_phase,
            original_source_sha_verified=True,
            original_owner_signed_wal_verified=True,
            exact_original_bcc_envelope_bound=True,
            original_provider_credential_spent_before_auth=True,
            x509_tls_postehlo_auth_verified=(
                dialogue.tls_peer_ca_and_san_verified
                and dialogue.post_tls_ehlo_verified
                and dialogue.auth_plain_over_verified_tls
            ),
            synthetic_final_250_accepted=success,
        )
    except Exception:
        # Never pass back underlying SMTP error messages, auth credentials,
        # owner source/recipient, TLS peer records or broker HMAC detail.
        _deny()
    finally:
        # A denied preflight must not leave the preconnected socket alive
        # as a hidden second channel; the SMTP client normally closes it.
        if isinstance(preconnected_loopback_socket,socket.socket):
            try:
                preconnected_loopback_socket.close()
            except OSError:
                pass


__all__=[
    "V10OriginalSignedHostSubmissionDenied",
    "OriginalSignedHostSubmissionReceiptV10",
    "exercise_original_signed_host_aeadauth_submission_v10",
]

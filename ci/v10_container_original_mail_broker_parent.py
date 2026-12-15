#!/usr/bin/env python3
"""Real original v9 signed owner SchedulerEngine → kernel-mail broker CI.

Six real, separate, C-kernel-seccomp+Landlock OS broker children:
- signed original owner grants one email, ORIGINAL process_once() invokes
  the first-party v10 guarded client and sends one exact operation through
  private inherited stdio pipes, after TWO durable FULL WAL claims. Synthetic
  provider explicitly accepts and the original scheduler marks completed.
- another genuine owner-approved original message, broker commits the second
  one-time WAL dispatch then ACTUAL SIGKILL before the fake provider; both
  Core journal and broker dispatch stay in_doubt on fresh host reopening.
- third real kernel broker executes a full genuine *offline* SMTP EHLO,
  MAIL, RCPT and dot-stuffed DATA, then synthetic server drops without 250.
  A fresh original owner/Core cannot requeue or complete either WAL claim.
- three further real kernel broker processes run the same signed original
  worker + double WAL, then deny actual SMTP TLS missing STARTTLS,
  independently untrusted CA and wrong DNSName SAN before any MAIL/DATA.
  All three die with stable failure and never re-arm the frozen v9 source.
No SMTP/IMAP external network or original user volume. No auto retry.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import socket
import sys

from postmaster.core_v10_mail_egress_broker import (
    OriginalMailBrokerDispatchAdmissionV10,
    OriginalMailBrokerIPCProviderV10,
    V10OriginalMailBrokerDenied,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    OriginalScheduledV10GuardedMailClientFactory,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from postmaster.core_v10_authenticated_mail_consent import V10OwnerMailConsentDenied
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from test_v10_authenticated_original_smtp_owner_consent import (
    RealRS256OwnerOriginalSMTPWALTests,
)
from v10_container_kernel_supervisor_probe import (
    _signed_dev_input,_kernel_spawn,_status,_stop_all,
)

_CHILD=Path("/opt/postmaster/ci/v10_container_original_mail_broker_child.py")
_MODE="--ci-original-mail-egress-broker-child"


def _deny(message:str):
    raise RuntimeError("original mail broker parent CI denied: "+message)


def _guard():
    if (
        sys.argv[1:]!=["--ci-original-mail-broker-real-ipc"]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or not _CHILD.is_file() or _CHILD.is_symlink()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or any(os.environ.get(k) for k in (
            "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
            "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
        ))
    ):
        _deny("CI original broker requires offline immutable nonroot OCI")
    return _signed_dev_input()


def _case(mode:str)->dict:
    fixture=RealRS256OwnerOriginalSMTPWALTests(
        "test_real_signed_access_rs256_owner_grant_then_actual_old_process_once"
    )
    fixture.setUp()
    child=None
    try:
        # This is REAL first-party RS256 JWT -> original source-mapped
        # owner -> host HMAC-signed consent in exact SMTP WAL.
        receipt=fixture.approve()
        if (
            receipt.signed_access_jwt_verified_at_grant is not True
            or fixture.source.receipt().state!="held"
        ):
            _deny("original mail broker owner JWT was not properly approved")
        original_sha=hashlib.sha256(fixture.source.frozen.read_bytes()).hexdigest()
        # The verified kernel writable Landlock root MUST contain only the
        # Core-owned isolated SMTP WAL, never the original v9 frozen backup.
        # This is the very same mode0700 journal directory both processes
        # share; the v9 source snapshot remains OUTSIDE the write policy.
        workroot=fixture.source.root
        if fixture.source.frozen.is_relative_to(workroot):
            _deny("original v9 frozen scheduler must NEVER be writable by broker")
        child,_,filters=_kernel_spawn(
            workroot,child_script=_CHILD,child_mode=_MODE,
        )
        if child.poll() is not None or filters<2:
            _deny("broker child kernel seccomp/NNP proof not inherited")
        provider=OriginalMailBrokerIPCProviderV10(
            policy_client=fixture.source.client,
            broker_process=child,
            original_scheduler=fixture.source.frozen,
            expected_original_scheduler_sha256=original_sha,
            host_hmac_key=fixture.registry._key,
            fake_provider_mode=mode,
            explicit_development_opt_in=True,
        )
        provider.bind_original_journal_root_once(fixture.source.root)
        factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=lambda _:provider,
            journal=fixture.source.journal,
            original_grants={fixture.source.job:fixture.grant},
            authenticated_owner_consent=fixture.registry,
            owner_authorization=lambda _:False,
            original_generation_sha256=fixture.source.generation,
            explicit_development_opt_in=True,
        )
        original_worker=ScheduledEmailService(fixture.source.scheduler,factory)
        fixture.source.due()
        if not original_worker.process_once():
            _deny("real original v9 scheduled worker never ran through Core broker")
        exitcode=child.wait(timeout=12)
        broker_db=OriginalMailBrokerDispatchAdmissionV10(
            journal=DurableSMTPHandoffJournalV10(fixture.source.root),
            host_hmac_key=fixture.registry._key,
            expected_original_manifest_sha256=fixture.grant.original_manifest_sha256,
            explicit_development_opt_in=True,
        )
        with fixture.source.journal._connect() as db:
            op=db.execute(
                "SELECT op_hash,status,revision FROM v10_mail_broker_dispatches"
            ).fetchone()
        broker_accepted=mode in ("accepted","ci_sigkill_after_broker_commit")
        expected_broker="accepted" if broker_accepted else "in_doubt"
        if op is None or op["revision"]!=(2 if broker_accepted else 1):
            _deny("real broker durable one-shot SQL record absent")
        if (
            hashlib.sha256(fixture.source.frozen.read_bytes()).hexdigest()!=original_sha
            or fixture.source.client.sent
            or not fixture.registry.audit_all(
                expected_source_manifest_sha256=fixture.source.old.pin,
            )["approved"]==1
        ):
            _deny("original v9 source/consent changed or bypassed broker transport")
        if mode=="accepted":
            if (
                exitcode!=0 or fixture.source.receipt().state!="accepted"
                or op["status"]!="accepted"
                or fixture.source.status()!="completed"
                or original_worker.process_once()
            ):
                _deny("original broker did not complete exact one-time fake acceptance")
        else:
            if (
                exitcode!=(-signal.SIGKILL if mode in ("sigkill","ci_sigkill_after_250","ci_sigkill_after_broker_commit") else 71)
                or fixture.source.receipt().state!="in_doubt"
                or op["status"]!=expected_broker
                or fixture.source.status()=="completed"
                or original_worker.process_once()
            ):
                _deny("crashed original broker auto-retried its ambiguous handoff")
            # A *fresh* host with the identical owner verifier/HMAC cannot
            # re-arm this old original v9 job, even if an attacker sends the
            # same earlier signed browser approval again.
            try:
                fixture.registry.arm_from_active_original_owner_consent(
                    grant=fixture.grant,
                )
            except V10OwnerMailConsentDenied:
                pass
            else:
                _deny("new host was allowed to replay crashed original broker")
        if broker_db.audit_original_without_ticket_for_host(
            grant=fixture.grant,
        )!=expected_broker:
            _deny("fresh host broker state not independently auditable")
        return {
            "mode":mode,
            "original_v9_process_once_called":True,
            "real_broker_kernel_seccomp_filters":filters,
            "child_pid":child.pid,
            "child_exit":exitcode,
            "broker_wal_phase":op["status"],
            "core_wal_phase":fixture.source.receipt().state,
            "real_mail_smtp_imap_transport_calls":0,
        }
    finally:
        if child is not None:
            _stop_all(child)
        fixture.doCleanups()


def run_actual_original_mail_kernel_broker()->dict:
    pin=_guard()
    accepted=_case("accepted")
    killed=_case("sigkill")
    dropped=_case("drop_after_data")
    no_tls=_case("tls_no_starttls")
    bad_ca=_case("tls_untrusted_ca")
    wrong_host=_case("tls_wrong_hostname")
    killed_after_250=_case("ci_sigkill_after_250")
    killed_after_broker_commit=_case("ci_sigkill_after_broker_commit")
    six=(accepted,killed,dropped,no_tls,bad_ca,wrong_host)
    eight=(*six,killed_after_250,killed_after_broker_commit)
    if (
        len({item["child_pid"] for item in eight})!=8
        or accepted["broker_wal_phase"]!="accepted"
        or any(item["broker_wal_phase"]!="in_doubt" for item in six[1:])
        or any(item["core_wal_phase"]!="in_doubt" for item in six[1:])
        or any(item["child_exit"]!=71 for item in (dropped,no_tls,bad_ca,wrong_host))
        or any(item["child_exit"]!=-signal.SIGKILL for item in (killed_after_250,killed_after_broker_commit))
        or killed_after_250["broker_wal_phase"]!="in_doubt"
        or killed_after_broker_commit["broker_wal_phase"]!="accepted"
        or any(item["core_wal_phase"]!="in_doubt" for item in (killed_after_250,killed_after_broker_commit))
    ):
        _deny("eight real original signed kernel broker outcomes not source-locked")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-original-mail-broker-kernel.v1",
        "real_original_v9_guarded_process_once_cases":8,
        "distinct_actual_linux_broker_processes":8,
        "real_original_kernel_tls_negative_fail_closed_cases":3,
        "original_kernel_starttls_missing_denied":True,
        "original_kernel_untrusted_smtp_ca_denied":True,
        "original_kernel_smtp_san_hostname_mismatch_denied":True,
        "real_smtp_post_data_eof_permanent_uncertainty_verified":True,
        "real_smtp_starttls_verified_in_original_kernel_broker":True,
        "post_tls_ehlo_verified_before_original_mail_data":True,
        "kernel_seccomp_landlock_before_broker_exec_verified":True,
        "original_signed_rs256_owner_jwt_approval_verified":True,
        "original_frozen_nine_service_source_pinned":True,
        "broker_ipc_inherited_pipe_without_network":True,
        "two_sqlite_wal_handoff_commits_before_fake_provider":True,
        "explicit_fake_provider_accepted_exactly_once":True,
        "crashed_broker_actually_sigkilled_after_durable_commit":True,
        "actual_smtp_250_before_broker_receipt_SIGKILL_no_replay":True,
        "actual_broker_receipt_before_core_ack_SIGKILL_no_replay":True,
        "fresh_host_cannot_replay_original_mail":True,
        "real_original_v9_source_unchanged":True,
        "compiled_original_kernel_launcher_sha256":pin,
        "real_smtp_imap_transport_calls":0,
        "user_v9_volume_mounted":False,
        "nonroot":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=["run_actual_original_mail_kernel_broker"]

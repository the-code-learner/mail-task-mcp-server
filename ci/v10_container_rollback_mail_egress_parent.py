#!/usr/bin/env python3
"""Real original-v9 source-bound rollback ENTRYPOINT process admission CI.

The host first audits the actual immutable original v9 scheduler/SMTP ledger,
then installs the HOST-HMAC durable rollback process-fence. Old autonomous
SMTP scheduler is always refused BEFORE a Popen. Only two specifically
allowlisted, preopened original Python children can run as read-only recovery
probes under the identical pinned C seccomp+Landlock profile. One exits clean,
one is ACTUALLY SIGKILLed; a new host process state reopen refuses restart.
"""
from __future__ import annotations

import hashlib
import json
import re
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time

from postmaster.core_v10_legacy_rollback_process_gate import (
    OriginalLegacyRollbackProcessFenceV10,
    V10LegacyRollbackProcessDenied,
)
from postmaster.core_v10_smtp_handoff_journal import DurableSMTPHandoffJournalV10
from test_v10_core_smtp_rollback_mail_fence import (
    OriginalV9RollbackSMTPQuarantineTests,
)
from v10_container_kernel_supervisor_probe import (
    _signed_dev_input,_kernel_spawn,_stop_all,_status,
)

_CHILD=Path("/opt/postmaster/ci/v10_container_rollback_mail_egress_child.py")
_MODE="--ci-rollback-legacy-mail-fenced-child"
_KEY=b"v10-rollback-kernel-only-host-hmac-key-48bytes!"


def _deny(message:str):
    raise RuntimeError("original rollback process host denied: "+message)


def _guard():
    if (
        sys.argv[1:]!=["--ci-original-rollback-kernel-no-mail"]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or not _CHILD.is_file() or _CHILD.is_symlink()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or any(os.environ.get(key) for key in (
            "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
            "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
        ))
    ):
        _deny("real original v9 kernel rollback requires isolated nonroot OCI")
    return _signed_dev_input()


def _frame(child:subprocess.Popen,*,timeout:float=35.0)->dict:
    if child.stdin is None or child.stdout is None:
        _deny("read-only legacy rollback child died before kernel evidence")
    ready,_,_=select.select([child.stdout],[],[],timeout)
    if not ready:
        _deny("rollback child did not prove kernel denial by deadline")
    wire=child.stdout.readline(4096)
    if type(wire) is not bytes or not 1<=len(wire)<=4096:
        # Original child stderr is privacy bounded and uses ONLY a static
        # reviewed lifecycle stage and exception class (no paths, JWTs,
        # recipients, source content or original host environment).
        diagnosis="child-no-proof"
        if child.stderr is not None:
            reported=child.stderr.readline(256)
            m=re.fullmatch(
                rb"original mail recovery child denied: "
                rb"(bootstrap|host-guard|source-control|source-physical|"
                rb"sqlite-frozen-source|kernel-socket|unix-connect|"
                rb"landlock-write|emit) "
                rb"(RuntimeError|PermissionError|OSError|ValueError|"
                rb"TypeError|DatabaseError|OperationalError)\n",
                reported,
            )
            if m:
                diagnosis=m.group(1).decode("ascii")+"-"+m.group(2).decode("ascii")
        _deny("original kernel read-only process emitted no proof: "+diagnosis)
    try:
        row=json.loads(wire)
    except (UnicodeError,ValueError) as exc:
        raise RuntimeError("kernel original rollback child proof malformed") from exc
    if (
        not isinstance(row,dict)
        or row.get("event")!="original_readonly_kernel_proof"
        or row.get("original_v9_frozen_scheduler_immutable") is not True
        or row.get("original_pending_v9_mail_observed")!=1
        or row.get("linux_seccomp_mode")!=2
        or row.get("kernel_nnp")!=1
        or any(row.get(k) is not True for k in (
            "ipv4_socket_denied","ipv6_socket_denied",
            "unix_dgram_denied","unix_connect_denied",
            "landlock_outside_private_writes_denied",
        ))
        or row.get("real_smtp_imap_transport_calls")!=0
        or row.get("production_ready") is not False
        or row.get("live_cutover_authorized") is not False
    ):
        _deny("real original rollback kernel syscall fence not proven")
    return row


def _start(fence,*,workroot:Path,backup_scheduler:Path,
           scheduler_sha:str,will_sigkill:bool)->tuple[int,bool]:
    # The only operation the host permits is read-only recovery inspection.
    # COMMIT source/HMAC record BEFORE actual OS spawn.
    ticket=fence.arm_read_only_probe(
        host_explicitly_requested=True,
        kernel_socket_denial_profile_verified_by_host=True,
    )
    if fence.audit().phase!="probe_running":
        _deny("original rollback process was not durably marked running")
    child=None
    try:
        child,_,filters=_kernel_spawn(
            workroot,child_script=_CHILD,child_mode=_MODE,
        )
        if child.poll() is not None or filters<2:
            _deny("verified C launcher did not create an isolated child")
        control=json.dumps({
            "scheduler":str(backup_scheduler),
            "scheduler_sha":scheduler_sha,
            "wait_for_kill":will_sigkill,
        },sort_keys=True,separators=(",",":")).encode("ascii")+b"\n"
        if len(control)>2048:
            _deny("original rollback source pin control packet oversized")
        os.write(child.stdin.fileno(),control)
        proof=_frame(child)
        if _status(child.pid).get("Seccomp")!=2:
            _deny("original verified rollback child lost kernel isolation")
        if will_sigkill:
            os.killpg(child.pid,signal.SIGKILL)
            exitcode=child.wait(timeout=10)
            if exitcode!=-signal.SIGKILL:
                _deny("original rollback crashed process was not actually killed")
            # Deliberately do not release the SQLite launch lease. On the
            # next host restart, this must remain probe_running FOREVER.
            return child.pid,True
        exitcode=child.wait(timeout=12)
        if exitcode!=0:
            _deny("original read-only kernel recovery child did not exit clean")
        report=fence.complete_read_only_probe(
            ticket=ticket,
            kernel_child_exited_and_reaped_by_host=True,
            child_reported_no_mail_egress=True,
        )
        if report.phase!="probe_stopped" or report.real_mail_socket_egress_authorized:
            _deny("original safe rollback process did not durably stop")
        return child.pid,False
    finally:
        if child is not None:
            _stop_all(child)


def run_real_v9_rollback_kernel_process_fence()->dict:
    compiled_sha=_guard()
    fixture=OriginalV9RollbackSMTPQuarantineTests(
        "test_original_pending_v9_and_unarmed_v10_already_refuse_auto_resume"
    )
    fixture.setUp()
    try:
        # A committed original SMTP claim means original v9 still shows a
        # scheduled email but must NEVER automatically resend on rollback.
        fixture.journal.arm_before_any_transport(
            original_job_id=fixture.job,generation_sha256=fixture.generation,
            explicit_owner_send_authorized=True,
        )
        source_before=hashlib.sha256(
            fixture.backup_scheduler.read_bytes()
        ).hexdigest()
        ledger_before=fixture.journal.audit_all(
            expected_source_manifest_sha256=fixture.pin,
        )["journal_event_chain_sha256"]
        workroot=fixture.old.root/"isolated-rollback-kernel-readonly-processes"
        workroot.mkdir(mode=0o700)
        state=workroot/"private-launch-hmac-sqlite"
        state.mkdir(mode=0o700)
        kwargs={
            "private_root":state,
            "original_scheduler":fixture.backup_scheduler,
            "expected_original_scheduler_sha256":fixture.original_scheduler_sha,
            "original_v3_manifest_sha256":fixture.pin,
            "original_smtp_replay_sha256":fixture.replay,
            "journal":fixture.journal,
            "host_hmac_key":_KEY,
            "explicit_development_opt_in":True,
        }
        fence=OriginalLegacyRollbackProcessFenceV10(
            **kwargs,initialize_only_from_verified_original=True,
        )
        first=fence.audit()
        if (
            first.phase!="sealed" or first.legacy_pending_original_jobs!=1
            or first.original_uncertain_or_accepted!=1
            or first.v9_autonomous_scheduler_restart_authorized
        ):
            _deny("v9 pending mail/uncertain v10 handoff not durably quarantined")
        try:
            fence.reject_autonomous_v9_mail_worker(
                requested_mode="original_v9_ScheduledEmailService.start",
            )
        except V10LegacyRollbackProcessDenied:
            pass
        else:
            _deny("rollback parent allowed an actual original v9 mail worker")
        first_pid,killed=_start(
            fence,workroot=workroot,backup_scheduler=fixture.backup_scheduler,
            scheduler_sha=source_before,will_sigkill=False,
        )
        if killed:
            _deny("first original rollback read-only child was unexpectedly killed")
        reopened=OriginalLegacyRollbackProcessFenceV10(**kwargs)
        if reopened.audit().phase!="probe_stopped":
            _deny("stopped rollback kernel child not durably acknowledged")
        second_pid,killed=_start(
            reopened,workroot=workroot,
            backup_scheduler=fixture.backup_scheduler,
            scheduler_sha=source_before,will_sigkill=True,
        )
        if not killed or second_pid==first_pid:
            _deny("second kernel child was not independently crash-terminated")
        crashed=OriginalLegacyRollbackProcessFenceV10(**kwargs)
        if crashed.audit().phase!="probe_running":
            _deny("fresh host lost crashed process durable rollback fence")
        for candidate in (False,True):
            try:
                crashed.arm_read_only_probe(
                    host_explicitly_requested=True,
                    kernel_socket_denial_profile_verified_by_host=candidate,
                )
            except V10LegacyRollbackProcessDenied:
                pass
            else:
                _deny("new host relaunched an unacknowledged rollback child")
        try:
            crashed.reject_autonomous_v9_mail_worker(requested_mode="SMTP")
        except V10LegacyRollbackProcessDenied:
            pass
        else:
            _deny("old v9 scheduler restarted after real SIGKILL")
        if (
            hashlib.sha256(fixture.backup_scheduler.read_bytes()).hexdigest()!=source_before
            or fixture.journal.audit_all(
                expected_source_manifest_sha256=fixture.pin,
            )["journal_event_chain_sha256"]!=ledger_before
        ):
            _deny("actual rollback child corrupted frozen v9 source or durable SMTP WAL")
        return {
            "kind":"postmaster.v10.preproduction.ci-only-real-v9-rollback-process-kernel.v1",
            "actual_readonly_original_rollback_os_processes":2,
            "real_original_v9_scheduled_mail_worker_launches":0,
            "original_v9_source_job_pending_still":1,
            "original_smtp_ambiguous_handoffs_quarantined":1,
            "real_kernel_ipv4_ipv6_and_unix_connect_denied":True,
            "real_kernel_landlock_writes_outside_private_denied":True,
            "original_legacy_auto_mail_refused_before_any_process_spawn":True,
            "private_sqlite_full_sync_hmac_process_state_verified":True,
            "first_kernel_child_reaped_and_durably_acknowledged":True,
            "second_distinct_kernel_child_actually_sigkilled":True,
            "fresh_host_reopen_refuses_crashed_probe_restart":True,
            "original_v9_scheduler_and_v10_journal_unchanged":True,
            "compiled_original_kernel_launcher_sha256":compiled_sha,
            "real_smtp_imap_transport_calls":0,
            "old_user_volume_mounted":False,
            "nonroot":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    finally:
        fixture.doCleanups()


__all__=["run_real_v9_rollback_kernel_process_fence"]

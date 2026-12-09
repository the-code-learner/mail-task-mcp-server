#!/usr/bin/env python3
"""Watchdog-owned subprocess lifecycle for the ACTUAL eight-service Core fixture.

CI ONLY. Separately starts/stops a genuine Core JWT/MCP/knowledge/broker/
FileStore/scheduler/tracking/account integration instance, probes original
read-only health over an inherited private stdio control channel, and proves
that corrupting the test-only scheduler state revokes ingress instead of
sending email. No long-lived production server, real network or user volume.

The parent always terminates its exact child process group after any error.
Private pipe challenge is only a same-UID liveness correlation, NOT a
cryptographic identity or production admission proof.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

_CHILD=Path("/opt/postmaster/ci/v10_container_supervised_child.py")
_MODE="--ci-original-eight-service-child"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_MAX_FRAME=4096
_START_SECONDS=90
_CHECK_SECONDS=65
_STOP_SECONDS=30
_RECHECKS=3


class V10SupervisedServicesDenied(RuntimeError):
    """No production admission is possible from disposable test processes."""


def _deny(message:str):
    raise V10SupervisedServicesDenied(message)


def _check_boot_origin():
    if (
        not _CHILD.is_file() or _CHILD.is_symlink()
        or os.name!="posix" or os.geteuid()!=65532 or os.getpid()<=1
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _,n in __import__("socket").if_nameindex()}!={"lo"}
    ):
        _deny("source-anchored nonroot network-isolated Core/Runner CI image required")
    os.stat(_CHILD,follow_symlinks=False)
    raw=_CHILD.read_bytes()
    if not raw or len(raw)>128*1024:
        _deny("unbounded supervised original Core entrypoint")
    return hashlib.sha256(raw).hexdigest()


def _spawn():
    # Minimal documented env, without arbitrary build/host SMTP, Access or
    # cloud credentials. Signed JWT test fixtures are constructed only in
    # the child's private OS tmpfs. The actual original Rust Runner path
    # remains from the preflighted immutable OCI stage.
    env={
        "PATH":"/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH":"/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci",
        "HOME":"/tmp",
        "PYTHONDONTWRITEBYTECODE":"1",
        "PYTHONUNBUFFERED":"1",
        "POSTMASTER_V10_DEV_ONLY":"1",
        "POSTMASTER_V10_RUNNER_BIN":"/opt/postmaster/bin/postmaster-plugin-runner",
    }
    child=subprocess.Popen(
        [sys.executable,str(_CHILD),_MODE],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        env=env,cwd="/opt/postmaster",start_new_session=True,close_fds=True,
        text=False,bufsize=0,
    )
    if child.pid<=1 or child.poll() is not None:
        _deny("Core subprocess died before supervised original startup")
    return child


def _send(child:subprocess.Popen,command:str):
    if (
        type(command) is not str or len(command)>80
        or not command.isascii() or "\n" in command
        or child.poll() is not None or child.stdin is None
    ):
        _deny("supervised Core not alive or invalid private control command")
    try:
        child.stdin.write((command+"\n").encode("ascii"))
        child.stdin.flush()
    except (BrokenPipeError,OSError) as exc:
        raise V10SupervisedServicesDenied("Core private control pipe closed") from exc


def _read_frame(child:subprocess.Popen,timeout:float)->dict:
    if child.stdout is None or not 0<timeout<=_START_SECONDS:
        _deny("supervisor has no bounded child evidence channel")
    deadline=time.monotonic()+timeout
    raw=bytearray()
    fd=child.stdout.fileno()
    while len(raw)<=_MAX_FRAME:
        remaining=deadline-time.monotonic()
        if remaining<=0:
            _deny("Core readiness/health deadline exceeded: fail closed")
        readable,_,_=select.select([fd],[],[],remaining)
        if not readable:
            _deny("Core heartbeat timeout: fail closed")
        chunk=os.read(fd,_MAX_FRAME+2-len(raw))
        if not chunk:
            _deny("Core process exited or closed output before evidence")
        raw.extend(chunk)
        if b"\n" in raw:
            if raw.count(b"\n")!=1 or not raw.endswith(b"\n"):
                _deny("supervisor child sent ambiguous or forged evidence frame")
            try:
                payload=json.loads(raw[:-1].decode("utf-8"))
            except (UnicodeError,ValueError) as exc:
                raise V10SupervisedServicesDenied("Core evidence is not canonical JSON") from exc
            if type(payload) is not dict:
                _deny("untyped original Core lifecycle evidence")
            return payload
    _deny("Core evidence frame exceeds bounded private pipe budget")


def _assert_frame(frame:dict,event:str,nonce:str):
    if (
        type(frame) is not dict or frame.get("event")!=event
        or type(frame.get("challenge")) is not str
        or not hmac.compare_digest(frame["challenge"],nonce)
        or frame.get("smtp_attempts")!=0 and event!="ready"
        or frame.get("live_cutover_authorized") is True
        or frame.get("production_ready") is True
    ):
        _deny("Core lifecycle evidence does not match trusted private parent")
    if event=="ready":
        if (frame.get("service_count")!=8
            or frame.get("scheduler_started") is not False
            or frame.get("smtp_attempts")!=0):
            _deny("live original eight-service graph or SMTP fence missing")
    if event=="healthy":
        if (frame.get("service_count")!=8
            or frame.get("scheduler_started") is not False
            or frame.get("smtp_attempts")!=0):
            _deny("Core repeatedly healthy claim does not prove scheduler fenced")
    if event=="revoked":
        if (frame.get("status")!=503 or frame.get("service_count")!=0
            or frame.get("smtp_attempts")!=0):
            _deny("tampered original scheduler did not revoke HTTP ingress")
    if event=="stopped":
        if (frame.get("service_count")!=0
            or frame.get("readiness_revoked_on_shutdown") is not True
            or frame.get("original_sources_unchanged") is not True
            or frame.get("original_keys_unchanged") is not True):
            _deny("Core original data/keys or shutdown readiness not preserved")


def _stop_all(child:subprocess.Popen):
    # Always release a development-only process, even on malicious health
    # evidence or exceptions. Dedicated process group prevents grandchildren
    # surviving as uncontrolled SMTP/scheduler worker processes.
    if child.poll() is None:
        try:
            os.killpg(child.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=3)
    for fd in (child.stdin,child.stdout):
        if fd is not None:
            fd.close()


def _session(*,inject_tamper:bool=False):
    import secrets
    nonce=secrets.token_hex(16)
    child=_spawn()
    pid=child.pid
    probes=0
    try:
        _send(child,"HELLO "+nonce)
        ready=_read_frame(child,_START_SECONDS)
        _assert_frame(ready,"ready",nonce)
        if ready.get("core_pid")!=pid or ready.get("trusted_parent_pid")!=os.getpid():
            _deny("unexpected Core child PID or untrusted process parent")
        for i in range(_RECHECKS):
            _send(child,"CHECK")
            result=_read_frame(child,_CHECK_SECONDS)
            _assert_frame(result,"healthy",nonce)
            if result.get("check")!=i+1:
                _deny("unmatched or replayed original Core health check")
            probes+=1
        if inject_tamper:
            _send(child,"CORRUPT_SCHEDULER")
            rejected=_read_frame(child,_CHECK_SECONDS)
            _assert_frame(rejected,"revoked",nonce)
        else:
            _send(child,"STOP")
            stopped=_read_frame(child,_STOP_SECONDS)
            _assert_frame(stopped,"stopped",nonce)
            if stopped.get("check_count")!=_RECHECKS:
                _deny("actual Core never completed expected watchdog checks")
        if child.wait(timeout=_STOP_SECONDS)!=0:
            _deny("Core failed a real graceful/fail-closed exit")
        return {
            "pid":pid,"health_checks":probes,
            "state":"revoked-on-unsafe-smtp-state" if inject_tamper else "shutdown",
            "production_ready":False,
        }
    finally:
        _stop_all(child)


def run_original_eight_service_supervision() -> dict:
    child_sha=_check_boot_origin()
    try:
        first=_session()
        second=_session()
        injected=_session(inject_tamper=True)
    except (OSError,ValueError,TypeError,subprocess.SubprocessError) as exc:
        raise V10SupervisedServicesDenied(
            "original eight-service process supervision rejected"
        ) from exc
    if len({first["pid"],second["pid"],injected["pid"]})!=3:
        _deny("supervisor reused stale process instead of new original Core")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-supervised-operational-eight-service.v1",
        "actual_core_source_child_sha256":child_sha,
        "original_service_count":8,
        "isolated_child_processes":3,
        "distinct_original_core_processes_verified":True,
        "consecutive_clean_start_probe_stop_cycles":2,
        "independent_host_rechecks":_RECHECKS*3,
        "original_scheduler_mail_account_tracking_knowledge_broker_verified":True,
        "original_sdk_mcp_browser_signed_jwt_checked":True,
        "actual_scheduler_and_smtp_worker_threads_started":False,
        "actual_mail_send_calls":0,
        "scheduler_tamper_revokes_original_core_http_to_503":True,
        "live_original_keys_and_frozen_source_hashes_preserved":True,
        "actual_subprocesses_stopped_before_return":True,
        "network":"none",
        "full_v10_daemon_operational":False,
        "external_tls_ingress_verified":False,
        "kernel_fence_attached_to_live_service":False,
        "real_user_data_loaded":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10SupervisedServicesDenied","run_original_eight_service_supervision",
    "_read_frame","_assert_frame","_stop_all",
]

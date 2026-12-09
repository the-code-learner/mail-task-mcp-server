#!/usr/bin/env python3
"""CI-only watchdog proves LIVE HTTPS Core survives safe shutdown/crash/reboot.

Four real independently started nonroot Python/Uvicorn eight-service Core
processes, with independent x509-verified TCP requests from the PARENT.
One is SIGKILLed, one has synthetic scheduler state tampered to HTTP 503,
and the next is a fresh signed JWT/ASGI/MCP process. SMTP never runs.
No production deployment, published port, real v9 data or customer secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile

import httpx

from v10_container_supervisor_probe import _send,_read_frame,_stop_all
from v10_container_real_loopback_tls_core import _make_ephemeral_tls

_CHILD=Path("/opt/postmaster/ci/v10_container_supervised_https_child.py")
_MODE="--ci-watchdog-https-child"
_BIND="127.0.0.1"
_HOST="core-v10.example.test"
_CHECKS=3
_RESTARTS=("clean","force-kill","tamper","recovered")
_TOKEN=re.compile(r"[A-Za-z0-9._-]{40,4000}\Z")


class V10WatchdogRealHttpsDenied(RuntimeError):
    """No production release can follow failed original HTTPS restart proof."""


def _deny(message:str):
    raise V10WatchdogRealHttpsDenied(message)


def _guard()->str:
    if (
        sys.argv[1:]!=["--ci-watchdog-real-https"]
        or os.name!="posix" or os.geteuid()!=65532 or os.getpid()<=1
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
        or not _CHILD.is_file() or _CHILD.is_symlink()
    ):
        _deny("watchdog demands original offline immutable nonroot source")
    for v in ("MAIL_EMAIL","MAIL_PASSWORD","IMAP_HOST","SMTP_HOST",
              "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN"):
        if os.getenv(v):
            _deny("live operator mail/Access secret unavailable in watchdog")
    st=_CHILD.lstat()
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
        or not 1<=st.st_size<=128*1024
    ):
        _deny("untrusted mutable TLS child source")
    return hashlib.sha256(_CHILD.read_bytes()).hexdigest()


def _spawn(folder:Path)->subprocess.Popen:
    env={
        "PATH":"/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH":"/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci",
        "HOME":"/tmp",
        "PYTHONDONTWRITEBYTECODE":"1",
        "PYTHONUNBUFFERED":"1",
        "POSTMASTER_V10_DEV_ONLY":"1",
        "POSTMASTER_V10_DEV_TLS_ROOT":str(folder),
        "POSTMASTER_V10_RUNNER_BIN":"/opt/postmaster/bin/postmaster-plugin-runner",
    }
    child=subprocess.Popen(
        [sys.executable,str(_CHILD),_MODE],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        env=env,cwd="/opt/postmaster",start_new_session=True,
        close_fds=True,text=False,bufsize=0,
    )
    if child.pid<=1 or child.poll() is not None:
        _deny("real TLS original Core child exited before trusted watchdog")
    return child


def _frame(child,kind,nonce,timeout=30):
    obj=_read_frame(child,timeout)
    if (
        type(obj) is not dict
        or obj.get("event")!=kind
        or type(obj.get("challenge")) is not str
        or not hmac.compare_digest(obj["challenge"],nonce)
        or obj.get("production_ready") is not False
        or obj.get("live_cutover_authorized") is not False
        or obj.get("smtp_attempts")!=0
    ):
        _deny("TLS child returned unsigned/replayed or unsafe evidence")
    return obj


def _requests(client,token:str,*,check_deletes:bool)->None:
    headers={
        "Cf-Access-Jwt-Assertion":token,
        "Host":_HOST,"Mcp-Protocol-Version":"2025-11-25",
        "Accept":"application/json, text/event-stream",
    }
    signed=client.get("/admin/v10/files",headers=headers)
    if signed.status_code!=200 or signed.http_version!="HTTP/1.1":
        _deny("independent parent real TLS signed Core read unavailable")
    rpc=client.post("/mcp",headers=headers,json={
        "jsonrpc":"2.0","id":13,"method":"tools/call",
        "params":{"name":"v10_core_files","arguments":{"action":"list"}},
    })
    if rpc.status_code!=200:
        _deny("independent parent TLS official MCP FileStore read refused")
    body=rpc.json()
    if "result" not in body or body["result"].get("isError",False):
        _deny("genuine original MCP SDK did not return valid tool result")
    if check_deletes:
        denied=client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":14,"method":"tools/call",
            "params":{"name":"v10_core_files",
                      "arguments":{"action":"delete","file_id":"no-owner"}},
        })
        if denied.status_code!=403:
            _deny("untrusted signed MCP user could mutate isolated FileStore")
        no_jwt=client.get("/admin/v10/files",headers={"Host":_HOST})
        if no_jwt.status_code!=403:
            _deny("unsigned TLS browser accepted")
        spoofed=client.get(
            "/admin/v10/files",headers={**headers,"Host":"evil.example.invalid"}
        )
        if spoofed.status_code!=403:
            _deny("unsafe TLS HTTP Host accepted")


def _assert_gone(port:int):
    try:
        connection=socket.create_connection((_BIND,port),timeout=.7)
    except OSError:
        return
    else:
        connection.close()
        _deny("stale original Core HTTPS listener survived child process shutdown")


def _one(mode:str)->dict:
    if mode not in _RESTARTS:
        _deny("unsupported original restart probe mode")
    nonce=secrets.token_hex(16)
    with tempfile.TemporaryDirectory(
        prefix="v10-watchdog-https-",dir="/tmp",
    ) as directory:
        folder=Path(directory)
        ca,cert,key=_make_ephemeral_tls(folder)
        child=_spawn(folder)
        port=0
        try:
            _send(child,"HELLO "+nonce)
            ready=_frame(child,"ready",nonce,timeout=60)
            if (
                ready.get("pid")!=child.pid
                or ready.get("parent_pid")!=os.getpid()
                or ready.get("service_count")!=8
                or ready.get("scheduler_started") is not False
                or type(ready.get("port")) is not int
                or not 1<=ready["port"]<=65535
                or type(ready.get("jwt")) is not str
                or _TOKEN.fullmatch(ready["jwt"]) is None
            ):
                _deny("original child TLS listener, authenticated JWT or parent incorrect")
            port=ready["port"]
            trust=ssl.create_default_context(cafile=str(ca))
            if not trust.check_hostname or trust.verify_mode!=ssl.CERT_REQUIRED:
                _deny("parent bypassed trusted ephemeral certificate validation")
            with httpx.Client(
                base_url=f"https://{_BIND}:{port}",
                verify=trust,trust_env=False,http2=False,
                timeout=httpx.Timeout(10.0),
            ) as client:
                for i in range(_CHECKS):
                    _requests(client,ready["jwt"],check_deletes=i==0)
                    _send(child,"CHECK")
                    heartbeat=_frame(child,"healthy",nonce)
                    if heartbeat.get("check")!=i+1 or heartbeat.get("service_count")!=8:
                        _deny("replayed or stale Core health while actual HTTPS traffic flows")
                if mode=="tamper":
                    _send(child,"TAMPER")
                    revoked=_frame(child,"revoked",nonce)
                    if revoked.get("service_count")!=0:
                        _deny("original SMTP tamper failed to revoke eight-service Core")
                    denied=client.get("/admin/v10/files",headers={
                        "Cf-Access-Jwt-Assertion":ready["jwt"],"Host":_HOST,
                    })
                    if denied.status_code!=503:
                        _deny("real TLS ingress did not change to HTTP 503 on tamper")
            if mode=="force-kill":
                os.killpg(child.pid,signal.SIGKILL)
                if child.wait(timeout=10)!=-signal.SIGKILL:
                    _deny("injected abrupt Core crash was not actually SIGKILL")
            else:
                _send(child,"STOP")
                stopped=_frame(child,"stopped",nonce,timeout=30)
                if (
                    stopped.get("service_count")!=0
                    or stopped.get("original_sources_unchanged") is not True
                    or stopped.get("original_keys_unchanged") is not True
                    or stopped.get("readiness_revoked_on_shutdown") is not True
                    or child.wait(timeout=20)!=0
                ):
                    _deny("original Core graceful stop, sources or credentials mutated")
            _assert_gone(port)
            return {
                "pid":child.pid,
                "mode":mode,
                "host_verified_https_probe_count":_CHECKS,
                "original_typed_smtp_requests":0,
                "expected_shutdown":"crash" if mode=="force-kill" else "clean",
                "last_503_after_synthetic_scheduler_tamper":mode=="tamper",
            }
        finally:
            _stop_all(child)


def run_original_watchdog_real_https()->dict:
    child_sha=_guard()
    visits=[_one(mode) for mode in _RESTARTS]
    if (
        len(visits)!=4
        or len({v["pid"] for v in visits})!=4
        or sum(x["host_verified_https_probe_count"] for x in visits)!=12
        or any(x["original_typed_smtp_requests"] for x in visits)
    ):
        _deny("original host-supervised HTTPS Core restarted insecurely")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-supervised-real-https-crash-restart.v1",
        "original_supervised_https_child_source_sha256":child_sha,
        "real_distinct_original_core_processes":4,
        "real_parent_verified_https_mcp_rechecks":12,
        "original_eight_service_graph_admitted":True,
        "independent_parent_certificate_ca_and_hostname_verified":True,
        "original_real_tls_browser_and_official_mcp_sdk":True,
        "unsigned_jwt_spoofed_host_and_mcp_mutation_denied":True,
        "original_watchdog_saw_real_sigkill_and_closed_listener":True,
        "original_new_process_restarted_after_real_crash":True,
        "synthetic_scheduler_corruption_fenced_actual_https_503":True,
        "original_new_process_healthy_after_503_tamper":True,
        "all_original_child_process_groups_stopped":True,
        "external_network_enabled":False,
        "docker_ports_published":False,
        "real_mail_smtp_imap_calls":0,
        "live_customer_v9_state_mounted":False,
        "production_signed_ingress_verified":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=["V10WatchdogRealHttpsDenied","run_original_watchdog_real_https"]

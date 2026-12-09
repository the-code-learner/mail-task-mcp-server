#!/usr/bin/env python3
"""Actual eight-service Core developer child, supervised via private stdio.

NEVER a production daemon, network listener, SMTP sender or scheduler worker.
The trusted parent must supply one process-local challenge over inherited
stdin and verify our observed response. This is NOT a cryptographic host
attestation or a live cutover mechanism. All original fixtures use temp state.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

import httpx

_MODE="--ci-original-eight-service-child"
_CHALLENGE=re.compile(r"HELLO ([0-9a-f]{32})\Z")
_MAX_COMMAND=96
_MAX_RECHECKS=12


class SupervisedOriginalCoreDenied(RuntimeError):
    """Stop a development child, never auto-promote a failed Core witness."""


def _deny(message:str):
    raise SupervisedOriginalCoreDenied(message)


def _line():
    value=sys.stdin.readline(_MAX_COMMAND+1)
    if not value or len(value)>_MAX_COMMAND or not value.endswith("\n"):
        _deny("supervisor input channel closed or unbounded")
    return value.rstrip("\r\n")


def _out(event:str,**fields):
    # Never include actual JWTs, secret fields, addresses, payloads, env.
    print(json.dumps({"event":event,**fields},sort_keys=True,
                     ensure_ascii=True,separators=(",",":")),flush=True)


def _safe_ci_child():
    if (
        sys.argv[1:]!=[_MODE]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getppid()<=1
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _,n in __import__("socket").if_nameindex()}!={"lo"}
    ):
        _deny("child has no trusted isolated nonroot parent and private CI environment")
    if any(os.getenv(name) for name in (
        "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    )):
        _deny("live SMTP/IMAP/Access credentials found in synthetic child")
    if not Path("/opt/postmaster/src/postmaster/core_v10_live_readiness.py").is_file():
        _deny("original Core implementation unavailable")
    return os.getppid()


async def _check_http(fixture,client,*,expected:int):
    response=await client.get("/admin/v10/files",headers=fixture.headers)
    if response.status_code!=expected:
        _deny("actual signed original eight-service Core gate returned unexpected status")
    return response.status_code


async def _read_only_live(fixture,client):
    receipt=fixture.app.state.v10_core_live_readiness_receipt
    if (
        receipt is None or receipt.service_count!=8
        or not receipt.real_knowledge_verified
        or not receipt.real_core_broker_verified
        or not receipt.real_scheduler_mail_tracking_verified
        or receipt.original_pending_smtp_send_bindings!=1
        or receipt.original_mail_accounts!=2
        or receipt.original_tracking_deliveries!=1
        or receipt.production_ready
        or receipt.smtp_or_plugin_execution_verified
        or not fixture.policy.active
        or fixture.service._thread is not None
        or fixture.scheduler._thread is not None
        or fixture.client.send_calls!=0
    ):
        _deny("original signed Core graph, SMTP fence or lifecycle evidence missing")
    await _check_http(fixture,client,expected=200)
    rpc=await client.post(
        "/mcp",headers=fixture.headers,json={
            "jsonrpc":"2.0","id":13,"method":"tools/call",
            "params":{"name":"v10_core_files","arguments":{"action":"list"}},
        })
    if rpc.status_code!=200:
        _deny("actual signed first-party MCP SDK FileStore read failed")
    forbidden=await client.post(
        "/mcp",headers=fixture.headers,json={
            "jsonrpc":"2.0","id":14,"method":"tools/call",
            "params":{"name":"v10_core_files","arguments":{"action":"delete",
                        "file_id":"synthetic-not-authorized"}},
        })
    if forbidden.status_code!=403:
        _deny("dangerous externally requested MCP file mutation not refused")
    return receipt


async def _run():
    parent_pid=_safe_ci_child()
    hello=_line()
    match=_CHALLENGE.fullmatch(hello)
    if match is None:
        _deny("trusted parent fresh challenge not supplied over private pipe")
    nonce=match.group(1)
    if not re.fullmatch(r"[a-f0-9]{32}",nonce):
        _deny("invalid trusted parent nonce")
    # Imports and constructors are deferred until after external pipe gate.
    # This module uses the *original* eight-service CI fixture, which creates
    # actual original SchedulerEngine/ScheduledEmailService (not started),
    # MailAccountStore/Analytics/LinkTracking/Knowledge/Broker/FileStore.
    from test_v10_core_live_operational_readiness import (
        RealSevenOrEightServiceCoreOperationalTests,
    )
    fixture=RealSevenOrEightServiceCoreOperationalTests(
        "test_exact_eight_service_actual_core_and_readonly_mcp"
    )
    fixture.setUpClass()
    fixture.setUp()
    started=time.monotonic()
    key_before={
        name:hashlib.sha256(path.read_bytes()).hexdigest()
        for name,path in fixture.old.original_keys.items()
    }
    source_before={
        name:hashlib.sha256(path.read_bytes()).hexdigest()
        for name,path in fixture.old.original.items()
    }
    try:
        # Real original SDK task group and source-bound startup readiness.
        async with fixture.app.router.lifespan_context(fixture.app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=fixture.app),
                base_url="https://core-v10.example.test",
                trust_env=False,timeout=httpx.Timeout(30.0),
            ) as client:
                await _read_only_live(fixture,client)
                _out("ready",challenge=nonce,core_pid=os.getpid(),
                     trusted_parent_pid=parent_pid,service_count=8,
                     original_pending_smtp_bindings=1,
                     scheduler_started=False,smtp_attempts=0,
                     production_ready=False,live_cutover_authorized=False)
                checks=0
                while True:
                    command=await asyncio.to_thread(_line)
                    if command=="CHECK":
                        checks+=1
                        if checks>_MAX_RECHECKS:
                            _deny("too many unbounded host health probes")
                        try:
                            actual=await asyncio.to_thread(
                                fixture.policy.recheck_by_host,fixture.app
                            )
                        except Exception as exc:
                            raise SupervisedOriginalCoreDenied(
                                "host recheck failed closed"
                            ) from exc
                        if actual.service_count!=8:
                            _deny("original operational health changed")
                        await _read_only_live(fixture,client)
                        _out("healthy",challenge=nonce,check=checks,
                             service_count=8,scheduler_started=False,
                             smtp_attempts=0)
                    elif command=="CORRUPT_SCHEDULER":
                        # Test-only explicit tamper of the private /tmp copy,
                        # never the immutable externally pinned v9 snapshot.
                        fixture.mutate(
                            fixture.op._paths["scheduler"],
                            "UPDATE jobs SET status='sending' WHERE id=?",
                            (fixture.three.mail_job["id"],),
                        )
                        status=await _check_http(fixture,client,expected=503)
                        if fixture.policy.active or fixture.client.send_calls:
                            _deny("corrupted scheduled SMTP state not revoked")
                        _out("revoked",challenge=nonce,status=status,
                             service_count=0,smtp_attempts=0,
                             live_cutover_authorized=False)
                        return
                    elif command=="STOP":
                        if fixture.client.send_calls:
                            _deny("unexpected email send during supervised shutdown")
                        break
                    else:
                        _deny("unexpected supervisor command")
        # Lifespan exit must actually STOP readiness and close the SDK task.
        if fixture.policy.active or fixture.service._thread is not None or (
            fixture.scheduler._thread is not None
        ):
            _deny("original Core/SMTP/scheduler not completely fenced after shutdown")
        if any(
            hashlib.sha256(path.read_bytes()).hexdigest()!=key_before[name]
            for name,path in fixture.old.original_keys.items()
        ) or any(
            hashlib.sha256(path.read_bytes()).hexdigest()!=source_before[name]
            for name,path in fixture.old.original.items()
        ):
            _deny("original frozen mail keys/databases modified by actual supervisor")
        _out("stopped",challenge=nonce,check_count=checks,
             service_count=0,smtp_attempts=0,
             original_sources_unchanged=True,original_keys_unchanged=True,
             readiness_revoked_on_shutdown=True,
             production_ready=False,live_cutover_authorized=False)
    finally:
        fixture.doCleanups()


def main():
    try:
        asyncio.run(_run())
    except Exception as exc:
        # Never serialize actual JWTs, private keys or synthetic mail addresses.
        print("v10 supervised CI child denied: "+type(exc).__name__,
              file=sys.stderr,flush=True)
        sys.exit(71)


if __name__=="__main__":
    main()

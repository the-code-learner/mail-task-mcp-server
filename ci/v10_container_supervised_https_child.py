#!/usr/bin/env python3
"""CI-only child: genuine eight-service Core over verified local HTTPS.

A parent-created ephemeral CA/server TLS key is read from private tmpfs;
this original Core runs under a real distinct nonroot Linux process. It never
starts an SMTP/IMAP/scheduler worker and has no access to v9, external
network, user secrets, host bind mounts or Portainer. No production daemon.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time

import uvicorn

from v10_container_real_loopback_tls_core import (
    _original_snapshot,_require_original_eight_service,
)

_MODE="--ci-watchdog-https-child"
_BIND="127.0.0.1"
_HELLO=re.compile(r"HELLO ([0-9a-f]{32})\Z")
_MAX_INPUT=96


class V10WatchdogHttpsChildDenied(RuntimeError):
    """Do not promote a failed disposable Core into production."""


def _deny(message:str):
    raise V10WatchdogHttpsChildDenied(message)


def _line()->str:
    data=sys.stdin.readline(_MAX_INPUT+1)
    if not data or len(data)>_MAX_INPUT or not data.endswith("\n"):
        _deny("private watchdog command was closed or unbounded")
    return data.rstrip("\r\n")


def _out(event:str,**fields):
    # The *ready* message contains one synthetic JWT on a PRIVATE PIPE.
    # Parent must consume it without logging; no token reaches CI receipts.
    print(json.dumps({"event":event,**fields},sort_keys=True,
                     ensure_ascii=True,separators=(",",":")),flush=True)


def _private_tls_paths()->tuple[Path,Path,Path]:
    value=os.getenv("POSTMASTER_V10_DEV_TLS_ROOT","")
    if not value.startswith("/tmp/v10-watchdog-https-"):
        _deny("TLS key must live inside a dedicated disposable tmpfs directory")
    root=Path(value)
    try:
        s=root.lstat()
        if (
            root.is_symlink() or root.resolve(strict=True)!=root
            or not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o700
        ):
            _deny("original private test-only TLS folder provenance unavailable")
        files=(
            root/"original-v10-ci-root.pem",
            root/"original-v10-ci-server.pem",
            root/"original-v10-ci-server.key",
        )
        for file in files:
            meta=file.lstat()
            if (
                file.is_symlink() or file.resolve(strict=True)!=file
                or not stat.S_ISREG(meta.st_mode)
                or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o600
                or not 1<=meta.st_size<=10_000
            ):
                _deny("untrusted or mutable synthetic TLS leaf or issuer file")
        return files
    except (OSError,ValueError) as exc:
        raise V10WatchdogHttpsChildDenied(
            "original test-only TLS CA/certificate unavailable"
        ) from exc


async def _run():
    if (
        sys.argv[1:]!=[_MODE]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getppid()<=1
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("original signed Core HTTPS child requires isolated parent/nonroot OCI")
    if any(os.getenv(v) for v in (
        "MAIL_EMAIL","MAIL_PASSWORD","SMTP_HOST","IMAP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    )):
        _deny("untrusted external mail/cloud secrets forbidden in HTTPS child")
    ca,cert,key=_private_tls_paths()
    parent=os.getppid()
    challenge=_HELLO.fullmatch(_line())
    if challenge is None:
        _deny("independent watchdog challenge absent")
    nonce=challenge.group(1)
    from test_v10_core_live_operational_readiness import (
        RealSevenOrEightServiceCoreOperationalTests,
    )
    fixture=RealSevenOrEightServiceCoreOperationalTests(
        "test_exact_eight_service_actual_core_and_readonly_mcp"
    )
    fixture.setUpClass()
    fixture.setUp()
    before=_original_snapshot(fixture)
    try:
        config=uvicorn.Config(
            fixture.app,host=_BIND,port=0,
            ssl_certfile=str(cert),ssl_keyfile=str(key),
            proxy_headers=False,forwarded_allow_ips="",
            log_level="error",access_log=False,
            server_header=False,date_header=False,
            lifespan="on",workers=1,reload=False,
            timeout_keep_alive=2,
        )
        server=uvicorn.Server(config)
        task=asyncio.create_task(server.serve())
        try:
            deadline=time.monotonic()+20
            while not server.started and not task.done():
                if time.monotonic()>deadline:
                    _deny("real signed eight-service HTTPS listener startup timed out")
                await asyncio.sleep(.035)
            if task.done() or not server.started or len(server.servers)!=1:
                _deny("real Uvicorn+MCP SDK session failed original startup")
            sockets=server.servers[0].sockets
            if len(sockets)!=1 or sockets[0].family!=socket.AF_INET:
                _deny("Core server bound an unauthorized socket family")
            address=sockets[0].getsockname()
            if address[0]!=_BIND or not 1<=address[1]<=65535:
                _deny("actual HTTPS server must bind only ephemeral loopback")
            _require_original_eight_service(fixture)
            token=fixture.headers.get("Cf-Access-Jwt-Assertion")
            if (
                type(token) is not str or not 40<=len(token)<=4000
                or any(c in "\r\n" for c in token)
            ):
                _deny("original signed synthetic JWT admission unavailable")
            _out("ready",challenge=nonce,pid=os.getpid(),parent_pid=parent,
                 port=address[1],jwt=token,service_count=8,
                 smtp_attempts=0,scheduler_started=False,
                 production_ready=False,live_cutover_authorized=False)
            checks=0
            while True:
                command=await asyncio.to_thread(_line)
                if command=="CHECK":
                    checks+=1
                    if checks>12:
                        _deny("unbounded CI HTTPS watchdog probes")
                    receipt=await asyncio.to_thread(
                        fixture.policy.recheck_by_host,fixture.app
                    )
                    if receipt.service_count!=8:
                        _deny("source-owned Core health changed across requests")
                    _require_original_eight_service(fixture)
                    _out("healthy",challenge=nonce,check=checks,
                         service_count=8,smtp_attempts=0,
                         production_ready=False,live_cutover_authorized=False)
                elif command=="TAMPER":
                    # ONLY a synthetic candidate scheduler COPY, never frozen
                    # original source or a real pending SMTP operation.
                    fixture.mutate(
                        fixture.op._paths["scheduler"],
                        "UPDATE jobs SET status='sending' WHERE id=?",
                        (fixture.three.mail_job["id"],),
                    )
                    try:
                        fixture.policy.recheck_by_host(fixture.app)
                    except Exception:
                        pass
                    if fixture.policy.active or fixture.client.send_calls:
                        _deny("synthetic SMTP state tamper did not revoke Core readiness")
                    _out("revoked",challenge=nonce,service_count=0,
                         smtp_attempts=0,production_ready=False,
                         live_cutover_authorized=False)
                elif command=="STOP":
                    if fixture.client.send_calls:
                        _deny("original scheduled email unexpectedly transmitted")
                    break
                else:
                    _deny("unexpected original CI host control command")
        finally:
            server.should_exit=True
            try:
                await asyncio.wait_for(task,timeout=15)
            except asyncio.TimeoutError:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                _deny("original HTTPS/MCP SDK did not shut down cleanly")
        if (
            fixture.policy.active
            or fixture.service._thread is not None
            or fixture.scheduler._thread is not None
            or fixture.client.send_calls!=0
            or _original_snapshot(fixture)!=before
        ):
            _deny("original Core preserved source and worker freeze failed")
        _out("stopped",challenge=nonce,service_count=0,
             original_sources_unchanged=True,original_keys_unchanged=True,
             readiness_revoked_on_shutdown=True,smtp_attempts=0,
             production_ready=False,live_cutover_authorized=False)
    finally:
        fixture.doCleanups()


def main():
    try:
        asyncio.run(_run())
    except Exception as exc:
        # Never echo original JWT, synthetic emails, cert private key or paths.
        print("original HTTPS watchdog child denied: "+type(exc).__name__,
              file=sys.stderr,flush=True)
        sys.exit(71)


if __name__=="__main__":
    main()

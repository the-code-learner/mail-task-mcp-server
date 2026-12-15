#!/usr/bin/env python3
"""Actual first-party original eight-service HTTPS server and MCP SDK over TLS.

This is NOT a production server, nor a replacement for the future v10
deployment agent. Inside a disposable Linux OCI with Docker network=none,
no host port publishing, no bind mounts, no credentials and UID 65532, start
real uvicorn HTTPS listener bound to IPv4 LOOPBACK ONLY. Serve the genuine
original Core signed-ASGI/MCP/Broker/Knowledge/Mail/Scheduler/Tracking graph
using real TLS encrypted TCP bytes instead of in-memory ASGITransport.

Two separately constructed Core app instances must start+stop cleanly.
A third freshly constructed app must revoke authenticated HTTPS ingress
(HTTP 503) after a test-only future scheduled email state is corrupted.
No SMTP or scheduler workers ever start, and all fixture keys/DBs remain
identical. A single ephemeral certificate authority + server leaf pair is
created only in /tmp, with verified SNI/hostname and bounded startup.
"""
from __future__ import annotations

import asyncio
from datetime import datetime,timedelta,timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import sys
import tempfile
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

import httpx
import uvicorn

_MODE="--ci-real-loopback-https"
_BIND_HOST="127.0.0.1"
_ORIGINAL_HOST="core-v10.example.test"
_TIMEOUT=20.0


class V10OriginalRealHttpsDenied(RuntimeError):
    """True network/TLS original Core service proof missing or unsafe."""


def _deny(message:str):
    raise V10OriginalRealHttpsDenied(message)


def _guard():
    if (
        sys.argv[1:]!=[_MODE]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or not Path("/opt/postmaster/src/postmaster/core_v10_file_app_factory.py").is_file()
        or not Path("/opt/postmaster/tests/test_v10_core_live_operational_readiness.py").is_file()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("CI-only read-only original TLS listener lacks nonroot isolated source")
    if any(os.getenv(v) for v in (
        "MAIL_EMAIL","MAIL_PASSWORD","IMAP_HOST","SMTP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    )):
        _deny("real account/cloud secrets forbidden from original HTTPS listener")
    # Reject implicit runtime promotion: TLS is for localhost CI only.
    if os.getenv("POSTMASTER_V10_TLS_BIND") not in (None,_BIND_HOST):
        _deny("operator-controlled production listener port or host forbidden")
    if os.getenv("POSTMASTER_V10_TLS_PORT") not in (None,"0"):
        _deny("operator-controlled production TLS port forbidden")


def _make_ephemeral_tls(folder:Path)->tuple[Path,Path,Path]:
    """Ephemeral private issuer & distinct server leaf (not CERT_NONE)."""
    now=datetime.now(timezone.utc)
    ca_private=ec.generate_private_key(ec.SECP256R1())
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                        "Postmaster v10 disposable CI root")])
    ca_cert=(x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_private.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=2))
        .not_valid_after(now+timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_private.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private.public_key()),critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,
            key_agreement=False,key_cert_sign=True,crl_sign=True,
            encipher_only=False,decipher_only=False,
        ),critical=True)
        .sign(ca_private,hashes.SHA256()))
    server_private=ec.generate_private_key(ec.SECP256R1())
    server_subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                "127.0.0.1")])
    leaf=(x509.CertificateBuilder()
        .subject_name(server_subject).issuer_name(ca_cert.subject)
        .public_key(server_private.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=2))
        .not_valid_after(now+timedelta(minutes=30))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.IPv4Address(_BIND_HOST)),
        ]),critical=False)
        .add_extension(x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH,
        ]),critical=False)
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_private.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private.public_key()),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,key_agreement=False,
            key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
        .sign(ca_private,hashes.SHA256()))
    ca_file=folder/"original-v10-ci-root.pem"
    cert_file=folder/"original-v10-ci-server.pem"
    key_file=folder/"original-v10-ci-server.key"
    for path,raw in (
        (ca_file,ca_cert.public_bytes(serialization.Encoding.PEM)),
        (cert_file,leaf.public_bytes(serialization.Encoding.PEM)),
        (key_file,server_private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )),
    ):
        if len(raw)>10000:
            _deny("unbounded synthetic ephemeral TLS certificate")
        fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            os.write(fd,raw)
        finally:
            os.close(fd)
    return ca_file,cert_file,key_file


def _original_snapshot(fixture)->dict:
    return {
        "keys":{
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in fixture.old.original_keys.items()
        },
        "sources":{
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in fixture.old.original.items()
        },
    }


def _require_original_eight_service(fixture)->None:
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
        _deny("original genuine eight-service Core not ready without SMTP send")


async def _single_network_lifecycle(*,tamper_scheduler:bool)->dict:
    # Each call creates an ACTUAL new original app + signed JWT, real sources
    # and all Core's original eight services. No user/machine data paths.
    from test_v10_core_live_operational_readiness import (
        RealSevenOrEightServiceCoreOperationalTests,
    )
    fixture=RealSevenOrEightServiceCoreOperationalTests(
        "test_exact_eight_service_actual_core_and_readonly_mcp"
    )
    fixture.setUpClass()
    fixture.setUp()
    before=_original_snapshot(fixture)
    port=0
    tls_sessions=0
    try:
        with tempfile.TemporaryDirectory(
            prefix="v10-real-loopback-tls-",dir="/tmp",
        ) as directory:
            folder=Path(directory)
            ca,cert,key=_make_ephemeral_tls(folder)
            config=uvicorn.Config(
                fixture.app,
                host=_BIND_HOST,port=0,
                ssl_certfile=str(cert),ssl_keyfile=str(key),
                proxy_headers=False,forwarded_allow_ips="",
                log_level="error",access_log=False,server_header=False,
                date_header=False,lifespan="on",workers=1,reload=False,
                timeout_keep_alive=2,
            )
            server=uvicorn.Server(config)
            task=asyncio.create_task(server.serve())
            try:
                # The actual listener must finish Starlette/FastMCP lifespan
                # (not just bind a socket), and bind only localhost.
                deadline=time.monotonic()+_TIMEOUT
                while not server.started and not task.done():
                    if time.monotonic()>deadline:
                        _deny("real original TLS Core startup deadline exceeded")
                    await asyncio.sleep(.035)
                if task.done() or not server.started:
                    _deny("original eight-service network listener aborted")
                if not server.servers or len(server.servers)!=1:
                    _deny("unknown original uvicorn listener count")
                bound=server.servers[0].sockets
                if len(bound)!=1:
                    _deny("unexpected Core socket listener")
                address=bound[0].getsockname()
                port=address[1]
                if (
                    address[0]!=_BIND_HOST or not 1<=port<=65535
                    or bound[0].family!=socket.AF_INET
                ):
                    _deny("Core network bound to anything other than localhost")
                _require_original_eight_service(fixture)
                # Full verified real TCP + x509 CA/hostname authentication.
                trust=ssl.create_default_context(cafile=str(ca))
                trust.check_hostname=True
                trust.verify_mode=ssl.CERT_REQUIRED
                async with httpx.AsyncClient(
                    verify=trust,trust_env=False,
                    base_url=f"https://{_BIND_HOST}:{port}",
                    timeout=httpx.Timeout(10.0),http2=False,
                ) as client:
                    allowed={**fixture.headers,"Host":_ORIGINAL_HOST}
                    success=await client.get("/admin/v10/files",headers=allowed)
                    if success.status_code!=200:
                        _deny("actual TLS signed original Core browser read not accepted")
                    rpc=await client.post(
                        "/mcp",headers=allowed,json={
                            "jsonrpc":"2.0","id":13,"method":"tools/call",
                            "params":{"name":"v10_core_files",
                                      "arguments":{"action":"list"}},
                        })
                    if rpc.status_code!=200:
                        _deny("real TLS FastMCP original SDK FileStore read refused")
                    forbidden=await client.post(
                        "/mcp",headers=allowed,json={
                            "jsonrpc":"2.0","id":14,"method":"tools/call",
                            "params":{"name":"v10_core_files",
                                      "arguments":{"action":"delete",
                                           "file_id":"synthetic-not-authorized"}},
                        })
                    if forbidden.status_code!=403:
                        _deny("real TLS MCP unauthorized file deletion not refused")
                    no_jwt=await client.get(
                        "/admin/v10/files",headers={"Host":_ORIGINAL_HOST},
                    )
                    if no_jwt.status_code!=403:
                        _deny("real TLS original Access unsigned request not refused")
                    wrong_host=await client.get(
                        "/admin/v10/files",
                        headers={**fixture.headers,"Host":"evil.example.invalid"},
                    )
                    if wrong_host.status_code!=403:
                        _deny("spoofed TLS request Host not refused")
                    tls_sessions+=5
                    if tamper_scheduler:
                        fixture.mutate(
                            fixture.op._paths["scheduler"],
                            "UPDATE jobs SET status='sending' WHERE id=?",
                            (fixture.three.mail_job["id"],),
                        )
                        denied=await client.get(
                            "/admin/v10/files",headers=allowed,
                        )
                        if denied.status_code!=503 or fixture.policy.active:
                            _deny("real network TLS Core did not revoke on scheduled SMTP tamper")
                        tls_sessions+=1
                if fixture.client.send_calls:
                    _deny("real original TLS Core attempted live SMTP")
            finally:
                server.should_exit=True
                try:
                    await asyncio.wait_for(task,timeout=15)
                except (asyncio.TimeoutError,Exception) as exc:
                    if not task.done():
                        task.cancel()
                        try:
                            await task
                        except asyncio.CancelledError:
                            pass
                    raise V10OriginalRealHttpsDenied(
                        "original TLS network Core did not shut down cleanly"
                    ) from exc
        if (
            fixture.policy.active
            or fixture.service._thread is not None
            or fixture.scheduler._thread is not None
            or fixture.client.send_calls!=0
        ):
            _deny("original TLS Core readiness or worker thread not revoked at shutdown")
        if not tamper_scheduler and _original_snapshot(fixture)!=before:
            _deny("original live TLS Core changed original frozen v9 source state")
        # In a deliberate tamper case, only candidate scheduler COPY differs;
        # original frozen source and all encryption keys still match.
        if tamper_scheduler:
            current=_original_snapshot(fixture)
            if current["keys"]!=before["keys"] or current["sources"]!=before["sources"]:
                _deny("tampered original live TLS Core changed source/keys")
        return {
            "actual_bound_host":"127.0.0.1",
            "actual_tls_connections":tls_sessions,
            "original_live_service_count":8,
            "browser_200":True,
            "mcp_read_200":True,
            "mcp_write_denied_403":True,
            "missing_jwt_denied_403":True,
            "wrong_host_denied_403":True,
            "original_scheduled_mail_tamper_revoked_503":bool(tamper_scheduler),
            "all_original_service_threads_fenced":True,
            "original_frozen_legacy_keys_preserved":True,
            "original_frozen_legacy_databases_preserved":True,
            "graceful_ASGI_fastmcp_lifespan_shutdown":True,
            "actual_smtp_send_calls":0,
        }
    finally:
        fixture.doCleanups()


async def _run()->dict:
    _guard()
    evidence=[]
    for corrupt in (False,False,True):
        evidence.append(await _single_network_lifecycle(
            tamper_scheduler=corrupt,
        ))
    if (
        len(evidence)!=3
        or sum(item["actual_tls_connections"] for item in evidence)!=16
        or sum(item["original_scheduled_mail_tamper_revoked_503"]
               for item in evidence)!=1
        or any(item["actual_smtp_send_calls"]!=0 for item in evidence)
    ):
        _deny("genuine network/TLS original Core lifecycle evidence incomplete")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-real-loopback-tls-core.v1",
        "actual_independent_https_listener_lifecycles":3,
        "real_tls_authenticated_http_requests":16,
        "genuine_verified_ephemeral_x509_ca_and_server_hostname":True,
        "actual_starlette_fastmcp_lifespan":True,
        "original_eight_service_jwt_mcp_broker_scheduler_tracking_knowledge":True,
        "original_browser_authorized_200":True,
        "original_mcp_read_authorized_200":True,
        "original_mcp_mutation_denied_403":True,
        "original_missing_jwt_denied_403":True,
        "original_spoofed_host_denied_403":True,
        "original_scheduler_tamper_network_http_503":True,
        "all_listener_processes_and_resources_stopped":True,
        "original_smtp_and_scheduler_threads_never_started":True,
        "original_v9_frozen_keys_and_databases_unchanged":True,
        "actual_smtp_send_calls":0,
        "external_network_enabled":False,
        "docker_ports_published":False,
        "tls_ingress_for_public_production_hostname_verified":False,
        "full_v10_daemon_operational":False,
        "external_smtp_imap_verified":False,
        "actual_customer_v9_data_loaded":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def run_original_real_loopback_tls_core()->dict:
    return asyncio.run(_run())


__all__=[
    "V10OriginalRealHttpsDenied","run_original_real_loopback_tls_core",
]


if __name__=="__main__":
    try:
        report=run_original_real_loopback_tls_core()
        print(json.dumps(report,sort_keys=True,ensure_ascii=True),flush=True)
    except Exception as exc:
        # Never echo original token, JWT, private keys or synthetic emails.
        print("original loopback TLS Core candidate denied: "
              +type(exc).__name__,file=sys.stderr,flush=True)
        sys.exit(71)

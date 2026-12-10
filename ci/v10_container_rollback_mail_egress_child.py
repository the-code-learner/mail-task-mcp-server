#!/usr/bin/env python3
"""Actual Linux kernel-jail original-v9 read-only recovery subprocess.

The compiled C launcher installs Landlock and seccomp BEFORE python exec.
The v9 scheduler SOURCE is opened immutable (read-only), never an original
scheduler writer; actual AF_INET/AF_INET6/AF_UNIX connect are tested and MUST
be denied by the kernel. No mail accounts, SMTP provider or network egress.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
from urllib.parse import quote

_MODE="--ci-rollback-legacy-mail-fenced-child"
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_STAGE="bootstrap"


def _step(stage:str):
    # Fixed internal stage names, never user-provided data or original paths.
    global _STAGE
    _STAGE=stage



def _deny(message:str):
    raise RuntimeError("original v9 rollback kernel recovery denied: "+message)


def _forbidden_socket(family:int,kind:int)->bool:
    try:
        s=socket.socket(family,kind)
    except OSError as exc:
        return exc.errno==errno.EPERM
    else:
        s.close()
        return False


def _check_environ():
    if (
        sys.argv[1:]!=[_MODE]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_DEV_KERNEL_FENCE")!="1"
        or os.getenv("POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY")!="1"
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        # Inside seccomp even libc if_nameindex() may call forbidden
        # socket(AF_INET, SOCK_DGRAM). Inspect kernel sysfs instead, then
        # independently prove EPERM for the actual socket() below.
        or {entry.name for entry in Path("/sys/class/net").iterdir()}!={"lo"}
    ):
        _deny("not the exact original preproduction kernel-restricted child")
    for secret in (
        "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    ):
        if os.environ.get(secret):
            _deny("original mail/cloud secrets must not reach rollback process")
    status=Path("/proc/self/status").read_text(encoding="ascii")
    fields={}
    for line in status.splitlines():
        if line.startswith(("Seccomp:","Seccomp_filters:","NoNewPrivs:")):
            key,value=line.split(":",1)
            fields[key]=int(value.strip())
    if fields.get("Seccomp")!=2 or fields.get("NoNewPrivs")!=1:
        _deny("actual child kernel seccomp/NNP policy missing")
    if fields.get("Seccomp_filters",0)<2:
        _deny("original Linux child inherited no kernel syscall admission")
    return fields


def main():
    _step("host-guard")
    kernel=_check_environ()
    _step("source-control")
    raw=sys.stdin.buffer.readline(4096)
    if not raw or len(raw)>2048 or not raw.endswith(b"\n"):
        _deny("original rollback source witness control frame invalid")
    try:
        obj=json.loads(raw)
    except (UnicodeError,ValueError) as exc:
        raise RuntimeError("original rollback control is invalid JSON") from exc
    if (
        not isinstance(obj,dict)
        or set(obj)!={"scheduler","scheduler_sha","wait_for_kill"}
        or not isinstance(obj["scheduler"],str)
        or len(obj["scheduler"])>512
        or not _SHA.fullmatch(obj["scheduler_sha"])
        or type(obj["wait_for_kill"]) is not bool
    ):
        _deny("untrusted original scheduler snapshot or kernel probe mode")
    _step("source-physical")
    path=Path(obj["scheduler"])
    if (
        not path.is_absolute() or path.is_symlink() or not path.is_file()
        or any(path.with_name(path.name+s).exists()
               for s in ("-wal","-shm","-journal"))
        or path.stat().st_size>64*1024*1024
        or not hmac.compare_digest(
            hashlib.sha256(path.read_bytes()).hexdigest(),
            obj["scheduler_sha"],
        )
    ):
        _deny("original scheduler snapshot not physically SHA-pinned")
    _step("sqlite-frozen-source")
    uri="file:"+quote(str(path.resolve(strict=True)),safe="/")+"?mode=ro&immutable=1"
    with sqlite3.connect(uri,uri=True) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            _deny("original v9 scheduler source is corrupt")
        original_pending=int(db.execute(
            "SELECT COUNT(*) FROM jobs "
            "WHERE action_type='scheduled_email_send' AND status='scheduled'"
        ).fetchone()[0])
    if original_pending!=1:
        _deny("original read-only source does not contain expected pending mail")
    _step("kernel-socket")
    if not all((
        _forbidden_socket(socket.AF_INET,socket.SOCK_STREAM),
        _forbidden_socket(socket.AF_INET6,socket.SOCK_STREAM),
        _forbidden_socket(socket.AF_UNIX,socket.SOCK_DGRAM),
    )):
        _deny("Linux kernel allowed an original rollback mail-capable socket")
    # Even allowed AF_UNIX SOCK_STREAM MUST NOT connect to a peer/socket.
    _step("unix-connect")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as local:
        try:
            local.connect("/tmp/v10-rollback-nonexistent-private.sock")
        except OSError as exc:
            if exc.errno!=errno.EPERM:
                _deny("kernel permitted original AF_UNIX connect syscall")
        else:
            _deny("rollback kernel permitted arbitrary local process IPC")
    left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
    left.close()
    right.close()
    # /tmp is a writable container tmpfs; only our private Landlock path
    # should permit filesystem mutations (even though parent path can read).
    _step("landlock-write")
    outside="/tmp/postmaster-v10-rollback-landlock-outside-proof"
    try:
        fd=os.open(outside,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except OSError as exc:
        if exc.errno not in (errno.EACCES,errno.EPERM):
            _deny("actual Landlock outside-private-write denial not proven")
    else:
        os.close(fd)
        os.unlink(outside)
        _deny("kernel failed to isolate original rollback write operations")
    _step("emit")
    evidence={
        "event":"original_readonly_kernel_proof",
        "original_v9_frozen_scheduler_immutable":True,
        "original_pending_v9_mail_observed":original_pending,
        "linux_seccomp_mode":kernel["Seccomp"],
        "linux_seccomp_filters":kernel["Seccomp_filters"],
        "kernel_nnp":kernel["NoNewPrivs"],
        "ipv4_socket_denied":True,
        "ipv6_socket_denied":True,
        "unix_dgram_denied":True,
        "unix_connect_denied":True,
        "landlock_outside_private_writes_denied":True,
        "real_smtp_imap_transport_calls":0,
        "production_ready":False,
        "live_cutover_authorized":False,
    }
    print(json.dumps(evidence,sort_keys=True,ensure_ascii=True),flush=True)
    if obj["wait_for_kill"]:
        # Parent sends ACTUAL SIGKILL after the proof packet; no normal
        # cleanup/SQL ack is issued by this child, so the rollback gate
        # must retain probe_running on a fresh process restart.
        sys.stdin.buffer.readline(1)
        _deny("SIGKILL control was not actually delivered")


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        # Never echo original owner, path, recipient, JWT or host key.
        print("original mail recovery child denied: "+_STAGE+" "
              +type(exc).__name__,file=sys.stderr,flush=True)
        sys.exit(71)

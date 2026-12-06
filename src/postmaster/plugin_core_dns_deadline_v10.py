"""Opt-in bounded DNS subprocess and monotonic HTTP network-phase watchdog.

This development-only trusted Core utility does not expose a hostname, URL,
network namespace, subprocess command or timeout control to WASM plugins.

OS getaddrinfo can block outside Python socket timeouts. Its Linux resolver
runs in a throwaway isolated-flag Python subprocess; DNS timeout kills and
waits for that process. The HTTP monotonic watchdog can shutdown an active
TLS socket when a server trickles response headers/body indefinitely.
Neither mechanism atomically cancels a remote effect already transmitted.
"""
from __future__ import annotations

import json
import math
import os
import socket
import subprocess
import sys
import threading
import time

# Only this constant program is run; neither guest arguments nor host
# credentials can be supplied as process executable source.
_DNS_PROGRAM = """
import json, socket, sys
try:
    host=sys.argv[1]
    answers=socket.getaddrinfo(
        host,443,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP
    )
    if not 1<=len(answers)<=16:
        sys.exit(3)
    records=[
        [int(family),int(kind),int(proto),list(address)]
        for family,kind,proto,_canon,address in answers
    ]
    encoded=json.dumps(records,separators=(',',':'),ensure_ascii=True).encode('ascii')
    if len(encoded)>8192:
        sys.exit(4)
    sys.stdout.buffer.write(encoded)
except Exception:
    sys.exit(5)
"""

_MAX_RECORD_BYTES=8192


class CoreHttpDeadlineExceeded(TimeoutError):
    """Core HTTP network-phase budget expired, or its DNS child was killed."""


class CoreIsolatedDnsDenied(RuntimeError):
    """No usable trusted resolver records; do not retry an unsafe address."""


def resolve_records_in_subprocess(hostname:str,timeout_seconds:float):
    """Perform exactly one OS DNS lookup with finite subprocess lifetime.

    Returned DNS records are *not* considered vetted. The caller must
    validate ALL A/AAAA addresses and choose the pinned numeric IP itself.
    """
    if (
        sys.platform!="linux" or os.name!="posix"
        or type(hostname) is not str or not 1<=len(hostname)<=253
        or not hostname.isascii() or any(
            x in hostname for x in ("\n","\r","\0"," ","/","@")
        )
    ):
        raise CoreIsolatedDnsDenied("unsupported Core Linux resolver scope")
    if (
        type(timeout_seconds) not in (int,float)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds<=0 or timeout_seconds>30
    ):
        raise CoreHttpDeadlineExceeded("Core DNS lookup deadline invalid")
    try:
        # -I: isolated from user site and Python environment. -S: no site
        # imports. A fixed environment prevents inherited provider secrets
        # or proxy configuration from entering the resolver child.
        child=subprocess.Popen(
            [sys.executable,"-I","-S","-c",_DNS_PROGRAM,hostname],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"},
            cwd="/",
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise CoreIsolatedDnsDenied("Core isolated DNS process unavailable") from exc
    try:
        payload,_=child.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        child.kill()
        try:
            child.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            child.wait(timeout=2)
        raise CoreHttpDeadlineExceeded(
            "Core DNS subprocess deadline exceeded and terminated"
        ) from exc
    if child.returncode!=0 or not 1<=len(payload)<=_MAX_RECORD_BYTES:
        raise CoreIsolatedDnsDenied("Core DNS subprocess refused destination")
    try:
        encoded=json.loads(payload.decode("ascii"))
        if type(encoded) is not list or not 1<=len(encoded)<=16:
            raise ValueError("unbounded DNS records")
        records=[]
        for item in encoded:
            if type(item) is not list or len(item)!=4:
                raise ValueError("malformed DNS tuple")
            family,kind,proto,sockaddr=item
            if (any(type(x) is not int for x in (family,kind,proto))
                or type(sockaddr) is not list
                or len(sockaddr) not in (2,4)
                or type(sockaddr[0]) is not str
                or any(type(x) is not int for x in sockaddr[1:])):
                raise ValueError("invalid DNS record fields")
            records.append((
                family,kind,proto,"",tuple(sockaddr),
            ))
        return records
    except (ValueError,TypeError,UnicodeError) as exc:
        raise CoreIsolatedDnsDenied("Core isolated DNS produced invalid records") from exc


class CoreMonotonicHttpDeadline:
    """One trusted request network-phase deadline with socket interruption.

    The timer stops blocked SSL/header/body read by shutting down the live
    socket; the caller checks the absolute monotonic deadline at each stage.
    SQLite authorization/host scheduler pauses are best-effort, not a fully
    hard realtime bound. A byte already sent cannot be retracted.
    """

    def __init__(self,total_seconds:float):
        if (
            type(total_seconds) not in (int,float)
            or not math.isfinite(total_seconds)
            or not 0.1<=total_seconds<=30
        ):
            raise ValueError("bounded total HTTPS network-phase deadline required")
        self.total=float(total_seconds)
        self._end=None
        self._timer=None
        self._lock=threading.RLock()
        self._sock=None
        self._expired=False
        self._closed=False

    def __enter__(self):
        with self._lock:
            if self._end is not None:
                raise RuntimeError("single-use HTTP deadline required")
            self._end=time.monotonic()+self.total
            timer=threading.Timer(self.total,self._expire)
            timer.daemon=True
            self._timer=timer
            timer.start()
            return self

    def _expire(self):
        with self._lock:
            if self._closed:
                return
            self._expired=True
            active=self._sock
        if active is not None:
            try:
                active.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def remaining(self) -> float:
        with self._lock:
            if self._end is None or self._closed:
                raise CoreHttpDeadlineExceeded("HTTP deadline inactive")
            remaining=self._end-time.monotonic()
            if self._expired or remaining<=0:
                raise CoreHttpDeadlineExceeded("Core HTTPS total deadline exceeded")
            return remaining

    def arm_socket(self,sock, *, idle_seconds:float) -> None:
        """Track the live TLS socket for forced shutdown and clamp timeout."""
        self.remaining()
        if sock is None:
            return
        with self._lock:
            self._sock=sock
        sock.settimeout(min(idle_seconds,self.remaining()))

    def check(self) -> None:
        self.remaining()

    def expired(self) -> bool:
        with self._lock:
            return self._expired or (
                self._end is not None and time.monotonic()>=self._end
            )

    def __exit__(self, _kind, _value, _tb):
        with self._lock:
            self._closed=True
            timer=self._timer
            self._sock=None
        if timer is not None:
            timer.cancel()
        return False


__all__=[
    "CoreHttpDeadlineExceeded","CoreIsolatedDnsDenied",
    "CoreMonotonicHttpDeadline","resolve_records_in_subprocess",
]

"""Original Core-owned Rust/Wasmtime Runner Linux child process host.

This reusable process host retains the existing CRITICAL Runner contract:
the Rust listener checks BOTH SO_PEERCRED UID and the EXACT kernel Core
PARENT PID. The Python broker verifies the trusted Rust PID before sending
its typed WIT request. Only an independently authenticated Core may invoke
this class; browser/guest/MCP arguments can never start a Runner.

There is NO production daemon mode, production plugin installation or
permission elevation. The original signed WIT/Android-like owner grants
remain in Core and MUST be checked separately before invoking probe().
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import re
import socket
import select
import stat
import subprocess
import time
from typing import Any

from .plugin_runner_ipc_v10 import RunnerProbeClient
from .plugin_tool_catalog_v10 import VerifiedArtifact


_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SOCKET_NAME="original-core-runner.sock"
_MIN_BINARY_SIZE=1024
_MAX_BINARY_SIZE=256*1024*1024
_MAX_TEST_CONNECTIONS=16


class OriginalV10RunnerProcessDenied(RuntimeError):
    """Fixed refusal: never leak executable path, environment or IPC data."""


def _deny()->None:
    raise OriginalV10RunnerProcessDenied(
        "original Core-owned signed Rust Runner process admission denied"
    )


def _hash_binary(path:Path)->str:
    fd=None
    try:
        if path.is_symlink() or not os.access(path,os.X_OK):
            _deny()
        # The file descriptor, not a separately followed pathname, is the
        # source of truth. O_NOFOLLOW+fstat prevents swapping the reviewed
        # executable for a symlink during SHA256 verification.
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        meta=os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid!=os.geteuid()
            or stat.S_IMODE(meta.st_mode)!=0o500
            or not _MIN_BINARY_SIZE<=meta.st_size<=_MAX_BINARY_SIZE
        ):
            _deny()
        digest=hashlib.sha256()
        with os.fdopen(fd,"rb") as source:
            fd=None
            while chunk:=source.read(1024*1024):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def _private_directory(path:Path)->None:
    if (
        not isinstance(path,Path)
        or not path.is_absolute()
        or path.parent!=Path("/tmp")
        or path.is_symlink()
    ):
        _deny()
    try:
        meta=path.stat()
    except OSError:
        _deny()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid!=os.geteuid()
        or stat.S_IMODE(meta.st_mode)!=0o700
    ):
        _deny()


def _kernel_status(pid:int)->tuple[int,int,int]:
    values={}
    for line in Path("/proc",str(pid),"status").read_text(encoding="ascii").splitlines():
        field,_,value=line.partition(":")
        if field in ("NoNewPrivs","Seccomp","Seccomp_filters"):
            if field in values or not value.strip().isascii() or not value.strip().isdigit():
                _deny()
            values[field]=int(value.strip())
    if set(values)!={"NoNewPrivs","Seccomp","Seccomp_filters"}:
        _deny()
    return values["NoNewPrivs"],values["Seccomp"],values["Seccomp_filters"]


class OriginalV10CoreRunnerProcessHost:
    """One exact original Core parent → compiled Rust Runner child lifecycle.

    This is real process/socket plumbing reusable by the future Core
    supervisor. It accepts a SHA from an independently trusted host image
    manifest, not from an untrusted plugin or caller request.
    """

    def __init__(
        self, *,
        binary:Path,expected_original_binary_sha256:str,
        private_ipc_directory:Path, max_connections:int,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(binary,Path)
            or not binary.is_absolute()
            or type(expected_original_binary_sha256) is not str
            or _SHA.fullmatch(expected_original_binary_sha256) is None
            or type(max_connections) is not int
            or not 1<=max_connections<=_MAX_TEST_CONNECTIONS
        ):
            _deny()
        self._binary=binary
        self._expected_sha=expected_original_binary_sha256
        self._dir=private_ipc_directory
        self._socket=self._dir/_SOCKET_NAME
        self._connections=max_connections
        self._child:subprocess.Popen|None=None
        self._pid:int|None=None
        self._pidfd:int|None=None
        self._kernel_filter_floor:int|None=None

    def _preflight(self)->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or not hasattr(socket,"SO_PEERCRED")
            or not hasattr(os,"pidfd_open")
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or {name for _,name in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists()
            or Path("/var/run/docker.sock").exists()
            or any(os.getenv(v) for v in (
                "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
        ):
            _deny()
        _private_directory(self._dir)
        if self._socket.exists() or self._socket.is_symlink():
            _deny()
        if _hash_binary(self._binary)!=self._expected_sha:
            _deny()

    async def start(self)->dict[str,Any]:
        if self._child is not None or self._pid is not None:
            _deny()
        self._preflight()
        child=None
        try:
            # The child's new seccomp filter must be in ADDITION to the
            # actual inherited container/Core filter, not merely mode 2.
            self._kernel_filter_floor=_kernel_status(os.getpid())[2]+1
            child=subprocess.Popen(
                [
                    str(self._binary),"--ipc-parent-fenced-smoke",str(self._socket),
                    str(os.geteuid()),str(self._connections),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={
                    "POSTMASTER_V10_DEV_ONLY":"1",
                    "POSTMASTER_V10_CORE_PARENT_PID":str(os.getpid()),
                    "POSTMASTER_V10_REQUIRE_LANDLOCK":"1",
                    "HOME":"/tmp","PATH":"/usr/bin:/bin",
                },
                close_fds=True,restore_signals=True,
            )
            self._child=child
            self._pid=child.pid
            # A Linux pidfd retains the exact child process incarnation,
            # preventing numerical PID reuse from silently authenticating
            # a different Rust process after a crash.
            self._pidfd=os.pidfd_open(child.pid,0)
            deadline=time.monotonic()+15
            while not self._socket.exists() and child.poll() is None:
                if time.monotonic()>=deadline:
                    _deny()
                await asyncio.sleep(.035)
            if child.poll() is not None or not self._socket.exists():
                _deny()
            st=self._socket.lstat()
            if (
                not stat.S_ISSOCK(st.st_mode)
                or st.st_uid!=os.geteuid()
                or stat.S_IMODE(st.st_mode)!=0o600
                or not self._kernel_fenced_by_host()
                or _hash_binary(self._binary)!=self._expected_sha
            ):
                _deny()
        except BaseException:
            await self.stop()
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-parent-pinned-runner.v1",
            "actual_rust_runner_process_spawned":True,
            "exact_original_rust_sha256_verified":True,
            "private_owned_mode_0600_uds_socket":True,
            "core_parent_kernel_uid_and_pid_required":True,
            "runner_pid_pinned_for_python_core_peer":True,
            "actual_runner_additional_kernel_seccomp_filter_verified":True,
            "mandatory_runner_landlock_and_negative_checks_before_Wasmtime":True,
            "runner_no_new_privileges_and_clean_null_stdio":True,
            "actual_original_rust_pid":self._pid,
            "bounded_connection_limit":self._connections,
            "external_network_enabled":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }

    def _kernel_fenced_by_host(self)->bool:
        if self._pid is None or self._kernel_filter_floor is None:
            return False
        try:
            nnp,mode,filters=_kernel_status(self._pid)
            return nnp==1 and mode==2 and filters>=self._kernel_filter_floor
        except (OSError,ValueError,OriginalV10RunnerProcessDenied):
            return False

    def healthy_by_host(self)->bool:
        """Host-only kernel process/socket liveness; NO guest or MCP input.

        The live pidfd is readable when the exact Linux child incarnation
        exits; inspecting only a numeric pid would allow PID recycling.
        Callers must also require separate original Core readiness and
        independently authorize each signed WIT invocation.
        """
        child=self._child
        if (
            child is None or child.poll() is not None
            or self._pid is None or child.pid!=self._pid
            or self._pidfd is None
        ):
            return False
        try:
            readable,_,_=select.select([self._pidfd],[],[],0)
            if readable:
                return False
            meta=self._socket.lstat()
            return bool(
                stat.S_ISSOCK(meta.st_mode)
                and meta.st_uid==os.geteuid()
                and stat.S_IMODE(meta.st_mode)==0o600
                and self._socket.parent==self._dir
                and self._kernel_fenced_by_host()
            )
        except (OSError,ValueError):
            return False

    def probe(self,artifact:VerifiedArtifact,*,generation:int=1)->int:
        child=self._child
        if (
            child is None or child.poll() is not None
            or self._pid is None or self._pid!=child.pid
            or self._pidfd is None
            or not self._kernel_fenced_by_host()
            or not isinstance(artifact,VerifiedArtifact)
        ):
            _deny()
        # The original typed client checks actual Runner SO_PEERCRED
        # uid+pid *before* transmitting the reviewed signed WIT request.
        client=RunnerProbeClient(
            self._socket,
            expected_runner_uid=os.geteuid(),
            expected_runner_pid=self._pid,
        )
        return client.probe(artifact,runner_generation=generation)

    async def stop(self)->None:
        child=self._child
        self._child=None
        self._pid=None
        self._kernel_filter_floor=None
        pidfd=self._pidfd
        self._pidfd=None
        if child is None:
            if pidfd is not None:
                os.close(pidfd)
            return
        if child.poll() is None:
            child.terminate()
            try:
                await asyncio.wait_for(asyncio.to_thread(child.wait),timeout=7)
            except asyncio.TimeoutError:
                child.kill()
                await asyncio.to_thread(child.wait)
        # A SIGKILL cannot run the Rust Unix socket RAII destructor; do not
        # remove unknown/stale socket paths. The old private directory stays
        # unusable for a new Runner until separately reviewed.
        if pidfd is not None:
            os.close(pidfd)
        if child.returncode is None:
            _deny()

    @property
    def pinned_child_pid(self)->int|None:
        return self._pid

"""Actual bound loopback TLS for the ONE original source-migrated writable Core.

Only nonroot, network-disabled, staged v9 DATA+CODE signed CI. This reuses the
actual unified signed JWT/ASGI/FastMCP application, not an unrelated fake
Core. Never starts SMTP/IMAP, schedulers, third-party plugins or a production
controller. Its OS socket is pre-bound to 127.0.0.1 with an ephemeral port;
public ports, hostname headers and WebUI cannot select network egress.
"""
from __future__ import annotations

import asyncio
from contextlib import nullcontext
import os
from pathlib import Path
import socket
import time
from typing import Any,Callable

from postmaster.core_v10_supervised_https_host import _private_tls_file
from postmaster.core_v10_asgi_assembly import _reject
from v10_original_core_no_live_fork_gate import OriginalV10CoreNoLiveForkGuard
from v10_original_mutable_generation_recovery import (
    seal_original_clean_mutable_generation_by_host,
)
from v10_original_host_generation_head_witness import (
    append_original_v10_host_generation_head_by_host,
)
from v10_original_external_head_anchor import OriginalOutsideHostHead
from v10_original_three_domain_signed_core_runtime import (
    OriginalV10ThreeDomainCore,
)


class OriginalV10MutableCoreTLSDenied(RuntimeError):
    """Fixed diagnostic without original files or host certificate material."""


def _deny()->None:
    raise OriginalV10MutableCoreTLSDenied(
        "source-migrated v10 writable Core TLS service refused"
    )


class _HostRevocableASGI:
    """Preserve original signed ingress; add a host-only revocation check."""

    def __init__(self,owner:"OriginalV10MutableCoreLoopbackTLS")->None:
        self.owner=owner

    async def __call__(self,scope,receive,send)->None:
        if scope.get("type")=="lifespan":
            await self.owner.core.app(scope,receive,send)
            return
        try:
            if self.owner._revoked or self.owner._owner_pid!=os.getpid():
                _deny()
            # Original source SQLite audit occurs on the CORE event thread.
            # The original private three-domain app separately rechecks
            # immutable SHA and owner permissions before JWT/MCP parsing.
            self.owner.core.recheck_by_host()
            self.owner._assert_outside_head_predecessor_by_host()
            if (
                self.owner._additional_admission is not None
                and self.owner._additional_admission() is not True
            ):
                _deny()
            # Only a trusted recovered Core whose signed HEAD binds a
            # native extension WAL can enter this temporary state.
            # Return a bounded 503 WITHOUT revoking the listener: the
            # host must still attach and audit the original private WAL.
            # Exceptions (e.g. HMAC/source tamper) still revoke below.
            extension_pending=(
                self.owner._recovery_extension_request_admission is not None
                and self.owner._recovery_extension_request_admission() is not True
            )
        except BaseException:
            self.owner._revoked=True
            # A request can detect source tamper BEFORE the periodic source
            # watchdog ticks. Shut down the real listener immediately as
            # well: a revoked request must not leave the TLS port alive if
            # the watchdog loop exits on the shared revoked flag.
            if self.owner._server is not None:
                self.owner._server.should_exit=True
            if scope.get("type")=="http":
                await _reject(send,503)
            elif scope.get("type")=="websocket":
                await send({"type":"websocket.close","code":1013})
            return
        if extension_pending:
            if scope.get("type")=="http":
                await _reject(send,503)
            elif scope.get("type")=="websocket":
                await send({"type":"websocket.close","code":1013})
            return
        await self.owner.core.app(scope,receive,send)


class OriginalV10MutableCoreLoopbackTLS:
    """One real TLS listener over exact original first-party migrated Core."""

    def __init__(
        self, *,
        core:OriginalV10ThreeDomainCore,
        tls_cert_file:Path,
        tls_key_file:Path,
        generation_seal_host_parameters:dict[str,Any]|None=None,
        host_head_witness_parameters:dict[str,Any]|None=None,
        outside_original_head_anchor_by_host:OriginalOutsideHostHead|None=None,
        additional_host_only_admission:Callable[[],bool]|None=None,
        recovery_extension_request_admission:Callable[[],bool]|None=None,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(core,OriginalV10ThreeDomainCore)
            or not isinstance(tls_cert_file,Path)
            or not isinstance(tls_key_file,Path)
            or tls_cert_file==tls_key_file
            or (
                generation_seal_host_parameters is not None
                and (
                    type(generation_seal_host_parameters) is not dict
                    or set(generation_seal_host_parameters)!={
                        "root_db","root_blobs","journal","candidate","host_key"
                    }
                )
            )
            or (
                additional_host_only_admission is not None
                and not callable(additional_host_only_admission)
            )
            or (
                outside_original_head_anchor_by_host is not None and (
                    not isinstance(outside_original_head_anchor_by_host,
                                   OriginalOutsideHostHead)
                    or host_head_witness_parameters is None
                    or generation_seal_host_parameters is None
                    or outside_original_head_anchor_by_host._key in (
                        host_head_witness_parameters.get("witness_host_key"),
                        generation_seal_host_parameters.get("host_key"),
                    )
                    or outside_original_head_anchor_by_host.private_root
                        !=generation_seal_host_parameters["root_db"].parent
                )
            )
            or (
                recovery_extension_request_admission is not None
                and not callable(recovery_extension_request_admission)
            )
            or (
                host_head_witness_parameters is not None and (
                    type(host_head_witness_parameters) is not dict
                    or set(host_head_witness_parameters)!={
                        "root","witness_host_key","previous_witness_sha256"
                    }
                    or generation_seal_host_parameters is None
                    or host_head_witness_parameters["witness_host_key"]==
                       generation_seal_host_parameters["host_key"]
                )
            )
            or (
                getattr(
                    getattr(
                        core.files.recovered_clean_generation,
                        "host_head_guard",None,
                    ),"expected_native_extension_snapshot_sha256",None,
                ) is not None
                and recovery_extension_request_admission is None
            )
        ):
            _deny()
        self.core=core
        self._generation_seal=(
            dict(generation_seal_host_parameters)
            if generation_seal_host_parameters is not None else None
        )
        self._host_head_witness=(
            dict(host_head_witness_parameters)
            if host_head_witness_parameters is not None else None
        )
        self._outside_head=outside_original_head_anchor_by_host
        self.clean_outside_head_receipt:dict[str,Any]|None=None
        self._additional_admission=additional_host_only_admission
        # The recovery-only HTTP/WS gate is deliberately NOT a startup,
        # watchdog or clean-seal gate. Those must still run while the old
        # extension WAL is awaiting its authenticated host-only reattach.
        self._recovery_extension_request_admission=(
            recovery_extension_request_admission
        )
        self.clean_generation_receipt:dict[str,Any]|None=None
        self.clean_host_witness_receipt:dict[str,Any]|None=None
        # The original Core+kernel Runner supervisor may attach ONE reviewed
        # private native event WAL witness callback BEFORE clean shutdown.
        # It is invoked ONLY after real TLS/SDK requests completely drain,
        # while the original immutable source and DB/blob flocks remain held.
        self._native_event_snapshot_by_host:Callable[[],str]|None=None
        self._started=False
        self._cert=tls_cert_file
        self._key=tls_key_file
        self._owner_pid=os.getpid()
        self._guard=OriginalV10CoreNoLiveForkGuard(
            explicit_development_opt_in=True
        )
        self._revoked=False
        self._server=None
        self._external_process_signal_owner=False
        self._task:asyncio.Task|None=None
        self._watch:asyncio.Task|None=None
        self._sock:socket.socket|None=None
        self._port:int|None=None

    def _sealed_extension_snapshot_by_host(self)->str|None:
        """Never seal a new Core generation before bound native WAL recovery.

        For a predecessor HEAD with a signed extension snapshot, a trusted
        host shutdown without a successful native WAL reattach must NOT
        write a new SQL/blob generation seal and then fail to append the
        independent host HEAD. Leave the old signed HEAD authoritative
        and quarantine the incomplete recovery instead.
        """
        recovered=self.core.files.recovered_clean_generation
        guard=getattr(recovered,"host_head_guard",None)
        required=getattr(
            guard,"expected_native_extension_snapshot_sha256",None,
        )
        callback=self._native_event_snapshot_by_host
        if required is not None and callback is None:
            _deny()
        if callback is None:
            return None
        if self._host_head_witness is None:
            _deny()
        snapshot=callback()
        if (
            type(snapshot) is not str or len(snapshot)!=64
            or any(c not in "0123456789abcdef" for c in snapshot)
        ):
            _deny()
        return snapshot

    def _assert_outside_head_predecessor_by_host(self)->None:
        """Fail closed on a replaced/revoked outside HEAD during live MCP.

        This runs not only at startup but for every authenticated request,
        periodic watchdog audit, and before the original clean seal.
        No guest may replace the trusted predecessor by a local "latest".
        """
        anchor=self._outside_head
        if anchor is None:
            return
        anchor._active()
        prior=anchor.prior()
        expected_previous=self._host_head_witness[
            "previous_witness_sha256"
        ]
        if (
            (prior is None and expected_previous is not None)
            or (prior is not None and prior[1]!=expected_previous)
        ):
            _deny()

    def _preflight(self)->None:
        self._assert_outside_head_predecessor_by_host()
        if (
            self._revoked or self._owner_pid!=os.getpid()
            or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists() or Path("/var/run/docker.sock").exists()
            or any(os.environ.get(key) for key in (
                "MAIL_EMAIL","MAIL_PASSWORD","IMAP_HOST","SMTP_HOST",
                "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
            ))
            or os.environ.get("POSTMASTER_V10_TLS_BIND") not in
                (None,"127.0.0.1")
            or os.environ.get("POSTMASTER_V10_TLS_PORT") not in (None,"0")
            or self.core.owner_pid!=os.getpid()
            or self.core.app is None
            or self.core.app._owner is not self.core
        ):
            _deny()
        _private_tls_file(self._cert)
        _private_tls_file(self._key)
        receipt=self.core.recheck_by_host()
        if (
            self._additional_admission is not None
            and self._additional_admission() is not True
        ):
            _deny()
        if (
            receipt.get("actual_first_party_writable_core_domains")!=(4 if self.core.source._native_ninth_by_host else 3)
            or receipt.get("source_original_sqlite_stores_unchanged")!=(9 if self.core.source._native_ninth_by_host else 8)
            or receipt.get("legacy_smtp_and_automatic_worker_allowed") is not False
            or receipt.get("signed_rust_runner_supervision_enabled") is not False
            or receipt.get("production_ready") is not False
            or receipt.get("live_cutover_authorized") is not False
        ):
            _deny()

    async def _watch_source(self)->None:
        """Terminate TLS after any source/lease drift; never auto-restart."""
        try:
            while not self._revoked:
                await asyncio.sleep(.2)
                if self._revoked:
                    return
                try:
                    self.core.recheck_by_host()
                    self._assert_outside_head_predecessor_by_host()
                    if (
                        self._additional_admission is not None
                        and self._additional_admission() is not True
                    ):
                        _deny()
                except BaseException:
                    self._revoked=True
                    if self._server is not None:
                        self._server.should_exit=True
                    # Keep BOTH private directory flock leases until
                    # Uvicorn has fully drained all in-flight SDK workers.
                    # Revocation must precede TLS shutdown; releasing an
                    # OS lease while a SQL writer is still running is unsafe.
                    return
        except asyncio.CancelledError:
            return

    async def start(self)->dict[str,Any]:
        if self._server is not None or self._task is not None:
            _deny()
        self._preflight()
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self._sock=sock
        try:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,0)
            sock.bind(("127.0.0.1",0))
            sock.listen(16)
            sock.setblocking(False)
            addr=sock.getsockname()
            if (
                len(addr)!=2 or addr[0]!="127.0.0.1"
                or type(addr[1]) is not int or not 1<=addr[1]<=65535
            ):
                _deny()
            # Every network path now goes through a real nonroot Uvicorn TLS
            # handshake and SAME signed first-party ASGI/FastMCP app.
            import uvicorn
            settings=uvicorn.Config(
                _HostRevocableASGI(self),
                host="127.0.0.1",port=addr[1],
                ssl_certfile=str(self._cert),ssl_keyfile=str(self._key),
                proxy_headers=False,forwarded_allow_ips="",
                log_level="error",access_log=False,server_header=False,
                date_header=False,lifespan="on",workers=1,reload=False,
                timeout_keep_alive=2,timeout_graceful_shutdown=5,
            )
            server=uvicorn.Server(settings)
            # In explicit outer process supervision mode, only the
            # original Core owner coordinates signals and generation seals.
            if self._external_process_signal_owner is True:
                if not callable(getattr(server,"capture_signals",None)):
                    _deny()
                server.capture_signals=nullcontext
            self._server=server
            # Audit-hook fork fence is armed only during actual live TLS
            # and is removed after terminating all app and SQLite owners.
            self._guard.arm_by_host()
            self._task=asyncio.create_task(server.serve(sockets=[sock]))
            deadline=time.monotonic()+30
            while not server.started and not self._task.done():
                if time.monotonic()>deadline:
                    _deny()
                await asyncio.sleep(.035)
            if not server.started or self._task.done():
                _deny()
            servers=server.servers
            if len(servers)!=1 or len(servers[0].sockets)!=1:
                _deny()
            listener=servers[0].sockets[0]
            if listener.family!=socket.AF_INET or listener.getsockname()!=addr:
                _deny()
            self.core.recheck_by_host()
            if (
                self._additional_admission is not None
                and self._additional_admission() is not True
            ):
                _deny()
            self._port=addr[1]
            self._started=True
            self._watch=asyncio.create_task(self._watch_source())
            return {
                "kind":"postmaster.v10.preproduction.original-migrated-three-domain-real-https.v1",
                "tls_host":"127.0.0.1",
                "ephemeral_tls_port":self._port,
                "three_original_writable_domains_on_one_signed_https_core":not self.core.source._native_ninth_by_host,
                "original_sqlite_source_physical_sha256_fenced":9 if self.core.source._native_ninth_by_host else 8,
                **({"four_original_writable_domains_on_one_signed_https_core":True}
                   if self.core.source._native_ninth_by_host else {}),
                "all_original_file_blobs_source_immutable":True,
                "original_sdk_jwt_session_and_browser_lifespan":True,
                "host_source_watch_and_python_fork_fence_active":True,
                "smtp_imap_scheduler_workers_or_plugins_enabled":False,
                "real_rust_runner_supervision_enabled":False,
                "production_ready":False,
                "live_cutover_authorized":False,
            }
        except BaseException:
            await self.stop()
            _deny()

    async def stop(self,*,allow_clean_seal:bool=True)->None:
        if type(allow_clean_seal) is not bool:
            _deny()
        # A previous Core/Runner watchdog revocation, source drift or
        # unexpected TLS exit is NOT an authorized clean shutdown. Do not
        # HMAC-seal an uncertain generation after a child SIGKILL.
        clean_requested=(
            allow_clean_seal and not self._revoked and self._started
            and self._task is not None and not self._task.done()
        )
        self._revoked=True
        server,task,sock,watch=self._server,self._task,self._sock,self._watch
        self._server=None
        self._task=None
        self._sock=None
        self._watch=None
        self._port=None
        if server is not None:
            server.should_exit=True
        fully_drained=False
        signed_generation_failed=False
        was_started=self._started
        self._started=False
        try:
            if watch is not None:
                watch.cancel()
                await asyncio.gather(watch,return_exceptions=True)
            if task is not None:
                await asyncio.wait_for(task,timeout=12)
            fully_drained=True
        except (asyncio.TimeoutError,asyncio.CancelledError):
            if server is not None:
                server.force_exit=True
            if task is not None:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
            # If in-flight native SQL writers cannot be proven drained,
            # RETAIN the kernel locks until process exit. Never sign an
            # uncertain write-generation or unlock it for another process.
            _deny()
        finally:
            if sock is not None:
                sock.close()
            if fully_drained:
                try:
                    if (
                        was_started and clean_requested
                        and self._generation_seal is not None
                        and (
                            self._additional_admission is None
                            or self._additional_admission() is True
                        )
                    ):
                        # Uvicorn has fully drained all SDK workers. The
                        # original private Linux flocks remain held here.
                        # Outside host custody must still contain the exact
                        # predecessor at seal time, not merely at boot.
                        self._assert_outside_head_predecessor_by_host()
                        # First freeze the FOUR signed extension WAL ledgers
                        # and bind their logical tail/counts to the SAME
                        # independently HMAC-signed original generation HEAD.
                        # No callback is allowed during a failed/revoked
                        # stop; no event may be rearmed or replayed here.
                        native_snapshot=(
                            self._sealed_extension_snapshot_by_host()
                        )
                        # Atomic one-use HMAC seals EXACTLY the clean DB/blob
                        # generation before releasing either OS lock.
                        self.clean_generation_receipt=(
                            seal_original_clean_mutable_generation_by_host(
                                core=self.core,
                                explicit_development_opt_in=True,
                                **self._generation_seal,
                            )
                        )
                        if self._host_head_witness is not None:
                            # Actual original private SQL/blob generation
                            # was durably sealed with both Linux locks held.
                            # Only NOW append the separately keyed host HEAD.
                            # A crash BETWEEN seals is a quarantine, not
                            # permission to silently resume/sent/replay.
                            params=self._generation_seal
                            self.clean_host_witness_receipt=(
                                append_original_v10_host_generation_head_by_host(
                                    source=self.core.source,
                                    generation_root_db=params["root_db"],
                                    generation_root_blobs=params["root_blobs"],
                                    generation_journal=params["journal"],
                                    candidate=params["candidate"],
                                    generation_host_key=params["host_key"],
                                    generation=self.clean_generation_receipt["generation"],
                                    generation_sha256=self.clean_generation_receipt["sha256"],
                                    native_extension_snapshot_sha256=native_snapshot,
                                    explicit_development_opt_in=True,
                                    **self._host_head_witness,
                                )
                            )
                            if self._outside_head is not None:
                                # Publish OUTSIDE source, cloned SQL/blob
                                # workspace and original signed HEAD while
                                # all Core kernel leases remain held. If
                                # this second acknowledgement is torn, do
                                # not report clean stop or auto recover.
                                self.clean_outside_head_receipt=(
                                    self._outside_head.publish(
                                        generation=self.clean_host_witness_receipt[
                                            "generation"
                                        ],
                                        head_sha256=self.clean_host_witness_receipt[
                                            "host_witness_sha256"
                                        ],
                                        expected_previous_head_sha256=(
                                            self._host_head_witness[
                                                "previous_witness_sha256"
                                            ]
                                        ),
                                    )
                                )
                except BaseException:
                    signed_generation_failed=True
                finally:
                    self.core.close()
                    self._guard.disarm_by_host()
        if signed_generation_failed:
            _deny()

    @property
    def bound_port(self)->int|None:
        return self._port

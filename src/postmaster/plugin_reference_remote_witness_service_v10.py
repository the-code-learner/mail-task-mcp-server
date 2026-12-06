"""Reference remote *service* for the v10 Core Permission Broker witness.

Host on an independently operated machine/security domain, with protected
anti-rollback storage. This reference SQLite backend demonstrates durable
transaction/CAS, NOT hardware-protected monotonicity of the witness store:
root compromise, remote whole-file restore or coordinated host rollback can
still rewind it. Never call a same-host loopback fixture production-grade.
No public CLI auto-start, no anonymous registration or recovery endpoint.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import stat
from typing import Mapping
from urllib.parse import urlsplit

from .plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, BrokerWitnessDenied,
)
from .plugin_core_remote_tls_witness_v10 import _decode_json, _state

_LEDGER = re.compile(r"[a-z][a-z0-9._-]{2,63}\Z")
_ROUTE = re.compile(r"/v1/ledgers/([a-z][a-z0-9._-]{2,63})/(state|cas)\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_INITIAL = BrokerSnapshotState(0, "0" * 64)
_MAX_BODY = 1024


class ReferenceWitnessStore:
    """SQLite linearizable CAS per ledger, with explicit only-once init.

    Deploying this SQLite file *on its own*, without antirollback hardware/
    independently protected remote storage, is NEVER production assurance.
    """

    def __init__(self, path: Path, *, initialize_empty: bool = False):
        if not isinstance(path, Path):
            raise TypeError("independent witness host path required")
        self._path = path
        parent = path.parent
        if not parent.is_dir() or parent.is_symlink():
            raise BrokerWitnessDenied("witness directory must exist and be trusted")
        mode = parent.stat()
        if (
            mode.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
            or (hasattr(os, "getuid") and mode.st_uid != os.getuid())
        ):
            raise BrokerWitnessDenied("witness directory must be owner-only")
        exists = path.exists() or path.is_symlink()
        if initialize_empty:
            if exists:
                raise BrokerWitnessDenied("witness storage cannot be reinitialized")
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(path, flags, 0o600)
            os.close(fd)
        elif not exists:
            raise BrokerWitnessDenied("missing witness storage cannot auto-recover")
        if path.is_symlink() or not path.is_file():
            raise BrokerWitnessDenied("untrusted witness SQLite storage")
        data = path.stat()
        if (
            data.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
            or (hasattr(os, "getuid") and data.st_uid != os.getuid())
        ):
            raise BrokerWitnessDenied("witness DB must be owner-only")
        self._path = path.resolve(strict=True)
        with closing(self._connect()) as db:
            if initialize_empty:
                db.execute(
                    "CREATE TABLE witness_ledger ("
                    " ledger_id TEXT PRIMARY KEY NOT NULL,"
                    " sequence INTEGER NOT NULL CHECK(sequence>0),"
                    " digest TEXT NOT NULL)"
                )
                db.commit()
            elif db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name='witness_ledger'"
            ).fetchone() is None:
                raise BrokerWitnessDenied("witness store schema absent")
            # Refuse WAL and any SQLite durability setting below FULL.
            if db.execute("PRAGMA journal_mode").fetchone()[0].lower() not in (
                "delete", "truncate", "persist",
            ):
                raise BrokerWitnessDenied("unsafe remote witness journal")
            if db.execute("PRAGMA synchronous").fetchone()[0] < 2:
                raise BrokerWitnessDenied("unsafe remote witness sync")

    def _connect(self):
        db = sqlite3.connect(str(self._path), timeout=5.0)
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _check_ledger(ledger_id: str) -> None:
        if type(ledger_id) is not str or _LEDGER.fullmatch(ledger_id) is None:
            raise BrokerWitnessDenied("invalid independent witness ledger")

    @staticmethod
    def _current(db, ledger_id: str) -> BrokerSnapshotState:
        row = db.execute(
            "SELECT sequence,digest FROM witness_ledger WHERE ledger_id=?",
            (ledger_id,),
        ).fetchone()
        return _INITIAL if row is None else BrokerSnapshotState(row[0], row[1])

    def read(self, ledger_id: str) -> BrokerSnapshotState:
        self._check_ledger(ledger_id)
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN")
                value = self._current(db, ledger_id)
                db.rollback()
                return value
        except sqlite3.Error as exc:
            raise BrokerWitnessDenied("independent witness store read unavailable") from exc

    def compare_and_set(
        self, ledger_id: str, *, expected: BrokerSnapshotState,
        next_state: BrokerSnapshotState,
    ) -> bool:
        self._check_ledger(ledger_id)
        if (
            not isinstance(expected, BrokerSnapshotState)
            or not isinstance(next_state, BrokerSnapshotState)
            or next_state.sequence != expected.sequence + 1
        ):
            raise BrokerWitnessDenied("invalid independent witness transition")
        try:
            with closing(self._connect()) as db:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    if self._current(db, ledger_id) != expected:
                        return False
                    if expected.sequence == 0:
                        db.execute(
                            "INSERT INTO witness_ledger(ledger_id,sequence,digest)"
                            " VALUES(?,?,?)",
                            (ledger_id, next_state.sequence, next_state.digest),
                        )
                    else:
                        updated = db.execute(
                            "UPDATE witness_ledger SET sequence=?,digest=? "
                            "WHERE ledger_id=? AND sequence=? AND digest=?",
                            (next_state.sequence, next_state.digest, ledger_id,
                             expected.sequence, expected.digest),
                        )
                        if updated.rowcount != 1:
                            return False
                # Context committed before the caller can receive success.
                return True
        except sqlite3.Error as exc:
            raise BrokerWitnessDenied("independent witness store CAS unavailable") from exc


class _WitnessHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CoreWitness"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Do not log serialized state, IDs or certificate material; operator
        # integration should record bounded status-only security telemetry.
        return

    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def _reply(self, status: int, obj: dict) -> None:
        body = json.dumps(
            obj, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _handle(self, verb: str) -> None:
        if self.headers.get("Host") != self.server.expected_host:
            self._reply(400, {"error": "invalid-host"})
            return
        if (
            self.headers.get("Transfer-Encoding") is not None
            or self.headers.get("Expect") is not None
        ):
            self._reply(400, {"error": "invalid-framing"})
            return
        match = _ROUTE.fullmatch(self.path)
        if match is None:
            self._reply(404, {"error": "no-route"})
            return
        ledger_id, operation = match.groups()
        peer = self.connection.getpeercert(binary_form=True)
        if not peer:
            self._reply(403, {"error": "client-certificate-required"})
            return
        fingerprint = hashlib.sha256(peer).hexdigest()
        allowed = self.server.authorized_clients.get(ledger_id, ())
        if not any(hmac.compare_digest(fingerprint, item) for item in allowed):
            self._reply(403, {"error": "ledger-client-not-authorized"})
            return
        if (verb, operation) not in {("GET", "state"), ("POST", "cas")}:
            self._reply(405, {"error": "method-not-allowed"})
            return
        if verb == "GET":
            if self.headers.get("Content-Length") not in (None, "0"):
                self._reply(400, {"error": "invalid-get-body"})
                return
            try:
                current = self.server.store.read(ledger_id)
            except Exception:
                self._reply(503, {"error": "witness-store-unavailable"})
                return
            self._reply(200, {
                "sequence": current.sequence, "digest": current.digest,
            })
            return
        count = self.headers.get("Content-Length")
        if (
            count is None or not count.isascii() or not count.isdecimal()
            or int(count) < 2 or int(count) > _MAX_BODY
            or self.headers.get("Content-Type") != "application/json"
        ):
            self._reply(413, {"error": "invalid-bounded-request"})
            return
        try:
            raw = self.rfile.read(int(count))
            if len(raw) != int(count):
                raise ValueError("truncated request")
            doc = _decode_json(raw)
            if set(doc) != {"expected", "next_state"}:
                raise ValueError("unexpected CAS fields")
            expected = _state(doc["expected"])
            next_state = _state(doc["next_state"])
            if next_state.sequence != expected.sequence + 1:
                raise ValueError("nonmonotonic sequence")
        except (ValueError, BrokerWitnessDenied):
            self._reply(400, {"error": "malformed-cas"})
            return
        try:
            applied = self.server.store.compare_and_set(
                ledger_id, expected=expected, next_state=next_state,
            )
        except Exception:
            self._reply(503, {"error": "witness-store-unavailable"})
            return
        self._reply(
            200 if applied else 409, {"applied": bool(applied)},
        )

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_HEAD(self):
        self._reply(405, {"error": "method-not-allowed"})

    def do_OPTIONS(self):
        self._reply(405, {"error": "method-not-allowed"})


class ReferenceMutualTLSWitnessServer:
    """Explicitly provisioned mTLS listener; no implicit public startup.

    authorized_clients maps ledger_id to exact SHA256 DER *leaf client cert*
    fingerprints. Even clients signed by the trusted CA cannot access an
    unassigned ledger. No wildcard, self-registration or mutation of ACLs.
    """

    def __init__(
        self, *, store: ReferenceWitnessStore, bind_host: str, bind_port: int,
        server_cert_file: Path, server_key_file: Path,
        client_ca_file: Path,
        authorized_clients: Mapping[str, frozenset[str]],
        expected_host_header: str | None = None,
    ) -> None:
        if not isinstance(store, ReferenceWitnessStore):
            raise TypeError("trusted remote witness store required")
        if (
            type(bind_host) is not str or not bind_host
            or type(bind_port) is not int or not 0 <= bind_port <= 65535
            or not isinstance(authorized_clients, Mapping)
            or not authorized_clients
        ):
            raise ValueError("explicit remote witness server configuration required")
        # The TCP bind address and authenticated public HTTPS authority are
        # independent. A real separate host often listens on 0.0.0.0 while
        # its CA-verified TLS DNS name is witness.example:8443. Never infer
        # public Host from 0.0.0.0 or a resolved interface IP.
        if expected_host_header is None:
            if bind_host not in {"127.0.0.1", "::1", "localhost"}:
                raise ValueError(
                    "non-loopback witness listener requires explicit public TLS authority"
                )
        else:
            if (
                type(expected_host_header) is not str
                or not expected_host_header.isascii()
                or len(expected_host_header) > 253
                or any(c.isspace() for c in expected_host_header)
            ):
                raise ValueError("invalid pinned HTTPS Host authority")
            try:
                parsed = urlsplit("https://" + expected_host_header)
                port = parsed.port
                if (
                    not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.query
                    or parsed.fragment or parsed.path
                    or parsed.netloc != expected_host_header
                    or (port is not None and port <= 0)
                ):
                    raise ValueError("untrusted HTTPS Host authority")
            except ValueError as exc:
                raise ValueError("invalid pinned HTTPS Host authority") from exc
        allowed = {}
        for ledger_id, fingerprints in authorized_clients.items():
            ReferenceWitnessStore._check_ledger(ledger_id)
            if (
                type(fingerprints) is not frozenset or not fingerprints
                or any(type(fp) is not str or _HEX.fullmatch(fp) is None
                       for fp in fingerprints)
            ):
                raise ValueError("explicit leaf cert pins required for every ledger")
            allowed[ledger_id] = fingerprints
        for path in (server_cert_file, server_key_file, client_ca_file):
            if not isinstance(path, Path) or not path.is_file():
                raise ValueError("trusted remote server TLS files required")
        if server_key_file.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ValueError("remote witness TLS private key must be owner-only")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(
            certfile=str(server_cert_file), keyfile=str(server_key_file),
        )
        tls.load_verify_locations(cafile=str(client_ca_file))
        tls.verify_mode = ssl.CERT_REQUIRED
        tls.check_hostname = False
        listener = ThreadingHTTPServer((bind_host, bind_port), _WitnessHandler)
        listener.daemon_threads = True
        listener.store = store
        listener.authorized_clients = allowed
        actual_host, actual_port = listener.server_address[:2]
        # Host is a fixed host-provisioned authority, never a request-supplied
        # tenant URL or proxy header. TLS itself separately authenticates the
        # true server certificate to every Core client.
        if expected_host_header is not None:
            listener.expected_host = expected_host_header
        else:
            literal = bind_host
            if ":" in literal:
                literal = "[" + literal + "]"
            listener.expected_host = (
                literal if actual_port == 443 else literal + ":" + str(actual_port)
            )
        listener.socket = tls.wrap_socket(listener.socket, server_side=True)
        self._server = listener

    @property
    def address(self):
        return self._server.server_address

    def serve_forever(self):
        self._server.serve_forever(poll_interval=0.05)

    def shutdown(self):
        self._server.shutdown()

    def close(self):
        self._server.server_close()


__all__ = [
    "ReferenceWitnessStore", "ReferenceMutualTLSWitnessServer",
]

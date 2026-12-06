"""Host-only mutually authenticated HTTPS adapter for the v10 broker witness.

Separate trust / failure domain REQUIRED. Credentials and endpoint are host
configuration, NEVER guest/WIT/MCP/HTTP user input. This client makes no
redirects, no plaintext fallback and never returns a cached authorization.
"""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import re
import ssl
import stat
from urllib.parse import urlsplit

from .plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, BrokerWitnessDenied, CoreExternalBrokerWitness,
)

_LEDGER = re.compile(r"[a-z][a-z0-9._-]{2,63}\Z")
_MAX_RESPONSE = 4096


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_json_constant(value: str):
    # Python json.loads accepts NaN/Infinity as a nonstandard extension.
    # A cross-language authenticated witness must require exact RFC JSON.
    raise ValueError("nonfinite JSON constant")


def _decode_json(raw: bytes) -> dict:
    try:
        obj = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
            parse_constant=_reject_json_constant,
        )
        if type(obj) is not dict:
            raise ValueError("expected object")
        return obj
    except (UnicodeError, ValueError, TypeError) as exc:
        raise BrokerWitnessDenied("invalid independent witness JSON") from exc


def _state(doc: object) -> BrokerSnapshotState:
    if type(doc) is not dict or set(doc) != {"sequence", "digest"}:
        raise BrokerWitnessDenied("unexpected witness state fields")
    return BrokerSnapshotState(doc["sequence"], doc["digest"])


def _encode_state(state: BrokerSnapshotState) -> dict:
    if not isinstance(state, BrokerSnapshotState):
        raise BrokerWitnessDenied("host witness state required")
    return {"sequence": state.sequence, "digest": state.digest}


class RemoteMutualTLSBrokerWitness(CoreExternalBrokerWitness):
    """Pinned-CA and hostname-verified TLS 1.3, client-certificate CAS.

    This is only transport; durability and non-rollback are properties of
    the independently operated remote *server* and protected storage.
    A loopback reference server is not production evidence of independence.
    """

    def __init__(
        self, *, endpoint: str, ledger_id: str,
        trust_ca_file: Path, client_cert_file: Path, client_key_file: Path,
        timeout_seconds: float = 3.0,
    ) -> None:
        if type(endpoint) is not str:
            raise ValueError("trusted HTTPS witness endpoint required")
        try:
            target = urlsplit(endpoint)
            host, port = target.hostname, target.port
        except ValueError as exc:
            raise ValueError("invalid trusted witness URL") from exc
        if (
            target.scheme != "https"
            or not host
            or target.path not in ("", "/")
            or target.query or target.fragment
            or target.username is not None or target.password is not None
            or type(ledger_id) is not str or _LEDGER.fullmatch(ledger_id) is None
            or type(timeout_seconds) not in (int, float)
            or not 0.1 <= timeout_seconds <= 30
            or not (1 <= len(host) <= 253)
        ):
            raise ValueError("host-pinned HTTPS witness configuration required")
        for path in (trust_ca_file, client_cert_file, client_key_file):
            if not isinstance(path, Path) or not path.is_file():
                raise ValueError("existing trusted TLS certificate files required")
        private = client_key_file.stat()
        if private.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ValueError("witness client private key must be owner-only")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_verify_locations(cafile=str(trust_ca_file))
        context.load_cert_chain(
            certfile=str(client_cert_file), keyfile=str(client_key_file),
        )
        self._ssl_context = context
        self._host = host
        self._port = port or 443
        self._timeout = float(timeout_seconds)
        self._path = "/v1/ledgers/" + ledger_id
        self._ledger_id = ledger_id

    def _request(self, method: str, suffix: str, body: dict | None = None):
        payload = None
        headers = {
            "Accept": "application/json",
            "Cache-Control": "no-store",
            "Connection": "close",
        }
        if body is not None:
            payload = json.dumps(
                body, sort_keys=True, separators=(",", ":"), allow_nan=False,
            ).encode("ascii")
            if len(payload) > 1024:
                raise BrokerWitnessDenied("witness CAS exceeds maximum request")
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=self._timeout,
            context=self._ssl_context,
        )
        try:
            # HTTPSConnection verifies the configured server DNS/IP hostname
            # and pinned CA. No redirects, cookies or untrusted target URLs.
            connection.request(
                method, self._path + suffix, body=payload, headers=headers,
            )
            response = connection.getresponse()
            if response.status not in (200, 409):
                raise BrokerWitnessDenied("remote witness refused request")
            if (
                response.getheader("Location") is not None
                or response.getheader("Transfer-Encoding") is not None
                or response.getheader("Content-Type") != "application/json"
            ):
                raise BrokerWitnessDenied("untrusted witness response headers")
            length = response.getheader("Content-Length")
            if (
                length is None or not length.isascii() or not length.isdecimal()
                or int(length) > _MAX_RESPONSE or int(length) < 2
            ):
                raise BrokerWitnessDenied("unbounded witness response")
            result = response.read(_MAX_RESPONSE + 1)
            if len(result) != int(length):
                raise BrokerWitnessDenied("truncated witness response")
            return response.status, _decode_json(result)
        except BrokerWitnessDenied:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException,
                TimeoutError, ValueError) as exc:
            raise BrokerWitnessDenied(
                "independent TLS witness unavailable or authentication failed"
            ) from exc
        finally:
            connection.close()

    def read_by_host(self) -> BrokerSnapshotState:
        status, response = self._request("GET", "/state")
        if status != 200:
            raise BrokerWitnessDenied("unexpected witness read status")
        return _state(response)

    def compare_and_set_by_host(
        self, *, expected: BrokerSnapshotState, next_state: BrokerSnapshotState,
    ) -> bool:
        if (
            not isinstance(expected, BrokerSnapshotState)
            or not isinstance(next_state, BrokerSnapshotState)
            or next_state.sequence != expected.sequence + 1
        ):
            raise BrokerWitnessDenied("nonmonotonic remote witness CAS")
        status, response = self._request(
            "POST", "/cas",
            {"expected": _encode_state(expected),
             "next_state": _encode_state(next_state)},
        )
        if status == 200 and response == {"applied": True}:
            return True
        if status == 409 and response == {"applied": False}:
            return False
        raise BrokerWitnessDenied("unexpected independent witness CAS result")


__all__ = ["RemoteMutualTLSBrokerWitness"]

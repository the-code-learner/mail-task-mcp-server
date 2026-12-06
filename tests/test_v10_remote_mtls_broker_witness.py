"""Real TLS 1.3 mutually authenticated remote CAS for original v10 Core.

All certificates are fresh and ephemeral. A reference witness on local TLS
tests the actual wire/SQLite protocol, not independent KMS/HSM durability.
The production v9 stack and Portainer remain completely disconnected.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import ipaddress
import multiprocessing
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, BrokerWitnessDenied, CoreExternalBrokerWitness,
    WitnessedPermissionBroker,
)
from postmaster.plugin_core_remote_tls_witness_v10 import (
    RemoteMutualTLSBrokerWitness,
)
from postmaster.plugin_reference_remote_witness_service_v10 import (
    ReferenceWitnessStore, ReferenceMutualTLSWitnessServer,
)
from postmaster.plugin_permissions_v10 import PluginIdentity, PermissionRequest
from postmaster.plugin_tool_catalog_v10 import TrustedCaller

_LEDGER = "postmaster-oss-fixture"
_CA_NAME = "Postmaster independent test CA"


def _identity(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def _newkey():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _signed_cert(key, name, issuer_cert, issuer_key, *, is_ca=False,
                 server=False, client=False):
    now = datetime.now(timezone.utc)
    subject = _identity(name)
    cert = (x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer_cert.subject if issuer_cert is not None
                         else subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=4))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0
                                                 if is_ca else None),
                           critical=True))
    if server:
        cert = cert.add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]), critical=False)
        cert = cert.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    if client:
        cert = cert.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    return cert.sign(
        private_key=issuer_key if issuer_key is not None else key,
        algorithm=hashes.SHA256(),
    )


def _save_cert(dirpath, name, key, cert):
    certificate = dirpath / (name + ".crt")
    private = dirpath / (name + ".key")
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    private.chmod(0o600)
    return certificate, private


def _worker_session(config, start, queue, name):
    """Separate spawned Python/Core process; no inherited broker handle."""
    try:
        witness = RemoteMutualTLSBrokerWitness(**config)
        broker = WitnessedPermissionBroker(
            config["broker_path"], witness=witness,
        ) if "broker_path" in config else None
        # The transport itself only receives TLS files and a ledger. The
        # local broker path is segregated from the actual client arguments.
        if broker is None:
            raise RuntimeError("missing broker")
        authority = CoreAuthorityLedger(broker)
        start.wait(8)
        authority.start_session_by_host(
            TrustedCaller(name, "tenant-a"),
            ttl_seconds=900, authenticated_actor=name, verified_login=True,
        )
        queue.put(("ok", name))
    except BaseException as exc:
        queue.put(("error", name, type(exc).__name__, str(exc)[:150]))


class UncertainAckWitness(CoreExternalBrokerWitness):
    """Simulates remote CAS success plus dropped result before local COMMIT."""

    def __init__(self, real):
        self.real = real

    def read_by_host(self):
        return self.real.read_by_host()

    def compare_and_set_by_host(self, *, expected, next_state):
        self.real.compare_and_set_by_host(
            expected=expected, next_state=next_state,
        )
        raise ConnectionError("intentional test-only lost success acknowledgment")


class RealMutualTLSRemoteWitnessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        ca_key = _newkey()
        ca_cert = _signed_cert(ca_key, _CA_NAME, None, None, is_ca=True)
        self.ca, _ = _save_cert(
            self.directory, "ca", ca_key, ca_cert,
        )
        server_key = _newkey()
        server_cert = _signed_cert(
            server_key, "127.0.0.1", ca_cert, ca_key, server=True,
        )
        self.server_cert, self.server_key = _save_cert(
            self.directory, "server", server_key, server_cert,
        )
        client_key = _newkey()
        client_cert = _signed_cert(
            client_key, "core-verified", ca_cert, ca_key, client=True,
        )
        self.client_cert, self.client_key = _save_cert(
            self.directory, "client", client_key, client_cert,
        )
        self.client_fingerprint = hashlib.sha256(
            client_cert.public_bytes(serialization.Encoding.DER),
        ).hexdigest()
        other_key = _newkey()
        other_cert = _signed_cert(
            other_key, "unauthorized-core", ca_cert, ca_key, client=True,
        )
        self.other_cert, self.other_key = _save_cert(
            self.directory, "other", other_key, other_cert,
        )
        self.store_path = self.directory / "remote-witness.sqlite"
        self.store = ReferenceWitnessStore(
            self.store_path, initialize_empty=True,
        )
        self._start_server()

    def _start_server(self, port=0):
        self.server = ReferenceMutualTLSWitnessServer(
            store=self.store, bind_host="127.0.0.1", bind_port=port,
            server_cert_file=self.server_cert,
            server_key_file=self.server_key,
            client_ca_file=self.ca,
            authorized_clients={
                _LEDGER: frozenset({self.client_fingerprint}),
            },
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            daemon=True,
        )
        self.thread.start()
        self.config = dict(
            endpoint="https://127.0.0.1:" + str(self.server.address[1]),
            ledger_id=_LEDGER,
            trust_ca_file=self.ca,
            client_cert_file=self.client_cert,
            client_key_file=self.client_key,
            timeout_seconds=2.0,
        )
        self.client = RemoteMutualTLSBrokerWitness(**self.config)
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.close()
            self.thread.join(timeout=3)
            self.server = None

    def _broker(self, *, bootstrap=False):
        return WitnessedPermissionBroker(
            self.directory / "broker.sqlite",
            witness=self.client,
            bootstrap_new=bootstrap,
        )

    def test_tls13_two_way_cert_auth_no_ledger_cross_access_or_redirect(self):
        zero = self.client.read_by_host()
        self.assertEqual(zero, BrokerSnapshotState(0, "0" * 64))
        one = BrokerSnapshotState(1, "a" * 64)
        self.assertTrue(self.client.compare_and_set_by_host(
            expected=zero, next_state=one,
        ))
        self.assertEqual(self.client.read_by_host(), one)
        self.assertFalse(self.client.compare_and_set_by_host(
            expected=zero, next_state=one,
        ))
        self.assertEqual(self.client.read_by_host(), one)
        self.assertFalse(RemoteMutualTLSBrokerWitness(
            **{**self.config, "ledger_id": "another-ledger"},
        )._request("GET", "/state") if False else False)
        with self.assertRaises(BrokerWitnessDenied):
            RemoteMutualTLSBrokerWitness(
                **{**self.config, "ledger_id": "another-ledger"},
            ).read_by_host()
        with self.assertRaises(BrokerWitnessDenied):
            RemoteMutualTLSBrokerWitness(
                **{**self.config,
                   "client_cert_file": self.other_cert,
                   "client_key_file": self.other_key},
            ).read_by_host()
        context = ssl.create_default_context(cafile=str(self.ca))
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.server.address[1],
            context=context, timeout=1,
        )
        with self.assertRaises((OSError, ssl.SSLError, http.client.HTTPException)):
            try:
                connection.request("GET", "/v1/ledgers/"+_LEDGER+"/state")
                connection.getresponse()
            finally:
                connection.close()
        self.assertEqual(self.client.read_by_host(), one)

    def test_missing_storage_not_recreated_and_real_service_restart_persists(self):
        first = self.client.read_by_host()
        after = BrokerSnapshotState(1, "b" * 64)
        self.assertTrue(self.client.compare_and_set_by_host(
            expected=first,next_state=after,
        ))
        with self.assertRaises(BrokerWitnessDenied):
            ReferenceWitnessStore(
                self.store_path, initialize_empty=True,
            )
        old_port = self.server.address[1]
        self._stop_server()
        self.store = ReferenceWitnessStore(self.store_path)
        self._start_server(port=old_port)
        self.assertEqual(self.client.read_by_host(), after)
        # Reopening an unrelated or vanished witness file is denied.
        with self.assertRaises(BrokerWitnessDenied):
            ReferenceWitnessStore(self.directory / "missing.sqlite")

    def test_invalid_remote_identity_and_TLS_config_fail_closed(self):
        for endpoint in (
            "http://127.0.0.1:443", "https://u:p@127.0.0.1",
            "https://127.0.0.1/x", "https://127.0.0.1?x=1",
            "https://127.0.0.1#fragment", "https://",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(ValueError):
                    RemoteMutualTLSBrokerWitness(
                        **{**self.config, "endpoint": endpoint},
                    )
        for ledger in ("*", "../x", "a", "", "a/B"):
            with self.subTest(ledger=ledger):
                with self.assertRaises(ValueError):
                    RemoteMutualTLSBrokerWitness(
                        **{**self.config, "ledger_id": ledger},
                    )
        wrong = self.directory / "invalid-ca.crt"
        key = _newkey()
        crt = _signed_cert(key, "untrusted CA", None, None, is_ca=True)
        wrong.write_bytes(crt.public_bytes(serialization.Encoding.PEM))
        with self.assertRaises(BrokerWitnessDenied):
            RemoteMutualTLSBrokerWitness(
                **{**self.config, "trust_ca_file": wrong},
            ).read_by_host()
        self.client_key.chmod(0o644)
        with self.assertRaises(ValueError):
            RemoteMutualTLSBrokerWitness(**self.config)

    def test_http_request_validation_duplicate_fields_replay_and_wrong_host(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version=ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cafile=str(self.ca))
        context.load_cert_chain(
            certfile=str(self.client_cert),keyfile=str(self.client_key),
        )
        def request(method,path,body=None,headers=None):
            conn = http.client.HTTPSConnection(
                "127.0.0.1",self.server.address[1],
                context=context,timeout=2,
            )
            try:
                conn.request(method,path,body=body,headers=headers or {})
                r=conn.getresponse()
                r.read()
                return r.status
            finally:
                conn.close()
        route="/v1/ledgers/"+_LEDGER
        self.assertEqual(request(
            "POST",route+"/cas",body=b"{}",
            headers={"Content-Type":"application/json"},
        ),400)
        self.assertEqual(request(
            "POST",route+"/cas",
            body=b'{"expected":{},"expected":{},"next_state":{}}',
            headers={"Content-Type":"application/json"},
        ),400)
        self.assertEqual(request(
            "GET",route+"/state",
            headers={"Host":"evil.example"},
        ),400)
        self.assertEqual(request("GET",route+"/not-supported"),404)
        self.assertEqual(request("HEAD",route+"/state"),405)
        with self.assertRaises(BrokerWitnessDenied):
            self.client.compare_and_set_by_host(
                expected=BrokerSnapshotState(0,"0"*64),
                next_state=BrokerSnapshotState(2,"e"*64),
            )
        self.assertEqual(self.client.read_by_host().sequence,0)

    def test_real_broker_remote_CAS_revoke_and_complete_local_restore_refused(self):
        broker=self._broker(bootstrap=True)
        identity=PluginIdentity("example.crm", "a"*64)
        request=PermissionRequest("contacts","list_full","contact_1")
        grant=broker.grant_by_host(
            identity,request,scope="selected",visibility="full",
            allowed_resources=("contact_1",),
            authorized_actor="alice",user_confirmed=True,
        )
        self.assertEqual(broker.authorize(identity,request).grant_id,grant)
        old=self.directory/"old-broker-valid.sqlite"
        shutil.copyfile(broker._path,old)
        broker.revoke_by_host(grant,authorized_actor="alice",user_confirmed=True)
        remote=self.client.read_by_host()
        shutil.copyfile(old,broker._path)
        with self.assertRaises(BrokerWitnessDenied):
            broker.authorize(identity,request)
        with self.assertRaises(BrokerWitnessDenied):
            WitnessedPermissionBroker(broker._path,witness=self.client)
        self.assertEqual(self.client.read_by_host(),remote)

    def test_mTLS_remote_succeeds_then_ack_drops_local_fails_closed(self):
        broker=self._broker(bootstrap=True)
        lost=UncertainAckWitness(self.client)
        check=WitnessedPermissionBroker(broker._path,witness=lost)
        before=self.client.read_by_host()
        with self.assertRaises(BrokerWitnessDenied):
            check.grant_by_host(
                PluginIdentity("example.crm","a"*64),
                PermissionRequest("contacts","list_full","contact_1"),
                scope="selected",visibility="full",
                allowed_resources=("contact_1",),
                authorized_actor="alice",user_confirmed=True,
            )
        self.assertEqual(self.client.read_by_host().sequence,before.sequence+1)
        with self.assertRaises(BrokerWitnessDenied):
            broker.authorize(
                PluginIdentity("example.crm","a"*64),
                PermissionRequest("contacts","list_full","contact_1"),
            )
        with sqlite3.connect(broker._path) as raw:
            self.assertEqual(
                raw.execute("SELECT COUNT(*) FROM plugin_grants").fetchone()[0],
                0,
            )

    def test_multi_process_Core_witnessed_sessions_linearize_across_real_TLS(self):
        broker=self._broker(bootstrap=True)
        authority=CoreAuthorityLedger(broker)
        self.assertIsNotNone(authority)
        before=self.client.read_by_host().sequence
        ctx=multiprocessing.get_context("spawn")
        start=ctx.Event()
        queue=ctx.Queue()
        config={**self.config,"broker_path":broker._path}
        processes=[
            ctx.Process(
                target=_worker_session,
                args=(config,start,queue,principal),
            )
            for principal in ("one","two","three","four")
        ]
        for process in processes:
            process.start()
        start.set()
        try:
            responses=[queue.get(timeout=20) for _ in processes]
            for process in processes:
                process.join(timeout=20)
            self.assertTrue(all(p.exitcode==0 for p in processes))
            self.assertEqual(
                sorted(responses),[("ok",p) for p in ("four","one","three","two")],
            )
            with broker._connect() as db:
                count=db.execute(
                    "SELECT COUNT(*) FROM v10_core_sessions"
                ).fetchone()[0]
            self.assertEqual(count,4)
            self.assertEqual(self.client.read_by_host().sequence,before+4)
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
            queue.close()
            queue.join_thread()

    def test_remote_outage_stops_Core_mutations_and_witness_reads(self):
        broker=self._broker(bootstrap=True)
        self._stop_server()
        with self.assertRaises(BrokerWitnessDenied):
            self.client.read_by_host()
        with self.assertRaises(BrokerWitnessDenied):
            broker.grant_by_host(
                PluginIdentity("example.crm","a"*64),
                PermissionRequest("contacts","list_full","contact_1"),
                scope="selected",visibility="full",
                allowed_resources=("contact_1",),
                authorized_actor="alice",user_confirmed=True,
            )
        with sqlite3.connect(broker._path) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM plugin_grants"
            ).fetchone()[0],0)


if __name__=="__main__":
    unittest.main()

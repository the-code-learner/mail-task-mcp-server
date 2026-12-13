"""Independent TLS/Ed25519 v10 HEAD CAS, real nonroot process tests.

The service is a DIFFERENT OS process with separately held signing key and
its own FULL-sync SQLite WAL. TLS bytes travel on a real kernel TCP socket.
No source-v9 files, Portainer, external provider, publication or mail.
Localhost CI is *not* evidence of production off-host deployment.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timedelta,timezone
import hashlib
import multiprocessing
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import stat
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from cryptography.x509.oid import NameOID

from v10_remote_monotonic_head_authority import (
    V10RemoteMonotonicAuthority,V10RemoteMonotonicHTTPServer,
)
from v10_remote_monotonic_head_client import (
    V10TrustedRemoteHeadClient,V10RemoteHeadClientDenied,
    expected_remote_head_stream_for_host,
)
from v10_original_external_head_anchor import (
    OriginalOutsideHostHead,V10OutsideOriginalHeadDenied,
)
from v10_fresh_external_head_anchor import (
    FreshOutsideHostHead,V10OutsideFreshHeadDenied,
)


def _run_remote_head_service(pipe,root,seed,token,cert,key):
    """Independently spawned service; no host/Core Python objects shared."""
    try:
        private_key=ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        backend=V10RemoteMonotonicAuthority(
            directory=Path(root),signer=private_key,operator_token=token,
        )
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version=ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert,key)
        server=V10RemoteMonotonicHTTPServer(
            authority=backend,tls=tls,operator_token=token,
        )
        pipe.send(server.server_address[1])
        pipe.close()
        server.serve_forever(poll_interval=0.1)
    except BaseException as e:
        try:pipe.send("startup refused "+type(e).__name__)
        except BaseException:pass
        raise


class RemoteIndependentMonotonicHeadTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real Linux UID65532 CI network-isolated test required")
        d=tempfile.TemporaryDirectory(
            prefix="v10-remote-monotonic-head-ci-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.remote_dir=self.root/"remote-trust-domain"
        self.remote_dir.mkdir(mode=0o700)
        self.install_root=self.root/"private-upgrade"
        self.install_root.mkdir(mode=0o700)
        self.fresh_root=self.root/"private-fresh"
        self.fresh_root.mkdir(mode=0o700)
        self.anchor=self.root/"v10-outside-original-head-owned"
        self.anchor.mkdir(mode=0o700)
        self.fresh_anchor=self.root/"v10-outside-fresh-head-owned"
        self.fresh_anchor.mkdir(mode=0o700)
        self.token=secrets.token_hex(32)
        signer=ed25519.Ed25519PrivateKey.generate()
        self.seed=signer.private_bytes(
            serialization.Encoding.Raw,serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        self.public=signer.public_key()
        self._generate_tls()
        self.process=None
        self.addCleanup(self.stop)
        self.start()

    def _write_private(self,name:str,data:bytes)->Path:
        path=self.root/name
        fd=os.open(str(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            self.assertEqual(os.write(fd,data),len(data))
            os.fsync(fd)
        finally:
            os.close(fd)
        return path

    def _generate_tls(self):
        now=datetime.now(timezone.utc)
        ca_key=ed25519.Ed25519PrivateKey.generate()
        ca_subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"v10 test CA")])
        ca_cert=(x509.CertificateBuilder()
            .subject_name(ca_subject).issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True,path_length=0),
                           critical=True)
            .sign(ca_key,algorithm=None))
        leaf_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        leaf_subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])
        leaf=(x509.CertificateBuilder()
            .subject_name(leaf_subject).issuer_name(ca_subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(hours=1))
            .not_valid_after(now+timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),
                           critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
            ]),critical=False)
            .add_extension(x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            ]),critical=False)
            .sign(ca_key,algorithm=None))
        self.ca=self._write_private(
            "remote-trust-ca.pem",ca_cert.public_bytes(
                serialization.Encoding.PEM),
        )
        self.cert=self._write_private(
            "remote-server.pem",leaf.public_bytes(
                serialization.Encoding.PEM),
        )
        self.key=self._write_private(
            "remote-server-key.pem",
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )

    def start(self):
        ctx=multiprocessing.get_context("spawn")
        parent,child=ctx.Pipe(duplex=False)
        self.process=ctx.Process(
            target=_run_remote_head_service,
            args=(
                child,str(self.remote_dir),self.seed,self.token,
                str(self.cert),str(self.key),
            ),
            daemon=True,
        )
        self.process.start()
        child.close()
        self.assertTrue(parent.poll(15),"separately spawned TLS authority refused")
        result=parent.recv()
        parent.close()
        self.assertIsInstance(result,int,result)
        self.port=result

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.join(8)
            if self.process.is_alive():
                self.process.kill()
                self.process.join(3)
            self.process=None

    def client(self,mode="upgrade",*,token=None,trust=None,
               root=None,ca=None):
        target=(
            self.fresh_root if mode=="fresh" else self.install_root
        ) if root is None else root
        return V10TrustedRemoteHeadClient(
            url=f"https://localhost:{self.port}",
            stream=expected_remote_head_stream_for_host(
                mode=mode,private_core_root=target,
            ),
            operator_token=self.token if token is None else token,
            trust_public_key=self.public if trust is None else trust,
            ca_file=self.ca if ca is None else ca,
        )

    def original(self,remote):
        return OriginalOutsideHostHead(
            anchor_root=self.anchor,private_core_root=self.install_root,
            expected_source_commit="a"*40,
            expected_archive_sha256="b"*64,
            host_key=b"L"*32,
            remote_monotonic_client_by_host=remote,
        )

    def fresh(self,remote):
        return FreshOutsideHostHead(
            anchor_root=self.fresh_anchor,private_core_root=self.fresh_root,
            expected_source_commit="a"*40,
            expected_archive_sha256="b"*64,
            host_key=b"F"*32,
            remote_monotonic_client_by_host=remote,
        )

    def test_real_tls_ed25519_genesis_and_two_durable_single_writer_generations(self):
        client=self.client()
        first=client.read()
        self.assertEqual(first[:2],(0,None))
        one=client.publish(
            generation=1,head_sha256="1"*64,
            expected_previous_head_sha256=None,
        )
        self.assertTrue(one["independent_signed_remote_monotonic_HEAD_committed"])
        self.assertEqual(client.read()[:2],(1,"1"*64))
        self.stop()
        self.start()
        second=self.client()
        self.assertEqual(second.read()[:2],(1,"1"*64))
        second.publish(
            generation=2,head_sha256="2"*64,
            expected_previous_head_sha256="1"*64,
        )
        self.assertEqual(self.client().read()[:2],(2,"2"*64))

    def test_original_and_fresh_host_journals_both_commit_remote_CAS(self):
        original=self.original(self.client())
        receipt=original.publish(
            generation=1,head_sha256="1"*64,
            expected_previous_head_sha256=None,
        )
        self.assertTrue(receipt["independent_signed_remote_monotonic_HEAD_committed"])
        self.assertEqual(self.client().read()[:2],(1,"1"*64))
        original.close()
        after=self.original(self.client())
        after.publish(
            generation=2,head_sha256="2"*64,
            expected_previous_head_sha256="1"*64,
        )
        after.close()
        self.assertEqual(self.client().read()[:2],(2,"2"*64))
        fresh=self.fresh(self.client("fresh"))
        fresh.publish(
            generation=1,head_sha256="3"*64,
            expected_previous_head_sha256=None,
        )
        fresh.close()
        self.assertEqual(self.client("fresh").read()[:2],(1,"3"*64))
        self.assertEqual(self.client().read()[:2],(2,"2"*64))

    def test_rewound_local_original_valid_HMAC_is_rejected_by_remote(self):
        first=self.original(self.client())
        first.publish(
            generation=1,head_sha256="1"*64,
            expected_previous_head_sha256=None,
        )
        first.close()
        # A compromised host restored an older fully valid on-host HMAC
        # snapshot and source, but could not rewind separate signer DB.
        self.client().publish(
            generation=2,head_sha256="2"*64,
            expected_previous_head_sha256="1"*64,
        )
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.original(self.client())
        # No host may silently advance from its old local generation.
        self.assertEqual(self.client().read()[:2],(2,"2"*64))

    def test_remote_process_unavailable_after_local_fsync_is_quarantined(self):
        local=self.original(self.client())
        self.stop()
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            local.publish(
                generation=1,head_sha256="1"*64,
                expected_previous_head_sha256=None,
            )
        self.assertEqual(local.prior(),(1,"1"*64))
        local.close()
        self.start()
        # Local advanced, remote DID NOT: the original install cannot
        # be reentered without an independent manual recovery protocol.
        with self.assertRaises(V10OutsideOriginalHeadDenied):
            self.original(self.client())
        self.assertEqual(self.client().read()[:2],(0,None))

    def test_two_independent_hosts_racing_the_same_remote_generation_one_wins(self):
        a,b=self.client(),self.client()
        self.assertEqual(a.read()[:2],(0,None))
        self.assertEqual(b.read()[:2],(0,None))
        def attempt(client):
            try:
                client.publish(
                    generation=1,head_sha256="a"*64,
                    expected_previous_head_sha256=None,
                )
                return True
            except V10RemoteHeadClientDenied:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(attempt,(a,b)))
        self.assertEqual(result.count(True),1)
        self.assertEqual(result.count(False),1)
        self.assertEqual(self.client().read()[:2],(1,"a"*64))

    def test_old_head_or_generation_cannot_advance_signed_remote(self):
        client=self.client()
        client.publish(
            generation=1,head_sha256="a"*64,
            expected_previous_head_sha256=None,
        )
        for gen,prior in ((1,None),(3,"a"*64),(2,"b"*64)):
            with self.assertRaises(V10RemoteHeadClientDenied):
                client.publish(
                    generation=gen,head_sha256="b"*64,
                    expected_previous_head_sha256=prior,
                )
        self.assertEqual(self.client().read()[:2],(1,"a"*64))

    def test_bad_operator_token_signer_ca_and_plain_http_never_accepted(self):
        with self.assertRaises(V10RemoteHeadClientDenied):
            self.client(token="f"*64).read()
        with self.assertRaises(V10RemoteHeadClientDenied):
            self.client(trust=ed25519.Ed25519PrivateKey.generate().public_key()).read()
        bad_ca=self._write_private("bad-ca.pem",b"not a certificate")
        with self.assertRaises(V10RemoteHeadClientDenied):
            self.client(ca=bad_ca)
        with self.assertRaises(V10RemoteHeadClientDenied):
            V10TrustedRemoteHeadClient(
                url=f"http://localhost:{self.port}",
                stream=self.client()._stream,
                operator_token=self.token,
                trust_public_key=self.public,ca_file=self.ca,
            )
        self.assertEqual(self.client().read()[:2],(0,None))

    def test_remote_database_tamper_after_restart_denies_signed_read(self):
        self.client().publish(
            generation=1,head_sha256="a"*64,
            expected_previous_head_sha256=None,
        )
        self.stop()
        db=sqlite3.connect(self.remote_dir/"monotonic-heads.sqlite3")
        try:
            db.execute(
                "UPDATE original_v10_heads SET head=? WHERE generation=1",
                ("b"*64,),
            )
            db.commit()
        finally:
            db.close()
        self.start()
        with self.assertRaises(V10RemoteHeadClientDenied):
            self.client().read()


if __name__=="__main__":
    unittest.main()

"""Disposable separate OS process for actual source-built release witness.

Signer and TLS private key generated inside the spawned authority, not
the publishing process. Parent receives the public key, CA hash and port.
Same host/UID only; no external publisher or off-host custody claim.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime,timedelta,timezone
import hashlib
import multiprocessing
import os
from pathlib import Path
import secrets
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from v10_remote_monotonic_head_authority import (
    V10RemoteMonotonicAuthority,V10RemoteMonotonicHTTPServer,
)
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient
from v10_witnessed_release_feed import expected_release_witness_stream

_DENIAL="v10 disposable source-built release witness refused"


def _deny():
    raise PermissionError(_DENIAL)


def _write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _serve(pipe,directory,token):
    try:
        root=Path(directory)
        signer=ed25519.Ed25519PrivateKey.generate()
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,"localhost")])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(hours=1))
              .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False)
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .sign(key,hashes.SHA256()))
        ca=cert.public_bytes(serialization.Encoding.PEM)
        _write(root/"ca.pem",ca)
        _write(root/"tls-private.pem",key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(root/"ca.pem"),str(root/"tls-private.pem"))
        backend=V10RemoteMonotonicAuthority(directory=root,signer=signer,operator_token=token)
        server=V10RemoteMonotonicHTTPServer(authority=backend,tls=ctx,operator_token=token)
        pipe.send((server.server_address[1],signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw),hashlib.sha256(ca).hexdigest(),os.getpid()))
        pipe.close()
        try:
            server.serve_forever(poll_interval=.1)
        finally:
            server.server_close()
    except BaseException:
        try:
            pipe.close()
        finally:
            raise SystemExit(71) from None


@contextmanager
def separate_source_built_release_witness(*,owner_policy):
    if (os.name!="posix" or os.geteuid()==0 or os.getenv("GITHUB_ACTIONS")!="true"
        or os.getenv("RUNNER_OS")!="Linux" or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1" or Path("/data").exists()):
        _deny()
    with tempfile.TemporaryDirectory(prefix="v10-ci-source-built-release-witness-",dir="/tmp") as name:
        token=secrets.token_hex(32)
        ctx=multiprocessing.get_context("spawn")
        reader,writer=ctx.Pipe(duplex=False)
        process=ctx.Process(target=_serve,args=(writer,name,token),daemon=True)
        process.start()
        writer.close()
        try:
            if not reader.poll(20):
                _deny()
            port,public,ca_pin,pid=reader.recv()
            if (pid!=process.pid or pid==os.getpid() or not process.is_alive()
                or type(port) is not int or not 1<=port<=65535
                or type(public) is not bytes or len(public)!=32
                or public==owner_policy.public_ed25519_key):
                _deny()
            remote=V10TrustedRemoteHeadClient(url=f"https://localhost:{port}",
                stream=expected_release_witness_stream(owner_policy=owner_policy),
                operator_token=token,trust_public_key=ed25519.Ed25519PublicKey.from_public_bytes(public),
                ca_file=Path(name)/"ca.pem",expected_ca_sha256=ca_pin)
            if remote.read()[:2]!=(0,None):
                _deny()
            yield remote
            if not process.is_alive():
                _deny()
        finally:
            reader.close()
            if process.is_alive():
                process.terminate()
            process.join(8)
            if process.is_alive():
                process.kill()
                process.join(5)
            if process.is_alive():
                _deny()

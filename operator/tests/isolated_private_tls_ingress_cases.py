"""Real distinct Linux namespaces and original end-to-end TLS fixture."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

_ENTRY=Path(__file__).resolve().parents[1]/"v10_private_tls_ingress.py"
_HOST="core.lab.invalid"

def raw(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(*args):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,text=True,timeout=15)

class IsolatedPrivateIngressTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-ingress-test-",dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        os.chown(self.root,65532,65532)
        self.root.chmod(0o700)
        self.bridge=self.root/"postmaster-v10-private-ingress-test"
        self.bridge.mkdir(mode=0o700)
        os.chown(self.bridge,65532,65532)
        self.cert=self.root/"ca.pem"
        self.key=self.root/"tls.key"
        run("openssl","req","-new","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN="+_HOST,"-addext","subjectAltName=DNS:"+_HOST,
            "-keyout",str(self.key),"-out",str(self.cert))
        for p in (self.cert,self.key):
            os.chown(p,65532,65532)
            p.chmod(0o600)
        self.env=dict(PATH="/usr/bin:/bin",PYTHONPATH=os.environ["PYTHONPATH"],
            POSTMASTER_V10_DEV_ONLY="1",POSTMASTER_V10_PERSISTENCE_DEV_ONLY="1",
            PYTHONDONTWRITEBYTECODE="1")
        self.procs=[]
        self.addCleanup(self.cleanup)
        self.ns=subprocess.Popen(["unshare","--net","sleep","300"],stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,start_new_session=True)
        self.procs.append(self.ns)
        deadline=time.monotonic()+5
        while os.readlink("/proc/"+str(self.ns.pid)+"/ns/net")==os.readlink("/proc/self/ns/net"):
            if time.monotonic()>deadline:
                self.fail("namespace creation failed")
            time.sleep(.02)
        run("nsenter","--target",str(self.ns.pid),"--net","ip","link","set","lo","up")
        server="""import socket,ssl,sys
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(16)
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(sys.argv[1],sys.argv[2])
print(s.getsockname()[1],flush=True)
while True:
    a,_=s.accept()
    try:
        with c.wrap_socket(a,server_side=True) as t:
            t.settimeout(4)
            data=t.recv(4096)
            if data:t.sendall(b'original-tls:'+data)
    except OSError:pass
"""
        self.server=self.spawn(True,sys.executable,"-c",server,str(self.cert),str(self.key))
        port=int(self.line(self.server))
        with socket.socket() as s:
            s.bind(("10.77.0.2",0))
            ingress_port=s.getsockname()[1]
        self.intent={"schema":"postmaster.v10.preproduction.private-ingress-intent.v1",
            "bridge_directory":str(self.bridge),"core_loopback_port":port,
            "core_tls_server_name":_HOST,"core_tls_ca_file":str(self.cert),
            "core_tls_ca_sha256":sha(self.cert.read_bytes()),
            "core_tls_cert_sha256":sha(ssl.PEM_cert_to_DER_cert(self.cert.read_text())),
            "private_bind_address":"10.77.0.2","private_bind_port":ingress_port,
            "allowed_peer_address":"10.77.0.3"}
        self.save()

    def save(self):
        self.path=self.root/"intent.json"
        data=raw(self.intent)
        self.path.write_bytes(data)
        os.chown(self.path,65532,65532)
        self.path.chmod(0o600)
        self.digest=sha(data)

    def spawn(self,inside,*args):
        ns=["nsenter","--target",str(self.ns.pid),"--net"] if inside else []
        p=subprocess.Popen([*ns,"setpriv","--reuid=65532","--regid=65532","--clear-groups",*args],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=self.env,text=True,start_new_session=True)
        self.procs.append(p)
        return p

    def cleanup(self):
        for p in reversed(self.procs):
            if p.poll() is None:
                os.killpg(p.pid,signal.SIGTERM)
                try:p.wait(4)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL)
                    p.wait(4)
            if p.stdout:p.stdout.close()
            if p.stderr:p.stderr.close()

    def line(self,p):
        if not select.select([p.stdout],[],[],8)[0]:
            self.fail("private relay readiness timeout")
        line=p.stdout.readline().strip()
        if not line:self.fail("private relay exited before readiness: "+p.stderr.read()[:300])
        return line

    def start(self,role,*,pin=None,ready=True):
        p=self.spawn(role=="inside",sys.executable,str(_ENTRY),role,
            "--intent-file",str(self.path),"--expected-intent-sha256",pin or self.digest,
            "--explicit-preproduction-only")
        if ready:
            data=json.loads(self.line(p))
            self.assertEqual(data["event"],"private_ingress_ready")
            self.assertFalse(data["production_ready"])
        return p

    def probe(self,peer="10.77.0.3"):
        ctx=ssl.create_default_context(cafile=str(self.cert))
        with socket.create_connection(("10.77.0.2",self.intent["private_bind_port"]),
            timeout=4,source_address=(peer,0)) as s:
            with ctx.wrap_socket(s,server_hostname=_HOST) as t:
                self.assertEqual(sha(t.getpeercert(binary_form=True)),self.intent["core_tls_cert_sha256"])
                t.sendall(b"hello")
                return t.recv(4096)

    def test_REAL_separate_namespaces_original_TLS_and_peer_refusal(self):
        inside=self.start("inside")
        outside=self.start("outside")
        self.assertNotEqual(os.readlink(f"/proc/{inside.pid}/ns/net"),
                            os.readlink(f"/proc/{outside.pid}/ns/net"))
        self.assertEqual(self.probe(),b"original-tls:hello")
        with self.assertRaises(OSError):
            self.probe("10.77.0.2")
        os.killpg(outside.pid,signal.SIGTERM)
        self.assertEqual(outside.wait(5),0)
        os.killpg(inside.pid,signal.SIGTERM)
        self.assertEqual(inside.wait(5),0)
        self.assertEqual(list(self.bridge.iterdir()),[])

    def test_wrong_cert_pin_and_intent_pin_refused_before_socket(self):
        p=self.start("inside",pin="0"*64,ready=False)
        self.assertEqual(p.wait(5),71)
        self.intent["core_tls_cert_sha256"]="0"*64
        self.save()
        p=self.start("inside",ready=False)
        self.assertEqual(p.wait(8),71)
        self.assertEqual(list(self.bridge.iterdir()),[])

    def test_wildcard_or_stale_socket_refused(self):
        self.intent["private_bind_address"]="0.0.0.0"
        self.save()
        p=self.start("inside",ready=False)
        self.assertEqual(p.wait(5),71)
        self.intent["private_bind_address"]="10.77.0.2"
        self.save()
        stale=self.bridge/"core.sock"
        stale.write_bytes(b"untouched")
        os.chown(stale,65532,65532)
        stale.chmod(0o600)
        p=self.start("inside",ready=False)
        self.assertEqual(p.wait(5),71)
        self.assertEqual(stale.read_bytes(),b"untouched")

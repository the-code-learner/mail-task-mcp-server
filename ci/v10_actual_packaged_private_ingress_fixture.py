"""Fast real-namespace rehearsal of the exact packaged-ingress CI harness.

A disposable stdlib HTTPS fixture, not Core/MCP acceptance. Exercises the
same mount/UID/namespace launch path before spending another full OCI run.
"""
import hashlib
import os
from pathlib import Path
import select
import signal
import ssl
import subprocess
import sys
import tempfile
import time

from v10_actual_packaged_private_ingress import prove_private_ingress_then_stop

def main():
    if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true":
        raise PermissionError("fixture context refused")
    with tempfile.TemporaryDirectory(prefix="v10-ingress-harness-",dir="/tmp") as name:
        state=Path(name)
        state.chmod(0o755)
        tls=state/"tls"
        tls.mkdir(mode=0o700)
        os.chown(tls,65532,65532)
        ca=tls/"ca.pem"
        key=tls/"key.pem"
        cert=tls/"server.pem"
        ca_key=tls/"ca.key"
        csr=tls/"server.csr"
        extensions=tls/"leaf.ext"
        extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
        def openssl(*args):
            subprocess.run(["openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=Postmaster disposable ingress CA",
            "-addext","basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-addext","subjectKeyIdentifier=hash","-keyout",str(ca_key),"-out",str(ca))
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1",
            "-keyout",str(key),"-out",str(csr))
        openssl("x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(ca_key),
            "-set_serial","1","-days","1","-extfile",str(extensions),"-out",str(cert))
        openssl("verify","-x509_strict","-purpose","sslserver","-verify_ip","127.0.0.1",
            "-CAfile",str(ca),str(cert))
        ca_key.unlink()
        for p in (ca,key,cert):
            p.chmod(0o600)
            os.chown(p,65532,65532)
        server=state/"server.py"
        server.write_text("""import http.server,ssl,sys
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        good=self.headers.get('Authorization')=='Bearer synthetic-harness'
        body=b'{"result":"Synthetic persisted container generation knowledge"}' if good else b'{"error":"unauthorized"}'
        self.send_response(200 if good else 401)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
s=http.server.HTTPServer(('127.0.0.1',0),Handler)
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(sys.argv[1],sys.argv[2])
s.socket=c.wrap_socket(s.socket,server_side=True)
print(s.server_port,flush=True)
s.serve_forever()
""")
        server.chmod(0o444)
        keeper=subprocess.Popen(["unshare","--net","sleep","120"],start_new_session=True)
        proc=None
        try:
            end=time.monotonic()+5
            while os.readlink(f"/proc/{keeper.pid}/ns/net")==os.readlink("/proc/self/ns/net"):
                if time.monotonic()>end:raise PermissionError("fixture namespace refused")
                time.sleep(.02)
            subprocess.run(["nsenter","--target",str(keeper.pid),"--net","ip","link","set","lo","up"],check=True)
            proc=subprocess.Popen(["nsenter","--target",str(keeper.pid),"--net","setpriv",
                "--reuid=65532","--regid=65532","--clear-groups",sys.executable,str(server),str(cert),str(key)],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            if not select.select([proc.stdout],[],[],8)[0]:raise PermissionError("fixture server refused")
            port=int(proc.stdout.readline())
            def stop():
                os.killpg(proc.pid,signal.SIGTERM)
                proc.wait(5)
            profile={"role":"--operator-core-lab","mode":"fresh","ca":"/tmp/tls/ca.pem",
                "host":"core-v10.example.test","headers":{"Authorization":"Bearer synthetic-harness"},
                "tls_cert_sha256":hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()}
            prove_private_ingress_then_stop(container_pid=keeper.pid,core_port=port,state=state,
                profile=profile,stop_core=stop)
            print("Exact ingress harness stdlib TLS rehearsal passed",flush=True)
        finally:
            for p in (proc,keeper):
                if p is not None and p.poll() is None:
                    os.killpg(p.pid,signal.SIGTERM)
                    p.wait(5)
            if proc:
                proc.stdout.close()
                proc.stderr.close()

if __name__=="__main__":
    main()

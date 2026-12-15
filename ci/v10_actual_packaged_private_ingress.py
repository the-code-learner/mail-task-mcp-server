"""CI-only actual packaged Core ingress proof; no host network or live v9.

The relays share only their socket directory, not the Core mount namespace.
Both execute the exact reviewed stdlib-only relay as UID65532. The client
uses separate synthetic owner credentials and authenticates the original TLS
certificate. Core/Runner stay in the original network-none container.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

_REPO=Path(__file__).resolve().parents[1]
_TITLE="Synthetic persisted container generation knowledge"
_DENIAL="actual packaged Core isolated ingress proof refused"
_PHASE="preflight"

def _deny():
    raise PermissionError(_DENIAL)


def _phase(name):
    global _PHASE
    _PHASE=name


def _redacted_frames(exc):
    import traceback
    rows=traceback.extract_tb(exc.__traceback__)
    frames=[f"{Path(r.filename).name}:{r.lineno}" for r in rows
            if Path(r.filename).name in ("v10_actual_packaged_private_ingress.py","client.py")]
    return ",".join(frames[-6:])

def _raw(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def _sha(raw):
    return hashlib.sha256(raw).hexdigest()

def _run(*args,timeout=20):
    r=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout)
    if r.returncode:
        # Only the fixed synthetic child phase/class/frame diagnostic.
        for line in r.stderr.decode("ascii",errors="ignore").splitlines():
            if re.fullmatch(r"INGRESS_FIXTURE_REFUSED [a-z-]+ [A-Za-z0-9_]+ (?:[a-z0-9_.]+:[0-9]+,?)*",line):
                print(line,flush=True)
        _deny()
    return r.stdout

def _write(path,data,uid=65532):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        os.fchown(f.fileno(),uid,uid)
        f.write(data)

def _private(path,uid=65532):
    path.mkdir(mode=0o700)
    os.chown(path,uid,uid)

def _owner_file(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if (not stat.S_ISREG(s.st_mode) or s.st_uid!=65532 or s.st_nlink!=1
            or stat.S_IMODE(s.st_mode) not in (0o400,0o600) or not 1<=s.st_size<=limit):
            _deny()
        raw=f.read(limit+1)
        if len(raw)!=s.st_size:
            _deny()
        return raw

def _stop(p):
    if p.poll() is None:
        os.killpg(p.pid,signal.SIGTERM)
        try:p.wait(6)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait(6)
    if p.stdout:p.stdout.close()
    if p.stderr:p.stderr.close()

def _ready(p,role):
    if not select.select([p.stdout],[],[],12)[0]:
        _deny()
    line=p.stdout.readline()
    if not line:
        _deny()
    row=json.loads(line)
    if row!={"event":"private_ingress_ready","role":role,"tls_terminated":False,
             "production_ready":False,"live_cutover_authorized":False}:
        _deny()

def _launch(ns,code,intent,pin,role):
    # Hide Docker socket in each process's own mount namespace, then drop
    # UID/GID and all ambient credentials. No Core mount/PID namespace join.
    return subprocess.Popen(["nsenter","--target",str(ns),"--net",
        "unshare","--mount","--propagation","private","sh","-eu","-c",
        'mount -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /run; test ! -e /var/run/docker.sock; exec setpriv --reuid=65532 --regid=65532 --clear-groups -- "$@"',
        "sh",sys.executable,str(code),role,"--intent-file",str(intent),
        "--expected-intent-sha256",pin,"--explicit-preproduction-only"],
        env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","POSTMASTER_V10_DEV_ONLY":"1",
             "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1","PYTHONDONTWRITEBYTECODE":"1"},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)

def _client(profile_path,ca_path,port,action):
    _phase("client-profile")
    profile=json.loads(Path(profile_path).read_bytes())
    context=ssl.create_default_context(cafile=str(ca_path))
    # Match strict verification even on hosts predating Python 3.13 defaults.
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    class OriginalTLS(http.client.HTTPSConnection):
        def connect(self):
            _phase("client-tcp")
            s=socket.create_connection(("10.77.0.2",port),timeout=10,
                                       source_address=("10.77.0.3",0))
            try:
                _phase("client-tls")
                self.sock=context.wrap_socket(s,server_hostname="127.0.0.1")
                if _sha(self.sock.getpeercert(binary_form=True))!=profile["tls_cert_sha256"]:
                    _deny()
            except BaseException:
                s.close()
                raise
    c=OriginalTLS("10.77.0.2",port,timeout=10,context=context)
    try:
        if action=="stopped":
            try:c.connect()
            except (OSError,ssl.SSLError):return
            _deny()
        headers={"Host":profile["host"],"Accept":"application/json, text/event-stream",
                 "Content-Type":"application/json"}
        if action=="authorized":
            headers.update(profile["headers"])
            headers["Host"]=profile["host"]
        # Bound the HTTP response lifetime even if an endpoint supports SSE.
        # Avoid case-variant duplicate Connection/Content-Length headers.
        headers={k:v for k,v in headers.items() if k.lower() not in ("connection","content-length","transfer-encoding")}
        headers["Connection"]="close"
        _phase("client-request")
        c.request("POST","/mcp",body=_raw({"jsonrpc":"2.0","id":5382,"method":"tools/call",
            "params":{"name":"v10_core_knowledge","arguments":{"action":"search",
            "query":"persisted container generation"}}}),headers=headers)
        _phase("client-response")
        r=c.getresponse()
        text=r.read(1024*1024+1).decode("utf-8",errors="strict")
        if len(text)>1024*1024:
            _deny()
        _phase("client-authorization")
        if action=="authorized":
            if r.status!=200 or '"isError":true' in text or _TITLE not in text:
                _deny()
        elif _TITLE in text or (r.status==200 and '"isError":true' not in text and '"error"' not in text):
            _deny()
    finally:
        c.close()

def prove_private_ingress_then_stop(*,container_pid,core_port,state,profile,stop_core):
    if (os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true"
        or not re.fullmatch(r"[0-9]{1,18}",os.getenv("GITHUB_RUN_ID",""))
        or type(container_pid) is not int or container_pid<=1
        or profile.get("role")!="--operator-core-lab"
        or profile.get("mode") not in ("fresh","upgrade")
        or not re.fullmatch(r"[a-f0-9]{64}",profile.get("tls_cert_sha256",""))):
        _deny()
    _phase("copy-public-ca")
    # Copy only the independently retained synthetic public CA from the
    # private fixture mount, not the TLS private key or state directory.
    src=Path(profile["ca"])
    if not src.is_absolute() or not src.is_relative_to(Path("/tmp")):
        _deny()
    ca_bytes=_owner_file(state/src.relative_to("/tmp"),16384)
    procs=[]
    with tempfile.TemporaryDirectory(prefix="v10-ingress-",dir="/tmp") as tmp:
        root=Path(tmp)
        root.chmod(0o755)
        code=root/"relay.py"
        shutil.copyfile(_REPO/"operator/v10_private_tls_ingress.py",code)
        code.chmod(0o444)
        client=root/"client.py"
        shutil.copyfile(Path(__file__),client)
        client.chmod(0o444)
        config=root/"config";_private(config)
        probe=root/"probe";_private(probe,65533)
        bridge=root/"postmaster-v10-private-ingress-test";_private(bridge)
        ca=config/"ca.pem";_write(ca,ca_bytes)
        # Separate client profile; neither relay receives its path or contents.
        profile_path=probe/"profile.json";_write(profile_path,_raw(profile),65533)
        client_ca=probe/"ca.pem";_write(client_ca,ca_bytes,65533)
        try:
            _phase("outside-namespace")
            ns=subprocess.Popen(["unshare","--net","sleep","300"],stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,start_new_session=True)
            procs.append(ns)
            end=time.monotonic()+5
            while os.readlink(f"/proc/{ns.pid}/ns/net")==os.readlink("/proc/self/ns/net"):
                if time.monotonic()>end:_deny()
                time.sleep(.02)
            if os.readlink(f"/proc/{container_pid}/ns/net") in (os.readlink("/proc/self/ns/net"),
                                                               os.readlink(f"/proc/{ns.pid}/ns/net")):
                _deny()
            _run("nsenter","--target",str(ns.pid),"--net","ip","link","set","lo","up")
            for ip in ("10.77.0.2/32","10.77.0.3/32"):
                _run("nsenter","--target",str(ns.pid),"--net","ip","addr","add",ip,"dev","lo")
            port=18443
            intent=config/"intent.json"
            raw=_raw({"schema":"postmaster.v10.preproduction.private-ingress-intent.v1",
                "bridge_directory":str(bridge),"core_loopback_port":core_port,
                "core_tls_server_name":"127.0.0.1","core_tls_ca_file":str(ca),
                "core_tls_ca_sha256":_sha(ca_bytes),"core_tls_cert_sha256":profile["tls_cert_sha256"],
                "private_bind_address":"10.77.0.2","private_bind_port":port,"allowed_peer_address":"10.77.0.3"})
            _write(intent,raw)
            for role,target in (("inside",container_pid),("outside",ns.pid)):
                _phase(role+"-relay-ready")
                p=_launch(target,code,intent,_sha(raw),role)
                procs.append(p)
                _ready(p,role)
            def call(action):
                _run("nsenter","--target",str(ns.pid),"--net","setpriv","--reuid=65533",
                    "--regid=65533","--clear-groups",sys.executable,str(client),"client",
                    str(profile_path),str(client_ca),str(port),action,timeout=35)
            _phase("authorized-mcp")
            call("authorized")
            _phase("unauthorized-mcp")
            call("unauthorized")
            _phase("stop-original-core")
            stop_core()
            _phase("stopped-core-refusal")
            call("stopped")
            print("Actual packaged "+profile["mode"]+" Core MCP private ingress: original TLS, authenticated read, unauthorized refusal, stopped Core denied",flush=True)
        except BaseException as exc:
            print("INGRESS_FIXTURE_REFUSED "+_PHASE+" "+type(exc).__name__+" "+_redacted_frames(exc),flush=True)
            raise
        finally:
            for p in reversed(procs):_stop(p)
            if list(bridge.iterdir()):
                print("INGRESS_FIXTURE_REFUSED bridge-cleanup PermissionError ",flush=True)
                _deny()

if __name__=="__main__":
    try:
        if len(sys.argv)!=6 or sys.argv[1]!="client" or sys.argv[5] not in ("authorized","unauthorized","stopped"):
            _deny()
        _client(sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5])
    except BaseException as exc:
        print("INGRESS_FIXTURE_REFUSED "+_PHASE+" "+type(exc).__name__+" "+_redacted_frames(exc),file=sys.stderr,flush=True)
        raise SystemExit(_DENIAL) from None

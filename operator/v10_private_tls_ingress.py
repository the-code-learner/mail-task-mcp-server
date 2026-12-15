"""Owner-pinned private TLS pass-through, no Core state or TLS keys.
Inside is networkless and outside accepts one private peer. Transport only.
"""
import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat
import struct
import sys

# Deliberately stdlib-only: no release publisher or Core imports in ingress.

_SCHEMA="postmaster.v10.preproduction.private-ingress-intent.v1"
_DENIAL="v10 private TLS ingress refused"
_KEYS={"schema","bridge_directory","core_loopback_port","core_tls_server_name",
       "core_tls_ca_file","core_tls_ca_sha256","core_tls_cert_sha256",
       "private_bind_address","private_bind_port","allowed_peer_address"}
_RANGES=tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_LIMIT=16
_IDLE=90
_LIFETIME=3600


def _deny():
    raise PermissionError(_DENIAL) from None


def _owner_dir(path):
    if not isinstance(path,Path) or not path.is_absolute() or path.resolve(strict=True)!=path:
        _deny()
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=65532 or stat.S_IMODE(s.st_mode)!=0o700:
        _deny()


def _path(value):
    if type(value) is not str or not value:
        _deny()
    p=Path(value)
    if (not p.is_absolute() or p.resolve(strict=True)!=p
        or p.is_relative_to(Path("/data")) or p.is_relative_to(Path("/var/run"))):
        _deny()
    return p


def _read(path,limit):
    _owner_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        fields=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,
                         x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid!=65532
            or stat.S_IMODE(s.st_mode) not in (0o400,0o600) or s.st_nlink!=1
            or not 1<=s.st_size<=limit or fields(s)!=fields(path.lstat())):
            _deny()
        with os.fdopen(fd,"rb",closefd=False) as f:
            raw=f.read(limit+1)
        if len(raw)!=s.st_size or fields(s)!=fields(os.fstat(fd)) or fields(s)!=fields(path.lstat()):
            _deny()
        return raw,(s.st_dev,s.st_ino)
    finally:
        os.close(fd)


def _sha(raw,expected):
    if type(expected) is not str or _SHA.fullmatch(expected) is None or hashlib.sha256(raw).hexdigest()!=expected:
        _deny()


def _unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            _deny()
        out[k]=v
    return out


def _private_ip(x):
    if type(x) is not str:
        _deny()
    ip=ipaddress.IPv4Address(x)
    if str(ip)!=x or not any(ip in n for n in _RANGES):
        _deny()


def _socket_identity(path):
    s=path.lstat()
    if (path.resolve(strict=True)!=path or not stat.S_ISSOCK(s.st_mode)
        or s.st_uid!=65532 or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o600):
        _deny()
    return s.st_dev,s.st_ino,s.st_uid,s.st_mode


def _peer_uid(writer):
    sock=writer.get_extra_info("socket")
    if sock is None:
        _deny()
    return struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]


def _load(intent_file,expected_intent_sha256,role):
    if (role not in ("inside","outside") or sys.platform!="linux" or os.geteuid()!=65532
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"):
        _deny()
    intent_file=_path(str(intent_file))
    raw,marker=_read(intent_file,16384)
    _sha(raw,expected_intent_sha256)
    x=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda _: _deny())
    if (type(x) is not dict or set(x)!=_KEYS or x["schema"]!=_SCHEMA
        or json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")!=raw):
        _deny()
    for k in ("core_loopback_port","private_bind_port"):
        if type(x[k]) is not int or not 1024<=x[k]<=65535:
            _deny()
    for k in ("private_bind_address","allowed_peer_address"):
        _private_ip(x[k])
    if (type(x["core_tls_server_name"]) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]",x["core_tls_server_name"]) is None
        or any(type(x[k]) is not str or _SHA.fullmatch(x[k]) is None
               for k in ("core_tls_ca_sha256","core_tls_cert_sha256"))):
        _deny()
    bridge=_path(x["bridge_directory"])
    _owner_dir(bridge)
    if (not bridge.name.startswith("postmaster-v10-private-ingress-")
        or len(os.fsencode(bridge/"core.sock"))>100 or intent_file.is_relative_to(bridge)):
        _deny()
    ca=_path(x["core_tls_ca_file"])
    if ca.is_relative_to(bridge) or ca==intent_file:
        _deny()
    ca_raw,ca_id=_read(ca,16384)
    _sha(ca_raw,x["core_tls_ca_sha256"])
    if ca_id==marker:
        _deny()
    path=bridge/"core.sock"
    if role=="inside":
        if {n for _,n in socket.if_nameindex()}!={"lo"} or any(bridge.iterdir()):
            _deny()
    else:
        if {p.name for p in bridge.iterdir()}!={"core.sock"}:
            _deny()
        _socket_identity(path)
    return x,path,ca_raw


async def _close(writer):
    if writer is not None:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(),2)
        except (OSError,asyncio.TimeoutError):
            pass


async def _pump(reader,writer):
    while True:
        chunk=await asyncio.wait_for(reader.read(65536),_IDLE)
        if not chunk:
            if writer.can_write_eof():
                writer.write_eof()
                await asyncio.wait_for(writer.drain(),_IDLE)
            return
        writer.write(chunk)
        await asyncio.wait_for(writer.drain(),_IDLE)


async def _relay(r1,w1,r2,w2):
    tasks=[asyncio.create_task(_pump(r1,w2)),asyncio.create_task(_pump(r2,w1))]
    try:
        await asyncio.wait(tasks,timeout=_LIFETIME,return_when=asyncio.FIRST_EXCEPTION)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)


async def _probe_core(x,ca_raw):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca_raw.decode("ascii"))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    w=None
    try:
        _,w=await asyncio.wait_for(asyncio.open_connection("127.0.0.1",
            x["core_loopback_port"],ssl=ctx,server_hostname=x["core_tls_server_name"]),5)
        sslobj=w.get_extra_info("ssl_object")
        if sslobj is None or hashlib.sha256(sslobj.getpeercert(binary_form=True)).hexdigest()!=x["core_tls_cert_sha256"]:
            _deny()
    finally:
        await _close(w)


async def serve(*,role,intent_file,expected_intent_sha256,explicit_preproduction_only=False):
    if explicit_preproduction_only is not True:
        _deny()
    x,path,ca=_load(intent_file,expected_intent_sha256,role)
    listener=None
    owned=None
    tasks=set()
    stop=asyncio.Event()
    loop=asyncio.get_running_loop()
    for sig in (signal.SIGTERM,signal.SIGINT):
        loop.add_signal_handler(sig,stop.set)

    async def handle(reader,writer):
        task=asyncio.current_task()
        upstream=None
        if stop.is_set() or len(tasks)>=_LIMIT:
            writer.transport.abort()
            return
        tasks.add(task)
        try:
            if role=="inside":
                if _peer_uid(writer)!=65532 or _socket_identity(path)!=owned:
                    _deny()
                r,upstream=await asyncio.wait_for(asyncio.open_connection("127.0.0.1",x["core_loopback_port"]),5)
            else:
                peer=writer.get_extra_info("peername")
                if not peer or peer[0]!=x["allowed_peer_address"] or _socket_identity(path)!=owned:
                    _deny()
                r,upstream=await asyncio.wait_for(asyncio.open_unix_connection(str(path)),5)
                if _peer_uid(upstream)!=65532 or _socket_identity(path)!=owned:
                    _deny()
            await _relay(reader,writer,r,upstream)
        except (OSError,ValueError,asyncio.TimeoutError):
            pass
        finally:
            await _close(upstream)
            await _close(writer)
            tasks.discard(task)

    try:
        if role=="inside":
            await _probe_core(x,ca)
            sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                old=os.umask(0o177)
                try:
                    sock.bind(str(path))
                finally:
                    os.umask(old)
                owned=_socket_identity(path)
                sock.listen(16)
                sock.setblocking(False)
                listener=await asyncio.start_unix_server(handle,sock=sock,backlog=16)
            except BaseException:
                sock.close()
                raise
        else:
            owned=_socket_identity(path)
            listener=await asyncio.start_server(handle,x["private_bind_address"],x["private_bind_port"],
                family=socket.AF_INET,backlog=16,reuse_address=False)
            if (len(listener.sockets)!=1 or listener.sockets[0].getsockname()!=
                (x["private_bind_address"],x["private_bind_port"])):
                _deny()
        print(json.dumps({"event":"private_ingress_ready","role":role,
                          "tls_terminated":False,"production_ready":False,
                          "live_cutover_authorized":False},sort_keys=True),flush=True)
        await stop.wait()
    finally:
        if listener is not None:
            listener.close()
            await listener.wait_closed()
        pending=tuple(tasks)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending,return_exceptions=True)
        if role=="inside" and owned is not None:
            if _socket_identity(path)!=owned:
                _deny()
            path.unlink()
        for sig in (signal.SIGTERM,signal.SIGINT):
            loop.remove_signal_handler(sig)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("role",choices=("inside","outside"))
    p.add_argument("--intent-file",type=Path,required=True)
    p.add_argument("--expected-intent-sha256",required=True)
    p.add_argument("--explicit-preproduction-only",action="store_true")
    try:
        asyncio.run(serve(**vars(p.parse_args(argv))))
        return 0
    except Exception:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())
